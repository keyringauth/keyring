//! Signing in with an identity provider, linking an account there,
//! confirming a step-up with one, and the callback the provider sends the
//! user back to: the PHP package's `SingleSignOnController`, and its
//! `AuthenticatorController::store()` for the `sso` factor.
//!
//! One callback per provider serves signing in, linking and confirming
//! alike, so the provider has one redirect URI to register. What it's for
//! is in the request it was started with, kept in the session, and that
//! decides who may finish it: a guest signs in, the user who started a link
//! finishes it, and the user who started a confirm finishes it through the
//! confirm page's own checks.
//!
//! The callback is a browser coming back from the provider, so for a
//! request that doesn't ask for JSON it redirects, as the PHP package does,
//! with any errors flashed: to the login page, the confirm page, or the page
//! a link was started from.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{challenge, config, forms, home, refused};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::login::attempts;
use crate::login::authenticators::{self, Authenticator};
use crate::login::throttle::{self, Throttled};
use crate::login::{self, Factor, Proof, Purpose, Refusal, Requirement, SignInRecord, unix_now};
use crate::sessions;
use crate::sso::flow::{self, Link};
use crate::sso::{
    self, CONFIRM, Identity, LINK, LOGIN, SsoFailed, SsoFailure, SsoFreshness, pending,
};
use crate::step_up::CONFIRM_PAGE;
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// Where the confirm page sends the user back to a link's provider.
pub(super) const CONFIRM_REDIRECT: &str = "/confirm/sso/redirect";

const EXPIRED: &str = "Your sign in timed out. Please start again.";
const ENROLLMENT_EXPIRED: &str = "Setting this up took too long. Please start again.";
const VERIFY_EMAIL_FIRST: &str = "Please verify your email address before adding a sign-in method.";
const PASSWORD_TO_ADD: &str = "Enter your password to add this sign-in method.";
const WRONG_PASSWORD: &str = "The password is incorrect.";

/// The session key an enrollment is kept under, with its factor's key, as
/// the PHP package's `EnrollmentStore`.
const ENROLLMENT: &str = "keyring.enrollment.sso";

/// On an enrollment begun with the password, where linking takes one, as
/// the PHP package's `AuthenticatorController::PASSWORD_CONFIRMED`.
const PASSWORD_CONFIRMED: &str = "keyring.password_confirmed";

/// `GET /auth/{provider}/redirect`: send a guest to the provider to sign
/// in. A redirect, or the URL as JSON for a frontend that goes there itself.
/// `?remember` is kept for the callback.
pub(super) async fn redirect<P>(
    auth: Auth<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    login_options::<P::User>(&request, &config, None, "keyring.sso.redirect").await?;

    let name = provider_name(&request);
    factor(&config, &name)?;

    let remember = query_of(&request)
        .get("remember")
        .and_then(Value::as_str)
        .is_some_and(|value| ["1", "true", "on", "yes"].contains(&value));
    let mut data = Map::new();
    data.insert("remember".to_owned(), Value::Bool(remember));

    let started = flow::start(
        &session,
        &config,
        &name,
        LOGIN,
        &flow::redirect_uri(&name),
        data,
        None,
        None,
    )
    .await;

    match started {
        Ok(url) => Ok(away(&request, &url)),
        Err(error) => {
            caught(error)?;

            failed(
                &request,
                "/login",
                &config.username,
                &sso::failure(&config, &name),
            )
        }
    }
}

/// `GET /confirm/sso/redirect`: send the user back to the provider of a
/// link the confirm page offers, to confirm the step-up by signing in
/// there. A provider whose sign ins reauthenticate is asked for a new sign
/// in there and then (`max_age=0`, and `prompt=login` where it takes it),
/// and any provider is told which account to use (`login_hint`). The link
/// is the one `?authenticator` names, the one the page showed, or the only
/// one.
pub(super) async fn reauthenticate<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;

    login_options(&request, &config, Some(&user), "keyring.sso.confirm").await?;
    registered(&config)?;

    let id = user.auth_id().to_i64()?;
    let current = attempts::current_for(
        &session,
        Purpose::Confirm,
        Some(id),
        &*users,
        &config,
        unix_now(),
    )
    .await?;

    let Some((mut attempt, _)) = current.filter(|(attempt, _)| !attempt.exhausted) else {
        return failed(&request, CONFIRM_PAGE, &config.username, EXPIRED);
    };

    let authenticators =
        authenticators::load(&config, attempt.user_id, user.auth_password().is_some()).await?;
    attempt.determine_requirement(&authenticators, &config);

    let options: Vec<&Authenticator> = attempt
        .options(&authenticators, &config)
        .into_iter()
        .filter(|option| option.factor == Factor::Sso)
        .collect();
    let aimed = query_of(&request)
        .get("authenticator")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| attempt.presented(&Factor::Sso).map(str::to_owned));
    let chosen = aimed
        .and_then(|aimed| options.iter().copied().find(|option| option.id == aimed))
        .or_else(|| (options.len() == 1).then(|| options[0]));

    let Some(chosen) = chosen else {
        return Err(laravel::abort(404));
    };

    let name = chosen.link_provider().unwrap_or_default().to_owned();
    let reauthenticates =
        sso::freshness_of(&config, Some(&name)) == Some(SsoFreshness::Reauthenticate);
    let login_hint = chosen
        .meta
        .get("email")
        .and_then(Value::as_str)
        .filter(|email| !email.is_empty())
        .map(str::to_owned);

    let mut data = Map::new();
    data.insert("user".to_owned(), Value::String(id.to_string()));
    data.insert("attempt".to_owned(), Value::String(attempt.id.clone()));
    data.insert("authenticator".to_owned(), Value::String(chosen.id.clone()));

    let started = flow::start(
        &session,
        &config,
        &name,
        CONFIRM,
        &flow::redirect_uri(&name),
        data,
        reauthenticates.then_some(0),
        login_hint,
    )
    .await;

    match started {
        Ok(url) => Ok(away(&request, &url)),
        Err(error) => {
            caught(error)?;

            failed(
                &request,
                CONFIRM_PAGE,
                &config.username,
                &sso::failure(&config, &name),
            )
        }
    }
}

/// `GET /auth/{provider}/callback`: where the provider sends the user back
/// to. The request it names is looked at, and only taken once the checks
/// for what it's for have let the callback through: signed out to sign in,
/// signed in to link, with a recent verification, or to confirm.
pub(super) async fn callback<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let name = provider_name(&request);
    factor(&config, &name)?;

    let query = query_of(&request);
    let state = query
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let found = if state.is_empty() {
        None
    } else {
        pending::find(&session, &state)
    };

    // Only Keyring's own requests finish here. One started for something
    // else is spent, and this one isn't there for it.
    if let Some(found) = &found
        && ![LOGIN, LINK, CONFIRM].contains(&found.purpose.as_str())
    {
        pending::pull(&session, &found.state).await?;

        return Err(laravel::abort(404));
    }

    let user = auth.user().await?;

    // A state that isn't this browser's, or has expired, can never finish.
    // For someone signed in it fails straight away.
    if found.is_none()
        && let Some(user) = &user
    {
        forms::limit(&config, &request, Some(user), "keyring.sso.callback").await?;

        return unknown(&*users, user, &session, &request, &config, &name, &state).await;
    }

    let callback = Callback {
        name: &name,
        query: &query,
        session: &session,
        request: &request,
        config: &config,
    };

    match (found, user) {
        (Some(pending), Some(user)) if pending.purpose == LINK => {
            // As the routes that change how someone signs in: a recent
            // verification first.
            if let Some(window) = config.changes_fresh_for {
                let since = unix_now() - i64::try_from(window.as_secs()).unwrap_or(i64::MAX);

                if let Some(response) =
                    crate::step_up::unless_fresh::<P>(&request, &session, &config, &user, since)
                        .await?
                {
                    return Ok(response);
                }
            }

            forms::limit(&config, &request, Some(&user), "keyring.sso.callback").await?;

            link(&callback, &user, &pending).await
        }
        // A confirm needs no recent verification: it's how the user gets
        // one.
        (Some(pending), Some(user)) if pending.purpose == CONFIRM => {
            forms::limit(&config, &request, Some(&user), "keyring.sso.callback").await?;

            confirm(&callback, &*users, &auth, &user, &pending).await
        }
        (Some(pending), None) if pending.purpose != LOGIN => Err(laravel::abort(401)),
        (_, Some(_)) => Ok(home(&config).into_response()),
        (_, None) => {
            login_options::<P::User>(&request, &config, None, "keyring.sso.callback").await?;

            sign_in::<P>(&callback, &auth, &*users).await
        }
    }
}

/// What every half of the callback reads.
struct Callback<'a> {
    name: &'a str,
    query: &'a Map<String, Value>,
    session: &'a Session,
    request: &'a Request,
    config: &'a KeyringConfig,
}

/// A callback this browser has no live request for, while someone is
/// signed in. One that expired goes back to where it would have: a confirm
/// to the confirm page, a link to the page it was started from. Nothing is
/// known of one used already, or someone else's: with a confirm in progress
/// it was most likely that, and otherwise it goes home.
async fn unknown<P>(
    users: &P,
    user: &P::User,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    name: &str,
    state: &str,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let expired = if state.is_empty() {
        None
    } else {
        pending::pull_expired(session, state)?
    };

    match expired {
        Some(expired) if expired.purpose == CONFIRM => {
            failed(request, CONFIRM_PAGE, &config.username, EXPIRED)
        }
        Some(expired) if expired.purpose == LINK => failed(
            request,
            &return_to(Some(&expired.data), config),
            "provider",
            ENROLLMENT_EXPIRED,
        ),
        None if attempts::current_for(
            session,
            Purpose::Confirm,
            Some(user.auth_id().to_i64()?),
            users,
            config,
            unix_now(),
        )
        .await?
        .is_some() =>
        {
            failed(request, CONFIRM_PAGE, &config.username, EXPIRED)
        }
        _ => failed(
            request,
            &return_to(None, config),
            "provider",
            &sso::failure(config, name),
        ),
    }
}

/// Sign in whoever linked the account the provider vouched for, as the
/// login form would: under the address's limit, with the policy asking for
/// a second factor where the account has one. Failures go to the login
/// page, which the user came from.
async fn sign_in<P>(
    callback: &Callback<'_>,
    auth: &Auth<P::User>,
    users: &P,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Callback {
        name,
        query,
        session,
        request,
        config,
    } = *callback;
    let factor = Factor::Sso;

    let identity = match flow::complete(session, config, query, name).await {
        Ok(identity) => identity,
        Err(error) => {
            let failure = caught(error)?;

            if failure.reason == SsoFailure::Denied {
                return Ok(answer_status(
                    request,
                    "sso-cancelled",
                    "Signing in was cancelled.",
                    Some("/login".to_owned()),
                    Map::new(),
                ));
            }

            events::dispatch(events::FactorFailed::<P::User> {
                attempt: None,
                user: None,
                authenticator: None,
                factor: factor.key().to_owned(),
                username: None,
            })
            .await?;

            return failed(
                request,
                "/login",
                &config.username,
                &sso::failure(config, name),
            );
        }
    };

    // A sign in that was half done in this browser is over, as the PHP
    // package's `attempt()` forgets it before it starts another.
    attempts::forget(session);

    let timebox = Timebox::start(config.timebox);
    let limits = throttle::identifying_limits(&config.limits, &factor, request.ip());

    let outcome = async {
        events::dispatch(events::Attempting {
            factor: factor.key().to_owned(),
            purpose: events::Purpose::Login,
        })
        .await?;

        throttle::run(
            limits,
            &config.limits,
            &factor,
            async || {
                // Who linked the account, when they can be signed in here.
                // One nobody linked signs nobody in, and is answered like a
                // wrong password.
                let Some(link) = flow::linked(&identity).await? else {
                    return Ok(None);
                };

                if link.owner_type != config.authenticatable_type {
                    return Ok(None);
                }

                let Some(user) = users.find(&IntegerId::from_i64(link.owner_id)?).await? else {
                    return Ok(None);
                };

                if !crate::verification::allows_sign_in(&user, Some(session)).await? {
                    return Ok(None);
                }

                let proof = flow::proved_by(config, &link.authenticator, &identity);
                flow::bring_up_to_date(config, &link.authenticator, &identity, true).await?;
                let authenticator = events::Authenticator::from(&link.authenticator);

                // Accepted as the provider's proof is, before the rest of
                // the sign in, which may still ask for a second factor.
                events::dispatch(events::ProviderIdentityAccepted {
                    user: user.clone(),
                    authenticator: authenticator.clone(),
                    identity: identity.clone(),
                    purpose: LOGIN.to_owned(),
                })
                .await?;

                events::dispatch(events::FactorVerified {
                    user: user.clone(),
                    attempt: events::Attempt::of(Purpose::Login, std::slice::from_ref(&proof)),
                    authenticator,
                    verification: events::Verification::from(&proof),
                })
                .await?;

                let authenticators =
                    authenticators::load(config, link.owner_id, user.auth_password().is_some())
                        .await?;

                // One Keyring can't check would be skipped, so the sign in
                // is refused instead, as after a password.
                if authenticators
                    .iter()
                    .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
                {
                    return Err(login::unavailable(&config.username));
                }

                let requirement = Requirement::sign_in(&authenticators, config);

                Ok(Some((user, proof, requirement)))
            },
            async || {
                events::dispatch(events::FactorFailed::<P::User> {
                    attempt: None,
                    user: None,
                    authenticator: None,
                    factor: factor.key().to_owned(),
                    username: None,
                })
                .await
            },
            // Only the address's limit counts a sign in that finds its own
            // account: nothing is ever refused for the account here.
            async || Ok(()),
        )
        .await
    }
    .await;

    let (user, proof, requirement) = match outcome {
        Ok(Throttled::Verified(verified)) => verified,
        Ok(Throttled::Failed) => {
            timebox.wait().await;

            return refusal(request, "/login", &config.username, &Refusal::Credentials);
        }
        Ok(Throttled::LockedOut(retry_after)) => {
            timebox.wait().await;

            return refusal(
                request,
                "/login",
                &config.username,
                &Refusal::locked_out_of(&factor, retry_after, config),
            );
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    let proved = vec![proof];

    if !requirement.is_met_by(&proved) {
        challenge::begin(session, config, &user, requirement, proved)?;

        return Ok(if request.expects_json() {
            challenge::challenged(Purpose::Login)
        } else {
            Redirect::to(laravel::url::to(challenge::PAGE)).into_response()
        });
    }

    let alerts = login::complete(auth, session, request, config, &user, &proved).await?;

    Ok(if request.expects_json() {
        Json(json!({
            "status": "authenticated",
            "redirect": laravel::url::to(&config.home),
            "alerts": alerts,
        }))
        .into_response()
    } else {
        home(config).into_response()
    })
}

/// Confirm the step-up the request was started for with the link it was
/// started with, through the confirm page's own checks, so rate limits,
/// events and the confirm's requirement apply as they do there. Done, it
/// goes on to the page the confirm was for, and otherwise back to the
/// confirm page.
async fn confirm<P>(
    callback: &Callback<'_>,
    users: &P,
    auth: &Auth<P::User>,
    user: &P::User,
    pending: &sso::AuthorizationRequest,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Callback {
        name,
        query,
        session,
        request,
        config,
    } = *callback;
    let id = user.auth_id().to_i64()?;
    let current = attempts::current_for(
        session,
        Purpose::Confirm,
        Some(id),
        users,
        config,
        unix_now(),
    )
    .await?;

    // The link a confirm was started with, while the attempt it was started
    // for is the one in progress and still offers it.
    let confirming = match current {
        Some((mut attempt, _)) if Some(attempt.id.as_str()) == pending.data_str("attempt") => {
            let authenticators =
                authenticators::load(config, attempt.user_id, user.auth_password().is_some())
                    .await?;
            attempt.determine_requirement(&authenticators, config);

            let link = attempt
                .options(&authenticators, config)
                .into_iter()
                .find(|option| Some(option.id.as_str()) == pending.data_str("authenticator"))
                .cloned();

            link.map(|link| (attempt, link))
        }
        _ => None,
    };

    // Someone else signed in on this browser since it was started, or the
    // confirm it was for is over: finished, expired, or replaced.
    let Some((mut attempt, link)) =
        confirming.filter(|_| pending.data_str("user") == Some(id.to_string().as_str()))
    else {
        pending::pull(session, &pending.state).await?;

        return failed(request, CONFIRM_PAGE, &config.username, EXPIRED);
    };

    let identity = match flow::complete(session, config, query, name).await {
        Ok(identity) => identity,
        Err(error) => {
            let failure = caught(error)?;

            if failure.reason == SsoFailure::Denied {
                return Ok(answer_status(
                    request,
                    "sso-cancelled",
                    "Signing in was cancelled.",
                    Some(CONFIRM_PAGE.to_owned()),
                    Map::new(),
                ));
            }

            events::dispatch(events::FactorFailed {
                attempt: Some(events::Attempt::of(
                    Purpose::Confirm,
                    &attempt.verifications,
                )),
                user: Some(user.clone()),
                authenticator: Some(events::Authenticator::from(&link)),
                factor: Factor::Sso.key().to_owned(),
                username: None,
            })
            .await?;

            return failed(
                request,
                CONFIRM_PAGE,
                &config.username,
                &sso::failure(config, name),
            );
        }
    };

    // Out of guesses, nothing can finish this attempt: failing it keeps the
    // account's counts counting, as the confirm page's own answer does.
    let aimed = (!attempt.exhausted).then_some(link.id.as_str());

    challenge::check_answer(
        &mut attempt,
        user,
        &Factor::Sso,
        aimed,
        &Map::new(),
        Some(&identity),
        auth,
        session,
        request,
        config,
        !request.expects_json(),
    )
    .await
}

/// Link the account the provider vouched for to the user who started the
/// link. The same account linked to anyone else is refused without saying
/// who, and one already linked to them is only brought up to date.
async fn link<U>(
    callback: &Callback<'_>,
    user: &U,
    pending: &sso::AuthorizationRequest,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Callback {
        name,
        query,
        session,
        request,
        config,
    } = *callback;
    let back = return_to(Some(&pending.data), config);

    if !allows_enrollment(user).await? {
        events::dispatch(events::EnrollmentRefused {
            user: user.clone(),
            factor: Factor::Sso.key().to_owned(),
            reason: "not_allowed".to_owned(),
        })
        .await?;

        return Err(laravel::abort_with(403, VERIFY_EMAIL_FIRST));
    }

    let refuse = async || -> laravel::Result<Response> {
        events::dispatch(events::EnrollmentRefused {
            user: user.clone(),
            factor: Factor::Sso.key().to_owned(),
            reason: "invalid".to_owned(),
        })
        .await?;

        failed(request, &back, "provider", &sso::link_failure(config, name))
    };

    let id = user.auth_id().to_i64()?;

    // Someone else signed in on this browser since it was started.
    if pending.data_str("user") != Some(id.to_string().as_str()) {
        pending::pull(session, &pending.state).await?;

        return refuse().await;
    }

    let identity = match flow::complete(session, config, query, name).await {
        Ok(identity) => identity,
        Err(error) => {
            let failure = caught(error)?;

            if failure.reason == SsoFailure::Denied {
                return Ok(answer_status(
                    request,
                    "sso-cancelled",
                    "Signing in was cancelled.",
                    Some(back),
                    Map::new(),
                ));
            }

            return refuse().await;
        }
    };

    let enrollment = enrollments::get(session, user, config)?;

    let Some(enrollment) = enrollment.filter(|enrollment| {
        identity.request.data_str("enrollment") == Some(enrollment.id.as_str())
    }) else {
        return failed(request, &back, "provider", ENROLLMENT_EXPIRED);
    };

    if let Some(linked) = flow::linked(&identity).await? {
        if !linked.belongs_to(config, id) {
            return refuse().await;
        }

        // Already theirs: brought up to date.
        flow::bring_up_to_date(config, &linked.authenticator, &identity, false).await?;
        enrollments::forget(session);
        let linked = flow::reload(&linked.authenticator.id)
            .await?
            .unwrap_or(linked);

        events::dispatch(events::ProviderIdentityAccepted {
            user: user.clone(),
            authenticator: events::Authenticator::from(&linked.authenticator),
            identity: identity.clone(),
            purpose: LINK.to_owned(),
        })
        .await?;

        let mut data = Map::new();
        data.insert("authenticator".to_owned(), linked.present());

        return Ok(answer_status(
            request,
            "authenticator-updated",
            "Sign-in method updated.",
            Some(back),
            data,
        ));
    }

    if enrollment.state.get("provider").and_then(Value::as_str) != Some(identity.provider.as_str())
    {
        return Err(laravel::Error::msg(
            "The callback has the identity the enrollment was started for.",
        ));
    }

    // Each enrollment adds its authenticator once. The callback's state was
    // already claimed, so only two callbacks of one link racing each other
    // get here twice.
    if !enrollments::claim(&enrollment).await? {
        return failed(request, &back, "provider", ENROLLMENT_EXPIRED);
    }

    let password_confirmed = enrollment.state.get(PASSWORD_CONFIRMED) == Some(&Value::Bool(true));
    let label = sso::provider(config, &identity.provider)?
        .map_or_else(|| identity.provider.clone(), |provider| provider.label());

    let added = add(session, config, user, &identity, &label, password_confirmed).await?;

    let link = match added {
        Added::Saved(link) => link,
        // Linked by someone else since: refused, as above.
        Added::Taken => return refuse().await,
        // The account lost its second factor since the link began without
        // the password. Begin again, with it.
        Added::PasswordRequired => {
            enrollments::forget(session);

            events::dispatch(events::EnrollmentRefused {
                user: user.clone(),
                factor: Factor::Sso.key().to_owned(),
                reason: "password".to_owned(),
            })
            .await?;

            return failed(request, &back, "password", PASSWORD_TO_ADD);
        }
    };

    let authenticator = events::Authenticator::from(&link.authenticator);

    events::dispatch(events::AuthenticatorAdded {
        user: user.clone(),
        authenticator: authenticator.clone(),
    })
    .await?;

    enrollments::forget(session);
    enrolled(
        session,
        request,
        config,
        user,
        flow::proved_by(config, &link.authenticator, &identity),
    )
    .await?;

    events::dispatch(events::ProviderIdentityAccepted {
        user: user.clone(),
        authenticator,
        identity: identity.clone(),
        purpose: LINK.to_owned(),
    })
    .await?;

    let mut data = Map::new();
    data.insert("authenticator".to_owned(), link.present());

    Ok(answer_status(
        request,
        "authenticator-added",
        "Sign-in method added.",
        Some(back),
        data,
    ))
}

/// How saving a new link went.
enum Added {
    Saved(Box<Link>),
    Taken,
    PasswordRequired,
}

/// Save the link, as the PHP package's `AuthenticatorChanges::add()`: under
/// the lock on the user's sessions, only while this session's record is
/// still active, and asking again whether it needs the password, as a
/// factor that was there when the link began may have gone since.
async fn add<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    identity: &Identity,
    label: &str,
    password_confirmed: bool,
) -> laravel::Result<Added>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, config)?;
    let idle = i64::try_from(config.sessions.idle.as_secs()).unwrap_or(i64::MAX);
    let id = user.auth_id().to_i64()?;

    sessions::holding(&account, || async {
        if let Some(record) = session.get::<String>(sessions::KEY) {
            let now = unix_now();
            let active = sessions::find(&record).await?.is_some_and(|record| {
                record.revoked_at.is_none()
                    && record.replaced_by.is_none()
                    && record.expires_at > now
                    && !record.idled_out(now, idle)
                    && record.belongs_to(&account)
            });

            if !active {
                return Err(laravel::abort(401));
            }
        }

        if !password_confirmed && needs_password(user, config).await? {
            return Ok(Added::PasswordRequired);
        }

        if flow::linked(identity).await?.is_some() {
            return Ok(Added::Taken);
        }

        Ok(Added::Saved(Box::new(
            flow::create(config, id, identity, label, password_confirmed).await?,
        )))
    })
    .await
}

/// After a link is added: the browser moves to a new session ID and record,
/// and what the provider proved is kept, as the PHP package's
/// `SignIn::enrolled()`.
async fn enrolled<U>(
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    proof: Proof,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, config)?;
    let contested = sessions::rotate(&account, session, unix_now()).await?;
    super::contested(user, contested, request.encrypter()?).await?;
    crate::assurance::record(session, &[proof]);

    if let Some(id) = session.get::<String>(sessions::KEY) {
        sessions::elevate(&id, crate::assurance::level(session).await?).await?;

        if let Some(record) = request.extension::<SignInRecord>() {
            record.note(&id);
        }
    }

    Ok(())
}

/// `POST /user/authenticators/sso` `{ "provider", "password" }`: begin
/// linking an account at a provider, as the PHP package's
/// `AuthenticatorController::store()` for the `sso` factor. It answers
/// `enrollment-started` with the URL to send the user to, and the
/// provider's callback finishes it. The password is needed when the account
/// has one and no second factor, so a session alone can't link an account
/// that signs in without it.
pub(super) async fn store<P>(
    user: Authenticated<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;
    let factor = Factor::Sso;

    if !allows_enrollment(&user).await? {
        events::dispatch(events::EnrollmentRefused {
            user: user.clone(),
            factor: factor.key().to_owned(),
            reason: "not_allowed".to_owned(),
        })
        .await?;

        return Err(laravel::abort_with(403, VERIFY_EMAIL_FIRST));
    }

    registered(&config)?;

    let input: Map<String, Value> = request.parse()?;
    let mut errors = InvalidInput::new();

    if let Some(text) = input.get("name").and_then(Value::as_str)
        && text.contains('\0')
    {
        errors.add("name", "The name must be valid text.");
    }

    if input
        .get("password")
        .is_some_and(|password| !password.is_null() && !password.is_string())
    {
        errors.add("password", "The password field must be a string.");
    }

    if !errors.is_empty() {
        return Err(errors.into());
    }

    let password_confirmed = needs_password(&user, &config).await?;

    if password_confirmed {
        confirm_password(
            &user,
            &config,
            &request,
            input.get("password").and_then(Value::as_str),
        )
        .await?;
    }

    // Configured after the routes were registered, there's no callback for
    // the provider to send the user back to.
    let provider = match input.get("provider") {
        None | Some(Value::Null) => {
            return Err(InvalidInput::new()
                .with("provider", "The provider field is required.")
                .into());
        }
        Some(Value::String(provider)) if provider.trim().is_empty() => {
            return Err(InvalidInput::new()
                .with("provider", "The provider field is required.")
                .into());
        }
        Some(Value::String(provider)) => provider.clone(),
        Some(_) => {
            return Err(InvalidInput::new()
                .with("provider", "The provider field must be a string.")
                .into());
        }
    };

    if !config
        .sso
        .providers
        .iter()
        .any(|configured| configured.name == provider)
    {
        return Err(InvalidInput::new()
            .with("provider", "The selected provider is invalid.")
            .into());
    }

    let mut enrollment = enrollments::Enrollment::make(&provider);

    let mut data = Map::new();
    data.insert(
        "user".to_owned(),
        Value::String(user.auth_id().to_i64()?.to_string()),
    );
    data.insert(
        "enrollment".to_owned(),
        Value::String(enrollment.id.clone()),
    );
    data.insert(
        "return".to_owned(),
        Value::String(crate::step_up::intended(&request, &session, &config.home)),
    );

    let started = flow::start(
        &session,
        &config,
        &provider,
        LINK,
        &flow::redirect_uri(&provider),
        data,
        None,
        None,
    )
    .await;

    let url = match started {
        Ok(url) => url,
        Err(error) => {
            caught(error)?;

            return Err(InvalidInput::new()
                .with("provider", sso::failure(&config, &provider))
                .into());
        }
    };

    enrollment
        .state
        .insert("keyring.freeze_skipped".to_owned(), Value::Bool(false));
    enrollment.state.insert(
        PASSWORD_CONFIRMED.to_owned(),
        Value::Bool(password_confirmed),
    );
    enrollments::put(&session, &enrollment, &user, &config)?;

    Ok(Json(json!({
        "status": "enrollment-started",
        "message": "Finish setting up your new sign-in method.",
        "factor": factor.key(),
        "enrollment": { "provider": provider, "url": url },
    }))
    .into_response())
}

/// Whether adding a factor takes the password, typed for it, as the PHP
/// package's `AuthenticatorChanges::needsPassword()`: the account has one
/// and no second factor. Every authenticator counts as established here.
async fn needs_password<U>(user: &U, config: &KeyringConfig) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if user.auth_password().is_none() {
        return Ok(false);
    }

    let authenticators = authenticators::load(config, user.auth_id().to_i64()?, true).await?;
    let provable: Vec<Proof> = authenticators
        .iter()
        .filter(|authenticator| authenticator.factor != Factor::Recovery)
        .map(|authenticator| crate::login::requirement::would_prove(authenticator, config))
        .collect();

    Ok(!Requirement::aal2().is_met_by(&provable))
}

/// Check the password typed for linking, under the password's limits for
/// a signed-in user, as the PHP package's `confirmPassword()`: a wrong one
/// counts as a failed password, and goes on record as one would at a
/// step-up.
async fn confirm_password<U>(
    user: &U,
    config: &KeyringConfig,
    request: &Request,
    password: Option<&str>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let refused_for = async |field: &str, message: &str| -> laravel::Result<()> {
        events::dispatch(events::EnrollmentRefused {
            user: user.clone(),
            factor: Factor::Sso.key().to_owned(),
            reason: "password".to_owned(),
        })
        .await?;

        Err(InvalidInput::new().with(field, message).into())
    };

    let Some(password) = password.filter(|password| !password.is_empty()) else {
        return refused_for("password", PASSWORD_TO_ADD).await;
    };

    let factor = Factor::Password;
    let account = Account::of(user, config)?;
    let cleared = throttle::cleared(&account.key()).await?;
    let device = crate::devices::token(request, config);
    let known = login::known_browser(device.as_deref(), Some(&account)).await?;
    let limits = throttle::challenge_limits(
        &config.limits,
        &factor,
        request.ip(),
        &account,
        Some(factor.key()),
        known,
        &cleared,
    );
    let authenticator = events::Authenticator {
        id: None,
        factor: factor.key().to_owned(),
        name: "Password".to_owned(),
    };

    let checked = throttle::run(
        limits,
        &config.limits,
        &factor,
        async || {
            Ok(match user.auth_password() {
                Some(hash) => laravel::hash::check(password, hash.as_str())
                    .await
                    .then_some(()),
                None => None,
            })
        },
        async || {
            events::dispatch(events::FactorFailed {
                attempt: Some(events::Attempt::of(Purpose::Confirm, &[])),
                user: Some(user.clone()),
                authenticator: Some(authenticator.clone()),
                factor: factor.key().to_owned(),
                username: None,
            })
            .await
        },
        async || {
            events::dispatch(events::AccountLocked {
                user: user.clone(),
                factor: factor.key().to_owned(),
            })
            .await
        },
    )
    .await?;

    match checked {
        Throttled::Verified(()) => Ok(()),
        Throttled::Failed => refused_for("password", WRONG_PASSWORD).await,
        Throttled::LockedOut(retry_after) => Err(refused(
            "password",
            &Refusal::locked_out_of(&factor, retry_after, config),
        )),
    }
}

/// Whether the user may add a sign-in method, as the PHP package's
/// `allowsEnrollment()`: a user who verifies their address has verified it.
async fn allows_enrollment<U: Authenticatable>(user: &U) -> laravel::Result<bool> {
    let actions = crate::actions::of::<U>().await?;

    Ok(actions.emails().is_none_or(|emails| emails.verified(user)))
}

/// Single sign-on's routes answer `404` until the factor is on.
fn registered(config: &KeyringConfig) -> laravel::Result<()> {
    if config.features.sso {
        Ok(())
    } else {
        Err(laravel::abort(404))
    }
}

/// The factor, when it's on and the provider is configured. Otherwise the
/// route isn't there.
fn factor(config: &KeyringConfig, name: &str) -> laravel::Result<()> {
    registered(config)?;

    if sso::provider(config, name)?.is_none() {
        return Err(laravel::abort(404));
    }

    Ok(())
}

/// The provider the route names, which only takes letters, digits, `-` and
/// `_`, as the PHP package's route constraint.
fn provider_name(request: &Request) -> String {
    request
        .route("provider")
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
        .unwrap_or_default()
        .to_owned()
}

/// The query string, as the provider sent it: the last of a name given
/// twice, as PHP reads it.
fn query_of(request: &Request) -> Map<String, Value> {
    let query = request.uri().query().unwrap_or_default();

    url::form_urlencoded::parse(query.as_bytes())
        .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
        .collect()
}

/// The PHP package's `keyring-login-options` limiter, by address.
async fn login_options<U: Authenticatable>(
    request: &Request,
    config: &KeyringConfig,
    user: Option<&U>,
    route: &str,
) -> laravel::Result<()> {
    let Some(per_minute) = config.limits.login_options.filter(|limit| *limit > 0) else {
        return Ok(());
    };
    let key = format!("keyring-login-options|{}", request.ip());

    if let Err(refused) = rate_limit::attempt(&key, Limit::per_minute(per_minute)).await? {
        events::dispatch(events::RateLimited::<U> {
            user: user.cloned(),
            limiter: "keyring-login-options".to_owned(),
            route: Some(route.to_owned()),
            retry_after: super::retry_after(&refused),
        })
        .await?;

        return Err(refused.into());
    }

    Ok(())
}

/// Off to the provider: the URL as JSON for a frontend that goes there
/// itself, a full page load for an Inertia visit, or a redirect.
fn away(request: &Request, url: &str) -> Response {
    if request.expects_json() {
        Json(json!({ "url": url })).into_response()
    } else if request.header("x-inertia").is_some() {
        Response::new(StatusCode::CONFLICT).with_header("x-inertia-location", url)
    } else {
        Redirect::to(url.to_owned()).into_response()
    }
}

/// The failure a provider's callback ended in, reported unless it's one
/// users bring about every day. Anything else is returned as the error.
fn caught(error: laravel::Error) -> laravel::Result<SsoFailed> {
    let Some(failure) = error.downcast_ref::<SsoFailed>().cloned() else {
        return Err(error);
    };

    if !failure.expected() {
        laravel::report(failure.clone());
    }

    Ok(failure)
}

/// A failure: the error on its field for a JSON request, as any form's,
/// and for a browser on its way back from the provider, a redirect with it.
fn failed(request: &Request, to: &str, field: &str, message: &str) -> laravel::Result<Response> {
    let errors = InvalidInput::new().with(field, message);

    if request.expects_json() {
        return Err(errors.into());
    }

    Ok(Redirect::to(laravel::url::to(to))
        .with_errors(&errors)
        .into_response())
}

/// A refusal of the sign in, with its status, as [`failed`] answers one.
fn refusal(
    request: &Request,
    to: &str,
    field: &str,
    refusal: &Refusal,
) -> laravel::Result<Response> {
    if request.expects_json() {
        return Err(refused(field, refusal));
    }

    failed(request, to, field, &refusal.message())
}

/// A status, as the PHP package's `StatusResponse` answers: JSON with the
/// page it goes to by name, or a redirect there with the status flashed.
fn answer_status(
    request: &Request,
    status: &str,
    message: &str,
    redirect: Option<String>,
    data: Map<String, Value>,
) -> Response {
    let redirect = redirect.map(|to| laravel::url::to(&to));

    if !request.expects_json() {
        let to = redirect.unwrap_or_else(|| laravel::url::to("/"));

        return Redirect::to(to).with("status", status).into_response();
    }

    let mut body = Map::new();
    body.insert("status".into(), json!(status));
    body.insert("message".into(), json!(message));

    if let Some(page) = redirect.as_deref().and_then(page_of) {
        body.insert("page".into(), json!(page));
    }

    if let Some(redirect) = redirect {
        body.insert("redirect".into(), json!(redirect));
    }

    body.extend(data);

    Json(Value::Object(body)).into_response()
}

/// The name of Keyring's page a URL is, as the PHP package's
/// `StatusResponse::page()`.
fn page_of(url: &str) -> Option<&'static str> {
    [
        ("/login", "login"),
        ("/register", "register"),
        ("/forgot-password", "forgot-password"),
        ("/email/verify", "verify-email"),
        (challenge::PAGE, "challenge"),
        (CONFIRM_PAGE, "confirm"),
    ]
    .into_iter()
    .find(|(path, _)| laravel::url::to(path) == url)
    .map(|(_, page)| page)
}

/// Back to the page a link was started from, which was checked to be this
/// site's when it was, or `home`.
fn return_to(data: Option<&Map<String, Value>>, config: &KeyringConfig) -> String {
    data.and_then(|data| data.get("return"))
        .and_then(Value::as_str)
        .map_or_else(|| laravel::url::to(&config.home), str::to_owned)
}

/// The link being set up, kept in the session for its callback, as the PHP
/// package's `EnrollmentStore` keeps an enrollment: encrypted, for the user
/// who began it, until it's confirmed or `keep_for` (fifteen minutes) runs
/// out.
mod enrollments {
    use laravel::auth::Authenticatable;
    use laravel::session::Session;
    use serde::{Deserialize, Serialize};
    use serde_json::{Map, Value};

    use sha1::Digest as _;

    use super::ENROLLMENT;
    use crate::config::KeyringConfig;
    use crate::login::unix_now;
    use crate::user::IntegerId;

    /// How long an enrollment lasts, as the PHP package's
    /// `enrollments.keep_for`.
    const KEEP_FOR: i64 = 15 * 60;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub(super) struct Enrollment {
        pub id: String,
        pub factor: String,
        pub state: Map<String, Value>,
        pub expires_at: i64,
    }

    #[derive(Serialize, Deserialize)]
    struct Kept {
        #[serde(flatten)]
        enrollment: Enrollment,
        user: String,
    }

    impl Enrollment {
        pub(super) fn make(provider: &str) -> Self {
            let mut state = Map::new();
            state.insert("provider".to_owned(), Value::String(provider.to_owned()));

            Self {
                id: laravel::str::random(40),
                factor: "sso".to_owned(),
                state,
                expires_at: unix_now() + KEEP_FOR,
            }
        }
    }

    fn owner<U>(user: &U, config: &KeyringConfig) -> laravel::Result<String>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        Ok(format!(
            "{}:{}",
            config.authenticatable_type,
            user.auth_id().to_i64()?
        ))
    }

    pub(super) fn put<U>(
        session: &Session,
        enrollment: &Enrollment,
        user: &U,
        config: &KeyringConfig,
    ) -> laravel::Result<()>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let kept = Kept {
            enrollment: enrollment.clone(),
            user: owner(user, config)?,
        };

        session.put(ENROLLMENT, laravel::crypt::encrypt(&kept)?);

        Ok(())
    }

    /// The user's enrollment, unless it expired or someone else began it.
    pub(super) fn get<U>(
        session: &Session,
        user: &U,
        config: &KeyringConfig,
    ) -> laravel::Result<Option<Enrollment>>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let kept = session
            .get::<String>(ENROLLMENT)
            .and_then(|payload| laravel::crypt::decrypt::<Kept>(&payload).ok());

        match kept {
            Some(kept)
                if kept.enrollment.expires_at >= unix_now()
                    && kept.user == owner(user, config)? =>
            {
                Ok(Some(kept.enrollment))
            }
            Some(_) => {
                forget(session);

                Ok(None)
            }
            None => Ok(None),
        }
    }

    pub(super) fn forget(session: &Session) {
        session.forget(ENROLLMENT);
    }

    /// Each enrollment adds its authenticator once, whichever copy of the
    /// session it comes back in.
    pub(super) async fn claim(enrollment: &Enrollment) -> laravel::Result<bool> {
        let key = format!(
            "keyring:enrolled:{}",
            hex::encode(sha1::Sha1::digest(enrollment.id.as_bytes()))
        );
        let lasts = u64::try_from((enrollment.expires_at - unix_now()).max(1) + 1).unwrap_or(1);

        laravel::cache::add(&key, true, std::time::Duration::from_secs(lasts)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_string_is_read_as_php_reads_it() {
        let parsed: Map<String, Value> = url::form_urlencoded::parse(b"code=a%2Bb&state=x&state=y")
            .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
            .collect();

        assert_eq!(parsed["code"], "a+b");
        assert_eq!(parsed["state"], "y");
    }
}
