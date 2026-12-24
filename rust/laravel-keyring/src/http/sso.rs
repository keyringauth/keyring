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
use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{RefusalReason, challenge, config, forms, home, refused};
use crate::changes::{self, Refused};
use crate::config::KeyringConfig;
use crate::enrollment;
use crate::events;
use crate::login::attempts;
use crate::login::authenticators::{self, Authenticator};
use crate::login::throttle::{self, Check, Throttled};
use crate::login::{self, AfterFirst, Factor, Purpose, Refusal, SignInRecord, unix_now};
use crate::sso::flow;
use crate::sso::notifications::Handled;
use crate::sso::{self, CONFIRM, LINK, LOGIN, SsoFailed, SsoFailure, SsoFreshness, pending};
use crate::step_up::CONFIRM_PAGE;
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// Where the confirm page sends the user back to a link's provider.
pub(super) const CONFIRM_REDIRECT: &str = "/confirm/sso/redirect";

const EXPIRED: &str = "Your sign in timed out. Please start again.";
const VERIFY_EMAIL_FIRST: &str = "Please verify your email address before adding a sign-in method.";

/// `GET /auth/{provider}/redirect`: send a guest to the provider to sign
/// in. A redirect, or the URL as JSON for a frontend that goes there itself.
/// `?remember` is kept for the callback, read as Laravel's `boolean()` reads
/// it (`1`, `true`, `on` or `yes`, in any case), and the sign in it
/// finishes remembers the browser, as the login form's "remember me" does.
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

    forms::limit_login_options::<P::User>(&request, &config, None, "keyring.sso.redirect").await?;

    let name = provider_name(&request);
    factor(&config, &name)?;

    let remember = query_of(&request)
        .get("remember")
        .and_then(Value::as_str)
        .is_some_and(|value| {
            ["1", "true", "on", "yes"].contains(&value.trim().to_ascii_lowercase().as_str())
        });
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
        Ok((url, cookie)) => {
            bind(&request, cookie)?;

            Ok(away(&request, &url))
        }
        Err(error) => {
            caught(error)?;

            failed(
                &request,
                &crate::urls::url("/login"),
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

    forms::limit_login_options(&request, &config, Some(&user), "keyring.sso.confirm").await?;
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

    let Some((attempt, _)) = current.filter(|(attempt, _)| !attempt.exhausted) else {
        return timed_out(
            &request,
            &crate::urls::url(CONFIRM_PAGE),
            &config.username,
            EXPIRED,
        );
    };

    let authenticators = authenticators::load(
        &config,
        attempt.user_id,
        crate::passwords::has_password(&user),
    )
    .await?;
    let changed_at = authenticators::changed_at(&config, attempt.user_id).await?;

    let options: Vec<&Authenticator> = attempt
        .options(&authenticators, changed_at, &config)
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

    let name = sso::provider_name_of(&config, chosen).unwrap_or_default();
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
        Ok((url, cookie)) => {
            bind(&request, cookie)?;

            Ok(away(&request, &url))
        }
        Err(error) => {
            caught(error)?;

            failed(
                &request,
                &crate::urls::url(CONFIRM_PAGE),
                &config.username,
                &sso::failure(&config, &name),
            )
        }
    }
}

/// `POST /auth/{provider}/callback`: where a provider that posts back
/// (Apple) sends the user. What it posted is held for the browser that
/// started the sign in, which is sent on to [`callback`] with a `303`, as a
/// `GET` that brings the session. It runs without the session or the CSRF
/// check (see [`sso::bindings`]), under the `keyring-login-options` limit.
pub(super) async fn hold<P>(request: Request) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let name = provider_name(&request);

    // Counted first, as the PHP package's throttle middleware runs before
    // its controller.
    forms::limit_login_options::<P::User>(&request, &config, None, "keyring.sso.hold").await?;

    factor(&config, &name)?;

    if !sso::posts_back(&name)? {
        return Err(laravel::abort(404));
    }

    let to = sso::hold(&request, &name).await?;

    Ok(Redirect::to(to).status(303).into_response())
}

/// `POST /auth/{provider}/notifications`: where a provider that sends
/// server-to-server notifications (Apple) posts them, checked to be the
/// provider's and acted on once ([`sso::notifications`]). Answered `200`
/// with `{}` for one acted on, a copy, or one for an account nobody linked,
/// so the provider stops sending it, `400` for one that isn't the
/// provider's, and `503` when the provider's keys can't be read to check
/// it, or a copy of it is still being acted on, so the provider sends it
/// again.
/// It runs without the session or the CSRF check, under the
/// `keyring-provider-notifications` limit.
pub(super) async fn notify<P>(users: Inject<P>, request: Request) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let name = provider_name(&request);

    forms::limit_provider_notifications::<P::User>(&request, &config).await?;

    factor(&config, &name)?;

    let provider = sso::provider_of(&config, &name)?.ok_or_else(|| laravel::abort(404))?;

    if !provider.receives_notifications() {
        return Err(laravel::abort(404));
    }

    let body = request.parse::<Map<String, Value>>().unwrap_or_default();

    let notification = match provider.notification(&body).await {
        Ok(notification) => notification,
        Err(error) => {
            let answer = if caught(error)?.reason == SsoFailure::Unavailable {
                (
                    laravel::http::StatusCode::SERVICE_UNAVAILABLE,
                    "The notification could not be checked.",
                )
            } else {
                (
                    laravel::http::StatusCode::BAD_REQUEST,
                    "The notification was refused.",
                )
            };

            return Ok((answer.0, Json(json!({ "message": answer.1 }))).into_response());
        }
    };

    if sso::notifications::handle(&*users, &notification).await? == Handled::Working {
        return Ok((
            laravel::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "message": "The notification is being acted on." })),
        )
            .into_response());
    }

    Ok(Json(json!({})).into_response())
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

    let query = flow::received(&request, &session, &config, &name).await?;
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
        // Linking an account, or confirming it's the user, is refused to a
        // browser impersonating them, as the routes that start one are.
        (Some(pending), Some(_))
            if pending.purpose != LOGIN && crate::impersonation::active(&session) =>
        {
            super::refuse_while_impersonating(&request)
        }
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

            link(&callback, &*users, &user, &pending).await
        }
        // A confirm needs no recent verification: it's how the user gets
        // one.
        (Some(pending), Some(user)) if pending.purpose == CONFIRM => {
            forms::limit(&config, &request, Some(&user), "keyring.sso.callback").await?;

            confirm(&callback, &*users, &auth, &user, &pending).await
        }
        // A link or a confirm is a signed-in user's: as Laravel's `auth`
        // middleware, a `401` for JSON, and the login page for a browser.
        (Some(pending), None) if pending.purpose != LOGIN => {
            if super::wants_json(&request) {
                Err(laravel::abort_with(401, "Unauthenticated."))
            } else {
                // Back here once signed in, as Laravel's
                // `redirect()->guest()` keeps it.
                session.put("url.intended", request.full_url());

                Ok(Redirect::to(crate::urls::url("/login")).into_response())
            }
        }
        (_, Some(_)) => Ok(home(&config).into_response()),
        (_, None) => {
            forms::limit_login_options::<P::User>(&request, &config, None, "keyring.sso.callback")
                .await?;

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
        Some(expired) if expired.purpose == CONFIRM => timed_out(
            request,
            &crate::urls::url(CONFIRM_PAGE),
            &config.username,
            EXPIRED,
        ),
        Some(expired) if expired.purpose == LINK => timed_out(
            request,
            &return_to(Some(&expired.data), config),
            "provider",
            enrollment::EXPIRED,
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
            timed_out(
                request,
                &crate::urls::url(CONFIRM_PAGE),
                &config.username,
                EXPIRED,
            )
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
                return super::answer_status(
                    request,
                    "sso-cancelled",
                    Some(crate::urls::url("/login")),
                    Map::new(),
                );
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
                &crate::urls::url("/login"),
                &config.username,
                &sso::failure(config, name),
            );
        }
    };

    // "Remember me", as the redirect was asked for it, which the PHP
    // package merges into the callback's request.
    let remember = identity.request.data.get("remember") == Some(&Value::Bool(true));

    // A failed sign in came from the provider, so it goes to the login page
    // rather than back, as the PHP package's callback catches it.
    match sign_in_with_identity::<P>(auth, users, session, request, &identity, remember).await? {
        Ok(response) => Ok(response),
        Err(refused) => refusal(
            request,
            &crate::urls::url("/login"),
            &config.username,
            &refused,
        ),
    }
}

/// Sign in whoever linked the account an identity names, as the login form
/// would: under the address's limit, with the policy asking for a second
/// factor where the account has one. Keyring's callback, and
/// [`crate::sign_in::attempt()`] with an identity `sso::complete()` brought
/// back to a route of the application's own: the PHP package's
/// `Keyring::attempt()` for the `sso` factor. Signed in or on to the
/// challenge as the answer, and a refusal for the caller to answer.
pub(crate) async fn sign_in_with_identity<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
    identity: &sso::Identity,
    remember: bool,
) -> laravel::Result<Result<Response, Refusal>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = &config();
    let factor = Factor::Sso;

    // A sign in that was half done in this browser is over, as the PHP
    // package's `attempt()` forgets it before it starts another.
    attempts::forget(session);

    let timebox = Timebox::start(config.timebox);
    let limits = throttle::identifying_limits(&config.limits, &factor, config.client_ip(request));

    let outcome = async {
        events::dispatch(events::Attempting {
            factor: factor.key().to_owned(),
            purpose: events::Purpose::Login,
        })
        .await?;

        // A right answer a later step refused (a risk lock, or risk
        // denying it): no wrong answer to say.
        let refused = std::sync::atomic::AtomicBool::new(false);

        throttle::run(
            limits,
            &config.limits,
            &factor,
            async || {
                // Who linked the account, when they can be signed in here.
                // One nobody linked signs nobody in, and is answered like a
                // wrong password.
                let Some(link) = flow::linked(identity).await? else {
                    return Ok(Check::Failed);
                };

                if link.owner_type != config.authenticatable_type {
                    return Ok(Check::Failed);
                }

                let Some(user) = users.find(&IntegerId::from_i64(link.owner_id)?).await? else {
                    return Ok(Check::Failed);
                };

                if !crate::verification::allows_sign_in(&user, Some(session)).await? {
                    return Ok(Check::Failed);
                }

                let authenticator = events::Authenticator::from(&link.authenticator);

                // A test may decide the provider's proof itself (see
                // `testing::fake`): a pass proves what the link would, with
                // nothing from the provider, and accepts no identity.
                let faked = crate::faked::decision(factor.key()).await;
                crate::faked::record(factor.key(), faked != Some(false)).await;

                let proof = match faked {
                    Some(false) => return Ok(Check::Failed),
                    Some(true) => {
                        login::keyring::verified(&link.authenticator, None, config).proved_now()
                    }
                    None => {
                        let proof = flow::proved_by(config, &link.authenticator, identity);
                        flow::bring_up_to_date(config, &link.authenticator, identity, true).await?;

                        // Accepted as the provider's proof is, before the
                        // rest of the sign in, which may still ask for a
                        // second factor.
                        events::dispatch(events::ProviderIdentityAccepted {
                            user: user.clone(),
                            authenticator: authenticator.clone(),
                            identity: identity.clone(),
                            purpose: LOGIN.to_owned(),
                        })
                        .await?;

                        proof
                    }
                };

                events::dispatch(events::FactorVerified {
                    user: user.clone(),
                    attempt: events::Attempt::of(Purpose::Login, std::slice::from_ref(&proof)),
                    authenticator,
                    verification: events::Verification::from(&proof),
                })
                .await?;

                let authenticators = authenticators::load(
                    config,
                    link.owner_id,
                    crate::passwords::has_password(&user),
                )
                .await?;

                // A risk lock, risk denying it, or a step of the
                // application's own refuses it now, as after a password or a
                // passkey.
                let passed = match login::after_first_factor::<P>(
                    request,
                    config,
                    &user,
                    &proof,
                    remember,
                    &authenticators,
                    session,
                )
                .await?
                {
                    AfterFirst::Passed(passed) => *passed,
                    AfterFirst::Failed => {
                        refused.store(true, std::sync::atomic::Ordering::Relaxed);

                        return Ok(Check::Failed);
                    }
                    AfterFirst::LockedOut(retry_after) => {
                        return Ok(Check::LockedOut(retry_after));
                    }
                };

                // One Keyring can't check would be skipped, so the sign in
                // is refused instead, as after a password.
                if authenticators
                    .iter()
                    .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
                {
                    return Err(login::unavailable(&config.username));
                }

                Ok(Check::Verified((user, proof, passed)))
            },
            async || {
                if refused.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(());
                }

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

    let (user, proof, passed) = match outcome {
        Ok(Throttled::Verified(verified)) => verified,
        Ok(Throttled::Failed) => {
            timebox.wait().await;

            return Ok(Err(Refusal::Credentials));
        }
        Ok(Throttled::LockedOut(retry_after)) => {
            timebox.wait().await;

            return Ok(Err(Refusal::locked_out_of(&factor, retry_after, config)));
        }
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    let proved = vec![proof];

    // Trusting the device is only ever ticked on the challenge page: a
    // callback has nothing to tick, and a provider alone never proves two
    // factors to earn it.
    let ticked = login::Ticked {
        remember,
        trust: false,
    };

    if !passed.requirement().is_met_by(&proved) {
        challenge::begin(session, config, &user, proved, ticked, &passed)?;

        return challenge::challenged(request, Purpose::Login).map(Ok);
    }

    let alerts = login::complete(auth, session, request, config, &user, &proved, ticked).await?;

    super::authenticated(request, config, Some(alerts), false).map(Ok)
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
        Some((attempt, _)) if Some(attempt.id.as_str()) == pending.data_str("attempt") => {
            let authenticators = authenticators::load(
                config,
                attempt.user_id,
                crate::passwords::has_password(user),
            )
            .await?;
            let changed_at = authenticators::changed_at(config, attempt.user_id).await?;

            let link = attempt
                .options(&authenticators, changed_at, config)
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

        return timed_out(
            request,
            &crate::urls::url(CONFIRM_PAGE),
            &config.username,
            EXPIRED,
        );
    };

    let identity = match flow::complete(session, config, query, name).await {
        Ok(identity) => identity,
        Err(error) => {
            let failure = caught(error)?;

            if failure.reason == SsoFailure::Denied {
                return super::answer_status(
                    request,
                    "sso-cancelled",
                    Some(crate::urls::url(CONFIRM_PAGE)),
                    Map::new(),
                );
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
                &crate::urls::url(CONFIRM_PAGE),
                &config.username,
                &sso::failure(config, name),
            );
        }
    };

    // Out of guesses, nothing can finish this attempt: failing it keeps the
    // account's counts counting, as the confirm page's own answer does.
    let aimed = (!attempt.exhausted).then_some(link.id.as_str());

    challenge::check_answer::<P>(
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
        !super::wants_json(request),
    )
    .await
}

/// Link the account the provider vouched for to the user who started the
/// link, as the PHP package's `SingleSignOnController::link()`: through the
/// enrollment `POST /user/authenticators/sso` began, saved as any new
/// sign-in method is ([`changes::add`]). The same account linked to anyone
/// else is refused without saying who, and one already linked to them is
/// only brought up to date.
async fn link<P>(
    callback: &Callback<'_>,
    users: &P,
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
    let back = return_to(Some(&pending.data), config);
    let factor = Factor::Sso;

    if !crate::enrollment::allowed(user, config).await? {
        changes::refuse_enrollment(user, &factor, "not_allowed").await?;

        return Err(laravel::abort_with(403, VERIFY_EMAIL_FIRST));
    }

    let refuse = async || -> laravel::Result<Response> {
        changes::refuse_enrollment(user, &factor, "invalid").await?;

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
                return super::answer_status(
                    request,
                    "sso-cancelled",
                    Some(laravel::url::to(&back)),
                    Map::new(),
                );
            }

            return refuse().await;
        }
    };

    let enrollment =
        enrollment::get(session, &factor, &enrollment::owner(user, config)?).filter(|enrollment| {
            identity.request.data_str("enrollment") == Some(enrollment.id.as_str())
        });

    let Some(enrollment) = enrollment else {
        return timed_out(request, &back, "provider", enrollment::EXPIRED);
    };

    if let Some(linked) = flow::linked(&identity).await? {
        if !linked.belongs_to(config, id) {
            return refuse().await;
        }

        // Already theirs: brought up to date.
        flow::bring_up_to_date(config, &linked.authenticator, &identity, false).await?;
        enrollment::forget(session, &factor);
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
        data.insert(
            "authenticator".to_owned(),
            linked.authenticator.present_managed(None, config),
        );

        return super::answer_status(
            request,
            "authenticator-updated",
            Some(laravel::url::to(&back)),
            data,
        );
    }

    if enrollment.state_str("provider") != Some(identity.provider.as_str()) {
        return Err(laravel::Error::msg(
            "The callback has the identity the enrollment was started for.",
        ));
    }

    // Each enrollment adds its authenticator once. The callback's state was
    // already claimed, so only two callbacks of one link racing each other
    // get here twice.
    if !enrollment::claim(&enrollment).await? {
        return timed_out(request, &back, "provider", enrollment::EXPIRED);
    }

    let label = sso::provider_of(config, &identity.provider)?
        .map_or_else(|| identity.provider.clone(), |provider| provider.label());

    // The password, where linking takes it, was checked when the link
    // began, as for any other sign-in method.
    let added = changes::add(
        user,
        flow::adding(config, &identity, &label),
        Some(session),
        false,
        enrollment.state_bool(super::authenticators::PROVED),
        enrollment.state_bool(super::authenticators::PASSWORD_CONFIRMED),
        config,
        request.encrypter()?,
    )
    .await;

    enrollment::forget(session, &factor);

    let added = match added {
        Ok(added) => added.authenticator,
        // Saved, and then something failed, an `AuthenticatorAdded`
        // listener say: the session still moves on and counts the link,
        // and the failure is the one returned.
        Err(Refused::AfterSaved(saved, error)) => {
            let proved = flow::proved_by(config, &saved, &identity);
            let _ = super::authenticators::after_change(
                users,
                user,
                session,
                request,
                config,
                Some((&*saved, Some(proved))),
                false,
            )
            .await;

            if let Some(record) = request.extension::<SignInRecord>() {
                record.take();
            }

            return Err(error);
        }
        // The account lost its established second factor since the link
        // began without the password. Begin again, with it.
        Err(Refused::Error(error))
            if error
                .downcast_ref::<InvalidInput>()
                .is_some_and(|invalid| invalid.errors().contains_key("password")) =>
        {
            return failed(request, &back, "password", changes::PASSWORD_TO_ADD);
        }
        Err(Refused::Error(error)) => {
            // Two links of the same account raced, and the other was saved
            // first: the unique credential ID turned this one away. Refused
            // as any account linked to someone else is.
            if laravel::db::is_unique_violation(&error) {
                return refuse().await;
            }

            return Err(error);
        }
        Err(Refused::Frozen(_, _)) => return refuse().await,
    };

    let proved = flow::proved_by(config, &added, &identity);
    super::authenticators::after_change(
        users,
        user,
        session,
        request,
        config,
        Some((&added, Some(proved))),
        false,
    )
    .await?;

    events::dispatch(events::ProviderIdentityAccepted {
        user: user.clone(),
        authenticator: events::Authenticator::from(&added),
        identity: identity.clone(),
        purpose: LINK.to_owned(),
    })
    .await?;

    let mut data = Map::new();
    data.insert(
        "authenticator".to_owned(),
        added.present_managed(None, config),
    );

    // Where they were going when sent to enroll, once the link meets what
    // sent them: as the authenticator routes hand it back.
    if let Some(url) =
        super::detours::pull(session, request, user, config, super::detours::ENROLLMENT).await?
    {
        data.insert("continue".to_owned(), Value::String(url));
    }

    super::answer_status(
        request,
        "authenticator-added",
        Some(laravel::url::to(&back)),
        data,
    )
}

/// Begin linking an account at a provider, for `POST
/// /user/authenticators/sso` `{ "provider" }`, as the PHP package's
/// `SingleSignOn::beginEnrollment()`: the enrollment's props hold the URL to
/// send the user to, and the provider's callback confirms it, back on the
/// page the link was started from. `id` is the enrollment's.
pub(super) async fn begin_link<U>(
    user: &U,
    id: &str,
    input: &Map<String, Value>,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
) -> laravel::Result<crate::enrollment::Begun>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let provider = match input.get("provider") {
        None | Some(Value::Null) => {
            return Err(changes::invalid(
                "provider",
                "The provider field is required.",
            ));
        }
        Some(Value::String(provider)) if provider.trim().is_empty() => {
            return Err(changes::invalid(
                "provider",
                "The provider field is required.",
            ));
        }
        Some(Value::String(provider)) => provider.clone(),
        Some(_) => {
            return Err(changes::invalid(
                "provider",
                "The provider field must be a string.",
            ));
        }
    };

    if !config
        .sso
        .providers
        .iter()
        .any(|configured| configured.name == provider)
    {
        return Err(changes::invalid(
            "provider",
            "The selected provider is invalid.",
        ));
    }

    let mut data = Map::new();
    data.insert(
        "user".to_owned(),
        Value::String(user.auth_id().to_i64()?.to_string()),
    );
    data.insert("enrollment".to_owned(), Value::String(id.to_owned()));
    data.insert(
        "return".to_owned(),
        Value::String(super::respond::intended_url(request, session, &config.home)),
    );

    let started = flow::start(
        session,
        config,
        &provider,
        LINK,
        &flow::redirect_uri(&provider),
        data,
        None,
        None,
    )
    .await;

    let url = match started {
        Ok((url, cookie)) => {
            bind(request, cookie)?;

            url
        }
        Err(error) => {
            caught(error)?;

            return Err(changes::invalid(
                "provider",
                &sso::failure(config, &provider),
            ));
        }
    };

    let mut state = Map::new();
    state.insert("provider".to_owned(), Value::String(provider.clone()));

    Ok(crate::enrollment::Begun {
        props: json!({ "provider": provider, "url": url }),
        state,
    })
}

/// Give the browser the cookie that ties a provider's `POST` back to it,
/// for a provider that posts back.
fn bind(request: &Request, cookie: Option<sso::bindings::BindingCookie>) -> laravel::Result<()> {
    if let Some(cookie) = cookie {
        crate::cookies::queued(request)?.queue_binding(cookie);
    }

    Ok(())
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

    if sso::provider_of(config, name)?.is_none() {
        return Err(laravel::abort(404));
    }

    Ok(())
}

/// The provider the route names, which only takes letters, digits, `-` and
/// `_`, as the PHP package's route constraint.
pub(super) fn provider_name(request: &Request) -> String {
    // The posted callback and the notifications are registered for each
    // provider by name, so the name is the path's last segment but one.
    let from_path = || {
        request
            .uri()
            .path()
            .trim_end_matches('/')
            .rsplit('/')
            .nth(1)
            .unwrap_or_default()
    };

    request
        .route("provider")
        .or_else(|| Some(from_path()))
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
        .unwrap_or_default()
        .to_owned()
}

fn query_of(request: &Request) -> Map<String, Value> {
    sso::query_of(request)
}

/// Off to the provider: the URL as JSON for a frontend that goes there
/// itself, a full page load for an Inertia visit, or a redirect.
fn away(request: &Request, url: &str) -> Response {
    if super::wants_json(request) {
        Json(json!({ "url": url })).into_response()
    } else if request.header("x-inertia").is_some() {
        super::respond::load_in_full(url)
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

    if super::wants_json(request) {
        return Err(errors.into());
    }

    Ok(Redirect::to(laravel::url::to(to))
        .with_errors(&errors)
        .into_response())
}

/// A sign in, step-up or link that ran out of time, as [`failed`] answers
/// it, whose JSON also says so (`reason` `expired`).
fn timed_out(request: &Request, to: &str, field: &str, message: &str) -> laravel::Result<Response> {
    if super::wants_json(request) {
        return Err(super::refusal_because(
            RefusalReason::Expired,
            422,
            InvalidInput::new().with(field, message),
        ));
    }

    failed(request, to, field, message)
}

/// A refusal of the sign in, with its status, as [`failed`] answers one.
fn refusal(
    request: &Request,
    to: &str,
    field: &str,
    refusal: &Refusal,
) -> laravel::Result<Response> {
    if super::wants_json(request) {
        return Err(refused(field, refusal));
    }

    failed(request, to, field, &refusal.message())
}

/// Back to the page a link was started from, which was checked to be this
/// site's when it was, or `home`.
fn return_to(data: Option<&Map<String, Value>>, config: &KeyringConfig) -> String {
    data.and_then(|data| data.get("return"))
        .and_then(Value::as_str)
        .map_or_else(|| laravel::url::to(&config.home), str::to_owned)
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
