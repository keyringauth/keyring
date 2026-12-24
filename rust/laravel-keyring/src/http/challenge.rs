//! The challenge step's routes: the page that asks for a factor, the answer
//! to it, and sending a code for the factors that send one. One set of
//! handlers serves both purposes, as the PHP package's `ChallengeController`
//! does: signing in, under `/login/challenge`, and confirming it's you
//! (step-up), under `/confirm`. Each purpose keeps its attempt under a
//! session key of its own, so nothing one keeps, such as a passkey's
//! options, can answer the other.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};

use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{
    KeyringResponse, RefusalReason, config, home, iso8601, page, refused, respond, wants_json,
};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::login::attempts::{self, Attempt};
use crate::login::authenticators::{self, Authenticator};
use crate::login::challenge::{self, Answer, Answered};
use crate::login::{self, Factor, Purpose, Requirement, passkeys, unix_now};
use crate::step_up::{self, CONFIRM_PAGE};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// `?authenticator=` on the challenge page: which of the factor's to show.
#[laravel::query]
struct Aimed {
    authenticator: Option<String>,
}

/// The challenge page's URL.
pub(super) const PAGE: &str = "/login/challenge";

pub(super) const EXPIRED: &str = "Your sign in timed out. Please start again.";
pub(super) const TOO_MANY_CODES: &str = "Too many wrong codes. Please start again.";
const INVALID: &str = "That didn't work. Check it and try again.";
const UNAVAILABLE: &str =
    "Your account needs a sign-in method that isn't set up. Please contact support.";

/// The page for a purpose, as its URL.
fn page_url(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::Login => PAGE,
        Purpose::Confirm => CONFIRM_PAGE,
    }
}

/// Who an attempt is for: nobody yet at sign in, which a signed-in browser
/// has no business at, and the signed-in user for a confirm.
enum Who<U> {
    Guest,
    User(U),
}

impl<U: Authenticatable> Who<U>
where
    U::Id: IntegerId,
{
    fn purpose(&self) -> Purpose {
        match self {
            Self::Guest => Purpose::Login,
            Self::User(_) => Purpose::Confirm,
        }
    }

    fn id(&self) -> laravel::Result<Option<i64>> {
        match self {
            Self::Guest => Ok(None),
            Self::User(user) => Ok(Some(user.auth_id().to_i64()?)),
        }
    }
}

/// `GET /login/challenge/{factor?}`.
pub(super) async fn show<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    show_as::<P>(Who::Guest, &users, &session, &request).await
}

/// `GET /confirm/{factor?}`.
pub(super) async fn confirm_show<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    show_as::<P>(Who::User(user.0), &users, &session, &request).await
}

/// The page for one of the attempt's options, the user's default when none
/// is named, with the others as alternatives. Visiting the confirm page
/// without being sent there starts a confirm of one factor, as Laravel's
/// `password.confirm` sends users.
async fn show_as<P>(
    who: Who<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let purpose = who.purpose();
    let current =
        attempts::current_for(session, purpose, who.id()?, users, &config, unix_now()).await?;

    // Whether the confirm was one the user was sent to, rather than a visit
    // of their own: only then does `url.intended` say what it was for.
    let sent = current.is_some();

    let (mut attempt, user) = match (current, &who) {
        (Some(found), _) => found,
        (None, Who::User(user)) => (
            step_up::start(
                session,
                &config,
                user,
                Requirement::aal1_without_recovery_codes().freshly_proved(),
                Some(crate::login::Confirms::Visit),
            )?,
            user.clone(),
        ),
        (None, Who::Guest) => {
            return expired(
                request,
                session,
                &config,
                &who,
                (RefusalReason::Expired, EXPIRED),
            )
            .await;
        }
    };

    if attempt.exhausted {
        attempts::forget_for(session, purpose);

        return expired(
            request,
            session,
            &config,
            &who,
            (RefusalReason::TooManyCodes, TOO_MANY_CODES),
        )
        .await;
    }

    let authenticators = authenticators::load(
        &config,
        attempt.user_id,
        crate::passwords::has_password(&user),
    )
    .await?;
    let changed_at = authenticators::changed_at(&config, attempt.user_id).await?;
    let mut options = attempt.options(&authenticators, changed_at, &config);

    // A confirm that's already met (say, because what was left went away)
    // starts over cleanly with the same requirement rather than looping.
    if options.is_empty()
        && purpose == Purpose::Confirm
        && attempt.complete(&authenticators, changed_at, &config)
    {
        attempt = step_up::start(
            session,
            &config,
            &user,
            attempt.requirement.clone(),
            attempt.confirms,
        )?;
        options = attempt.options(&authenticators, changed_at, &config);
    }

    // Nothing the user has can finish it, and coming back here would only
    // loop.
    if options.is_empty() {
        attempts::forget_for(session, purpose);

        return match purpose {
            Purpose::Login => Ok(start_again(
                request,
                Purpose::Login,
                &config.username,
                (RefusalReason::Unavailable, UNAVAILABLE),
            )),
            Purpose::Confirm if attempt.confirms.is_some() => step_up::cannot_confirm(request),
            // Once enrolled, they carry on to the page the confirm was for,
            // if they were sent here for one: on a visit of their own,
            // `url.intended` is whatever someone last left in it. It's
            // handed back once the account can meet what the confirm asks.
            Purpose::Confirm => step_up::enroll_first(
                request,
                session,
                &config,
                &user,
                if sent { confirming_for(session) } else { None },
                Some(&attempt.requirement),
            ),
        };
    }

    // The authenticator to show, as the JS package names it in the query.
    let Aimed { authenticator } = request.query().await?;
    let aimed = authenticator.as_deref();

    let chosen = match request.route("factor").map(Factor::from_key) {
        None => default_of(&options),
        Some(factor) => {
            let aimed = aimed.or_else(|| attempt.presented(&factor));

            challenge::pick(&options, &factor, aimed, false)
        }
    };

    // One the user doesn't have, back to the default.
    let Some(chosen) = chosen else {
        return Ok(Redirect::to(crate::urls::url(page_url(purpose))).into_response());
    };

    attempt.present(&chosen.factor, &chosen.id);
    // A second factor of the application's own says what it needs itself.
    let own = crate::second::challenge::<P::User>(
        &chosen.factor,
        &user,
        &crate::primary::Authenticator::from(chosen),
        request,
    )
    .await?;
    let challenge = match own {
        Some(props) => Value::Object(props),
        None => challenge_for(chosen, &mut attempt, &authenticators, changed_at, &config).await?,
    };
    attempts::save(session, &attempt)?;

    crate::events::dispatch(crate::events::FactorChallenged {
        user: user.clone(),
        attempt: crate::events::Attempt::of(purpose, &attempt.verifications),
        authenticator: crate::events::Authenticator::from(chosen),
    })
    .await?;

    let address = user.mail_address();
    let email = address.as_ref().map(laravel::mail::Address::email);
    let alternatives: Vec<Value> = options
        .iter()
        .filter(|option| option.id != chosen.id)
        .map(|option| option.present(email, &config))
        .collect();

    let (name, purpose_name) = match purpose {
        Purpose::Login => ("challenge", "login"),
        Purpose::Confirm => ("confirm", "confirm"),
    };

    page(
        request,
        name,
        json!({
            "purpose": purpose_name,
            "factor": chosen.factor.key(),
            "authenticator": chosen.present(email, &config),
            // What the factor sends the page to answer with.
            "challenge": challenge,
            "alternatives": alternatives,
            "canTrustDevice": can_trust_device(purpose, &attempt, chosen, &config),
            "expiresAt": iso8601(attempt.expires_at),
        }),
    )
}

/// Whether "don't ask again on this device" could be earned here, as the
/// PHP package's `canTrustDevice()`: at sign in, with devices on and
/// `trust_for` set, where answering this authenticator would prove two
/// factors, which an emailed code beside a password doesn't.
fn can_trust_device(
    purpose: Purpose,
    attempt: &Attempt,
    chosen: &Authenticator,
    config: &KeyringConfig,
) -> bool {
    let mut proved = attempt.verifications.clone();
    proved.push(crate::login::keyring::would_prove(chosen, config));

    purpose == Purpose::Login
        && config.features.devices
        && config.devices.trust_for.is_some()
        && Requirement::aal2().is_met_by(&proved)
}

/// The user's default among the options, or the first.
fn default_of<'a>(options: &[&'a Authenticator]) -> Option<&'a Authenticator> {
    options
        .iter()
        .copied()
        .find(|option| option.is_default)
        .or_else(|| options.first().copied())
}

/// What a factor's page needs to answer it. A passkey or security key gets
/// new options for any of the user's keys of that factor to sign, kept in
/// the attempt to check the answer against, as the PHP package's
/// `WebAuthn::challenge()`. A code factor says how many digits, and whether
/// a code was sent and until when, as the PHP package's
/// `CodeFactor::challenge()`: viewing the page never sends one. A single
/// sign-on link on the confirm page gets its provider and the URL that
/// sends the user there, as `SingleSignOn::challenge()`. The other ported
/// factors have nothing, which PHP writes as an empty array.
async fn challenge_for(
    chosen: &Authenticator,
    attempt: &mut Attempt,
    authenticators: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
) -> laravel::Result<Value> {
    if chosen.factor == Factor::Sso {
        let provider = crate::sso::provider_name_of(config, chosen).unwrap_or_default();
        let label = crate::sso::provider_of(config, &provider)?
            .ok_or_else(|| laravel::abort(404))?
            .label();

        return Ok(json!({
            "provider": provider,
            "label": label,
            "url": format!(
                "{}?authenticator={}",
                crate::urls::url(super::sso::CONFIRM_REDIRECT),
                chosen.id
            ),
        }));
    }

    if let Some(settings) = crate::codes::settings(&chosen.factor, config) {
        return crate::codes::challenge(&chosen.factor, &attempt.id, &settings).await;
    }

    if !chosen.factor.is_key() {
        return Ok(json!([]));
    }

    let eligible = attempt.options(authenticators, changed_at, config);
    let mut keys: Vec<&Authenticator> = eligible
        .into_iter()
        .filter(|authenticator| authenticator.factor == chosen.factor)
        .collect();
    if keys.is_empty() {
        keys.push(chosen);
    }
    let required = config
        .webauthn
        .profile(&chosen.factor)
        .is_some_and(|profile| profile.require_user_verification);
    let issued = passkeys::request_options(config, &keys, required)?;

    attempt.state.insert(
        chosen.factor.key().to_owned(),
        json!({ "options": issued.kept }),
    );

    Ok(json!({ "options": issued.browser }))
}

/// `POST /login/challenge/{factor}`.
pub(super) async fn verify<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    verify_as::<P>(Who::Guest, None, &auth, &users, &session, &request).await
}

/// `POST /login/challenge/email-code/link`: the button on the page a
/// sign-in link opens, with the code, verified as typing it at
/// `POST /login/challenge/email-code` would be. Registered while
/// `email_codes` sends links.
pub(super) async fn link_verify<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    // The link of an email sign-in, in the browser that asked for it:
    // answered as typing its code would be.
    if !session.has(Purpose::Login.key()) && super::email_sign_in::pending(&session).is_some() {
        let input: Map<String, Value> = request.parse()?;
        let code = input
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        return super::email_sign_in::sign_in::<P>(
            &auth, &users, &session, &request, &input, &code,
        )
        .await;
    }

    verify_as::<P>(
        Who::Guest,
        Some(Factor::EmailCode),
        &auth,
        &users,
        &session,
        &request,
    )
    .await
}

/// `POST /confirm/{factor}`.
pub(super) async fn confirm_verify<P>(
    user: Authenticated<P::User>,
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    verify_as::<P>(Who::User(user.0), None, &auth, &users, &session, &request).await
}

/// An answer for the attempt, for `factor`, or the one the route names. A
/// right one signs the user in, or confirms them, when it's enough, or asks
/// for the next factor. Every refusal takes the timebox.
async fn verify_as<P>(
    who: Who<P::User>,
    factor: Option<Factor>,
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let purpose = who.purpose();

    let Some((mut attempt, user)) =
        attempts::current_for(session, purpose, who.id()?, users, &config, unix_now()).await?
    else {
        return expired(
            request,
            session,
            &config,
            &who,
            (RefusalReason::Expired, EXPIRED),
        )
        .await;
    };

    let factor = match factor {
        Some(factor) => factor,
        None => registered(request)?,
    };
    let input: Map<String, Value> = request.parse()?;
    let aimed = input.get("authenticator").and_then(Value::as_str);

    check_answer::<P>(
        &mut attempt,
        &user,
        &factor,
        aimed,
        &input,
        None,
        auth,
        session,
        request,
        &config,
        false,
    )
    .await
}

/// Check an answer for the attempt in progress, and answer as the
/// challenge step does: signed in, or confirmed, when it's enough, the next
/// page when it isn't, and the refusal otherwise, on the factor's field.
/// `identity` is what an identity provider's callback vouched for, for a
/// single sign-on link confirming a step-up. A refusal for a callback a
/// browser followed back from the provider (`redirects`) is a redirect to
/// the challenge page with its errors, rather than back to the provider.
#[allow(clippy::too_many_arguments)]
pub(super) async fn check_answer<P>(
    attempt: &mut Attempt,
    user: &P::User,
    factor: &Factor,
    aimed: Option<&str>,
    input: &Map<String, Value>,
    identity: Option<&crate::sso::Identity>,
    auth: &Auth<P::User>,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    redirects: bool,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let purpose = attempt.purpose;
    let field = factor.field(&config.username);
    let back = crate::urls::url(page_url(purpose));
    let refused_with = |error: laravel::Error| -> laravel::Result<Response> {
        match error.downcast_ref::<InvalidInput>() {
            Some(errors) if redirects => Ok(Redirect::to(back.clone())
                .with_errors(errors)
                .into_response()),
            _ => Err(error),
        }
    };
    let authenticators = authenticators::load(
        config,
        attempt.user_id,
        crate::passwords::has_password(user),
    )
    .await?;
    let changed_at = authenticators::changed_at(config, attempt.user_id).await?;

    // One Keyring can't check would be skipped: refused, as at the password,
    // except when confirming to take something away (`Confirms::TakeAway`).
    if attempt.confirms != Some(crate::login::Confirms::TakeAway)
        && authenticators
            .iter()
            .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
    {
        return Err(login::unavailable(field));
    }

    // "Don't ask again on this device" can be ticked at any step, and is
    // kept for when the sign in completes, as the PHP package's
    // `ResolveDevice` keeps it.
    if purpose == Purpose::Login && login::boolean(input, "trust") {
        attempt.trust_device = true;
    }
    let timebox = Timebox::start(config.timebox);
    let account = Account::of(user, config)?;
    let device = crate::devices::token(request, config);
    let known = login::known_browser(device.as_deref(), Some(&account)).await?;

    let answered = challenge::answer(
        attempt,
        &authenticators,
        changed_at,
        Answer {
            request,
            user,
            factor,
            aimed,
            input,
            ip: config.client_ip(request),
            encrypter: request.encrypter()?,
            known,
            identity,
            steps: true,
        },
        config,
    )
    .await;

    match answered {
        Ok(Answered::Complete) => {
            attempts::forget_for(session, purpose);

            match purpose {
                Purpose::Login => {
                    let alerts = login::complete(
                        auth,
                        session,
                        request,
                        config,
                        user,
                        &attempt.verifications,
                        login::Ticked {
                            remember: attempt.remember,
                            trust: attempt.trust_device,
                        },
                    )
                    .await?;

                    super::authenticated(request, config, Some(alerts), false)
                }
                Purpose::Confirm => {
                    // No alerts: a confirm signs nobody in.
                    step_up::confirmed(
                        session,
                        request,
                        config,
                        user,
                        attempt,
                        &authenticators,
                        changed_at,
                    )
                    .await?;

                    respond(
                        request,
                        &KeyringResponse::Authenticated {
                            home: laravel::url::to(&config.home),
                            alerts: None,
                        },
                    )
                }
            }
        }
        Ok(Answered::Challenge) => {
            attempts::save(session, attempt)?;
            // A factor was just proved, so whoever planted or copied the old
            // session ID mustn't share the progress.
            session.regenerate()?;

            challenged(request, purpose)
        }
        Ok(Answered::Failed) => {
            // Keep what the failure changed, like a code running out of
            // guesses.
            attempts::save(session, attempt)?;
            timebox.wait().await;

            let (reason, message) = if attempt.exhausted {
                (RefusalReason::TooManyCodes, TOO_MANY_CODES)
            } else {
                (RefusalReason::InvalidProof, INVALID)
            };

            refused_with(super::refusal_because(
                reason,
                422,
                InvalidInput::new().with(field, message),
            ))
        }
        Ok(Answered::Refused(refusal)) => {
            timebox.wait().await;

            if redirects {
                return refused_with(InvalidInput::new().with(field, refusal.message()).into());
            }

            Err(refused(field, &refusal))
        }
        Err(error) => {
            timebox.wait().await;

            refused_with(error)
        }
    }
}

/// `POST /login/challenge/{factor}/send`.
pub(super) async fn send<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    send_as::<P>(Who::Guest, &users, &session, &request).await
}

/// `POST /confirm/{factor}/send`.
pub(super) async fn confirm_send<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    send_as::<P>(Who::User(user.0), &users, &session, &request).await
}

/// Send a code for a factor that sends one, as the PHP package's
/// `ChallengeController::send()`: apart from viewing the page, so
/// prefetching or reloading never sends anything. Any other factor is a
/// `404`, once the attempt is found, as is an authenticator the attempt
/// doesn't offer. The account's `limits.codes` refuse a fourth code in ten
/// minutes with a `429` on `code`, and an attempt out of guesses has to
/// start again.
async fn send_as<P>(
    who: Who<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let purpose = who.purpose();

    let Some((attempt, user)) =
        attempts::current_for(session, purpose, who.id()?, users, &config, unix_now()).await?
    else {
        return expired(
            request,
            session,
            &config,
            &who,
            (RefusalReason::Expired, EXPIRED),
        )
        .await;
    };

    if attempt.exhausted {
        attempts::forget_for(session, purpose);

        return expired(
            request,
            session,
            &config,
            &who,
            (RefusalReason::TooManyCodes, TOO_MANY_CODES),
        )
        .await;
    }

    let factor = registered(request)?;

    let Some(settings) = crate::codes::settings(&factor, &config) else {
        return Err(laravel::abort(404));
    };

    let authenticators = authenticators::load(
        &config,
        attempt.user_id,
        crate::passwords::has_password(&user),
    )
    .await?;
    let changed_at = authenticators::changed_at(&config, attempt.user_id).await?;
    let options = attempt.options(&authenticators, changed_at, &config);

    // The one the request names, the one the page showed, or the only one
    // of the factor, as the PHP package's `authenticatorFor()`.
    let input: Map<String, Value> = request.parse().unwrap_or_default();
    let Aimed { authenticator } = request.query().await?;
    let aimed = input
        .get("authenticator")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or(authenticator);
    let Some(chosen) = challenge::pick(
        &options,
        &factor,
        aimed.as_deref().or_else(|| attempt.presented(&factor)),
        true,
    ) else {
        return Err(laravel::abort(404));
    };

    // The application's own sender, found before a send is counted or a
    // code kept.
    let sender = crate::codes::sender::<P::User>(&factor, &config).await?;

    // A step-up is signed in already, so it counts with enrollments, apart
    // from sign ins.
    let account = Account::of(&user, &config)?;
    let bucket = crate::codes::send_bucket(
        request,
        &config,
        &account,
        attempt.purpose == Purpose::Confirm,
    )
    .await?;
    crate::codes::sending(&factor, &account, bucket, &config).await?;

    let sent = crate::codes::send(
        &user,
        &sender,
        &attempt,
        chosen,
        &settings,
        &config,
        request.encrypter()?,
    )
    .await?;

    // Sending found the attempt out of guesses, where this copy of the
    // session didn't know it.
    if !sent {
        attempts::forget_for(session, purpose);

        return expired(
            request,
            session,
            &config,
            &who,
            (RefusalReason::TooManyCodes, TOO_MANY_CODES),
        )
        .await;
    }

    attempts::save(session, &attempt)?;

    respond(request, &KeyringResponse::status("code-sent"))
}

/// The factor the route names, or a `404` for one Keyring doesn't have.
fn registered(request: &Request) -> laravel::Result<Factor> {
    match request.route("factor").map(Factor::from_key) {
        Some(factor) if config().registers(&factor) => Ok(factor),
        _ => Err(laravel::abort(404)),
    }
}

/// The answer when a factor was right and more is needed, as the PHP
/// package's `ChallengeResponse`: on to the page, which a JSON client is
/// told by name, `challenge` at sign in and `confirm` for step-up.
pub(super) fn challenged(request: &Request, purpose: Purpose) -> laravel::Result<Response> {
    let name = match purpose {
        Purpose::Login => "challenge",
        Purpose::Confirm => "confirm",
    };

    respond(
        request,
        &KeyringResponse::Challenge {
            page: name.to_owned(),
            redirect: crate::urls::url(page_url(purpose)),
        },
    )
}

/// The attempt is gone: back to the start, with the reason on a field that
/// page has, as the PHP package's `expired()`. At sign in that's the
/// username on the login page. For a confirm it's whatever the confirm page
/// asks for next, on a confirm of one factor started for it.
async fn expired<U>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    who: &Who<U>,
    why: (RefusalReason, &str),
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Who::User(user) = who else {
        return Ok(start_again(request, Purpose::Login, &config.username, why));
    };

    let attempt = step_up::start(
        session,
        config,
        user,
        Requirement::aal1_without_recovery_codes().freshly_proved(),
        Some(crate::login::Confirms::Visit),
    )?;
    let authenticators = authenticators::load(
        config,
        attempt.user_id,
        crate::passwords::has_password(user),
    )
    .await?;
    let changed_at = authenticators::changed_at(config, attempt.user_id).await?;
    let options = attempt.options(&authenticators, changed_at, config);
    let field = default_of(&options).map_or(config.username.as_str(), |next| {
        next.factor.field(&config.username)
    });

    Ok(start_again(request, Purpose::Confirm, field, why))
}

/// Back to a page with the reason on one of its fields, as the PHP package's
/// `startAgain()`: for JSON, the error as a validation error puts it, with
/// the page to go to by name and the reason, and for a browser, a redirect
/// there with the error.
pub(super) fn start_again(
    request: &Request,
    purpose: Purpose,
    field: &str,
    (reason, message): (RefusalReason, &str),
) -> Response {
    let (name, url) = match purpose {
        Purpose::Login => ("login", "/login"),
        Purpose::Confirm => ("confirm", CONFIRM_PAGE),
    };

    if !wants_json(request) {
        return Redirect::to(crate::urls::url(url))
            .with_errors(InvalidInput::new().with(field, message))
            .into_response();
    }

    Response::new(Json(json!({
        "message": message,
        "errors": { field: [message] },
        "page": name,
        "redirect": crate::urls::url(url),
        "reason": reason,
    })))
    .with_status(StatusCode::UNPROCESSABLE_ENTITY)
}

/// Starts a pending login for a user whose first factor was right, which
/// has to meet the requirement the steps after it decided, and keeps it in
/// the session, moved to a new session ID.
pub(super) fn begin<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    proved: Vec<login::Proof>,
    ticked: login::Ticked,
    passed: &login::Passed,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let mut attempt = Attempt::start(
        Purpose::Login,
        user,
        passed.requirement().clone(),
        proved,
        config,
        unix_now(),
    )?;
    attempt.remember = ticked.remember;
    attempt.trust_device = ticked.trust;
    attempt.risk = passed.findings();
    attempt.step_up = passed.attempt().step_up;
    attempt.device = passed.attempt().device_id().map(str::to_owned);
    attempt.device_resolved = passed.attempt().device_resolved();
    attempts::save(session, &attempt)?;

    // The password was just proved, so whoever planted or copied the old
    // session ID mustn't share the progress, as the PHP package's
    // `CompleteAttempt` regenerates it.
    session.regenerate()
}

/// The page a confirm was for, as the PHP package's `confirmingFor()`:
/// `url.intended` when it's on this site, which is left for the confirm to
/// use, or forgotten when it isn't.
fn confirming_for(session: &Session) -> Option<String> {
    let url = super::pull_intended(session)?;
    session.put("url.intended", url.clone());

    Some(url)
}
