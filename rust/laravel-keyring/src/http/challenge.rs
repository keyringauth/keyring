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
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{config, home, iso8601, page, refused};
use crate::config::KeyringConfig;
use crate::login::attempts::{self, Attempt};
use crate::login::authenticators::{self, Authenticator};
use crate::login::challenge::{self, Answer, Answered};
use crate::login::{self, Factor, Purpose, Requirement, SignInRecord, passkeys, unix_now};
use crate::sessions::{self, Owner};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// `?authenticator=` on the challenge page: which of the factor's to show.
#[laravel::query]
struct Aimed {
    authenticator: Option<String>,
}

/// The challenge page's URL.
pub(super) const PAGE: &str = "/login/challenge";

/// The confirm page's URL.
pub(super) const CONFIRM_PAGE: &str = "/confirm";

/// The session key a confirm's answer takes the browser back to, as
/// Laravel's `redirect()->setIntendedUrl()` keeps it.
pub(super) const INTENDED: &str = "url.intended";

const EXPIRED: &str = "Your sign in timed out. Please start again.";
const TOO_MANY_CODES: &str = "Too many wrong codes. Please start again.";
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
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let purpose = who.purpose();
    let current =
        attempts::current_for(session, purpose, who.id()?, users, &config, unix_now()).await?;

    let (mut attempt, user) = match (current, &who) {
        (Some(found), _) => found,
        (None, Who::User(user)) => (
            confirming(
                session,
                &config,
                user,
                Requirement::aal1_without_recovery_codes(),
            )?,
            user.clone(),
        ),
        (None, Who::Guest) => return expired(session, &config, &who, EXPIRED).await,
    };

    if attempt.exhausted {
        attempts::forget_for(session, purpose);

        return expired(session, &config, &who, TOO_MANY_CODES).await;
    }

    let authenticators =
        authenticators::load(&config, attempt.user_id, user.auth_password().is_some()).await?;
    attempt.determine_requirement(&authenticators, &config);
    let options = attempt.options(&authenticators, &config);

    // Nothing the user has can finish it, and coming back here would only
    // loop.
    if options.is_empty() {
        attempts::forget_for(session, purpose);

        return Ok(match purpose {
            Purpose::Login => start_again(Purpose::Login, &config.username, UNAVAILABLE),
            Purpose::Confirm => enroll_first(),
        });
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
        return Ok(Redirect::to(laravel::url::to(page_url(purpose))).into_response());
    };

    attempt.present(&chosen.factor, &chosen.id);
    let challenge = challenge_for(chosen, &mut attempt, &authenticators, &config)?;
    attempts::save(session, &attempt)?;

    let alternatives: Vec<Value> = options
        .iter()
        .filter(|option| option.id != chosen.id)
        .map(|option| option.present())
        .collect();

    let (name, purpose_name) = match purpose {
        Purpose::Login => ("challenge", "login"),
        Purpose::Confirm => ("confirm", "confirm"),
    };

    Ok(page(
        name,
        json!({
            "purpose": purpose_name,
            "factor": chosen.factor.key(),
            "authenticator": chosen.present(),
            // What the factor sends the page to answer with.
            "challenge": challenge,
            "alternatives": alternatives,
            // Trusting a device isn't ported, so it can't be earned here.
            "canTrustDevice": false,
            "expiresAt": iso8601(attempt.expires_at),
        }),
    ))
}

/// The user's default among the options, or the first.
fn default_of<'a>(options: &[&'a Authenticator]) -> Option<&'a Authenticator> {
    options
        .iter()
        .copied()
        .find(|option| option.is_default)
        .or_else(|| options.first().copied())
}

/// What a factor's page needs to answer it. A passkey gets new options for
/// any of the user's passkeys to sign, kept in the attempt to check the
/// answer against, as the PHP package's `WebAuthn::challenge()`. The other
/// ported factors have nothing, which PHP writes as an empty array.
fn challenge_for(
    chosen: &Authenticator,
    attempt: &mut Attempt,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> laravel::Result<Value> {
    if chosen.factor != Factor::Passkey {
        return Ok(json!([]));
    }

    let passkeys: Vec<&Authenticator> = authenticators
        .iter()
        .filter(|authenticator| authenticator.factor == Factor::Passkey)
        .collect();
    let issued =
        passkeys::request_options(config, &passkeys, config.webauthn.require_user_verification)?;

    attempt.state.insert(
        Factor::Passkey.key().to_owned(),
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
    <P::User as Authenticatable>::Id: IntegerId,
{
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    verify_as::<P>(Who::Guest, &auth, &users, &session, &request).await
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
    <P::User as Authenticatable>::Id: IntegerId,
{
    verify_as::<P>(Who::User(user.0), &auth, &users, &session, &request).await
}

/// An answer for the attempt. A right one signs the user in, or confirms
/// them, when it's enough, or asks for the next factor. Every refusal takes
/// the timebox.
async fn verify_as<P>(
    who: Who<P::User>,
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let purpose = who.purpose();

    let Some((mut attempt, user)) =
        attempts::current_for(session, purpose, who.id()?, users, &config, unix_now()).await?
    else {
        return expired(session, &config, &who, EXPIRED).await;
    };

    let factor = registered(request)?;
    let authenticators =
        authenticators::load(&config, attempt.user_id, user.auth_password().is_some()).await?;

    // One Keyring can't check would be skipped: refused, as at the password.
    if authenticators
        .iter()
        .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
    {
        return Err(login::unavailable(factor.error_key()));
    }

    let input: Map<String, Value> = request.parse()?;
    let timebox = Timebox::start(config.timebox);
    let account = login::throttle::Account {
        kind: config.authenticatable_type.clone(),
        id: attempt.user_id,
    };
    let device = crate::devices::token(request, &config);
    let known = login::known_browser(device.as_deref(), Some(&account)).await?;

    let answered = challenge::answer(
        &mut attempt,
        &authenticators,
        Answer {
            user: &user,
            factor: &factor,
            aimed: input.get("authenticator").and_then(Value::as_str),
            input: &input,
            ip: request.ip(),
            encrypter: request.encrypter()?,
            known,
        },
        &config,
    )
    .await;

    match answered {
        Ok(Answered::Complete) => {
            attempts::forget_for(session, purpose);

            match purpose {
                Purpose::Login => {
                    login::complete(
                        auth,
                        session,
                        request,
                        &config,
                        &user,
                        &attempt.verifications,
                    )
                    .await?;

                    Ok(Json(json!({
                        "status": "authenticated",
                        "redirect": laravel::url::to(&config.home),
                        "alerts": [],
                    }))
                    .into_response())
                }
                Purpose::Confirm => {
                    confirmed(session, request, &config, &user, &attempt).await?;

                    // Back where the step-up was asked for, as Laravel's
                    // `redirect()->intended()`. No alerts: a confirm signs
                    // nobody in.
                    let redirect = session
                        .pull::<String>(INTENDED)
                        .unwrap_or_else(|| laravel::url::to(&config.home));

                    Ok(Json(json!({
                        "status": "authenticated",
                        "redirect": redirect,
                    }))
                    .into_response())
                }
            }
        }
        Ok(Answered::Challenge) => {
            attempts::save(session, &attempt)?;
            // A factor was just proved, so whoever planted or copied the old
            // session ID mustn't share the progress.
            session.regenerate()?;

            Ok(challenged(purpose))
        }
        Ok(Answered::Failed) => {
            // Keep what the failure changed, like a code running out of
            // guesses.
            attempts::save(session, &attempt)?;
            timebox.wait().await;

            let message = if attempt.exhausted {
                TOO_MANY_CODES
            } else {
                INVALID
            };

            Err(InvalidInput::new().with(factor.error_key(), message).into())
        }
        Ok(Answered::Refused(refusal)) => {
            timebox.wait().await;

            Err(refused(factor.error_key(), &refusal))
        }
        Err(error) => {
            timebox.wait().await;

            Err(error)
        }
    }
}

/// A confirm that met its requirement, as the PHP package's
/// `SignIn::confirm()`: the browser moves to a new session ID and a new
/// record, so a copy of the session from before doesn't carry on beside the
/// one that just proved more; what it proved is kept, with when; and the
/// record notes the level the session has reached, with what it proved
/// before and what the confirm added together.
async fn confirmed<U>(
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    attempt: &Attempt,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let now = unix_now();
    let owner = Owner {
        id: user.auth_id().to_i64()?.to_string(),
        kind: config.session_user_type.clone(),
    };

    sessions::rotate(&owner, session, now).await?;
    crate::assurance::confirm(session, &attempt.verifications, attempt.added());

    if let Some(id) = session.get::<String>(sessions::KEY) {
        sessions::elevate(&id, crate::assurance::level(session).await?).await?;

        // The session's new record, for `EndUnsavedSignIns` to end if the
        // session it's in can't be saved.
        if let Some(record) = request.extension::<SignInRecord>() {
            record.note(&id);
        }
    }

    Ok(())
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
    <P::User as Authenticatable>::Id: IntegerId,
{
    send_as::<P>(Who::User(user.0), &users, &session, &request).await
}

/// Send a code for a factor that sends one. None that's ported does, so
/// this answers as the PHP package does for a factor that can't: a `404`,
/// once the attempt is found.
async fn send_as<P>(
    who: Who<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let purpose = who.purpose();

    let Some((attempt, _user)) =
        attempts::current_for(session, purpose, who.id()?, users, &config, unix_now()).await?
    else {
        return expired(session, &config, &who, EXPIRED).await;
    };

    if attempt.exhausted {
        attempts::forget_for(session, purpose);

        return expired(session, &config, &who, TOO_MANY_CODES).await;
    }

    let factor = registered(request)?;

    if !factor.sends_codes() {
        return Err(laravel::abort(404));
    }

    // A factor that sends codes keeps them by the attempt's ID, as the PHP
    // package's `CodeFactor` does: see `Attempt::id`.
    Err(laravel::abort_with(
        501,
        format!("Sending codes for {factor} isn't supported yet."),
    ))
}

/// The factor the route names, or a `404` for one Keyring doesn't have.
fn registered(request: &Request) -> laravel::Result<Factor> {
    match request.route("factor").map(Factor::from_key) {
        Some(Factor::Other(_)) | None => Err(laravel::abort(404)),
        Some(factor) => Ok(factor),
    }
}

/// The answer when a factor was right and more is needed, as the PHP
/// package's `ChallengeResponse` gives it to a JSON client: the page by
/// name, `challenge` at sign in and `confirm` for step-up.
pub(super) fn challenged(purpose: Purpose) -> Response {
    let name = match purpose {
        Purpose::Login => "challenge",
        Purpose::Confirm => "confirm",
    };

    Response::new(Json(json!({
        "status": "challenge",
        "page": name,
        "redirect": laravel::url::to(page_url(purpose)),
    })))
    .with_status(StatusCode::ACCEPTED)
}

/// The attempt is gone: back to the start, with the reason on a field that
/// page has, as the PHP package's `expired()`. At sign in that's the
/// username on the login page. For a confirm it's whatever the confirm page
/// asks for next, on a confirm of one factor started for it.
async fn expired<U>(
    session: &Session,
    config: &KeyringConfig,
    who: &Who<U>,
    message: &str,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Who::User(user) = who else {
        return Ok(start_again(Purpose::Login, &config.username, message));
    };

    let attempt = confirming(
        session,
        config,
        user,
        Requirement::aal1_without_recovery_codes(),
    )?;
    let authenticators =
        authenticators::load(config, attempt.user_id, user.auth_password().is_some()).await?;
    let options = attempt.options(&authenticators, config);
    let field =
        default_of(&options).map_or(config.username.as_str(), |next| next.factor.error_key());

    Ok(start_again(Purpose::Confirm, field, message))
}

/// Back to a page with the reason on one of its fields, as the PHP package's
/// `startAgain()` answers a JSON client: the error as a validation error
/// puts it, with the page to go to by name.
fn start_again(purpose: Purpose, field: &str, message: &str) -> Response {
    let (name, url) = match purpose {
        Purpose::Login => ("login", "/login"),
        Purpose::Confirm => ("confirm", CONFIRM_PAGE),
    };

    Response::new(Json(json!({
        "message": message,
        "errors": { field: [message] },
        "page": name,
        "redirect": laravel::url::to(url),
    })))
    .with_status(StatusCode::UNPROCESSABLE_ENTITY)
}

/// The answer for a user who hasn't set up what a confirm would need, as
/// the PHP package's `EnrollmentRequiredResponse` gives it to a JSON client
/// without an `enrollment_url`: a `403`.
pub(super) fn enroll_first() -> Response {
    Response::new(Json(json!({
        "status": "enroll-first",
        "message": "Set up another way to sign in, like an authenticator app or a passkey, before going on.",
        "redirect": null,
    })))
    .with_status(StatusCode::FORBIDDEN)
}

/// Start a confirm for the signed-in user, or carry on with the one in
/// progress when it's for the same requirement, so a page that asks again
/// halfway through doesn't lose what the user already proved: the PHP
/// package's `StepUp::begin()`. The caller has looked for the one in
/// progress; this starts one and keeps it in the session.
fn confirming<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    requirement: Requirement,
) -> laravel::Result<Attempt>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let attempt = Attempt::start(
        Purpose::Confirm,
        user,
        requirement,
        Vec::new(),
        config,
        unix_now(),
    )?;
    attempts::save(session, &attempt)?;

    Ok(attempt)
}

/// Begin a confirm for `requirement`, keeping the one in progress when it's
/// for the same requirement, as the PHP package's `StepUp::begin()`.
pub(super) async fn begin_confirm<P>(
    session: &Session,
    users: &P,
    config: &KeyringConfig,
    user: &P::User,
    requirement: Requirement,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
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

    if current.is_some_and(|(attempt, _)| attempt.requirement == requirement) {
        return Ok(());
    }

    confirming(session, config, user, requirement).map(|_| ())
}

/// Starts a pending login for a user whose password was right, which has to
/// meet `requirement`, and keeps it in the session, moved to a new session
/// ID.
pub(super) fn begin<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    requirement: Requirement,
    proved: Vec<login::Proof>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let attempt = Attempt::start(
        Purpose::Login,
        user,
        requirement,
        proved,
        config,
        unix_now(),
    )?;
    attempts::save(session, &attempt)?;

    // The password was just proved, so whoever planted or copied the old
    // session ID mustn't share the progress, as the PHP package's
    // `CompleteAttempt` regenerates it.
    session.regenerate()
}
