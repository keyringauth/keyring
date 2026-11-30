//! The challenge step's routes, under `/login/challenge`: the page that
//! asks for a second factor, the answer to it, and sending a code for the
//! factors that send one. The PHP package's `ChallengeController`, for
//! signing in; step-up (`/confirm`) isn't ported yet.

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{config, home, iso8601, page, refused};
use crate::config::KeyringConfig;
use crate::login::authenticators::{self, Authenticator};
use crate::login::challenge::{self, Answer, Answered};
use crate::login::pending::{self, PendingLogin};
use crate::login::{self, Factor, passkeys, unix_now};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// `?authenticator=` on the challenge page: which of the factor's to show.
#[laravel::query]
struct Aimed {
    authenticator: Option<String>,
}

/// The challenge page's URL.
pub(super) const PAGE: &str = "/login/challenge";

const EXPIRED: &str = "Your sign in timed out. Please start again.";
const TOO_MANY_CODES: &str = "Too many wrong codes. Please start again.";
const INVALID: &str = "That didn't work. Check it and try again.";
const UNAVAILABLE: &str =
    "Your account needs a sign-in method that isn't set up. Please contact support.";

/// `GET /login/challenge/{factor?}`: the page for one of the pending
/// login's options, the user's default when none is named, with the others
/// as alternatives.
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
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let Some((mut pending, user)) =
        pending::current(&session, &*users, &config, unix_now()).await?
    else {
        return Ok(start_again(&config, EXPIRED));
    };

    if pending.exhausted {
        pending::forget(&session);

        return Ok(start_again(&config, TOO_MANY_CODES));
    }

    let authenticators =
        authenticators::load(&config, pending.user_id, user.auth_password().is_some()).await?;
    let options = challenge::options(&pending.verifications, &authenticators);

    // Nothing the user has can finish it, and coming back here would only
    // loop.
    if options.is_empty() {
        pending::forget(&session);

        return Ok(start_again(&config, UNAVAILABLE));
    }

    // The authenticator to show, as the JS package names it in the query.
    let Aimed { authenticator } = request.query().await?;
    let aimed = authenticator.as_deref();

    let chosen = match request.route("factor").map(Factor::from_key) {
        None => options
            .iter()
            .copied()
            .find(|option| option.is_default)
            .or_else(|| options.first().copied()),
        Some(factor) => {
            let aimed = aimed.or_else(|| pending.presented(&factor));

            challenge::pick(&options, &factor, aimed, false)
        }
    };

    // One the user doesn't have, back to the default.
    let Some(chosen) = chosen else {
        return Ok(Redirect::to(laravel::url::to(PAGE)).into_response());
    };

    pending.present(&chosen.factor, &chosen.id);
    let challenge = challenge_for(chosen, &mut pending, &authenticators, &config)?;
    pending::save(&session, &pending)?;

    let alternatives: Vec<Value> = options
        .iter()
        .filter(|option| option.id != chosen.id)
        .map(|option| option.present())
        .collect();

    Ok(page(
        "challenge",
        json!({
            "purpose": "login",
            "factor": chosen.factor.key(),
            "authenticator": chosen.present(),
            // What the factor sends the page to answer with.
            "challenge": challenge,
            "alternatives": alternatives,
            // Trusting a device isn't ported, so it can't be earned here.
            "canTrustDevice": false,
            "expiresAt": iso8601(pending.expires_at),
        }),
    ))
}

/// What a factor's page needs to answer it. A passkey gets new options for
/// any of the user's passkeys to sign, kept in the pending login to check
/// the answer against, as the PHP package's `WebAuthn::challenge()`. The
/// other ported factors have nothing, which PHP writes as an empty array.
fn challenge_for(
    chosen: &Authenticator,
    pending: &mut PendingLogin,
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

    pending.state.insert(
        Factor::Passkey.key().to_owned(),
        json!({ "options": issued.kept }),
    );

    Ok(json!({ "options": issued.browser }))
}

/// `POST /login/challenge/{factor}`: an answer for the pending login. A
/// right one signs the user in when it's enough, at the level what it
/// proved reaches, or asks for the
/// next factor. Every refusal takes the timebox.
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
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let Some((mut pending, user)) =
        pending::current(&session, &*users, &config, unix_now()).await?
    else {
        return Ok(start_again(&config, EXPIRED));
    };

    let factor = registered(&request)?;
    let authenticators =
        authenticators::load(&config, pending.user_id, user.auth_password().is_some()).await?;

    // One Keyring can't check would be skipped: refused, as at the password.
    if authenticators
        .iter()
        .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
    {
        return Err(login::unavailable(factor.error_key()));
    }

    let input: Map<String, Value> = request.parse()?;
    let timebox = Timebox::start(config.timebox);

    let answered = challenge::answer(
        &mut pending,
        &authenticators,
        Answer {
            user: &user,
            factor: &factor,
            aimed: input.get("authenticator").and_then(Value::as_str),
            input: &input,
            ip: request.ip(),
            encrypter: request.encrypter()?,
        },
        &config,
    )
    .await;

    match answered {
        Ok(Answered::Complete) => {
            pending::forget(&session);
            let assurance = login::assurance(&pending.verifications);
            login::complete(&auth, &session, &request, &config, &user, assurance).await?;

            Ok(Json(json!({
                "status": "authenticated",
                "redirect": laravel::url::to(&config.home),
                "alerts": [],
            }))
            .into_response())
        }
        Ok(Answered::Challenge) => {
            pending::save(&session, &pending)?;
            // A factor was just proved, so whoever planted or copied the old
            // session ID mustn't share the progress.
            session.regenerate()?;

            Ok(challenged())
        }
        Ok(Answered::Failed) => {
            // Keep what the failure changed, like a code running out of
            // guesses.
            pending::save(&session, &pending)?;
            timebox.wait().await;

            let message = if pending.exhausted {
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

/// `POST /login/challenge/{factor}/send`: send a code for a factor that
/// sends one. None that's ported does, so this answers as the PHP package
/// does for a factor that can't: a `404`, once the pending login is found.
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
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let Some((pending, _user)) = pending::current(&session, &*users, &config, unix_now()).await?
    else {
        return Ok(start_again(&config, EXPIRED));
    };

    if pending.exhausted {
        pending::forget(&session);

        return Ok(start_again(&config, TOO_MANY_CODES));
    }

    let factor = registered(&request)?;

    if !factor.sends_codes() {
        return Err(laravel::abort(404));
    }

    // A factor that sends codes keeps them by the pending login's ID, as the
    // PHP package's `CodeFactor` does: see `PendingLogin::id`.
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

/// The answer when the password was right and the policy asks for more,
/// as the PHP package's `ChallengeResponse` gives it to a JSON client.
pub(super) fn challenged() -> Response {
    Response::new(Json(json!({
        "status": "challenge",
        "page": "challenge",
        "redirect": laravel::url::to(PAGE),
    })))
    .with_status(StatusCode::ACCEPTED)
}

/// Back to the login page, with the reason on the username field, as the
/// PHP package's `startAgain()` answers a JSON client: the error as a
/// validation error puts it, with the page to go to by name.
fn start_again(config: &KeyringConfig, message: &str) -> Response {
    Response::new(Json(json!({
        "message": message,
        "errors": { config.username.as_str(): [message] },
        "page": "login",
        "redirect": laravel::url::to("/login"),
    })))
    .with_status(StatusCode::UNPROCESSABLE_ENTITY)
}

/// Starts a pending login for a user whose password was right, and keeps
/// it in the session, moved to a new session ID.
pub(super) fn begin<U>(
    session: &Session,
    config: &KeyringConfig,
    user: &U,
    proved: Vec<login::Proof>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let pending = PendingLogin::start(user, proved, config, unix_now())?;
    pending::save(session, &pending)?;

    // The password was just proved, so whoever planted or copied the old
    // session ID mustn't share the progress, as the PHP package's
    // `CompleteAttempt` regenerates it.
    session.regenerate()
}
