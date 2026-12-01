//! Keyring's routes and their handlers, answering JSON as the contract in
//! `contract/` describes, and the middleware they run under.

mod authenticators;
mod challenge;
mod fresh;
mod headers;
mod lock;
mod passkey;
mod session;
mod sessions;

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Method, Redirect, Request, Response, StatusCode};
use laravel::routing::Router;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

pub use self::fresh::RequireFreshVerification;
pub use self::headers::SecurityHeaders;
pub use self::lock::{BlockSession, EndUnsavedSignIns};
pub use self::session::AuthenticateSession;
pub(crate) use self::sessions::contested;
use crate::config::KeyringConfig;
use crate::login::{self, Credentials, Outcome, Refusal, attempts};
use crate::sessions::EndReason;
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// The routes that take the session lock, as the PHP package's routes call
/// `->block()` on them: they read and then write Keyring's session state, so
/// two requests with one session ID run one after the other. So does
/// signing out everywhere else, which keeps this session while it signs the
/// others out and gives it a new ID: of two sent with one session ID, a
/// stolen copy's and the owner's say, the second finds the session the
/// first replaced already gone.
pub(crate) const BLOCKING: &[(Method, &str)] = &[
    (Method::POST, "/login"),
    (Method::GET, "/login/passkey/options"),
    (Method::POST, "/login/passkey"),
    (Method::GET, "/login/challenge/{factor?}"),
    (Method::POST, "/login/challenge/{factor}"),
    (Method::POST, "/login/challenge/{factor}/send"),
    (Method::GET, "/confirm/{factor?}"),
    (Method::POST, "/confirm/{factor}"),
    (Method::POST, "/confirm/{factor}/send"),
    (Method::DELETE, "/user/sessions"),
    (Method::POST, "/user/authenticators/{factor}"),
    (Method::POST, "/user/authenticators/{factor}/confirm"),
    (Method::PATCH, "/user/authenticators/{factor}"),
    (Method::DELETE, "/user/authenticators/{factor}"),
];

/// Register Keyring's routes for the users `P` finds. They go in the `web`
/// group, which gives them the session, cookies and CSRF check.
pub(crate) fn routes<P>(route: &mut Router)
where
    P: UserProvider,
    P::User: laravel::notification::ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    route.middleware(SecurityHeaders).group(|route| {
        route.get("/login", create::<P::User>);
        route.post("/login", store::<P>);
        // The PHP package's `/login/{factor}` routes, which take any primary
        // factor but `challenge`. Passkeys are the only other one ported.
        route.get("/login/passkey/options", passkey::options::<P::User>);
        route.post("/login/passkey", passkey::store::<P>);
        route.get("/login/challenge/{factor?}", challenge::show::<P>);
        route.post("/login/challenge/{factor}", challenge::verify::<P>);
        route.post("/login/challenge/{factor}/send", challenge::send::<P>);
        // The same challenge machinery, for a signed-in user confirming it's
        // them. The PHP package's `keyring.not-impersonating` on these is
        // left off: impersonation isn't ported.
        route.get("/confirm/{factor?}", challenge::confirm_show::<P>);
        route.post("/confirm/{factor}", challenge::confirm_verify::<P>);
        route.post("/confirm/{factor}/send", challenge::confirm_send::<P>);
        route.post("/logout", destroy::<P::User>);
        route.get("/user/sessions", sessions::index::<P::User>);

        // Changing how someone is signed in needs a recent verification,
        // as long as `changes_fresh_for` asks for one.
        route
            .middleware(RequireFreshVerification::<P>::for_changes())
            .group(|route| {
                route.delete("/user/sessions", sessions::destroy_others::<P>);
                // Adding, renaming and removing authenticators, the PHP
                // package's `keyring.authenticators.*` routes. Renaming and
                // removing name the authenticator where enrolling names the
                // factor: laravel-rust's router takes one parameter name
                // there, so both are `{factor}`.
                route.post("/user/authenticators/{factor}", authenticators::store::<P>);
                route.post(
                    "/user/authenticators/{factor}/confirm",
                    authenticators::confirm::<P>,
                );
                route.post(
                    "/user/authenticators/{factor}/proof-options",
                    authenticators::proof_options::<P>,
                );
                route.patch("/user/authenticators/{factor}", authenticators::update::<P>);
                route.delete(
                    "/user/authenticators/{factor}",
                    authenticators::destroy::<P>,
                );
            });
        // Only something shaped like a handle gets as far as being looked
        // for, or asked to confirm: the PHP package's route constraint.
        route
            .middleware(sessions::OnlyHandles)
            .middleware(RequireFreshVerification::<P>::for_changes())
            .group(|route| {
                route.delete("/user/sessions/{session}", sessions::destroy::<P::User>);
            });
    });
}

pub(crate) fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// A page as a JSON request gets it: its name and the props a frontend
/// renders it from.
fn page(name: &str, props: Value) -> Response {
    Json(json!({ "page": name, "props": props })).into_response()
}

/// Where a signed-in browser is sent from a guest route: `home`, as an
/// absolute URL.
fn home(config: &KeyringConfig) -> Redirect {
    Redirect::to(laravel::url::to(&config.home))
}

/// `GET /login`.
async fn create<U: Authenticatable>(auth: Auth<U>) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    // Registration, password resets and single sign-on aren't ported yet,
    // so there's nothing to offer for them.
    Ok(page(
        "login",
        json!({
            "canResetPassword": false,
            "canRegister": false,
            "status": null,
            "providers": [],
        }),
    ))
}

/// `POST /login`: a password sign in.
async fn store<P>(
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

    let (username, password) = credentials_from(&request, &config)?;
    let timebox = Timebox::start(config.timebox);
    let credentials = Credentials::new(&username, password);
    let device = crate::devices::token(&request, &config);

    match login::attempt(
        &auth,
        &*users,
        &config,
        &credentials,
        request.ip(),
        device.as_deref(),
    )
    .await?
    {
        Outcome::Authenticated { user, proved } => {
            // A sign in that was half done in this browser is over.
            attempts::forget(&session);
            let alerts =
                login::complete(&auth, &session, &request, &config, &user, &proved).await?;

            Ok(Json(json!({
                "status": "authenticated",
                "redirect": laravel::url::to(&config.home),
                "alerts": alerts,
            }))
            .into_response())
        }
        // The policy asks for more: a pending login, which the challenge
        // page carries on. It replaces one already in this browser.
        Outcome::Challenge {
            user,
            proved,
            requirement,
        } => {
            challenge::begin(&session, &config, &user, requirement, proved)?;

            Ok(challenge::challenged(login::Purpose::Login))
        }
        Outcome::Refused(refusal) => {
            timebox.wait().await;

            Err(refused(&config.username, &refusal))
        }
    }
}

/// The username and password from the form, or a 422 that names each one
/// that's missing.
fn credentials_from(
    request: &Request,
    config: &KeyringConfig,
) -> laravel::Result<(String, String)> {
    let input: serde_json::Map<String, Value> = request.parse()?;
    let field = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };

    let username = field(&config.username);
    let password = field("password");
    let mut errors = InvalidInput::new();

    if username.is_none() {
        errors.add(
            &config.username,
            format!("The {} field is required.", config.username),
        );
    }
    if password.is_none() {
        errors.add("password", "The password field is required.");
    }

    match (username, password) {
        (Some(username), Some(password)) => Ok((username, password)),
        _ => Err(errors.into()),
    }
}

/// A refusal as its answer: the message on the field, with the refusal's
/// status.
fn refused(field: &str, refusal: &Refusal) -> laravel::Error {
    let errors = InvalidInput::new().with(field, refusal.message());

    laravel::Error::new(refusal.status(), errors)
}

/// `POST /logout`: end the session's record and sign the browser out, which
/// moves it to a new session for the guest that's left.
async fn destroy<U: Authenticatable>(
    user: Authenticated<U>,
    auth: Auth<U>,
    session: Session,
) -> laravel::Result<Response> {
    login::sign_out(&auth, &session, EndReason::LoggedOut).await?;

    crate::events::dispatch(crate::events::LoggedOut { user: user.0 }).await?;

    Ok(signed_out_of_this_browser())
}

/// The answer to signing this browser out, as the PHP package's
/// `LogoutResponse` gives a JSON client: a `204`, and as on any sign out,
/// nothing the session cached stays in the browser.
fn signed_out_of_this_browser() -> Response {
    Response::new(StatusCode::NO_CONTENT).with_header("clear-site-data", "\"cache\", \"storage\"")
}

/// The seconds a refused request is told to wait, as its `Retry-After`
/// header says: whole seconds, rounded up, at least one.
fn retry_after(refused: &laravel::rate_limit::TooManyAttempts) -> u64 {
    let wait: std::time::Duration = *refused.retry_after();

    u64::try_from(wait.as_millis().div_ceil(1_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// A time from the table as ISO 8601, as the PHP package answers them.
pub(crate) fn iso8601(seconds: i64) -> Option<String> {
    laravel::time::Timestamp::from_second(seconds)
        .ok()
        .map(|time| time.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
}

/// The answer to a request whose session has just been signed out, as the
/// PHP package's `SignedOutResponse` gives it: a `401` naming the login page
/// for JSON, otherwise back to log in with the `signed-out` status.
fn signed_out(request: &Request) -> Response {
    let login = laravel::url::to("/login");

    let response = if request.expects_json() {
        Response::new(Json(json!({
            "status": "signed-out",
            "message": "You've been signed out. Please sign in again.",
            "page": "login",
            "redirect": login,
        })))
        .with_status(StatusCode::UNAUTHORIZED)
    } else {
        Response::new(Redirect::to(login)).with("status", "signed-out")
    };

    // As on sign out: nothing the session cached stays in the browser.
    response.with_header("clear-site-data", "\"cache\", \"storage\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_iso_8601_in_utc() {
        assert_eq!(iso8601(0).as_deref(), Some("1970-01-01T00:00:00+00:00"));
    }

    #[test]
    fn refusals_put_their_message_on_the_username_field() {
        let error = refused(&KeyringConfig::default().username, &Refusal::Credentials);
        let errors = error.downcast_ref::<InvalidInput>().unwrap();

        assert_eq!(
            errors.errors()["email"],
            ["These credentials do not match our records."]
        );
    }

    #[test]
    fn only_the_routes_that_read_and_then_write_the_session_take_its_lock() {
        let uris: Vec<&str> = BLOCKING.iter().map(|(_, uri)| *uri).collect();

        assert_eq!(
            uris,
            [
                "/login",
                "/login/passkey/options",
                "/login/passkey",
                "/login/challenge/{factor?}",
                "/login/challenge/{factor}",
                "/login/challenge/{factor}/send",
                "/confirm/{factor?}",
                "/confirm/{factor}",
                "/confirm/{factor}/send",
                "/user/sessions",
                "/user/authenticators/{factor}",
                "/user/authenticators/{factor}/confirm",
                "/user/authenticators/{factor}",
                "/user/authenticators/{factor}",
            ]
        );
        assert!(!uris.contains(&"/logout"));
        // Ending one session doesn't, as in the PHP package.
        assert!(!uris.contains(&"/user/sessions/{session}"));
    }
}
