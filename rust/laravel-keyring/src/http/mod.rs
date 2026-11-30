//! Keyring's routes and their handlers, answering JSON as the contract in
//! `contract/` describes, and the middleware they run under.

mod challenge;
mod headers;
mod lock;
mod passkey;
mod session;

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Method, Redirect, Request, Response, StatusCode};
use laravel::routing::Router;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

pub use self::headers::SecurityHeaders;
pub use self::lock::{BlockSession, EndUnsavedSignIns};
pub use self::session::AuthenticateSession;
use crate::config::KeyringConfig;
use crate::login::{self, Credentials, Factor, Outcome, Proof, Refusal, pending, unix_now};
use crate::sessions::{self, EndReason, Owner};
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// The routes that take the session lock, as the PHP package's routes call
/// `->block()` on them: they read and then write Keyring's session state, so
/// two requests with one session ID run one after the other. The confirm
/// routes join this list as they're ported.
pub(crate) const BLOCKING: &[(Method, &str)] = &[
    (Method::POST, "/login"),
    (Method::GET, "/login/passkey/options"),
    (Method::POST, "/login/passkey"),
    (Method::GET, "/login/challenge/{factor?}"),
    (Method::POST, "/login/challenge/{factor}"),
    (Method::POST, "/login/challenge/{factor}/send"),
];

/// Register Keyring's routes for the users `P` finds. They go in the `web`
/// group, which gives them the session, cookies and CSRF check.
pub(crate) fn routes<P>(route: &mut Router)
where
    P: UserProvider,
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
        route.post("/logout", destroy::<P::User>);
        route.get("/user/sessions", sessions_index::<P::User>);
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

    match login::attempt(&auth, &*users, &config, &credentials, request.ip()).await? {
        Outcome::Authenticated(user) => {
            // A sign in that was half done in this browser is over.
            pending::forget(&session);
            let assurance = login::assurance(&[Proof::new(Factor::Password)]);
            login::complete(&auth, &session, &request, &config, &user, assurance).await?;

            Ok(Json(json!({
                "status": "authenticated",
                "redirect": laravel::url::to(&config.home),
                "alerts": [],
            }))
            .into_response())
        }
        // The policy asks for more: a pending login, which the challenge
        // page carries on. It replaces one already in this browser.
        Outcome::Challenge { user, proved } => {
            challenge::begin(&session, &config, &user, proved)?;

            Ok(challenge::challenged())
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
    _user: Authenticated<U>,
    auth: Auth<U>,
    session: Session,
) -> laravel::Result<Response> {
    login::sign_out(&auth, &session, EndReason::LoggedOut).await?;

    // As on any sign out: nothing the session cached stays in the browser.
    Ok(Response::new(StatusCode::NO_CONTENT)
        .with_header("clear-site-data", "\"cache\", \"storage\""))
}

/// `GET /user/sessions`: where the user is signed in, as the PHP package's
/// `Sessions::list()` answers it.
async fn sessions_index<U>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Json<Value>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let owner = Owner {
        id: user.auth_id().to_i64()?.to_string(),
        kind: config.session_user_type.clone(),
    };
    let current = session.get::<String>(sessions::KEY);
    let idle = i64::try_from(config.sessions.idle.as_secs()).unwrap_or(i64::MAX);
    let records = sessions::active(&owner, unix_now(), idle).await?;
    let encrypter = request.encrypter()?;

    let sessions = records
        .into_iter()
        .map(|record| {
            // Someone else signed in as the user: what the record holds is
            // theirs, not the user's. Impersonation isn't ported, so no
            // record has one yet.
            let impersonated = record.impersonator_id.is_some();
            let handle = sessions::handles(encrypter, record.origin())
                .into_iter()
                .next()
                .unwrap_or_default();

            json!({
                "id": handle,
                "name": if impersonated { None } else { sessions::describe_device(record.user_agent.as_deref()) },
                "ip": if impersonated { None } else { record.ip.clone() },
                "device": if impersonated { None } else { record.device_id.clone() },
                "remembered": record.remembered,
                "signedInAt": iso8601(record.authenticated_at),
                "lastActiveAt": iso8601(record.last_activity_at),
                "expiresAt": iso8601(record.expires_at),
                "current": current.as_deref() == Some(record.id.as_str()),
                "impersonated": impersonated,
                "impersonator": null,
            })
        })
        .collect::<Vec<_>>();

    Ok(Json(json!({ "sessions": sessions })))
}

/// A time from the table as ISO 8601, as the PHP package answers them.
fn iso8601(seconds: i64) -> Option<String> {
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
            ]
        );
        assert!(!uris.contains(&"/logout"));
    }
}
