//! Keyring's routes and their handlers, answering JSON as the contract in
//! `contract/` describes.

mod headers;

use laravel::auth::{Auth, Authenticatable, Authenticated};
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode, header};
use laravel::routing::Router;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

pub use self::headers::SecurityHeaders;
use crate::config::KeyringConfig;
use crate::login::{self, Credentials, Outcome, Refusal};
use crate::sessions::{self, Owner, Started};
use crate::timebox::Timebox;

/// Register Keyring's routes. They go in the `web` group, which gives them
/// the session, cookies and CSRF check.
pub fn routes<U: Authenticatable>(route: &mut Router) {
    route.middleware(SecurityHeaders).group(|route| {
        route.get("/login", create::<U>);
        route.post("/login", store::<U>);
        route.post("/logout", destroy::<U>);
        route.get("/user/sessions", sessions_index::<U>);
    });
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// The time as the table keeps it: whole seconds since the epoch.
fn unix_now() -> i64 {
    laravel::now().timestamp().as_second()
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
async fn store<U: Authenticatable>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    let (username, password) = credentials_from(&request, &config)?;
    let timebox = Timebox::start(config.timebox);
    let credentials = Credentials::new(&username, password);

    match login::attempt(&auth, &config, &credentials, request.ip()).await? {
        Outcome::Authenticated(user) => sign_in(&auth, &session, &request, &config, &user).await,
        // The challenge step comes in the next slice. Until then a user the
        // policy asks more of can't sign in with a password at all, rather
        // than signing in with less than the policy asks.
        Outcome::Challenge { factor, .. } => Err(laravel::abort_with(
            501,
            format!("Signing in with a second factor ({factor}) isn't supported yet."),
        )),
        Outcome::Refused(refusal) => {
            timebox.wait().await;

            Err(refused(&config, &refusal))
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

/// A refusal as its answer: the message on the username field, with the
/// refusal's status.
fn refused(config: &KeyringConfig, refusal: &Refusal) -> laravel::Error {
    let errors = InvalidInput::new().with(&config.username, refusal.message());

    laravel::Error::new(refusal.status(), errors)
}

/// Sign the user in: record the session in Keyring's registry, then
/// `Auth::login`, which moves the browser to a new session ID.
async fn sign_in<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
) -> laravel::Result<Response> {
    let now = unix_now();
    let owner = Owner::new(&serde_json::to_value(user.auth_id())?, &config.user_type);
    let absolute = i64::try_from(config.sessions.absolute.as_secs()).unwrap_or(i64::MAX);

    // The record comes first, so a sign in that can't be recorded fails
    // before anyone is signed in.
    let handle = sessions::start(Started {
        owner: &owner,
        guard: &config.guard,
        ip: Some(request.ip().to_string()),
        user_agent: request.header(header::USER_AGENT).map(str::to_owned),
        now,
        expires_at: now.saturating_add(absolute),
    })
    .await?;

    auth.login(user).await?;
    session.put(sessions::HANDLE_KEY, &handle);

    Ok(Json(json!({
        "status": "authenticated",
        "redirect": laravel::url::to(&config.home),
        "alerts": [],
    }))
    .into_response())
}

/// `POST /logout`: end the session's record, then `Auth::logout`, which
/// moves the browser to a new session for the guest that's left.
async fn destroy<U: Authenticatable>(
    _user: Authenticated<U>,
    auth: Auth<U>,
    session: Session,
) -> laravel::Result<Response> {
    if let Some(handle) = session.get::<String>(sessions::HANDLE_KEY) {
        sessions::end(&handle, "logged_out", unix_now()).await?;
    }

    auth.logout().await?;

    // As on any sign out: nothing the session cached stays in the browser.
    Ok(Response::new(StatusCode::NO_CONTENT)
        .with_header("clear-site-data", "\"cache\", \"storage\""))
}

/// `GET /user/sessions`: where the user is signed in.
async fn sessions_index<U: Authenticatable>(
    user: Authenticated<U>,
    session: Session,
) -> laravel::Result<Json<Value>> {
    let config = config();
    let owner = Owner::new(&serde_json::to_value(user.auth_id())?, &config.user_type);
    let current = session.get::<String>(sessions::HANDLE_KEY);
    let records = sessions::active(&owner, unix_now()).await?;

    let sessions: Vec<Value> = records
        .into_iter()
        .map(|record| {
            json!({
                "current": current.as_deref() == Some(record.id.as_str()),
                "id": record.id,
                "name": null,
                "ip": record.ip,
                "device": describe_device(record.user_agent.as_deref()),
                "remembered": record.remembered,
                "signedInAt": iso8601(record.authenticated_at),
                "lastActiveAt": iso8601(record.last_activity_at),
                "expiresAt": iso8601(record.expires_at),
                "impersonated": false,
                "impersonator": null,
            })
        })
        .collect();

    Ok(Json(json!({ "sessions": sessions })))
}

/// A time from the table as ISO 8601, as the PHP package answers them.
fn iso8601(seconds: i64) -> Option<String> {
    laravel::time::Timestamp::from_second(seconds)
        .ok()
        .map(|time| time.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
}

/// What the sessions list calls the browser. The PHP package names the
/// browser and platform from the user agent; until that's ported, the user
/// agent itself is the most a user can recognise.
fn describe_device(user_agent: Option<&str>) -> String {
    user_agent
        .filter(|agent| !agent.is_empty())
        .unwrap_or("Unknown device")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_iso_8601_in_utc() {
        assert_eq!(iso8601(0).as_deref(), Some("1970-01-01T00:00:00+00:00"));
    }

    #[test]
    fn a_browser_without_a_user_agent_is_an_unknown_device() {
        assert_eq!(describe_device(None), "Unknown device");
        assert_eq!(describe_device(Some("")), "Unknown device");
        assert_eq!(describe_device(Some("Firefox")), "Firefox");
    }

    #[test]
    fn refusals_put_their_message_on_the_username_field() {
        let error = refused(&KeyringConfig::default(), &Refusal::Credentials);
        let errors = error.downcast_ref::<InvalidInput>().unwrap();

        assert_eq!(
            errors.errors()["email"],
            ["These credentials do not match our records."]
        );
    }
}
