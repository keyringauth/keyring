//! Keyring's routes and their handlers, answering JSON as the contract in
//! `contract/` describes, and the middleware they run under.

mod authenticators;
mod challenge;
mod devices;
mod email;
mod forms;
mod fresh;
mod headers;
mod hold;
mod impersonation;
mod lock;
mod passkey;
mod passwords;
mod register;
mod session;
mod sessions;
mod sso;
mod verification;

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Method, Redirect, Request, Response, StatusCode};
use laravel::notification::ReceivesMail;
use laravel::routing::Router;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

pub use self::fresh::RequireFreshVerification;
pub use self::headers::SecurityHeaders;
pub use self::hold::RequirePasswordChange;
pub use self::impersonation::RefuseWhileImpersonating;
pub(crate) use self::impersonation::refuse as refuse_while_impersonating;
pub use self::lock::{BlockSession, EndUnsavedSignIns};
pub use self::session::AuthenticateSession;
pub(crate) use self::session::{reused, say};
pub(crate) use self::sessions::{contested, sign_out_everywhere};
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
    (Method::DELETE, "/user/devices"),
    (Method::POST, "/user/authenticators/{factor}"),
    (Method::POST, "/user/authenticators/{factor}/confirm"),
    (Method::PATCH, "/user/authenticators/{factor}"),
    (Method::DELETE, "/user/authenticators/{factor}"),
    (Method::PUT, "/user/password"),
    (Method::POST, "/email-changes/{change}/confirm"),
    (Method::GET, "/auth/{provider}/redirect"),
    (Method::GET, "/auth/{provider}/callback"),
    (Method::GET, "/confirm/sso/redirect"),
    (Method::POST, "/impersonate/{user}"),
    (Method::POST, "/impersonate"),
    (Method::DELETE, "/impersonate"),
];

/// Register Keyring's routes for the users `P` finds. They go in the `web`
/// group, which gives them the session, cookies and CSRF check.
pub(crate) fn routes<P>(route: &mut Router, config: &KeyringConfig)
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let features = config.features.clone();
    let sso = crate::sso::enabled(config);

    route.middleware(SecurityHeaders).group(|route| {
        if features.registration {
            route.get("/register", register::create::<P::User>);
            route.post("/register", register::store::<P>);
        }
        if features.reset_passwords {
            route.get("/forgot-password", passwords::create::<P::User>);
            route.post("/forgot-password", passwords::store::<P>);
            route.get("/reset-password/{token}", passwords::edit::<P::User>);
            route.post("/reset-password", passwords::update::<P>);
        }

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
        // them. A browser impersonating someone can't prove anything as
        // them.
        route.middleware(RefuseWhileImpersonating).group(|route| {
            route.get("/confirm/{factor?}", challenge::confirm_show::<P>);
            route.post("/confirm/{factor}", challenge::confirm_verify::<P>);
            route.post("/confirm/{factor}/send", challenge::confirm_send::<P>);
        });
        route.post("/logout", destroy::<P::User>);
        route.get("/user/sessions", sessions::index::<P::User>);

        if features.devices {
            route.get("/user/devices", devices::index::<P::User>);
        }

        // Changing how someone is signed in needs a recent verification,
        // as long as `changes_fresh_for` asks for one, and is refused to a
        // browser impersonating them, whatever `changes_fresh_for` says.
        route
            .middleware(RefuseWhileImpersonating)
            .middleware(RequireFreshVerification::<P>::for_changes())
            .group(|route| {
                route.delete("/user/sessions", sessions::destroy_others::<P>);

                if features.devices {
                    route.delete("/user/devices", devices::destroy_others::<P>);
                    route.delete("/user/devices/{device}", devices::destroy::<P>);
                }
                // Adding, renaming and removing authenticators, the PHP
                // package's `keyring.authenticators.*` routes, with
                // `Features::manageAuthenticators()`. Renaming and removing
                // name the authenticator where enrolling names the factor:
                // laravel-rust's router takes one parameter name there, so
                // both are `{factor}`.
                if features.manage_authenticators {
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
                }

                if features.update_passwords {
                    route.put("/user/password", passwords::change::<P>);
                }

                // Asking to change the address, the PHP package's
                // `keyring.email.store`, with `Features::emailChanges()`.
                if features.email_changes {
                    route.post("/user/email", email::store::<P>);
                }
            });

        if features.email_changes {
            route.get("/user/email", email::show::<P::User>);
            // Cancelling the user's change is theirs to do, as asking for
            // one is: refused while impersonating.
            route
                .delete("/user/email", email::destroy::<P::User>)
                .middleware(RefuseWhileImpersonating);

            // The emailed links, for whoever opens them. The `GET` only
            // shows a page with a button; the button's `POST` acts.
            route.get(
                "/email-changes/{change}/confirm/{token}",
                email::link_page::<P::User>,
            );
            route.post("/email-changes/{change}/confirm", email::confirm::<P>);
            route.get(
                "/email-changes/{change}/revert/{token}",
                email::link_page::<P::User>,
            );
            route.post("/email-changes/{change}/revert", email::revert::<P>);
        }

        // Signing in with an identity provider, confirming a step-up with
        // one, and the callback it sends the user back to, once single
        // sign-on is on and a provider is configured, as the PHP package
        // registers them. Each answers `404` for a provider that isn't.
        // Linking is `POST /user/authenticators/sso`, with the other sign-in
        // methods.
        if sso {
            route.get("/auth/{provider}/redirect", sso::redirect::<P>);
            route.get("/auth/{provider}/callback", sso::callback::<P>);
            route
                .get(sso::CONFIRM_REDIRECT, sso::reauthenticate::<P>)
                .middleware(RefuseWhileImpersonating);
        }
        // Only something shaped like a handle gets as far as being looked
        // for, or asked to confirm: the PHP package's route constraint.
        route
            .middleware(sessions::OnlyHandles)
            .middleware(RefuseWhileImpersonating)
            .middleware(RequireFreshVerification::<P>::for_changes())
            .group(|route| {
                route.delete("/user/sessions/{session}", sessions::destroy::<P::User>);
            });

        // The "this wasn't me" link a new-device email carries, opened signed
        // in or not. Its page changes nothing; its button acts.
        if features.devices {
            route.get(
                "/devices/{device}/report",
                devices::page_for_link::<P::User>,
            );
            route.post("/devices/{device}/report", devices::report::<P>);
        }

        // The verification link is often opened signed out, so its page
        // checks for a user itself.
        if features.email_verification {
            route.get("/email/verify", verification::notice::<P::User>);
            route.get(
                "/email/verify/{id}/{hash}",
                verification::page_for_link::<P::User>,
            );
            // Following it, and sending another, are the user's to do, so
            // both are refused while impersonating.
            route.middleware(RefuseWhileImpersonating).group(|route| {
                route.post("/email/verify/{id}/{hash}", verification::verify::<P::User>);
                route.post(
                    "/email/verification-notification",
                    verification::send::<P::User>,
                );
            });
        }

        // Signing in as another user takes what `impersonation` asks, by
        // default two factors proved in the last 15 minutes, and isn't
        // offered to a browser that's impersonating already. Stopping is
        // for anyone who is.
        if features.impersonation {
            route
                .middleware(RefuseWhileImpersonating)
                .middleware(impersonation::ImpersonationGate::<P>::new())
                .group(|route| {
                    route.post("/impersonate/{user}", impersonation::store::<P>);
                });
            route.post("/impersonate", impersonation::destroy::<P>);
            route.delete("/impersonate", impersonation::destroy::<P>);
        }
    });
}

/// Mark Keyring's email verification link as the application's
/// `verify_email` page, which laravel-rust asks of a session guard whose
/// user type derives `MustVerifyEmail`. A service provider can't, so the
/// application calls it in `with_auth`, beside the guard:
///
/// ```no_run
/// # #[derive(Clone, laravel::auth::MustVerifyEmail)]
/// # struct User { id: i64, email: String, email_verified_at: Option<laravel::time::Timestamp> }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { self.id }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # fn configure(builder: laravel::foundation::ApplicationBuilder) -> laravel::foundation::ApplicationBuilder {
/// builder.with_auth(|auth, _| {
///     laravel_keyring::http::verification_page::<User>(auth);
/// })
/// # }
/// ```
///
/// Its route, `/email/verify/{id}/{hash}`, is there while
/// `features.email_verification` is on.
pub fn verification_page<U>(auth: &mut laravel::auth::AuthConfig)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    auth.__page(
        laravel::auth::__PageKind::VerifyEmail,
        verification::page_for_link::<U>,
        concat!(file!(), ":", line!()),
    );
}

pub(crate) fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// A page as a JSON request gets it: its name and the props a frontend
/// renders it from.
fn page(name: &str, props: Value) -> Response {
    Json(json!({ "page": name, "props": props })).into_response()
}

/// The answer to an action, as the PHP package's `StatusResponse` gives a
/// JSON client: the status, its message, and where to go next when it
/// isn't back, with the name of Keyring's page that is, such as `login`.
fn status(status: &str, message: &str, page: Option<(&str, &str)>) -> Response {
    let mut body = serde_json::Map::new();
    body.insert("status".into(), json!(status));
    body.insert("message".into(), json!(message));

    if let Some((page, path)) = page {
        body.insert("page".into(), json!(page));
        body.insert("redirect".into(), json!(laravel::url::to(path)));
    }

    Json(Value::Object(body)).into_response()
}

/// A status, as the PHP package's `StatusResponse` answers it, with data of
/// its own: JSON naming the page it goes to when that's one of Keyring's,
/// or for a browser that doesn't ask for JSON, a redirect there with the
/// status flashed.
fn answer_status(
    request: &Request,
    status: &str,
    message: &str,
    redirect: Option<String>,
    data: serde_json::Map<String, Value>,
) -> Response {
    let redirect = redirect.map(|to| laravel::url::to(&to));

    if !request.expects_json() {
        let to = redirect.unwrap_or_else(|| laravel::url::to("/"));

        return Redirect::to(to).with("status", status).into_response();
    }

    let mut body = serde_json::Map::new();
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
        (crate::step_up::CONFIRM_PAGE, "confirm"),
    ]
    .into_iter()
    .find(|(path, _)| laravel::url::to(path) == url)
    .map(|(_, page)| page)
}

/// [`status`] with a `redirect` that isn't one of Keyring's pages, when
/// there is one.
fn status_to(status: &str, message: &str, redirect: Option<String>) -> Response {
    let mut body = serde_json::Map::new();
    body.insert("status".into(), json!(status));
    body.insert("message".into(), json!(message));

    if let Some(redirect) = redirect {
        body.insert("redirect".into(), json!(redirect));
    }

    Json(Value::Object(body)).into_response()
}

/// The flashed status as a message for a page to show, as the PHP
/// package's `statusMessage()`: one of Keyring's slugs as its message, and
/// any other text as it is.
fn status_message(session: &Session) -> Option<String> {
    let status = session.get::<String>("status")?;

    let message = match status.as_str() {
        "change-password" => "Choose a new password to carry on.",
        "device-reported" => {
            "We've signed that device out. We recommend changing your password now."
        }
        "device-revoked" => "That device has been signed out.",
        "email-verified" => "Your email address is verified.",
        "password-reset" => "Your password has been reset. Please sign in.",
        "password-updated" => "Your password has been changed.",
        "registered" => "Your account has been created. You can sign in once it's ready.",
        "sso-cancelled" => "Signing in was cancelled.",
        "impersonating" => impersonation::IMPERSONATING,
        "impersonation-ended" => impersonation::ENDED,
        "impersonation-refused" => crate::impersonation::REFUSED,
        "impersonation-started" => impersonation::STARTED,
        "not-impersonating" => impersonation::NOT_IMPERSONATING,
        "authenticator-added" => "Sign-in method added.",
        "authenticator-updated" => "Sign-in method updated.",
        "registration-received" => {
            "Thanks for registering. We've emailed that address with what to do next."
        }
        "reset-link-sent" => {
            "If that address has an account, we've emailed a link to reset the password."
        }
        "session-revoked" => "That session has been signed out.",
        "sessions-revoked" => "You've been signed out everywhere else.",
        "sign-in-to-verify" => "Sign in to finish verifying your email address.",
        "signed-out" => "You've been signed out. Please sign in again.",
        "verification-link-sent" => "We've emailed you a new verification link.",
        _ => return Some(status),
    };

    Some(message.to_owned())
}

/// A required text field, Laravel's `required` and `string` rules, with
/// their messages on the field when it isn't one.
fn required_string(
    input: &serde_json::Map<String, Value>,
    field: &str,
    errors: &mut InvalidInput,
) -> Option<String> {
    let label = field.replace('_', " ");

    match input.get(field) {
        None | Some(Value::Null) => {
            errors.add(field, format!("The {label} field is required."));
            None
        }
        Some(Value::String(value)) if value.trim().is_empty() => {
            errors.add(field, format!("The {label} field is required."));
            None
        }
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            errors.add(field, format!("The {label} field must be a string."));
            None
        }
    }
}

/// An address field: `required`, `string`, `email` and `max:255`.
fn email_field(
    input: &serde_json::Map<String, Value>,
    field: &str,
    errors: &mut InvalidInput,
) -> Option<String> {
    let value = required_string(input, field, errors)?;
    let label = field.replace('_', " ");

    if !looks_like_an_address(&value) {
        errors.add(
            field,
            format!("The {label} field must be a valid email address."),
        );
        return None;
    }

    if value.chars().count() > 255 {
        errors.add(
            field,
            format!("The {label} field must not be greater than 255 characters."),
        );
        return None;
    }

    Some(value)
}

/// Laravel's `email` rule, roughly: something before an `@`, a domain after
/// it, and no spaces.
fn looks_like_an_address(value: &str) -> bool {
    match value.rsplit_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && !domain.is_empty()
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !value.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

/// Where a signed-in browser is sent from a guest route: `home`, as an
/// absolute URL.
fn home(config: &KeyringConfig) -> Redirect {
    Redirect::to(laravel::url::to(&config.home))
}

/// `GET /login`.
async fn create<U: Authenticatable>(auth: Auth<U>, session: Session) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home(&config).into_response());
    }

    // The identity providers to offer buttons for, once single sign-on is
    // on.
    Ok(page(
        "login",
        json!({
            "canResetPassword": config.features.reset_passwords,
            "canRegister": config.features.registration,
            "status": status_message(&session),
            "providers": crate::sso::buttons(&config),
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

    let (username, password, ticked) = credentials_from(&request, &config)?;
    let timebox = Timebox::start(config.timebox);
    let credentials = Credentials::new(&username, &password);
    let device = crate::devices::token(&request, &config);

    let outcome = match login::attempt(
        &auth,
        &*users,
        &config,
        &credentials,
        &request,
        request.ip(),
        device.as_deref(),
        &session,
    )
    .await
    {
        Ok(outcome) => outcome,
        // A failure takes as long as a refusal, as the passkey's does, so
        // how long it took says nothing about how far it got.
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    match outcome {
        Outcome::Authenticated { user, proved } => {
            // A sign in that was half done in this browser is over.
            attempts::forget(&session);
            let alerts =
                login::complete(&auth, &session, &request, &config, &user, &proved, ticked).await?;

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
            risk,
        } => {
            challenge::begin(&session, &config, &user, requirement, proved, ticked, risk)?;

            Ok(challenge::challenged(login::Purpose::Login))
        }
        Outcome::Refused(refusal) => {
            timebox.wait().await;

            Err(refused(&config.username, &refusal))
        }
    }
}

/// The username and password from the form, or a 422 that names each one
/// that's missing, and whether "remember me" and "don't ask again on this
/// device" were ticked.
fn credentials_from(
    request: &Request,
    config: &KeyringConfig,
) -> laravel::Result<(String, String, login::Ticked)> {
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
        (Some(username), Some(password)) => {
            Ok((username, password, login::Ticked::from_input(&input)))
        }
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
async fn destroy<U>(
    user: Authenticated<U>,
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if crate::impersonation::active(&session) {
        // The impersonator's parked session ends with this one, and only
        // this browser is signed out: the user's "remember me" token is
        // left alone, as the cookies are the impersonator's.
        let ended = crate::impersonation::signed_out::<U>(&session, &request).await;
        let signed_out = crate::impersonation::sign_out_browser(
            &session,
            &request,
            EndReason::LoggedOut,
            login::unix_now(),
        )
        .await;

        ended?;
        signed_out?;
    } else {
        login::sign_out(&auth, &session, EndReason::LoggedOut).await?;
    }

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
                "/user/devices",
                "/user/authenticators/{factor}",
                "/user/authenticators/{factor}/confirm",
                "/user/authenticators/{factor}",
                "/user/authenticators/{factor}",
                "/user/password",
                "/email-changes/{change}/confirm",
                "/auth/{provider}/redirect",
                "/auth/{provider}/callback",
                "/confirm/sso/redirect",
                "/impersonate/{user}",
                "/impersonate",
                "/impersonate",
            ]
        );
        assert!(!uris.contains(&"/logout"));
        // Ending one session doesn't, as in the PHP package.
        assert!(!uris.contains(&"/user/sessions/{session}"));
    }
}
