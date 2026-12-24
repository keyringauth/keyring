//! How Keyring answers, as the PHP package's `ChoosesFormat`, its response
//! contracts and `RendersPages`: JSON for a client that asks for it, and for
//! a browser that doesn't, the page rendered, a redirect with the status
//! flashed, or a redirect back with the errors.

use laravel::http::{IntoResponse, Json, Method, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use serde_json::{Map, Value, json};

use crate::config::{KeyringConfig, Page};

/// Where a status response flashes the data it carries besides its status,
/// encrypted, for the page it goes to: the PHP package's
/// `StatusResponse::RESULT`. Read it with [`result`].
pub(crate) const RESULT: &str = "keyring.result";

/// Whether to answer the request with JSON, as the PHP package's
/// `ChoosesFormat::wantsJson()`: a client that expects it, unless it's an
/// Inertia visit, which gets redirects as a page visit does.
pub fn wants_json(request: &Request) -> bool {
    request.expects_json() && request.header("x-inertia").is_none()
}

/// One of Keyring's answers, as the PHP package's response contracts
/// (`AuthenticatedResponse` and the rest), which the application can give
/// its own for with [`Responses::respond_with`](crate::config::Responses::respond_with).
/// [`to_response`](Self::to_response) is Keyring's own.
///
/// A refused sign in or step-up (the PHP package's `FailedResponse` and
/// `LockoutResponse`) is an error, Laravel for Rust's `InvalidInput`, which
/// `Errors::render` renders differently.
///
/// Keyring's own answers do what the PHP package's response classes do to
/// the session: [`Authenticated`](Self::Authenticated),
/// [`Registered`](Self::Registered) and [`Verified`](Self::Verified) use up
/// `url.intended` (see [`pull_intended`]), and
/// [`ConfirmationRequired`](Self::ConfirmationRequired),
/// [`SignedOut`](Self::SignedOut) and [`SignInToVerify`](Self::SignInToVerify)
/// note where to come back to in it. An answer of the application's own
/// does none of that.
#[derive(Clone)]
#[non_exhaustive]
pub enum KeyringResponse {
    /// Signed in, on to where the browser was going before it was sent to
    /// sign in (`url.intended`), or `home`, an absolute URL. `alerts` are the
    /// "was this you?" alerts the sign in raised, for a sign in; a confirm
    /// has none.
    Authenticated {
        home: String,
        alerts: Option<Vec<Value>>,
    },
    /// Registered and signed in, as [`Authenticated`](Self::Authenticated).
    Registered {
        home: String,
        alerts: Option<Vec<Value>>,
    },
    /// A factor was right and more is needed: on to the `challenge` page at
    /// sign in, or the `confirm` page for a step-up, at `redirect`.
    Challenge { page: String, redirect: String },
    /// The request needs a recent verification: on to the confirm page, at
    /// `redirect`.
    ConfirmationRequired { redirect: String },
    /// The user has to set up another sign-in method first: on to
    /// `enrollment_url`, if there is one.
    EnrollmentRequired { redirect: Option<String> },
    /// The user is held until they choose a new password: on to
    /// `password_change_url`, if there is one.
    PasswordChangeRequired { redirect: Option<String> },
    /// The session ended, for `reason`: back to log in.
    SignedOut { reason: String },
    /// A verification link was opened signed out: on to log in, and back to
    /// the link after.
    SignInToVerify,
    /// This browser signed out.
    Logout,
    /// What an action did, such as `password-updated`: the status, with the
    /// data it gives the page, on to `redirect`, or back when there's none.
    Status {
        status: String,
        data: Map<String, Value>,
        redirect: Option<String>,
    },
    /// The address is verified, `just_now` by the link the browser
    /// followed: on to `url.intended`, or `home`, an absolute URL.
    Verified { just_now: bool, home: String },
}

/// Leaves out a status's data, which can hold a secret being set up or new
/// recovery codes.
impl std::fmt::Debug for KeyringResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticated { home, alerts } => f
                .debug_struct("Authenticated")
                .field("home", home)
                .field("alerts", alerts)
                .finish(),
            Self::Registered { home, alerts } => f
                .debug_struct("Registered")
                .field("home", home)
                .field("alerts", alerts)
                .finish(),
            Self::Challenge { page, redirect } => f
                .debug_struct("Challenge")
                .field("page", page)
                .field("redirect", redirect)
                .finish(),
            Self::ConfirmationRequired { redirect } => f
                .debug_struct("ConfirmationRequired")
                .field("redirect", redirect)
                .finish(),
            Self::EnrollmentRequired { redirect } => f
                .debug_struct("EnrollmentRequired")
                .field("redirect", redirect)
                .finish(),
            Self::PasswordChangeRequired { redirect } => f
                .debug_struct("PasswordChangeRequired")
                .field("redirect", redirect)
                .finish(),
            Self::SignedOut { reason } => {
                f.debug_struct("SignedOut").field("reason", reason).finish()
            }
            Self::SignInToVerify => f.write_str("SignInToVerify"),
            Self::Logout => f.write_str("Logout"),
            Self::Status {
                status,
                data,
                redirect,
            } => f
                .debug_struct("Status")
                .field("status", status)
                .field("data", &data.keys().collect::<Vec<_>>())
                .field("redirect", redirect)
                .finish_non_exhaustive(),
            Self::Verified { just_now, home } => f
                .debug_struct("Verified")
                .field("just_now", just_now)
                .field("home", home)
                .finish(),
        }
    }
}

impl KeyringResponse {
    /// A status with nothing more, back where the request came from.
    pub(crate) fn status(status: &str) -> Self {
        Self::Status {
            status: status.to_owned(),
            data: Map::new(),
            redirect: None,
        }
    }

    /// A status with data of its own.
    pub(crate) fn status_with(
        status: &str,
        data: Map<String, Value>,
        redirect: Option<String>,
    ) -> Self {
        Self::Status {
            status: status.to_owned(),
            data,
            redirect,
        }
    }

    /// Keyring's own answer, as the PHP package's response classes give it:
    /// JSON for a request that [wants it](wants_json), and otherwise a
    /// redirect, with the status flashed where there is one.
    ///
    /// # Errors
    ///
    /// Fails when the status's data can't be encrypted for the session, and
    /// with a `403` for a browser that has nowhere to be sent.
    pub fn to_response(&self, request: &Request) -> laravel::Result<Response> {
        let json = wants_json(request);
        let session = request.extension::<Session>();

        Ok(match self {
            Self::Authenticated { home, alerts } | Self::Registered { home, alerts } => {
                let redirect = intended_or(session, home);

                if !json {
                    return Ok(Redirect::to(redirect).into_response());
                }

                let mut body = Map::new();
                body.insert("status".into(), json!("authenticated"));
                body.insert("redirect".into(), json!(redirect));
                if let Some(alerts) = alerts {
                    body.insert("alerts".into(), json!(alerts));
                }

                Json(Value::Object(body)).into_response()
            }
            Self::Challenge { page, redirect } => {
                if !json {
                    return Ok(Redirect::to(redirect.clone()).into_response());
                }

                Response::new(Json(json!({
                    "status": "challenge",
                    "page": page,
                    "redirect": redirect,
                })))
                .with_status(StatusCode::ACCEPTED)
            }
            Self::ConfirmationRequired { redirect } => {
                note_intended(request, session);

                if !json {
                    return Ok(Redirect::to(redirect.clone()).into_response());
                }

                Response::new(Json(json!({
                    "message": "Please confirm it's you to continue.",
                    "page": "confirm",
                    "redirect": redirect,
                })))
                .with_status(StatusCode::LOCKED)
            }
            Self::EnrollmentRequired { redirect } => {
                held(request, json, "enroll-first", redirect.as_deref())?
            }
            Self::PasswordChangeRequired { redirect } => {
                held(request, json, "change-password", redirect.as_deref())?
            }
            Self::SignedOut { .. } => {
                note_intended(request, session);

                let login = crate::urls::url("/login");

                let response = if json {
                    Response::new(Json(json!({
                        "status": "signed-out",
                        "message": status_message("signed-out"),
                        "page": "login",
                        "redirect": login,
                    })))
                    .with_status(StatusCode::UNAUTHORIZED)
                } else {
                    Response::new(Redirect::to(login)).with("status", "signed-out")
                };

                // As on sign out: nothing the session cached stays in the
                // browser.
                clear_site_data_on_sign_out(request, response)
            }
            Self::SignInToVerify => {
                let login = crate::urls::url("/login");

                if json {
                    return Ok(Response::new(Json(json!({
                        "status": "sign-in-to-verify",
                        "message": status_message("sign-in-to-verify"),
                        "page": "login",
                        "redirect": login,
                    })))
                    .with_status(StatusCode::UNAUTHORIZED));
                }

                note_intended(request, session);

                Response::new(Redirect::to(login)).with("status", "sign-in-to-verify")
            }
            Self::Logout => clear_site_data(if json {
                Response::new(StatusCode::NO_CONTENT)
            } else {
                Redirect::to(laravel::url::to("/")).into_response()
            }),
            Self::Status {
                status,
                data,
                redirect,
            } => {
                if !json {
                    return flash_status(request, status, data, redirect.as_deref());
                }

                let mut body = Map::new();
                body.insert("status".into(), json!(status));
                if let Some(message) = status_message(status) {
                    body.insert("message".into(), json!(message));
                }
                if let Some(page) = redirect.as_deref().and_then(page_of) {
                    body.insert("page".into(), json!(page));
                }
                if let Some(redirect) = redirect {
                    body.insert("redirect".into(), json!(redirect));
                }
                body.extend(data.clone());

                Json(Value::Object(body)).into_response()
            }
            Self::Verified { just_now, home } => {
                let redirect = intended_or(session, home);

                if !json {
                    return Ok(Redirect::to(redirect).into_response());
                }

                Json(json!({
                    "status": "email-verified",
                    "message": status_message("email-verified"),
                    "justNow": just_now,
                    "redirect": redirect,
                }))
                .into_response()
            }
        })
    }
}

/// Answer with one of Keyring's responses: the application's own, when it
/// gave one for it, or Keyring's.
pub(crate) fn respond(request: &Request, response: &KeyringResponse) -> laravel::Result<Response> {
    let config = super::config();

    match config.responses.answer(request, response) {
        Some(answer) => Ok(answer),
        None => response.to_response(request),
    }
}

/// A user held back from what they asked, as the PHP package's
/// `EnrollmentRequiredResponse` and `PasswordChangeRequiredResponse`: a
/// `403` naming the page that helps for JSON (as the setting has it, a path
/// of a frontend's own often), and otherwise on to that page with the
/// status, or a `403` when there's none, or it's this one.
fn held(
    request: &Request,
    json: bool,
    status: &str,
    url: Option<&str>,
) -> laravel::Result<Response> {
    let message = status_message(status);

    if json {
        return Ok(Response::new(Json(json!({
            "status": status,
            "message": message,
            "redirect": url,
        })))
        .with_status(StatusCode::FORBIDDEN));
    }

    match url {
        Some(url) if path_of(url) != request_path(request) => {
            Ok(Response::new(Redirect::to(laravel::url::to(url))).with("status", status))
        }
        _ => Err(laravel::abort_with(403, message.unwrap_or_default())),
    }
}

/// A status for a browser, as the PHP package's `StatusResponse` answers
/// one: on to `redirect`, or back, with the status flashed, and the data
/// that goes with it flashed encrypted under `keyring.result`: it can hold
/// a secret being set up or new recovery codes.
fn flash_status(
    request: &Request,
    status: &str,
    data: &Map<String, Value>,
    redirect: Option<&str>,
) -> laravel::Result<Response> {
    let mut response = match redirect {
        // As the JSON names it, but absolute for the `Location`.
        Some(redirect) => Redirect::to(laravel::url::to(redirect)),
        None => Redirect::back(),
    }
    .with("status", status);

    if !data.is_empty() && request.extension::<Session>().is_some() {
        let encrypted = laravel::crypt::encrypt_string(&serde_json::to_string(data)?)?;
        response = response.with(RESULT, encrypted);
    }

    Ok(response.into_response())
}

/// What the last status response flashed for the page beside its status,
/// such as new recovery codes, or one key of it, as the PHP package's
/// `Keyring::result()`. It's kept encrypted in the session, so read it
/// here. `None` when nothing was flashed, or the key isn't in it.
pub fn result(session: &Session, key: Option<&str>) -> Option<Value> {
    let payload = session.get::<String>(RESULT)?;
    let decrypted = laravel::crypt::decrypt_string(&payload).ok()?;
    let result: Value = serde_json::from_str(&decrypted).ok()?;

    match key {
        None => Some(result),
        Some(key) => key
            .split('.')
            .try_fold(&result, |value, segment| value.get(segment))
            .cloned(),
    }
}

/// Render one of Keyring's pages, as the PHP package's `Keyring::render()`:
/// the application's own answer for it, when it gave one, then the page's
/// name and props for a JSON request, then the Inertia component when the
/// request ran Inertia's middleware, and the view otherwise. With
/// `pages.enabled` off, those last two are a `404`.
///
/// It's what Keyring's own routes answer with, and a route of the
/// application's own can answer with one of Keyring's pages too, with props
/// of its own. A `GET` page it renders is noted as the page a failed form
/// goes back to, as Keyring's own are.
///
/// # Errors
///
/// A `404` with `pages.enabled` off, and [`MissingPage`] when the page's
/// view doesn't exist.
pub fn render(request: &Request, name: &str, props: Value) -> laravel::Result<Response> {
    let config = super::config();
    let json = wants_json(request);
    let page = config.pages.get(name);

    // The application's own answer for the page, for JSON clients too: it
    // may be how the application keeps a prop from being shown.
    if let Some(Page::Render(render)) = page {
        if !json {
            remember_page(request);
        }

        return render(request, props);
    }

    if json {
        return Ok(Json(json!({ "page": name, "props": props })).into_response());
    }

    // Nothing renders, so there's no page to come back to either.
    if !config.pages.enabled {
        return Err(laravel::abort(404));
    }

    remember_page(request);

    let component = match page {
        Some(Page::Component(component)) => component.clone(),
        _ => format!("auth/{name}"),
    };

    render_page(request, name, &component, props, &config)
}

#[cfg(feature = "inertia")]
fn render_page(
    request: &Request,
    name: &str,
    component: &str,
    props: Value,
    config: &KeyringConfig,
) -> laravel::Result<Response> {
    if let Some(inertia) = request.inertia() {
        return Ok(inertia.render(component, props).into_response());
    }

    render_view(name, component, props, config)
}

#[cfg(not(feature = "inertia"))]
fn render_page(
    _request: &Request,
    name: &str,
    component: &str,
    props: Value,
    config: &KeyringConfig,
) -> laravel::Result<Response> {
    render_view(name, component, props, config)
}

/// The page as a view: the component's name with dots for its slashes, as
/// the PHP package's Blade fallback finds it.
fn render_view(
    name: &str,
    component: &str,
    props: Value,
    _config: &KeyringConfig,
) -> laravel::Result<Response> {
    let view = component.replace('/', ".");

    if !laravel::view::exists(&view) {
        let props = props
            .as_object()
            .map(|props| props.keys().cloned().collect())
            .unwrap_or_default();

        return Err(laravel::Error::from(MissingPage {
            page: name.to_owned(),
            view,
            props,
        }));
    }

    Ok(laravel::view::view(view, props).into_response())
}

/// Note the page being rendered as the one a failed form goes back to, as
/// the PHP package's `rememberPage()`. The pages emailed links open send no
/// `Referer` (their URLs carry a token), and Laravel for Rust doesn't note an
/// Inertia visit as the last page seen, so "back" would otherwise be
/// whichever page was last loaded in full.
fn remember_page(request: &Request) {
    if request.method() == Method::GET
        && !request.prefetch()
        && let Some(session) = request.extension::<Session>()
    {
        session.put("_previous.url", request.full_url());
    }
}

/// The page the request came from, as Laravel's `url()->previous()`: the
/// `Referer`, or else the last page the session visited. Laravel's own
/// fallback, the site's root, is the caller's.
pub(crate) fn previous_url(request: &Request, session: &Session) -> Option<String> {
    request
        .header("referer")
        .filter(|referer| !referer.is_empty())
        .map(laravel::url::to)
        .or_else(|| session.previous_url())
}

/// One of Keyring's pages has nothing to render it, as the PHP package's
/// `MissingPage`: there's no view of its name, and nothing else was given
/// for it with [`Pages`](crate::config::Pages).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MissingPage {
    /// The page, such as `login`.
    pub page: String,
    /// The view looked for, such as `auth.login`.
    pub view: String,
    /// The props the page would have had, which the view is given.
    pub props: Vec<String>,
}

impl std::fmt::Display for MissingPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let props = if self.props.is_empty() {
            "no data".to_owned()
        } else {
            self.props.join(", ")
        };

        write!(
            f,
            "Keyring's [{page}] page has no view. Create the view [{view}] (it receives {props}), \
             or render something else with `KeyringConfig::pages`.",
            page = self.page,
            view = self.view,
        )
    }
}

impl std::error::Error for MissingPage {}

/// The message for a status slug Keyring flashes or returns, such as
/// `device-revoked`, as the PHP package's `Keyring::statusMessage()`.
/// `None` for anything else.
pub fn status_message(status: &str) -> Option<&'static str> {
    Some(match status {
        "authenticator-added" => "Sign-in method added.",
        "authenticator-removed" => "Sign-in method removed.",
        "authenticator-updated" => "Sign-in method updated.",
        "cannot-confirm" => {
            "We can't confirm that it's you with the sign-in methods on your account."
        }
        "change-password" => "Choose a new password to carry on.",
        "code-sent" => "We sent you a new code.",
        "device-reported" => {
            "We've signed that device out. We recommend changing your password now."
        }
        "device-revoked" => "That device has been signed out.",
        "email-change-cancelled" => "The email change was cancelled.",
        "email-change-confirmed" => {
            "Thanks! The change applies once the other address confirms too."
        }
        "email-change-invalid" => "That link has expired or was already used.",
        "email-change-requested" => "Check your inbox to confirm the new address.",
        "email-change-reverted" => {
            "Your old email address is back and every session was signed out. Please reset your password."
        }
        "email-changed" => "Your email address has been changed.",
        "email-verified" => "Your email address is verified.",
        "enroll-first" => {
            "Set up another way to sign in, like an authenticator app or a passkey, before going on."
        }
        "enrollment-started" => "Finish setting up your new sign-in method.",
        "impersonating" => super::impersonation::IMPERSONATING,
        "impersonation-ended" => super::impersonation::ENDED,
        "impersonation-refused" => crate::impersonation::REFUSED,
        "impersonation-started" => super::impersonation::STARTED,
        "not-impersonating" => super::impersonation::NOT_IMPERSONATING,
        "password-removed" => "Your password has been removed.",
        "password-reset" => "Your password has been reset. Please sign in.",
        "password-updated" => "Your password has been changed.",
        "registered" => "Your account has been created. You can sign in once it's ready.",
        "registration-received" => {
            "Thanks for registering. We've emailed that address with what to do next."
        }
        "reset-link-sent" => {
            "If that address has an account, we've emailed a link to reset the password."
        }
        "session-revoked" => "That session has been signed out.",
        "sessions-revoked" => "You've been signed out everywhere else.",
        "sign-in-to-verify" => "Sign in to finish verifying your email address.",
        "sso-cancelled" => "Signing in was cancelled.",
        "signed-out" => "You've been signed out. Please sign in again.",
        "verification-link-sent" => "We've emailed you a new verification link.",
        _ => return None,
    })
}

/// The name of Keyring's page a URL is, as the PHP package's
/// `StatusResponse::page()`.
pub(crate) fn page_of(url: &str) -> Option<&'static str> {
    [
        ("/login", "login"),
        ("/register", "register"),
        ("/forgot-password", "forgot-password"),
        ("/email/verify", "verify-email"),
        (super::challenge::PAGE, "challenge"),
        (crate::step_up::CONFIRM_PAGE, "confirm"),
    ]
    .into_iter()
    .find(|(path, _)| crate::urls::url(path) == url)
    .map(|(_, page)| page)
}

/// Have the browser drop what it cached and stored for the site, as on sign
/// out. Not "cookies": that would also clear the device cookie and make the
/// next sign in look like a new device.
pub(crate) fn clear_site_data(response: Response) -> Response {
    response.with_header("clear-site-data", "\"cache\", \"storage\"")
}

/// Have the browser drop what it stored for the site, but not its HTTP
/// cache, on an answer that moves it to a new session: starting or ending
/// an impersonation, as the PHP package's `clearSiteStorage()`. Chromium
/// holds an answer with "cache" back, its new session cookie too, until the
/// cache is cleared, which takes seconds on a well-used profile, and every
/// request sent meanwhile carries the session ID just replaced. Keyring's
/// own answers are sent with `no-store`, so there's little cached to hide.
pub(crate) fn clear_site_storage(response: Response) -> Response {
    response.with_header("clear-site-data", "\"storage\"")
}

/// Clear the site's data on a signed-out answer: what the browser cached and
/// stored, or only what it stored when another of its requests hands it the
/// session it goes on with ([`LeftToAnother`](crate::impersonation::LeftToAnother)),
/// as when that one ended an impersonation first, as the PHP package's
/// `clearSiteDataOnSignOut()`. This answer signs nothing out then, so it
/// mustn't be held back as one with "cache" is.
pub(crate) fn clear_site_data_on_sign_out(request: &Request, response: Response) -> Response {
    if crate::impersonation::left_to_another(request) {
        clear_site_storage(response)
    } else {
        clear_site_data(response)
    }
}

/// What Inertia answers with a full page visit to the URL, rather than
/// swapping the next page into the app already running.
pub(crate) fn load_in_full(url: &str) -> Response {
    Response::new(StatusCode::CONFLICT).with_header("x-inertia-location", url)
}

/// The path of a URL or path from config, without a trailing slash, as
/// Laravel's `Uri::path()` and `Request::is()` compare them: `/settings/`
/// is `/settings`.
pub(crate) fn path_of(url: &str) -> String {
    let path = match url.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |at| &rest[at..]),
        None => url,
    };
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let path = path.trim_matches('/');

    format!("/{path}")
}

/// The request's path as [`path_of`] gives one from config.
pub(crate) fn request_path(request: &Request) -> String {
    path_of(request.path())
}

/// Where to send the browser on from a sign in or a verified address: the
/// page `url.intended` says to come back to, used up, when it's on this
/// site, or `default`, as the PHP package's `Url::redirectToIntended()`.
fn intended_or(session: Option<&Session>, default: &str) -> String {
    session
        .and_then(pull_intended)
        .unwrap_or_else(|| laravel::url::to(default))
}

/// Note where the browser comes back to once it has signed in or
/// confirmed, as the PHP package's `redirect()->setIntendedUrl()` with
/// `ChoosesFormat::intendedUrl()`.
fn note_intended(request: &Request, session: Option<&Session>) {
    if let Some(session) = session {
        let home = super::config().home;
        session.put("url.intended", intended_url(request, session, &home));
    }
}

/// Where to come back to once signed in or confirmed, as the PHP package's
/// `ChoosesFormat::intendedUrl()`: a page visit comes back to itself, and
/// anything else to the page it came from ([`previous_url`]), when that's
/// on one of the application's own origins, or `home`.
pub(crate) fn intended_url(request: &Request, session: &Session, home: &str) -> String {
    if request.method() == Method::GET && !request.expects_json() {
        return request.full_url();
    }

    let previous = previous_url(request, session).unwrap_or_else(|| laravel::url::to("/"));

    if is_own_origin(request, &previous) {
        previous
    } else {
        laravel::url::to(home)
    }
}

/// Whether a URL is on one of the application's own origins, as the PHP
/// package's `Url::isOwnOrigin()`: the request's, `APP_URL`'s, or the host
/// Keyring's routes are on ([`KeyringConfig::domain`](crate::KeyringConfig::domain)),
/// with the request's scheme and port. With Keyring's routes on a host of
/// their own, a page of the application's was left on another of these
/// than the request that comes back to it.
pub(crate) fn is_own_origin(request: &Request, url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    let origin = url.origin();

    [
        Some(request.full_url()),
        Some(laravel::config().app.url.clone()),
        crate::urls::origin(),
    ]
    .iter()
    .flatten()
    .filter_map(|own| url::Url::parse(own).ok())
    .any(|own| own.origin() == origin)
}

/// The page `url.intended` says to come back to, used up, when it's on
/// this site (the request's origin, `APP_URL`'s, or the host Keyring's
/// routes are on), as the PHP package's `Url::pullIntended()`: for an answer of
/// the application's own that goes where Keyring's would.
pub fn pull_intended(session: &Session) -> Option<String> {
    let url = session.pull::<String>("url.intended")?;

    if url.chars().any(char::is_control) {
        return None;
    }

    if url.starts_with('/') && !url.starts_with("//") && !url.starts_with("/\\") {
        return Some(laravel::url::to(&url));
    }

    let root = laravel::config().app.url.trim_end_matches('/').to_owned();
    let here = laravel::url::to("/");
    let here = here.trim_end_matches('/');
    let routes = crate::urls::origin().unwrap_or_default();

    [root.as_str(), here, routes.as_str()]
        .iter()
        .any(|root| {
            !root.is_empty()
                && (url == *root
                    || url.starts_with(&format!("{root}/"))
                    || url.starts_with(&format!("{root}?")))
        })
        .then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_status_keyring_answers_with_has_its_message() {
        for status in [
            "authenticator-added",
            "authenticator-removed",
            "authenticator-updated",
            "code-sent",
            "email-change-requested",
            "enrollment-started",
            "password-reset",
            "registered",
            "verification-link-sent",
        ] {
            assert!(status_message(status).is_some(), "{status}");
        }

        assert_eq!(status_message("an app's own"), None);
    }

    #[test]
    fn a_status_never_shows_its_data_when_debugged() {
        let mut data = Map::new();
        data.insert("recoveryCodes".into(), json!(["ABCD-EFGH"]));
        let response = KeyringResponse::status_with("authenticator-added", data, None);

        let debugged = format!("{response:?}");

        assert!(debugged.contains("recoveryCodes"));
        assert!(!debugged.contains("ABCD-EFGH"));
    }

    #[test]
    fn a_missing_page_says_what_to_create_and_what_it_gets() {
        let missing = MissingPage {
            page: "login".to_owned(),
            view: "auth.login".to_owned(),
            props: vec!["status".to_owned(), "canRegister".to_owned()],
        };

        assert_eq!(
            missing.to_string(),
            "Keyring's [login] page has no view. Create the view [auth.login] (it receives \
             status, canRegister), or render something else with `KeyringConfig::pages`."
        );
    }

    #[test]
    fn paths_of_settings_are_their_paths() {
        assert_eq!(path_of("/settings/password?tab=1"), "/settings/password");
        assert_eq!(path_of("https://example.test/settings#top"), "/settings");
        assert_eq!(path_of("https://example.test"), "/");
        assert_eq!(path_of("settings"), "/settings");
        assert_eq!(path_of("/settings/security/"), "/settings/security");
        assert_eq!(path_of("https://example.test/settings/?tab=1"), "/settings");
        assert_eq!(path_of("/"), "/");
    }
}
