//! Changes to how someone signs in need a recent verification, as the PHP
//! package's `keyring.fresh` middleware asks of them.

use std::marker::PhantomData;
use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Json, Method, Middleware, Next, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use serde_json::json;

use super::challenge::{self, CONFIRM_PAGE, INTENDED};
use super::config;
use super::session::auth_of;
use crate::login::{Requirement, authenticators, unix_now};
use crate::user::IntegerId;

/// How long a verification counts for when nothing says otherwise: the
/// PHP package's `keyring.fresh` without a window.
const DEFAULT_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Which window a [`RequireFreshVerification`] goes by.
#[derive(Debug, Clone, Copy)]
enum Window {
    /// The window the application gave it.
    Within(Duration),
    /// Keyring's own routes: `changes_fresh_for`, the PHP package's
    /// `changes_middleware`, which `None` leaves off them.
    Changes,
}

/// Lets a request through when the user has proved who they are within the
/// window (15 minutes unless [`within`](Self::within) says otherwise), with
/// the strongest the account can give: both factors for a user with two, as
/// signing in would ask, and something they have whenever they have one, as
/// the PHP package's `RequireFreshVerification` and
/// `StepUp::freshRequirement()` ask. The window is fixed from the moment of
/// verification and doesn't slide with activity: it goes by when each
/// factor was proved.
///
/// Otherwise it begins a confirm and answers a JSON request with a `423`
/// `{ "message", "page": "confirm", "redirect" }`, and any other with a
/// redirect to the confirm page, whose pages Keyring answers as JSON for the
/// application's frontend to render. The confirm's own answer then names
/// where to go next as its `redirect`: the page the request was for when it
/// was a `GET` for a page, otherwise the last page the session visited, or
/// `home`. A user who couldn't meet it on the confirm page, who would only
/// go round in a loop, gets the `403` `enroll-first` instead. A guest goes
/// through, for the route to refuse.
///
/// Keyring puts it on the routes that change how the user signs in, with
/// the window `changes_fresh_for` sets. An application's own routes, such
/// as deleting the account, can take it too, in the `web` group after the
/// session has started: without the session it fails closed, as a server
/// error. `changes_fresh_for` set to `None` only relaxes Keyring's routes,
/// never the application's.
///
/// The PHP package's `keyring.not-impersonating` beside it isn't needed
/// yet: impersonation isn't ported, so no browser is impersonating anyone.
///
/// ```no_run
/// # struct Users;
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// # async fn destroy() {}
/// use std::time::Duration;
///
/// use laravel_keyring::http::RequireFreshVerification;
///
/// # fn routes(route: &mut laravel::routing::Router) {
/// route
///     .middleware(RequireFreshVerification::<Users>::within(Duration::from_secs(5 * 60)))
///     .group(|route| {
///         route.delete("/user", destroy);
///     });
/// # }
/// ```
pub struct RequireFreshVerification<P> {
    window: Window,
    provider: PhantomData<fn() -> P>,
}

impl<P> RequireFreshVerification<P> {
    /// A verification from the last 15 minutes, as `keyring.fresh`.
    pub fn new() -> Self {
        Self::within(DEFAULT_WINDOW)
    }

    /// A verification from within `window`, as `keyring.fresh:5m` gives a
    /// route a window of its own.
    pub fn within(window: Duration) -> Self {
        Self {
            window: Window::Within(window),
            provider: PhantomData,
        }
    }

    /// The window Keyring's own routes go by, `changes_fresh_for`.
    pub(super) fn for_changes() -> Self {
        Self {
            window: Window::Changes,
            provider: PhantomData,
        }
    }
}

impl<P> Default for RequireFreshVerification<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for RequireFreshVerification<P> {
    fn clone(&self) -> Self {
        Self {
            window: self.window,
            provider: PhantomData,
        }
    }
}

impl<P> std::fmt::Debug for RequireFreshVerification<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequireFreshVerification")
            .field("window", &self.window)
            .finish()
    }
}

impl<P> Middleware for RequireFreshVerification<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let window = match self.window {
            Window::Within(window) => window,
            Window::Changes => match config.changes_fresh_for {
                Some(window) => window,
                None => return Ok(next.run(request).await),
            },
        };

        // Without the session there's nothing to say who proved what, and
        // letting the request through would skip the check altogether.
        let Some(session) = request.extension::<Session>().cloned() else {
            return Err(laravel::Error::msg(
                "RequireFreshVerification needs the session: put it on a route in the web group",
            ));
        };

        let (request, auth) = auth_of::<P::User>(request).await?;
        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        let since = unix_now() - i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
        let authenticators = authenticators::load(
            &config,
            user.auth_id().to_i64()?,
            user.auth_password().is_some(),
        )
        .await?;
        let requirement = Requirement::fresh(&authenticators, &config);

        if requirement.is_met_by(&crate::assurance::proved_since(&session, since).await?) {
            return Ok(next.run(request).await);
        }

        // Without the sign-in methods to meet it on the confirm page,
        // confirming can't help.
        if !requirement.can_confirm(&authenticators, &config) {
            return Ok(challenge::enroll_first());
        }

        let users = laravel::container::resolve::<P>().await?;
        challenge::begin_confirm(&session, &*users, &config, &user, requirement).await?;
        session.put(INTENDED, intended(&request, &session, &config.home));

        Ok(confirmation_required(&request))
    }
}

/// Where the confirm sends the browser once it's done, as the PHP package's
/// `ChoosesFormat::intendedUrl()`: the page itself for a `GET` that isn't
/// for JSON, otherwise the last page the session visited when it's on this
/// site, or `home`.
fn intended(request: &Request, session: &Session, home: &str) -> String {
    if request.method() == Method::GET && !request.expects_json() {
        return request.full_url();
    }

    session
        .previous_url()
        .filter(|previous| same_origin(previous, &request.full_url()))
        .unwrap_or_else(|| laravel::url::to(home))
}

/// Whether two URLs have the same scheme, host and port.
fn same_origin(one: &str, other: &str) -> bool {
    match (url::Url::parse(one), url::Url::parse(other)) {
        (Ok(one), Ok(other)) => one.origin() == other.origin(),
        _ => false,
    }
}

/// To the confirm page, as the PHP package's `ConfirmationRequiredResponse`
/// sends a browser there: a `423` with the page by name and where it is for
/// a JSON request.
fn confirmation_required(request: &Request) -> Response {
    let url = laravel::url::to(CONFIRM_PAGE);

    if !request.expects_json() {
        return Response::new(Redirect::to(url));
    }

    Response::new(Json(json!({
        "message": "Please confirm it's you to continue.",
        "page": "confirm",
        "redirect": url,
    })))
    .with_status(StatusCode::LOCKED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_page_on_this_site_is_gone_back_to() {
        assert!(same_origin(
            "https://example.test/settings?tab=1",
            "https://example.test/user/sessions"
        ));
        assert!(!same_origin(
            "https://elsewhere.test/settings",
            "https://example.test/user/sessions"
        ));
        assert!(!same_origin(
            "http://example.test/settings",
            "https://example.test/user/sessions"
        ));
        assert!(!same_origin("not a url", "https://example.test/"));
    }
}
