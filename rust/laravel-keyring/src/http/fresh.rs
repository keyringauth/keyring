//! Changes to how someone signs in need a recent verification, as the PHP
//! package's `keyring.fresh` middleware asks of them.

use std::marker::PhantomData;
use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;

use super::config;
use super::session::auth_of;
use crate::login::unix_now;
use crate::step_up;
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
/// signing in would ask, something they have whenever they have one, and an
/// established key that can't leave its device when they have one, as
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
/// A browser impersonating the user can't prove anything as them, so it's
/// refused with the `403` `impersonating` instead of being sent to confirm.
/// Keyring's own routes take [`RefuseWhileImpersonating`](super::RefuseWhileImpersonating)
/// ahead of it, whatever `changes_fresh_for` says.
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

        match step_up::unless_fresh::<P>(&request, &session, &config, &user, since).await? {
            Some(response) => Ok(response),
            None => Ok(next.run(request).await),
        }
    }
}
