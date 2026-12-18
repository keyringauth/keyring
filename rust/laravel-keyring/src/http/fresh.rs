//! Changes to how someone signs in need a recent verification, as the PHP
//! package's `keyring.fresh` and `keyring.owner` middleware ask of them.

use std::marker::PhantomData;
use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;

use super::config;
use super::session::auth_of;
use crate::login::{authenticators, keyring, unix_now};
use crate::step_up;
use crate::user::IntegerId;

/// How long a verification counts for when nothing says otherwise: the
/// PHP package's `keyring.fresh` and `keyring.owner` without a window.
const DEFAULT_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Which window a [`RequireFreshVerification`] or [`RequireOwner`] goes by.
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
/// what their account counts on: as much as signing in would ask, with a
/// second factor if there is one, and something the user has whenever the
/// account has one, as the PHP package's `RequireFreshVerification` asks.
/// The window is fixed from the moment of verification and doesn't slide
/// with activity: it goes by when each factor was proved.
///
/// Otherwise it begins a confirm and answers a JSON request with a `423`
/// `{ "message", "page": "confirm", "redirect" }`, and any other with a
/// redirect to the confirm page. A user whom nothing their account counts on
/// can confirm gets a `403` `cannot-confirm` instead. A guest goes through,
/// for the route to refuse.
///
/// Keyring puts it on the routes that add or change how the user signs in,
/// with the window `changes_fresh_for` sets. An application's own routes,
/// such as deleting the account, can take it too, in the `web` group after
/// the session has started. `changes_fresh_for` set to `None` only relaxes
/// Keyring's routes, never the application's.
///
/// A browser impersonating the user can't prove anything as them, so it's
/// refused with the `403` `impersonating` instead of being sent to confirm.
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

/// Lets a request through when the owner has proved what their account
/// counts on within the window (15 minutes unless [`within`](Self::within)
/// says otherwise), as the PHP package's `RequireOwner` (`keyring.owner`)
/// asks: for ending other sessions, taking off something new, or any route
/// of the application's own that should let the owner act without asking
/// for a newly added factor they may not hold.
///
/// Any sign in with what the account counts on will do, including a
/// provider that never says when they signed in there (counted by when they
/// came back from it). An unregistered factor on the account does not stand
/// in the owner's way here.
pub struct RequireOwner<P> {
    window: Window,
    provider: PhantomData<fn() -> P>,
}

impl<P> RequireOwner<P> {
    /// A verification from the last 15 minutes, as `keyring.owner`.
    pub fn new() -> Self {
        Self::within(DEFAULT_WINDOW)
    }

    /// A verification from within `window`, as `keyring.owner:5m`.
    pub fn within(window: Duration) -> Self {
        Self {
            window: Window::Within(window),
            provider: PhantomData,
        }
    }
}

impl<P> Default for RequireOwner<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for RequireOwner<P> {
    fn clone(&self) -> Self {
        Self {
            window: self.window,
            provider: PhantomData,
        }
    }
}

impl<P> std::fmt::Debug for RequireOwner<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequireOwner")
            .field("window", &self.window)
            .finish()
    }
}

impl<P> Middleware for RequireOwner<P>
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

        let Some(session) = request.extension::<Session>().cloned() else {
            return Err(laravel::Error::msg(
                "RequireOwner needs the session: put it on a route in the web group",
            ));
        };

        let (request, auth) = auth_of::<P::User>(request).await?;
        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        let since = unix_now() - i64::try_from(window.as_secs()).unwrap_or(i64::MAX);

        match step_up::unless_owner::<P>(&request, &session, &config, &user, since).await? {
            Some(response) => Ok(response),
            None => Ok(next.run(request).await),
        }
    }
}

/// What a Keyring route is about, for [`ConfirmChange`], matching the PHP
/// package's `ConfirmChange` middleware (`ending`, `authenticator`, `password`).
#[derive(Debug, Clone, Copy)]
enum ChangeKind {
    Ending,
    Authenticator,
    Password,
}

/// Chooses between [`step_up::unless_owner`] and [`step_up::unless_fresh`]
/// for Keyring's own routes depending on whether the target is something the
/// account counts on or something new (or only ending something), as the PHP
/// package's `ConfirmChange` middleware does.
pub(super) struct ConfirmChange<P> {
    kind: ChangeKind,
    provider: PhantomData<fn() -> P>,
}

impl<P> ConfirmChange<P> {
    pub(super) fn ending() -> Self {
        Self {
            kind: ChangeKind::Ending,
            provider: PhantomData,
        }
    }

    pub(super) fn authenticator() -> Self {
        Self {
            kind: ChangeKind::Authenticator,
            provider: PhantomData,
        }
    }

    pub(super) fn password() -> Self {
        Self {
            kind: ChangeKind::Password,
            provider: PhantomData,
        }
    }
}

impl<P> Clone for ConfirmChange<P> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            provider: PhantomData,
        }
    }
}

impl<P> std::fmt::Debug for ConfirmChange<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConfirmChange")
            .field("kind", &self.kind)
            .finish()
    }
}

impl<P> Middleware for ConfirmChange<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let Some(session) = request.extension::<Session>().cloned() else {
            return Err(laravel::Error::msg(
                "ConfirmChange needs the session: put it on a route in the web group",
            ));
        };

        let (request, auth) = auth_of::<P::User>(request).await?;
        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        // The password routes aren't there for someone the app doesn't let
        // have one, whatever they'd confirm with.
        if matches!(self.kind, ChangeKind::Password) && !crate::passwords::allows_password(&user) {
            return Err(laravel::abort(404));
        }

        let Some(window) = config.changes_fresh_for else {
            return Ok(next.run(request).await);
        };

        let since = unix_now() - i64::try_from(window.as_secs()).unwrap_or(i64::MAX);

        let as_owner = match self.kind {
            ChangeKind::Ending => true,
            ChangeKind::Password => {
                let has_password = crate::passwords::has_password(&user);
                if has_password {
                    let user_id = user.auth_id().to_i64()?;
                    let authenticators = authenticators::load(&config, user_id, true).await?;
                    let changed_at = authenticators::changed_at(&config, user_id).await?;
                    !keyring::takes_current_password(&authenticators, changed_at, &config)
                } else {
                    false
                }
            }
            ChangeKind::Authenticator => {
                let id = request.route("factor");
                if let Some(id) = id {
                    let user_id = user.auth_id().to_i64()?;
                    let authenticators = authenticators::load(
                        &config,
                        user_id,
                        crate::passwords::has_password(&user),
                    )
                    .await?;
                    let changed_at = authenticators::changed_at(&config, user_id).await?;
                    authenticators
                        .iter()
                        .find(|a| keyring::is_registered(a) && !a.is_virtual() && a.id == id)
                        .is_some_and(|authenticator| {
                            !keyring::counts(authenticator, &authenticators, changed_at, &config)
                        })
                } else {
                    false
                }
            }
        };

        let answer = if as_owner {
            step_up::unless_owner::<P>(&request, &session, &config, &user, since).await?
        } else {
            step_up::unless_fresh::<P>(&request, &session, &config, &user, since).await?
        };

        match answer {
            Some(response) => Ok(response),
            None => Ok(next.run(request).await),
        }
    }
}
