//! Users must have set up what a level needs before going further, as the
//! PHP package's `keyring.enrolled` middleware asks of them.

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Method, Middleware, Next, Request, Response};
use laravel::session::Session;

use super::config;
use super::detours::matches_pattern;
use super::respond::path_of;
use crate::config::KeyringConfig;
use crate::login::{Requirement, authenticators, keyring};
use crate::user::IntegerId;

/// Sends a signed-in user who hasn't set up what a requirement needs to
/// `enrollment_url`, as the PHP package's `RequireEnrollment` (the
/// `keyring.enrolled` middleware): they sign in with what they have, then
/// add a second factor before going further. Recovery codes don't count,
/// and an emailed code isn't a factor.
///
/// A JSON request is the `403` `{ "status": "enroll-first", "message",
/// "redirect" }`, with `enrollment_url` as `redirect` as it's set (or
/// `null`), and a page visit is sent there with the `enroll-first` status,
/// or answered `403` without one. Where they were going is saved, and once
/// they add a sign-in method that meets the requirement, the
/// `authenticator-added` answer carries it as `continue`.
///
/// Guests are let through, so it can sit in the `web` group and leave them
/// to the route's own `auth`. So is a browser impersonating someone: it
/// can't add anything for them. And so are the routes a user still needs to
/// enroll: Keyring's own (adding and confirming authenticators, confirming,
/// devices, sessions, single sign-on), signing out, verifying their email,
/// changing their password, the `enrollment_url` page itself, and the paths
/// in `enrollment_except`.
///
/// [`new`](Self::new) asks for AAL2; [`requiring`](Self::requiring) for any
/// requirement, as `keyring.enrolled:aal3` or
/// `keyring.enrolled:aal2,device-bound`:
///
/// ```no_run
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// # async fn vault() {}
/// use laravel_keyring::Requirement;
/// use laravel_keyring::http::RequireEnrollment;
///
/// laravel::Application::configure()
///     // Everyone needs a second factor: until they've set one up, every
///     // page sends them to `enrollment_url`.
///     .with_middleware(|middleware, _| {
///         middleware.web(|web| {
///             web.append(RequireEnrollment::<Users>::new());
///         });
///     })
///     // A key that can't leave its device, attested or not, for one route.
///     .with_routing(|routing, _| {
///         routing.web(|route| {
///             route
///                 .middleware(RequireEnrollment::<Users>::requiring(Requirement::aal2().device_bound()))
///                 .group(|route| {
///                     route.get("/vault", vault);
///                 });
///         });
///     });
/// ```
///
/// It needs the session, so it goes in the `web` group, after
/// [`AuthenticateSession`](super::AuthenticateSession), which the
/// application's own `with_middleware` always is. Without the session it
/// lets the request through.
pub struct RequireEnrollment<P> {
    requirement: Requirement,
    provider: PhantomData<fn() -> P>,
}

impl<P> RequireEnrollment<P> {
    /// AAL2, as `keyring.enrolled`: a second factor.
    pub fn new() -> Self {
        Self::requiring(Requirement::aal2())
    }

    /// What `requirement` needs, as `keyring.enrolled:aal3` names a level.
    /// Recovery codes never count toward it.
    pub fn requiring(requirement: Requirement) -> Self {
        Self {
            requirement,
            provider: PhantomData,
        }
    }
}

impl<P> Default for RequireEnrollment<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for RequireEnrollment<P> {
    fn clone(&self) -> Self {
        Self::requiring(self.requirement.clone())
    }
}

impl<P> std::fmt::Debug for RequireEnrollment<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequireEnrollment")
            .field("requirement", &self.requirement)
            .finish()
    }
}

impl<P> Middleware for RequireEnrollment<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let Some(session) = request.extension::<Session>().cloned() else {
            return Ok(next.run(request).await);
        };

        if excepted(&request, &config) {
            return Ok(next.run(request).await);
        }

        let (request, auth) = super::session::auth_of::<P::User>(request).await?;

        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        // Whoever is impersonating the user can't add anything for them.
        if crate::impersonation::active(&session) {
            return Ok(next.run(request).await);
        }

        let all = authenticators::load(
            &config,
            user.auth_id().to_i64()?,
            user.auth_password().is_some(),
        )
        .await?;

        if keyring::can_meet(
            &keyring::without_fallbacks(&all),
            &self.requirement,
            &config,
        ) {
            return Ok(next.run(request).await);
        }

        crate::step_up::enroll_first(
            &request,
            &session,
            &config,
            &user,
            None,
            Some(&self.requirement),
        )
    }
}

/// The routes users still need, as the PHP package's `$except` names them:
/// Keyring's own (`keyring.*`: enrolling, confirming, devices, sessions,
/// email changes, single sign-on and impersonation), `logout`,
/// `verification.*` and `user-password.update`, matched by path. The
/// `enrollment_url` page is always let through too, so it can't send them
/// round in a loop, and so are the application's own `enrollment_except`.
fn excepted(request: &Request, config: &KeyringConfig) -> bool {
    let path = request.path();
    let method = request.method();
    let under = |prefix: &str| path == prefix || path.starts_with(&format!("{prefix}/"));

    let keyrings = path.starts_with("/login/")
        || under("/confirm")
        || under("/user/authenticators")
        || under("/user/sessions")
        || under("/user/devices")
        || under("/user/email")
        || (method == Method::PUT && path == "/user/password")
        || under("/email-changes")
        || (path.starts_with("/devices/") && path.ends_with("/report"))
        || under("/impersonate")
        || is_sso(path, config)
        || (method == Method::POST && path == "/logout")
        || under("/email/verify")
        || (method == Method::POST && path == "/email/verification-notification");

    keyrings
        || config
            .enrollment_url
            .as_deref()
            .is_some_and(|url| path == path_of(url))
        || config
            .enrollment_except
            .iter()
            .any(|except| matches_pattern(except, path))
}

/// Whether the path is single sign-on's own, for a provider that's
/// configured: an application's route of the same shape isn't.
fn is_sso(path: &str, config: &KeyringConfig) -> bool {
    crate::sso::enabled(config)
        && path
            .strip_prefix("/auth/")
            .and_then(|rest| {
                rest.strip_suffix("/callback")
                    .or_else(|| rest.strip_suffix("/redirect"))
            })
            .is_some_and(|name| {
                config
                    .sso
                    .providers
                    .iter()
                    .any(|provider| provider.name == name)
            })
}
