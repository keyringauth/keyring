//! Keyring's checks for routes of the application's own, as the PHP
//! package's `keyring.signed` and `keyring.throttle` middleware: signed
//! links checked as Laravel signs them, with a refusal on record, and the
//! `keyring` limiter.

use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::http::{Middleware, Next, Request, Response};

use super::config;
use super::session::auth_of;
use crate::events;
use crate::login::unix_now;
use crate::signed;
use crate::user::IntegerId;

/// Checks a signed link on a route of the application's own, as the PHP
/// package's `keyring.signed` middleware: Laravel's `signed` middleware,
/// with a link it turns away on record as [`LinkRefused`](events::LinkRefused)
/// (`signature`, or `expired` for one whose signature is right), named by
/// the name it's given, as the PHP package names it by its route, and
/// answered with Laravel's `403` "Invalid signature.".
///
/// [`relative()`](Self::relative) is `keyring.signed:relative`, for a link
/// signed over its path and query alone, as Keyring signs its own and as
/// [`sign_link()`](crate::sign_link) signs one; [`absolute()`](Self::absolute)
/// is `keyring.signed`, for one signed over the whole URL as `APP_URL`
/// starts it. Signatures are Laravel's (HMAC-SHA256 with `APP_KEY`, or one
/// of `APP_PREVIOUS_KEYS`), so a link the PHP side signed opens here.
///
/// ```no_run
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # async fn accept() -> &'static str { "" }
/// use laravel_keyring::http::ValidateSignature;
///
/// laravel::Application::configure().with_routing(|routing, _| {
///     routing.web(|route| {
///         route
///             .middleware(ValidateSignature::<User>::relative("invitations.accept"))
///             .group(|route| {
///                 route.get("/invitations/{invitation}", accept);
///             });
///     });
/// });
/// ```
pub struct ValidateSignature<U> {
    link: String,
    relative: bool,
    user: PhantomData<fn() -> U>,
}

impl<U> ValidateSignature<U> {
    /// A link signed over its path and query, as `keyring.signed:relative`.
    /// `link` names it in the security log, as the PHP package names one by
    /// its route.
    pub fn relative(link: impl Into<String>) -> Self {
        Self {
            link: link.into(),
            relative: true,
            user: PhantomData,
        }
    }

    /// A link signed over the whole URL, as `keyring.signed`.
    pub fn absolute(link: impl Into<String>) -> Self {
        Self {
            link: link.into(),
            relative: false,
            user: PhantomData,
        }
    }
}

impl<U> Clone for ValidateSignature<U> {
    fn clone(&self) -> Self {
        Self {
            link: self.link.clone(),
            relative: self.relative,
            user: PhantomData,
        }
    }
}

impl<U> Middleware for ValidateSignature<U>
where
    U: Authenticatable,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let signed = if self.relative {
            request.path().to_owned()
        } else {
            // As Laravel's `$request->url()`: the scheme, host and path the
            // request came to, without its query.
            let url = request.full_url();
            url.split('?').next().unwrap_or_default().to_owned()
        };

        if let Err(refused) = signed::check(&signed, request.uri().query(), unix_now()) {
            events::dispatch(events::LinkRefused::<U> {
                link: self.link.clone(),
                reason: refused.reason().to_owned(),
                user: None,
            })
            .await?;

            return Err(laravel::abort_with(403, "Invalid signature."));
        }

        Ok(next.run(request).await)
    }
}

/// The PHP package's `keyring` limiter on a route of the application's own,
/// as `keyring.throttle`: `limits.forms` (six) a minute for the signed-in
/// user, or `limits.guest_forms` from the address for a guest, with a
/// refusal Laravel's `429`, said as [`RateLimited`](events::RateLimited)
/// for the security log, naming the route by the name it's given. Put it
/// after the session middleware and the route's other checks, as Keyring
/// puts it on its own routes, so a request that's turned away anyway isn't
/// counted. Laravel for Rust has no named limiters, so there's no
/// `keyring.throttle:{name}` for one of the application's own: use
/// Laravel for Rust's rate limiting for that.
pub struct ThrottleForms<U> {
    route: String,
    user: PhantomData<fn() -> U>,
}

impl<U> ThrottleForms<U> {
    /// The limiter, naming the route it's on in what it says.
    pub fn new(route: impl Into<String>) -> Self {
        Self {
            route: route.into(),
            user: PhantomData,
        }
    }
}

impl<U> Clone for ThrottleForms<U> {
    fn clone(&self) -> Self {
        Self {
            route: self.route.clone(),
            user: PhantomData,
        }
    }
}

impl<U> Middleware for ThrottleForms<U>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();
        let (request, auth) = auth_of::<U>(request).await?;
        let user = auth.user().await?;

        super::forms::limit(&config, &request, user.as_ref(), &self.route).await?;

        Ok(next.run(request).await)
    }
}
