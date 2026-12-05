//! Step-up from a handler of the application's own, as the PHP package's
//! `StepUp::unlessMet()` and `StepUp::meets()`: for an integration, such
//! as an OpenID Connect provider, that decides what to ask from
//! parameters like `acr_values` and `max_age`.

use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::http::{Request, Response};
use laravel::session::Session;
use laravel::time::Timestamp;

use super::Assurance;
use crate::config::KeyringConfig;
use crate::login::unix_now;
use crate::user::IntegerId;

/// Asking a signed-in user to prove who they are again from a handler, as
/// the PHP package's `StepUp`, for the users `P` provides. It decides as
/// [`RequireAssurance`](crate::http::RequireAssurance) and
/// [`RequireFreshVerification`](crate::http::RequireFreshVerification) do,
/// and answers as they answer.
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
/// use laravel::auth::Auth;
/// use laravel::http::{IntoResponse, Request, Response};
/// use laravel::session::Session;
/// use laravel_keyring::{Assurance, StepUp};
///
/// async fn authorize(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
///     // acr_values=aal2, with the moment this authorization started for
///     // max_age, kept from before the user was sent anywhere.
///     # let started = laravel::now().timestamp();
///     if let Some(response) =
///         StepUp::<Users>::unless_met(&auth, &session, &request, Some(Assurance::Aal2), Some(started)).await?
///     {
///         return Ok(response);
///     }
///
///     // Issue the authorization code...
///     # Ok(().into_response())
/// }
/// ```
pub struct StepUp<P>(PhantomData<fn() -> P>);

impl<P> StepUp<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    /// How many seconds ahead of this server's clock a moment may be, as
    /// one another server stored a little ahead of it: the PHP package's
    /// `StepUp::CLOCK_LEEWAY`. It's taken as now.
    pub const CLOCK_LEEWAY: i64 = CLOCK_LEEWAY;

    /// Ask for step-up from a handler, as the PHP package's
    /// `StepUp::unlessMet()`, when the session hasn't reached `level`, or
    /// the user hasn't verified at or after `since`, or both. `None` means
    /// the request may carry on. Otherwise it's what the middleware
    /// answers: a redirect to the confirm page (a `423` naming it for
    /// JSON), the `403` `enroll-first` for a user who can't reach what's
    /// asked, or the `403` `impersonating` for a browser that's
    /// impersonating the user.
    ///
    /// - `level` works as `RequireAssurance` does: the session must hold
    ///   it, with what still counts toward it on its own clock.
    /// - `since` works as `RequireFreshVerification` does: the user must
    ///   have verified the strongest combination their account can give at
    ///   or after that moment. A moment alone doesn't check whether a level
    ///   lapsed, so give `level` too when the current level matters.
    /// - With both, the confirm asks for both at once. When one confirm
    ///   can't give both, the user is asked in turn: the level first, then
    ///   the fresh verification.
    ///
    /// Give `since` as a fixed moment, such as when an authorization
    /// request arrived: once the user confirms, any moment before the
    /// confirm is met, while one that moves on with every request never is.
    ///
    /// # Errors
    ///
    /// A `401` when nobody is signed in, as the PHP package throws an
    /// `AuthenticationException`; and when nothing is asked, the level is
    /// [`Assurance::None`], or `since` is more than
    /// [`CLOCK_LEEWAY`](Self::CLOCK_LEEWAY) seconds in the future, as the PHP
    /// package throws an `InvalidArgumentException`. Also when the
    /// database or the session fails.
    pub async fn unless_met(
        auth: &Auth<P::User>,
        session: &Session,
        request: &Request,
        level: Option<Assurance>,
        since: Option<Timestamp>,
    ) -> laravel::Result<Option<Response>> {
        let (level, since) = asked(level, since)?;
        let user = signed_in(auth).await?;
        let config = config();

        match since {
            None => {
                let level = level.unwrap_or(1);

                crate::step_up::unless_reached::<P>(
                    request,
                    session,
                    &config,
                    &user,
                    level,
                    crate::Requirement::for_level(level),
                )
                .await
            }
            Some(since) => {
                crate::step_up::unless_fresh_at_level::<P>(
                    request, session, &config, &user, since, level,
                )
                .await
            }
        }
    }

    /// Whether [`unless_met`](Self::unless_met) would let the request
    /// carry on, asked without starting a confirm, saving the page to come
    /// back to, or sending the user to enroll, as the PHP package's
    /// `StepUp::meets()`: for a request that mustn't show the user anything,
    /// such as an OpenID Connect `prompt=none`, which answers
    /// `login_required` instead.
    ///
    /// # Errors
    ///
    /// As [`unless_met`](Self::unless_met).
    pub async fn meets(
        auth: &Auth<P::User>,
        session: &Session,
        request: &Request,
        level: Option<Assurance>,
        since: Option<Timestamp>,
    ) -> laravel::Result<bool> {
        let (level, since) = asked(level, since)?;
        let user = signed_in(auth).await?;

        crate::step_up::meets(request, session, &config(), &user, level, since).await
    }
}

impl<P> std::fmt::Debug for StepUp<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StepUp")
    }
}

const CLOCK_LEEWAY: i64 = 5;

/// What's asked, as the PHP package's `StepUp::asked()`: a level by its
/// number, and a moment no later than now.
fn asked(
    level: Option<Assurance>,
    since: Option<Timestamp>,
) -> laravel::Result<(Option<u8>, Option<i64>)> {
    if level == Some(Assurance::None) {
        return Err(laravel::Error::msg("Ask for a level of at least AAL1."));
    }

    if level.is_none() && since.is_none() {
        return Err(laravel::Error::msg(
            "Ask for a level, a verification since a moment, or both.",
        ));
    }

    let now = unix_now();
    let since = since.map(Timestamp::as_second);

    // Nothing verified later could reach a moment that hasn't come yet, so
    // the user would confirm and be asked again. A moment just ahead is
    // another server's clock, and is taken as now.
    if since.is_some_and(|since| since > now + CLOCK_LEEWAY) {
        return Err(laravel::Error::msg(
            "A verification can't be asked for since a moment in the future.",
        ));
    }

    Ok((
        level.map(Assurance::value),
        since.map(|since| since.min(now)),
    ))
}

/// The signed-in user, or the `401` the PHP package's
/// `AuthenticationException` is.
async fn signed_in<U: Authenticatable>(auth: &Auth<U>) -> laravel::Result<U> {
    auth.user()
        .await?
        .ok_or_else(|| laravel::abort_with(401, "Unauthenticated."))
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}
