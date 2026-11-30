//! Changes to how someone signs in need a recent verification, as the PHP
//! package's `changes_middleware` (`keyring.fresh:15m`) asks of them.

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Json, Middleware, Next, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use serde_json::json;

use super::challenge::{self, CONFIRM_PAGE};
use super::config;
use super::session::auth_of;
use crate::login::{Requirement, authenticators, unix_now};
use crate::user::IntegerId;

/// Lets a request through when the user has proved who they are within
/// `changes_fresh_for` (15 minutes), with the strongest the account can
/// give: both factors for a user with two, as signing in would ask, and
/// something they have whenever they have one, as the PHP package's
/// `RequireFreshVerification` and `StepUp::freshRequirement()` ask. The
/// window is fixed from the moment of verification and doesn't slide with
/// activity: it goes by when each factor was proved.
///
/// Otherwise it begins a confirm and answers a JSON request with a `423`
/// `{ "message", "page": "confirm", "redirect" }`, and any other with a
/// redirect to the confirm page. A user who couldn't meet it on the confirm
/// page, who would only go round in a loop, gets the `403` `enroll-first`
/// instead. A guest goes through, for the route to refuse.
///
/// Keyring puts it on the routes that change how the user signs in. The
/// PHP package's `keyring.not-impersonating` beside it isn't needed yet:
/// impersonation isn't ported, so no browser is impersonating anyone.
pub struct RequireFreshVerification<P>(PhantomData<fn() -> P>);

impl<P> RequireFreshVerification<P> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Default for RequireFreshVerification<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for RequireFreshVerification<P> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<P> std::fmt::Debug for RequireFreshVerification<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RequireFreshVerification")
    }
}

impl<P> Middleware for RequireFreshVerification<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let (Some(window), Some(session)) = (
            config.changes_fresh_for,
            request.extension::<Session>().cloned(),
        ) else {
            return Ok(next.run(request).await);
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

        Ok(confirmation_required(&request))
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
