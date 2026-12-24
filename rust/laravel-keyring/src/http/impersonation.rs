//! Starting and stopping an impersonation, as the PHP package's
//! `ImpersonationController`, and refusing what a browser that's
//! impersonating someone may not do, as its `keyring.not-impersonating`.
//!
//! Starting and stopping both clear what the browser stored for the site,
//! though not its HTTP cache, which would hold the answer and its new
//! session cookie back in Chromium (see `respond::clear_site_storage`):
//! none of one account's data stays for the other's pages. An Inertia visit
//! is told to load the next page in full.

use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{
    IntoResponse, Json, Middleware, Next, Redirect, Request, Response, StatusCode,
};
use laravel::session::Session;
use serde_json::json;

use super::respond::{clear_site_storage, load_in_full};
use super::{config, forms};
use crate::config::KeyringConfig;
use crate::events::ImpersonationEndReason;
use crate::impersonation::{self, Ending, ImpersonationRefused};
use crate::login::unix_now;
use crate::sessions;
use crate::user::IntegerId;

pub(crate) const STARTED: &str =
    "You're now signed in as someone else. Stop impersonating to go back to your own account.";
pub(crate) const ENDED: &str = "You're back in your own account.";
pub(crate) const IMPERSONATING: &str = "You can't do that while you're signed in as someone else.";
pub(crate) const NOT_IMPERSONATING: &str = "You're not signed in as someone else.";

/// Refuses a route to a browser that's impersonating someone, with a
/// `403`, as the PHP package's `keyring.not-impersonating`: JSON clients
/// get `{ "status": "impersonating", "message" }`. Keyring puts it on every
/// route that changes how the user signs in or proves who they are, and on
/// starting another impersonation. Put it on the application's own routes
/// that only the user should use, like deleting their account, in the `web`
/// group.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefuseWhileImpersonating;

impl Middleware for RefuseWhileImpersonating {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        match request.extension::<Session>() {
            Some(session) if impersonation::active(session) => refuse(&request),
            _ => Ok(next.run(request).await),
        }
    }
}

/// The answer to anything Keyring refuses while impersonating: a `403`,
/// with the `impersonating` status for JSON clients.
pub(crate) fn refuse(request: &Request) -> laravel::Result<Response> {
    if super::wants_json(request) {
        return Ok(Response::new(Json(json!({
            "status": "impersonating",
            "message": IMPERSONATING,
        })))
        .with_status(StatusCode::FORBIDDEN));
    }

    Err(laravel::abort_with(403, IMPERSONATING))
}

/// What starting asks of the impersonator's session, the PHP package's
/// `impersonation.middleware`: AAL2 reached, and a fresh verification,
/// as `impersonation.requires_aal2` and `impersonation.fresh_for` have it.
/// A bearer request skips it, as starting refuses it whatever the session
/// proved ([`ImpersonationRefusal::Bearer`](crate::impersonation::ImpersonationRefusal::Bearer)):
/// the client is told so, rather than asked to confirm first and refused
/// after.
pub(super) struct ImpersonationGate<P>(PhantomData<fn() -> P>);

impl<P> ImpersonationGate<P> {
    pub(super) fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Clone for ImpersonationGate<P> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<P> std::fmt::Debug for ImpersonationGate<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ImpersonationGate")
    }
}

impl<P> Middleware for ImpersonationGate<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let Some(session) = request.extension::<Session>().cloned() else {
            return Err(laravel::Error::msg(
                "starting an impersonation needs the session: put it in the web group",
            ));
        };

        if super::carries_bearer(&request) {
            return Ok(next.run(request).await);
        }

        let (request, auth) = super::session::auth_of::<P::User>(request).await?;
        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        if let Some(response) = step_up_to_start::<P>(&request, &session, &config, &user).await? {
            return Ok(response);
        }

        Ok(next.run(request).await)
    }
}

/// What starting asks of the impersonator's session before it may, as
/// `impersonation.requires_aal2` and `impersonation.fresh_for` have it: the
/// step-up's answer (a `423` naming the confirm page, or `enroll-first`),
/// or `None` when it's met. Keyring's route asks it as middleware, and
/// [`impersonate()`](crate::impersonation::impersonate) asks it itself.
pub(crate) async fn step_up_to_start<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
) -> laravel::Result<Option<Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if config.impersonation.requires_aal2
        && let Some(response) = crate::step_up::unless_reached::<P>(
            request,
            session,
            config,
            user,
            2,
            crate::Requirement::aal2(),
            true,
        )
        .await?
    {
        return Ok(Some(response));
    }

    if let Some(window) = config.impersonation.fresh_for {
        let since = unix_now() - i64::try_from(window.as_secs()).unwrap_or(i64::MAX);

        if let Some(response) =
            crate::step_up::unless_fresh::<P>(request, session, config, user, since).await?
        {
            return Ok(Some(response));
        }
    }

    Ok(None)
}

/// `POST /impersonate/{user}`: sign in as the user with this ID, as the
/// user provider finds them. One that doesn't exist is refused like one
/// that may not be impersonated, so the answer doesn't say which IDs have
/// an account. The log says which it was.
pub(super) async fn store<P>(
    impersonator: Authenticated<P::User>,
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

    forms::limit(
        &config,
        &request,
        Some(&*impersonator),
        "keyring.impersonation.store",
    )
    .await?;

    let id = request.route("user").unwrap_or_default().to_owned();
    let found = match id
        .parse::<i64>()
        .ok()
        .and_then(|id| <P::User as Authenticatable>::Id::from_i64(id).ok())
    {
        Some(key) => users.find(&key).await?,
        None => None,
    };

    let started = match found {
        Some(user) => impersonation::start(&auth, &session, &request, &impersonator, &user).await,
        None => Err(impersonation::refuse_unknown(&session, &*impersonator, &id).await?),
    };

    if let Err(error) = started {
        return refused(&request, error);
    }

    answer(
        &request,
        &session,
        "impersonation-started",
        &where_to(&config, config.impersonation.redirect_url.as_deref()),
    )
}

/// A refused start as its answer: `{ "status": "impersonation-refused",
/// "message" }` with a `403` for JSON clients, the same for every reason,
/// and a `403` page for the rest. Any other failure is returned as it is.
fn refused(request: &Request, error: laravel::Error) -> laravel::Result<Response> {
    if error.downcast_ref::<ImpersonationRefused>().is_none() {
        return Err(error);
    }

    if super::wants_json(request) {
        return Ok(Response::new(Json(json!({
            "status": "impersonation-refused",
            "message": impersonation::REFUSED,
        })))
        .with_status(StatusCode::FORBIDDEN));
    }

    Err(laravel::abort_with(403, impersonation::REFUSED))
}

/// `POST` or `DELETE /impersonate`: stop impersonating, and go back to
/// being whoever started it. When their own session has ended meanwhile,
/// the browser is signed out. With nobody being impersonated, a second stop
/// from a stale tab say, it's back already: a JSON client gets a `409`
/// `not-impersonating`, and a page visit goes to `return_url`.
pub(super) async fn destroy<P>(
    user: Authenticated<P::User>,
    auth: Auth<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let back_to = where_to(&config, config.impersonation.return_url.as_deref());

    let Some(parked) = impersonation::parked(&session) else {
        return Ok(not_impersonating(&request, &session, &back_to));
    };

    let current = match session.get::<String>(sessions::KEY) {
        Some(id) => sessions::find(&id).await?,
        None => None,
    };

    let reason = impersonation::end(
        Ending {
            auth: &auth,
            session: &session,
            request: &request,
            parked: Some(parked),
            current,
            user: Some(user.0),
        },
        ImpersonationEndReason::Stopped,
    )
    .await?;

    if !impersonation::returns(reason) {
        return super::signed_out(&request, reason.key());
    }

    answer(&request, &session, "impersonation-ended", &back_to)
}

/// The answer to a stop with nobody being impersonated.
fn not_impersonating(request: &Request, session: &Session, url: &str) -> Response {
    if super::wants_json(request) {
        return Response::new(Json(json!({
            "status": "not-impersonating",
            "message": NOT_IMPERSONATING,
            "redirect": url,
        })))
        .with_status(StatusCode::CONFLICT);
    }

    session.flash("status", "not-impersonating");

    load_in_full_or_redirect(request, url)
}

/// An impersonation's start or end as its answer, as the PHP package's
/// `StatusResponse`, with nothing the browser stored for the other account
/// left.
fn answer(
    request: &Request,
    session: &Session,
    status: &str,
    url: &str,
) -> laravel::Result<Response> {
    let response = if request.header("x-inertia").is_some() {
        session.flash("status", status);

        load_in_full(url)
    } else {
        super::status(request, status, Some(url.to_owned()))?
    };

    Ok(clear_site_storage(response))
}

/// An impersonation the session middleware found over, with the browser
/// back in the impersonator's own session: the page they were on was the
/// user's, so they're sent to `return_url` with the `impersonation-ended`
/// status, and a JSON client gets a `409` saying so. With nobody to go back
/// to, the browser was signed out, and is answered as any session that
/// ended, a page that also serves guests included.
pub(super) fn ended(
    request: &Request,
    session: &Session,
    reason: ImpersonationEndReason,
) -> laravel::Result<Response> {
    if !impersonation::returns(reason) {
        return super::session_ended(request, reason.key());
    }

    let config = config();
    let url = where_to(&config, config.impersonation.return_url.as_deref());

    if super::wants_json(request) {
        return Ok(clear_site_storage(
            Response::new(Json(json!({
                "status": "impersonation-ended",
                "message": ENDED,
                "redirect": url,
            })))
            .with_status(StatusCode::CONFLICT),
        ));
    }

    session.flash("status", "impersonation-ended");

    Ok(clear_site_storage(load_in_full_or_redirect(request, &url)))
}

fn load_in_full_or_redirect(request: &Request, url: &str) -> Response {
    if request.header("x-inertia").is_some() {
        load_in_full(url)
    } else {
        Redirect::to(url.to_owned()).into_response()
    }
}

/// `redirect_url` or `return_url`, or `home`, as an absolute URL.
fn where_to(config: &KeyringConfig, url: Option<&str>) -> String {
    laravel::url::to(url.unwrap_or(&config.home))
}
