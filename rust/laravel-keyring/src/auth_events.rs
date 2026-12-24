//! Integration with Laravel for Rust's authentication events
//! (`laravel::auth::events`), matching the PHP package's listeners and
//! `DispatchLaravelEvents`:
//!
//! - `LoggedOut` and `CurrentDeviceLoggedOut`: end the browser's Keyring
//!   session record (and any active impersonation) immediately when the
//!   application calls `auth.logout()` or `auth.logout_current_device()`
//!   itself, instead of guessing after the handler returns.
//! - `LoggedIn`: register an application's own `auth.login()` /
//!   `auth.attempt()` immediately with its `remember` flag intact so Keyring's
//!   `remembered_session` cookie stays in step, and remember `event.remember`
//!   if an earlier middleware logged in ahead of `AuthenticateSession`.
//!   (Remember-cookie recalls are detected directly via `Auth::via_remember()`.)
//! - Forward Keyring's `FactorFailed`, `Lockout` and `PasswordReset` to
//!   Laravel's `LoginFailed`, `LoginThrottled` and `PasswordReset`, so
//!   listeners built for the framework's auth events keep working with Keyring.
//!   An application's listener on one of them that fails is reported, never
//!   returned ([`announce`]): it can't fail the request, or keep Keyring's
//!   own listeners from running.

use std::any::Any;
use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::auth::events::{
    CurrentDeviceLoggedOut, LoggedIn, LoggedOut, LoginFailed, LoginThrottled,
    PasswordReset as LaravelPasswordReset, UserAuthenticated,
};
use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::crypt::Encrypter;
use laravel::event::{Dispatcher, Event};
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::time::ExactDuration;

use subtle::ConstantTimeEq;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::http::session::{Visit, register};
use crate::impersonation::{self, Parked};
use crate::login::unix_now;
use crate::remember;
use crate::sessions::{self, EndReason};
use crate::user::IntegerId;

#[derive(Default)]
struct RequestAuth {
    /// The request's session, once `AuthenticateSession` enters the request.
    session: Option<Session>,
    /// The request's `Auth<U>`, for signing the browser out when a login the
    /// application did itself can't be recorded.
    auth: Option<Arc<dyn Any + Send + Sync>>,
    /// Whether the browser came with a remember cookie of Laravel for
    /// Rust's that still signed its user in ([`note_recaller`]).
    recalls: bool,
    /// The encrypter, for ending an impersonation on app-initiated logout.
    encrypter: Option<Encrypter>,
    /// Request metadata (IP, user-agent, device cookie) for registering app
    /// logins as they happen.
    visit: Option<Visit>,
    /// The Keyring session record ID currently bound to this request's session,
    /// kept up to date as Keyring starts or moves it.
    record: Option<String>,
    /// The impersonation currently parked on this request's session, kept up to
    /// date as Keyring starts, updates or ends it.
    parked: Option<Parked>,
    /// Whether `AuthenticateSession` has handed off to the route handler, so
    /// subsequent `LoggedIn` / `LoggedOut` / `CurrentDeviceLoggedOut` events
    /// belong to the application's handler rather than the middleware's
    /// initial load.
    in_handler: bool,
    /// When an earlier middleware called `auth.login()` before
    /// `AuthenticateSession` ran, whether it remembered the user.
    pre_handler_remember: Option<bool>,
    /// Re-entrancy counters for Keyring's own `auth.login()` and `auth.logout()`
    /// calls so Keyring's listeners leave Keyring's own flows alone.
    own_login: usize,
    own_logout: usize,
    /// Why a login the application did itself couldn't be recorded, for
    /// `AuthenticateSession` to fail the request with ([`take_failed_login`]).
    failed_login: Option<laravel::Error>,
    /// Whether that login's `UserAuthenticated`, which Laravel for Rust
    /// dispatches straight after its `LoggedIn`, is still to come: Keyring's
    /// listener stops it reaching the application's ([`login_undone`]).
    undone_login: bool,
}

/// The request's [`RequestAuth`] cell, kept once per request context. A task
/// started with `laravel::task::spawn` shares the request's context, so what
/// it notes (a password change moving the session to a new record, say) is
/// seen by the listeners of the request it belongs to.
async fn current() -> Arc<Mutex<RequestAuth>> {
    laravel::once(|| async { Arc::new(Mutex::new(RequestAuth::default())) }).await
}

fn lock(cell: &Mutex<RequestAuth>) -> std::sync::MutexGuard<'_, RequestAuth> {
    cell.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Register Keyring's listeners for Laravel for Rust's authentication
/// events. Ahead of the application's own, so the session's record is in
/// step by the time they run.
pub(crate) fn listen<P>(events: &mut Dispatcher)
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    events
        .listen_at_dispatch(on_logged_in::<P::User>)
        .listen_at_dispatch(on_user_authenticated::<P::User>)
        .listen_at_dispatch(on_logged_out::<P::User>)
        .listen_at_dispatch(on_current_device_logged_out::<P>);
}

/// Forward Keyring's own `FactorFailed`, `Lockout` and `PasswordReset` to
/// Laravel for Rust's `LoginFailed`, `LoginThrottled` and `PasswordReset`.
///
/// Registered after Keyring's own listeners on those events (the security
/// log's and the notices'), so an application's listener on one of Laravel's
/// events can't keep them from running.
pub(crate) fn forward<U>(events: &mut Dispatcher)
where
    U: Authenticatable + ReceivesMail,
{
    events
        .listen(forward_failed::<U>)
        .listen(forward_lockout)
        .listen(forward_password_reset::<U>);
}

/// Dispatch one of Laravel for Rust's authentication events for the
/// application's listeners. One that fails is reported, not returned: what
/// Keyring was doing has been done by then, and the application's listener
/// neither fails the request nor stops what Keyring does next.
///
/// Inside a database transaction there's nothing to report here yet:
/// `dispatch` holds the application's listeners until the transaction
/// commits and returns `Ok`. One that fails then isn't swallowed. It
/// surfaces as the transaction's `AfterCommitError`, with the data committed.
pub(crate) async fn announce<E: Send + Sync + 'static>(event: E) {
    if let Err(error) = laravel::event::dispatch(event).await {
        laravel::report(error);
    }
}

/// Scope `AuthenticateSession` so its session, record and impersonation state
/// are visible to auth event listeners throughout the request.
pub(crate) async fn scope<T>(
    encrypter: Option<Encrypter>,
    visit: Visit,
    session: Option<&Session>,
    work: impl Future<Output = T>,
) -> T {
    let cell = current().await;
    {
        let mut state = lock(&cell);
        state.session = session.cloned();
        state.encrypter = encrypter;
        state.visit = Some(visit);
        state.record = session.and_then(|session| session.get::<String>(sessions::KEY));
        state.parked = session.and_then(impersonation::parked);
        state.in_handler = false;
    }

    work.await
}

/// Note the request's `Auth`, shared with the handler's, so a login the
/// application did itself that can't be recorded is signed out with it.
pub(crate) async fn note_auth<U: Authenticatable>(auth: &Auth<U>) {
    let cell = current().await;
    lock(&cell).auth = Some(Arc::new(auth.clone()));
}

/// Note whether the browser came with a remember cookie of Laravel for
/// Rust's that still signs this user in, before anything the request does
/// outdates it. The session and cookie may be from different passwords.
pub(crate) async fn note_recaller<U: Authenticatable>(user: &U, recaller: Option<String>) {
    #[derive(serde::Deserialize)]
    struct Sent {
        id: serde_json::Value,
        token: String,
        fingerprint: String,
        expires: u64,
    }

    let cell = current().await;
    let mut state = lock(&cell);
    state.recalls = recaller
        .and_then(|sent| serde_json::from_str::<Sent>(&sent).ok())
        .is_some_and(|sent| {
            sent.expires > u64::try_from(unix_now()).unwrap_or_default()
                && !sent.token.is_empty()
                && serde_json::to_value(user.auth_id()).is_ok_and(|id| id == sent.id)
                && user
                    .remember_token()
                    .is_some_and(|token| bool::from(token.as_bytes().ct_eq(sent.token.as_bytes())))
                && state.encrypter.as_ref().is_some_and(|encrypter| {
                    // Laravel's facade does not re-export the guard's fingerprint check.
                    let password = user.auth_password().map_or("", |hash| hash.as_str());
                    encrypter.keys().any(|key| {
                        let expected = crate::signed::signature(key, password);
                        bool::from(expected.as_bytes().ct_eq(sent.fingerprint.as_bytes()))
                    })
                })
        });
}

/// The user as stored now, when the browser is one they ticked "remember
/// me" in: its session is marked remembered, and it came with a remember
/// cookie of Laravel for Rust's that still worked ([`note_recaller`]).
/// Otherwise none, so neither a copy of the session's cookie alone nor a
/// cookie a sign-out had ended becomes one that's remembered. A user who
/// can't be read is reported, and counts as none: the browser signs in again
/// once its session is gone. So does one whose password isn't `user`'s, as a
/// replica that's behind would give.
pub(crate) async fn remembered_here<P: UserProvider>(
    users: &P,
    user: &P::User,
    account: &Account,
) -> Option<P::User> {
    let session = {
        let cell = current().await;
        let state = lock(&cell);
        state.session.clone().filter(|_| state.recalls)?
    };
    if !remember::marked(&session) {
        return None;
    }

    let fresh = users
        .find(&user.auth_id())
        .await
        .unwrap_or_else(|error| {
            laravel::report(error);

            None
        })
        .filter(|fresh| {
            fresh.auth_id() == user.auth_id() && fresh.auth_password() == user.auth_password()
        })?;

    // A session may have ended or moved while its user was read back.
    let id = session.get::<String>(sessions::KEY)?;
    let record = sessions::find(&id).await.unwrap_or_else(|error| {
        laravel::report(error);
        None
    })?;
    (record.remembered
        && record.belongs_to(account)
        && record.revoked_at.is_none()
        && record.replaced_by.is_none()
        && record.expires_at > unix_now())
    .then_some(fresh)
}

/// Give this browser Laravel for Rust's remember cookie again, after a
/// change that gave the user a new remember token, when it had one
/// ([`remembered_here`]), as the PHP package's `Sessions::renewRecaller()`.
/// Only `auth.login()` makes one, so it signs the user in again, on a new
/// session ID and the record the session is on, and `LoggedIn` and
/// `UserAuthenticated` are dispatched. A failure is reported: the change it follows is done.
pub(crate) async fn renew_recaller<P: UserProvider>(users: &P, user: &P::User, account: &Account) {
    let Some(fresh) = remembered_here(users, user, account).await else {
        return;
    };
    let cell = current().await;
    let auth = lock(&cell).auth.clone();

    if let Some(auth) = auth
        .as_deref()
        .and_then(|auth| auth.downcast_ref::<Auth<P::User>>())
        && let Err(error) = in_own_login(auth.login(&fresh).remember(true)).await
    {
        laravel::report(error);
    }
}

/// Why a login the application did itself couldn't be recorded, if one
/// couldn't: its `LoggedIn` listener signed the browser out, and the request
/// fails with this. Laravel for Rust reports a listener's error from
/// `auth.login()` without returning it, so the handler carried on.
pub(crate) async fn take_failed_login() -> Option<laravel::Error> {
    let cell = current().await;
    lock(&cell).failed_login.take()
}

/// Mark that `AuthenticateSession` has finished its initial check and is now
/// handing the request to the route handler.
pub(crate) async fn entering_handler() {
    let cell = current().await;
    lock(&cell).in_handler = true;
}

/// Take the `remember` flag from a fresh `auth.login()` that an earlier
/// middleware ran before `AuthenticateSession`, if any.
pub(crate) async fn take_pre_handler_remember() -> bool {
    let cell = current().await;
    lock(&cell).pre_handler_remember.take().unwrap_or(false)
}

/// Keep the active Keyring session record ID in sync with the request cell.
pub(crate) async fn note_record(id: Option<&str>) {
    let cell = current().await;
    lock(&cell).record = id.map(str::to_owned);
}

/// Keep the active parked impersonation in sync with the request cell.
pub(crate) async fn note_parked(parked: Option<Parked>) {
    let cell = current().await;
    lock(&cell).parked = parked;
}

struct OwnGuard {
    cell: Arc<Mutex<RequestAuth>>,
    logout: bool,
}

impl Drop for OwnGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.cell);
        if self.logout {
            state.own_logout = state.own_logout.saturating_sub(1);
        } else {
            state.own_login = state.own_login.saturating_sub(1);
        }
    }
}

/// Run Keyring's own `auth.login(...)` so the `LoggedIn` listener does not
/// treat it as an application-initiated login.
pub(crate) async fn in_own_login<F: IntoFuture>(work: F) -> F::Output {
    let cell = current().await;
    lock(&cell).own_login += 1;
    let _guard = OwnGuard {
        cell,
        logout: false,
    };

    work.await
}

/// Run Keyring's own `auth.logout()` or `auth.logout_current_device()` so the
/// logout listeners do not end the record a second time.
pub(crate) async fn in_own_logout<F: IntoFuture>(work: F) -> F::Output {
    let cell = current().await;
    lock(&cell).own_logout += 1;
    let _guard = OwnGuard { cell, logout: true };

    work.await
}

/// Handle `laravel::auth::events::LoggedIn<U>`:
///
/// - Before `AuthenticateSession` hands off to the handler, note
///   `event.remember` in case an earlier middleware called `auth.login()`
///   directly (remember-cookie recalls are identified by `Auth::via_remember()`).
/// - Inside a route handler, an application's own `auth.login()` /
///   `auth.attempt()` fires `LoggedIn { user, remember }`. Register its
///   Keyring session record immediately with `remembered = event.remember`,
///   ending any previous record on the session (`signed_in_again`) and
///   clearing stale assurance proofs. A login that can't be recorded isn't
///   left signed in with no record: the browser is signed out, and the
///   request fails once the handler returns ([`take_failed_login`]). The
///   application's own `LoggedIn` and `UserAuthenticated` listeners don't
///   run for it ([`login_undone`]).
async fn on_logged_in<U>(event: Event<LoggedIn<U>>) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let cell = current().await;
    let action = {
        let mut state = lock(&cell);
        if state.own_login > 0 {
            return Ok(());
        }

        if !state.in_handler {
            state.pre_handler_remember = Some(event.remember);
            return Ok(());
        }

        let Some(session) = state.session.clone() else {
            return Ok(());
        };
        let Some(visit) = state.visit.clone() else {
            return Ok(());
        };
        let previous = state
            .record
            .take()
            .or_else(|| session.get::<String>(sessions::KEY));
        let parked = state.parked.take();
        let encrypter = state.encrypter.clone();
        let auth = state.auth.clone();

        (session, visit, previous, parked, encrypter, auth)
    };

    let (session, visit, previous, parked, encrypter, auth) = action;

    // A browser that was impersonating someone when the application signed a
    // user in itself ends that impersonation rather than carrying it over.
    if let (Some(parked), Some(encrypter)) = (parked, encrypter.as_ref())
        && let Err(error) = impersonation::signed_out_of::<U>(parked, &session, encrypter).await
    {
        laravel::report(error);
    }

    // What the previous user proved does not carry over to a new login.
    crate::assurance::flush(&session);

    let config = laravel::config().section::<KeyringConfig>().clone();
    if let Err(error) = register(&session, &config, &event.user, &visit, event.remember).await {
        // Signed out rather than left signed in on no record, which the next
        // request would record as a new sign in. The record the session was
        // on, if it's still on one, ends with it. That one is the previous
        // user's, not `event.user`'s, so if it can't be ended it's its
        // owner's remember token that changes.
        if let Some(auth) = auth
            .as_deref()
            .and_then(|auth| auth.downcast_ref::<Auth<U>>())
            && let Err(error) =
                crate::login::sign_out_undone_login(auth, &session, EndReason::LoggedOut).await
        {
            laravel::report(error);
        }

        // Laravel for Rust reports what a `LoggedIn` listener returns and
        // carries on, so the failure is kept for the session middleware to
        // fail the request with instead. What's returned here only stops
        // the dispatch, so the application's listeners aren't told of a
        // login that was undone.
        {
            let mut state = lock(&cell);
            state.failed_login.get_or_insert(error);
            state.undone_login = true;
        }

        return Err(login_undone());
    }

    // A browser that signed in while already signed in leaves the record it
    // was on: end it as `signed_in_again`, matching `Sessions::start()`.
    if let Some(previous) = previous
        && session.get::<String>(sessions::KEY).as_deref() != Some(previous.as_str())
        && let Err(error) = sessions::end(&previous, EndReason::SignedInAgain, unix_now()).await
    {
        laravel::report(error);
    }

    Ok(())
}

/// What Keyring's `LoggedIn` and `UserAuthenticated` listeners return for a
/// login of the application's own that Keyring signed out again, to stop the
/// dispatch before the application's listeners. It answers nobody: Laravel
/// for Rust reports what a listener of these events returns, and as a `409`
/// rather than a server error this isn't reported either. What kept the
/// login from being recorded is, once, when it fails the request
/// ([`take_failed_login`]).
fn login_undone() -> laravel::Error {
    laravel::abort_with(
        409,
        "Keyring signed this login out again, as it couldn't be recorded.",
    )
}

/// Handle `laravel::auth::events::UserAuthenticated<U>`, which Laravel for
/// Rust dispatches straight after `LoggedIn` whatever its listeners
/// returned: after a login Keyring signed out again, stop it here, ahead of
/// the application's listeners.
async fn on_user_authenticated<U>(_event: Event<UserAuthenticated<U>>) -> laravel::Result<()>
where
    U: Authenticatable,
{
    let cell = current().await;
    if std::mem::take(&mut lock(&cell).undone_login) {
        return Err(login_undone());
    }

    Ok(())
}

/// Handle `laravel::auth::events::LoggedOut<U>` when the application calls
/// `auth.logout()` itself: end any active impersonation and revoke the Keyring
/// session record immediately as `logged_out`.
async fn on_logged_out<U>(_event: Event<LoggedOut<U>>) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    end_on_app_logout::<U>(None).await;

    Ok(())
}

/// Handle `laravel::auth::events::CurrentDeviceLoggedOut<U>` when the
/// application calls `auth.logout_current_device()` itself: end any active
/// impersonation and revoke the Keyring session record immediately as
/// `logged_out`.
///
/// If the session registry cannot be reached, cycle the user's remember token
/// (unless the browser was impersonating them, where the cookie belongs to the
/// impersonator), matching the PHP package's `Sessions::signedOut()`.
async fn on_current_device_logged_out<P>(
    event: Event<CurrentDeviceLoggedOut<P::User>>,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let failed_non_impersonated = end_on_app_logout::<P::User>(Some(&event.user)).await;

    if failed_non_impersonated {
        let cycled = async {
            let users = laravel::container::resolve::<P>().await?;
            users
                .update_remember_token(&event.user, &laravel::str::random(60))
                .await
        }
        .await;

        if let Err(error) = cycled {
            laravel::report(error);
        }
    }

    Ok(())
}

/// Shared logout cleanup for `LoggedOut` and `CurrentDeviceLoggedOut`.
///
/// Returns `true` when revoking the record failed for a non-impersonated
/// session, signalling `CurrentDeviceLoggedOut` to cycle the remember token.
async fn end_on_app_logout<U>(current_device_user: Option<&U>) -> bool
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let cell = current().await;
    let taken = {
        let mut state = lock(&cell);
        if state.own_logout > 0 || !state.in_handler {
            return false;
        }

        let Some(session) = state.session.clone() else {
            return false;
        };

        (
            session,
            state.record.take(),
            state.parked.take(),
            state.encrypter.clone(),
        )
    };

    let (session, record, parked, encrypter) = taken;
    let was_impersonating = parked.is_some();

    // First, matching the PHP package's listener, reported rather than
    // returned so the session record still ends.
    if let (Some(parked), Some(encrypter)) = (parked, encrypter.as_ref())
        && let Err(error) = impersonation::signed_out_of::<U>(parked, &session, encrypter).await
    {
        laravel::report(error);
    }

    let mut revoke_failed = false;

    if let Some(id) = record {
        let result = async {
            if !sessions::find(&id)
                .await?
                .is_some_and(|record| record.revoked_at.is_none() && record.replaced_by.is_none())
            {
                return Ok(());
            }

            sessions::end(&id, EndReason::LoggedOut, unix_now()).await?;

            Ok::<(), laravel::Error>(())
        }
        .await;

        if let Err(error) = result {
            laravel::report(error);
            revoke_failed = true;
        }
    }

    session.forget(sessions::KEY);
    remember::bind(&session, false);
    crate::assurance::flush(&session);

    revoke_failed && current_device_user.is_some() && !was_impersonating
}

/// Dispatch `laravel::auth::events::LoginFailed<U>` alongside Keyring's
/// `FactorFailed<U>`, carrying only the user (when found) and the login name,
/// never the password or code. Reported if the application's listener fails
/// ([`announce`]), so a refused sign in is still answered as one.
async fn forward_failed<U>(event: Event<events::FactorFailed<U>>) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
{
    let login = event
        .username
        .clone()
        .or_else(|| {
            event
                .user
                .as_ref()
                .and_then(ReceivesMail::mail_address)
                .map(|address| address.email().to_owned())
        })
        .unwrap_or_default();

    announce(LoginFailed {
        user: event.user.clone(),
        login,
    })
    .await;

    Ok(())
}

/// Dispatch `laravel::auth::events::LoginThrottled` alongside Keyring's
/// `Lockout`.
async fn forward_lockout(event: Event<events::Lockout>) -> laravel::Result<()> {
    let ip = crate::security_log::current_ip()
        .await
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let retry_after = ExactDuration::from(Duration::from_secs(event.retry_after.unwrap_or(0)));

    announce(LoginThrottled {
        login: String::new(),
        ip,
        retry_after,
    })
    .await;

    Ok(())
}

/// Dispatch `laravel::auth::events::PasswordReset<U>` alongside Keyring's
/// `PasswordReset<U>`.
async fn forward_password_reset<U>(event: Event<events::PasswordReset<U>>) -> laravel::Result<()>
where
    U: Authenticatable,
{
    announce(LaravelPasswordReset {
        user: event.user.clone(),
    })
    .await;

    Ok(())
}
