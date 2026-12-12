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

use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::auth::events::{
    CurrentDeviceLoggedOut, LoggedIn, LoggedOut, LoginFailed, LoginThrottled,
    PasswordReset as LaravelPasswordReset,
};
use laravel::auth::{Authenticatable, UserProvider};
use laravel::crypt::Encrypter;
use laravel::event::{Dispatcher, Event};
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::time::ExactDuration;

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
}

tokio::task_local! {
    /// Synchronous handle to the current request's [`RequestAuth`] cell while
    /// inside `AuthenticateSession`, so synchronous helpers (`sessions::put_record`,
    /// impersonation parking) stay in step with the async event listeners.
    static CURRENT: Arc<Mutex<RequestAuth>>;
}

async fn current() -> Arc<Mutex<RequestAuth>> {
    laravel::once(|| async { Arc::new(Mutex::new(RequestAuth::default())) }).await
}

fn lock(cell: &Mutex<RequestAuth>) -> std::sync::MutexGuard<'_, RequestAuth> {
    cell.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Register Keyring's listeners for Laravel for Rust's authentication events
/// and forward Keyring's own `FactorFailed`, `Lockout` and `PasswordReset`.
pub(crate) fn listen<P>(events: &mut Dispatcher)
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    events
        .listen_at_dispatch(on_logged_in::<P::User>)
        .listen_at_dispatch(on_logged_out::<P::User>)
        .listen_at_dispatch(on_current_device_logged_out::<P>)
        .listen(forward_failed::<P::User>)
        .listen(forward_lockout)
        .listen(forward_password_reset::<P::User>);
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

    CURRENT.scope(cell, work).await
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
pub(crate) fn note_record(id: Option<&str>) {
    let _ = CURRENT.try_with(|cell| {
        lock(cell).record = id.map(str::to_owned);
    });
}

/// Keep the active parked impersonation in sync with the request cell.
pub(crate) fn note_parked(parked: Option<Parked>) {
    let _ = CURRENT.try_with(|cell| {
        lock(cell).parked = parked;
    });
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
///   clearing stale assurance proofs.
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

        (session, visit, previous, parked, encrypter)
    };

    let (session, visit, previous, parked, encrypter) = action;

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
    register(&session, &config, &event.user, &visit, event.remember).await?;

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
/// never the password or code.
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

    laravel::event::dispatch(LoginFailed {
        user: event.user.clone(),
        login,
    })
    .await
}

/// Dispatch `laravel::auth::events::LoginThrottled` alongside Keyring's
/// `Lockout`.
async fn forward_lockout(event: Event<events::Lockout>) -> laravel::Result<()> {
    let ip = crate::security_log::current_ip()
        .await
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let retry_after = ExactDuration::from(Duration::from_secs(event.retry_after.unwrap_or(0)));

    laravel::event::dispatch(LoginThrottled {
        login: String::new(),
        ip,
        retry_after,
    })
    .await
}

/// Dispatch `laravel::auth::events::PasswordReset<U>` alongside Keyring's
/// `PasswordReset<U>`.
async fn forward_password_reset<U>(event: Event<events::PasswordReset<U>>) -> laravel::Result<()>
where
    U: Authenticatable,
{
    laravel::event::dispatch(LaravelPasswordReset {
        user: event.user.clone(),
    })
    .await
}
