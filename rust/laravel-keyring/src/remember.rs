//! "Remember me", as the PHP package carries it: laravel-rust's remember
//! cookie signs the browser back in, and a cookie of Keyring's own names
//! the session record it was ticked for, so it can only bring that session
//! back, and only while the record lasts.
//!
//! laravel-rust's cookie holds the user's remember token, the same in every
//! browser they ticked it in, and nothing on the server makes it run out.
//! Keyring's, `remembered_session` (prefixed over HTTPS as the device cookie
//! is), names one record, works once and is replaced: the session moves to
//! a new record with a new cookie, so a copy of the pair brings nothing back
//! and gives itself away when it's tried ([`RememberMeReused`](crate::events::RememberMeReused)).
//! [`AuthenticateSession`](crate::http::AuthenticateSession) does the
//! carrying on.

use laravel::db;
use laravel::http::Request;
use laravel::session::Session;

use crate::config::KeyringConfig;
use crate::cookies::{self, QueuedCookies, Sent};
use crate::sessions::{self, Record};

/// Marks a request whose answer leaves the browser's `remembered_session`
/// cookie as it is, whatever its session says: one that lost the race to
/// end an impersonation another of the browser's requests ended, whose
/// copy of the session is a stale one.
#[derive(Debug, Clone, Default)]
pub(crate) struct LeaveAlone(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl LeaveAlone {
    pub(crate) fn leave(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn left(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Set on a session "remember me" may bring back, as the PHP package's
/// `Sessions::REMEMBERED`.
pub(crate) const REMEMBERED: &str = "keyring.remembered";

/// The cookie's name without a prefix: for what it does, not for Keyring.
const COOKIE: &str = "remembered_session";

/// The cookie's name: `sessions.remember_cookie`, or `remembered_session`
/// with the prefix the app's setup allows.
pub(crate) fn cookie_name(config: &KeyringConfig) -> String {
    cookies::name(config.sessions.remember_cookie.as_deref(), COOKIE)
}

/// Note whether the session the browser is on may be brought back by
/// "remember me", as the PHP package's `bind()`. The cookie that names its
/// record follows at the end of the request ([`sync`]).
pub(crate) fn bind(session: &Session, remembered: bool) {
    if remembered {
        session.put(REMEMBERED, true);
    } else {
        session.forget(REMEMBERED);
    }
}

/// Whether the session may be brought back by "remember me", or, with no
/// record yet, was signed in by it.
pub(crate) fn marked(session: &Session) -> bool {
    session.get::<bool>(REMEMBERED) == Some(true)
}

/// The record ID the browser's cookie names, under today's name or the one
/// from before the app was served over HTTPS: 40 characters, or none.
pub(crate) fn held(request: &Request, config: &KeyringConfig) -> Option<String> {
    let name = cookie_name(config);

    request
        .cookie(&name)
        .or_else(|| cookies::earlier(request, &name))
        .filter(|id| id.len() == 40)
}

/// The record this browser's "remember me" belongs to, if there still is
/// one, as the PHP package's `Sessions::remembered()`. Another guard's
/// record doesn't count: its users can have the same IDs.
pub(crate) async fn remembered(
    request: &Request,
    config: &KeyringConfig,
) -> laravel::Result<Option<Record>> {
    let Some(id) = held(request, config) else {
        return Ok(None);
    };

    let guard = db::query!("SELECT guard FROM keyring_sessions WHERE id = {id}")
        .scalar::<String>()
        .await?;

    if guard.as_deref() != Some(config.guard.as_str()) {
        return Ok(None);
    }

    sessions::find(&id).await
}

/// Keep the browser's cookie in step with its session at the end of a
/// request: one that may be brought back gets a cookie naming the record
/// it's on now, whenever that has changed (a sign in, a step-up, "remember
/// me" carrying it on), lasting as long as the record; one that may not
/// has the cookie taken back, as signing out does in the PHP package.
pub(crate) async fn sync(
    session: &Session,
    held: Option<&str>,
    sent: &Sent,
    queued: &QueuedCookies,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let name = cookie_name(config);

    // The browser's cookie is the impersonator's while it impersonates
    // someone, and names their parked session: it's left as it is, and
    // moves with their record when they come back.
    if crate::impersonation::active(session) {
        return Ok(());
    }

    let current = session
        .get::<String>(sessions::KEY)
        .filter(|_| session.get::<bool>(REMEMBERED) == Some(true));

    let Some(current) = current else {
        if held.is_some() {
            cookies::forget(queued, sent, &name);
        }

        return Ok(());
    };

    // Under today's name, naming the record: nothing to change.
    if held == Some(current.as_str()) && sent.has(&name) {
        return Ok(());
    }

    let Some(record) = sessions::find(&current).await? else {
        return Ok(());
    };
    let left = record.expires_at - crate::login::unix_now();
    // In whole minutes, at least one, as the PHP package queues it.
    let minutes = u64::try_from(left.max(1)).unwrap_or(1).div_ceil(60).max(1);

    cookies::queue(
        queued,
        sent,
        &name,
        current,
        std::time::Duration::from_secs(minutes * 60),
    );

    Ok(())
}
