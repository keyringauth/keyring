//! The middleware that runs ahead of the session: the session lock, and
//! ending a sign in's record when its session can't be saved.

use std::time::Duration;

use laravel::cache::{self, LockTimeout};
use laravel::config::session::Driver;
use laravel::http::{Method, Middleware, Next, Request, Response, header};
use laravel::session::Session;
use serde::Deserialize;

use super::BLOCKING;
use crate::impersonation::LeftToAnother;
use crate::login::{SignInRecord, unix_now};
use crate::sessions::{self, EndReason};

/// How long the lock is held at most, and how long a request waits for it:
/// Laravel's `block()` defaults, `session.block_lock_seconds` and
/// `session.block_wait_seconds`, but for a second and one more attempt
/// longer. The `database` cache store rounds a lock's expiry up to
/// `DB_TIME_PRECISION`, a whole second at its coarsest, and the last attempt
/// comes up to [`BETWEEN_ATTEMPTS`] before the wait runs out, so a lock
/// nobody let go of (its process died) could outlive a 10 second wait, and
/// the request after it would fail where waiting a moment longer finds it
/// free.
const LOCK_FOR: Duration = Duration::from_secs(10);
const WAIT_FOR: Duration = LOCK_FOR
    .saturating_add(Duration::from_secs(1))
    .saturating_add(BETWEEN_ATTEMPTS);

/// How often a waiting request tries the lock again, as Laravel's
/// `StartSession` does. The lock on a user's sessions tries as often.
pub(crate) const BETWEEN_ATTEMPTS: Duration = Duration::from_millis(50);

/// The PHP package's `->block()`: the routes Keyring lists, and the
/// application's own in `sessions.block`, take a lock on
/// the session, keyed on the session cookie, so two requests with one
/// session ID run one after the other. A bearer token's session is put in
/// the session cookie's place first ([`BearerSession`](super::BearerSession)),
/// so it's keyed on that session's ID too. Without it, two requests could each
/// spend the same state, or one write back a stale copy over the other's.
///
/// It runs ahead of `StartSession`, so the second request reads the session
/// only once the first has saved it. [`KeyringServiceProvider`](crate::KeyringServiceProvider)
/// puts it there, in the `web` group. The lock lives in the default cache
/// store, which has to support locks; the `memory` store is one process's
/// alone.
///
/// It's keyed on the session's ID on every driver, as Laravel's is. The
/// `cookie` driver keeps the ID inside the session cookie, with the data, so
/// it's read from there. Two requests sent with the same cookie then take
/// turns, but each still carries its own copy of the data, so the second
/// doesn't see what the first wrote: the record each moves to is what stops
/// a copy carrying on.
///
/// A request that can't take the lock within 11 seconds fails with a server
/// error, as the PHP package's does unless the app renders Laravel's
/// `LockTimeoutException` itself. Laravel for Rust would answer its own
/// `LockTimeout` with a `423`, which a Keyring client reads as a step-up
/// the request needs, so it's turned into a plain error here.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockSession;

impl Middleware for BlockSession {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        // A HEAD request runs the GET route's handler, so it reads the same
        // state and takes the same lock.
        let method = match request.method() {
            &Method::HEAD => &Method::GET,
            method => method,
        };
        // A browser with no session yet gets one with a new random ID, which
        // nothing else can be using.
        let config = laravel::config();
        let own = &config
            .section::<crate::config::KeyringConfig>()
            .sessions
            .block;
        // Keyring's own are registered under `prefix`, or in a group of the
        // application's own with a prefix of its own.
        let prefix = &config.section::<crate::config::KeyringConfig>().prefix;
        let blocks = request.current_route().is_some_and(|route| {
            BLOCKING.iter().any(|(blocking, uri)| {
                method == blocking
                    && crate::urls::is_route(
                        route.uri(),
                        route.handler(),
                        &crate::urls::path_in(prefix, uri),
                    )
            }) || own
                .iter()
                .any(|(blocking, uri)| method == blocking && route.uri() == uri)
        });
        let Some(id) = request
            .cookie(&config.session.cookie)
            .and_then(|cookie| session_id(&config.session.driver, cookie))
            .filter(|_| blocks)
        else {
            return Ok(next.run(request).await);
        };

        let lock =
            cache::lock(&format!("session:{id}"), LOCK_FOR)?.between_attempts(BETWEEN_ATTEMPTS);

        // The lock is released when the request ends, or when it's dropped
        // before it does, as by a client that hangs up.
        let locked = lock
            .block(WAIT_FOR)
            .get(|| async move { Ok(next.run(request).await) })
            .await;

        match locked {
            Err(error) if error.is::<LockTimeout>() => Err(laravel::Error::msg(format!(
                "the session lock wasn't free within {} seconds",
                WAIT_FOR.as_secs()
            ))),
            locked => locked,
        }
    }
}

/// The session's ID from its cookie, as `StartSession` reads it: the cookie
/// itself, or with the `cookie` driver, the `id` in the session it holds.
/// `None` for anything that isn't a session ID.
fn session_id(driver: &Driver, cookie: String) -> Option<String> {
    #[derive(Deserialize)]
    struct CookieSession {
        id: String,
    }

    let id = match driver {
        Driver::Cookie => serde_json::from_str::<CookieSession>(&cookie).ok()?.id,
        _ => cookie,
    };

    is_session_id(&id).then_some(id)
}

/// Whether `id` is one `StartSession` would take for a session's ID.
pub(super) fn is_session_id(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Ends a sign in's record when the request fails after it was written, as
/// when the session can't be saved. The session is saved after the handler
/// returns, and a session that wasn't saved never reaches the browser, so
/// the record would otherwise be left listed with nobody on it. It runs
/// ahead of `StartSession` to see that, next to [`BlockSession`].
#[derive(Debug, Clone, Copy, Default)]
pub struct EndUnsavedSignIns;

impl Middleware for EndUnsavedSignIns {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let record = SignInRecord::default();
        request.extensions_mut().insert(record.clone());
        let left = LeftToAnother::arrived();
        request.extensions_mut().insert(left.clone());

        let mut response = next.run(request).await;

        if response.status().is_server_error()
            && let Some(id) = record.take()
        {
            sessions::end(&id, EndReason::Revoked, unix_now()).await?;
        }

        if left.left() {
            take_off_session_cookies(&mut response);
            // Nor is it handed out as a bearer token (`BearerTokens`), as
            // the PHP package passes `saved: false`.
            response.extensions_mut().remove::<Session>();
        }

        Ok(response)
    }
}

/// Take the session's cookie and its XSRF token off the answer to a request
/// that left the browser's session to another ([`LeftToAnother`]), as the
/// PHP package's `SkipsReplacedSessions::removeCookies()`. `StartSession`
/// saved the new, empty session it was given, which nothing will send for.
fn take_off_session_cookies(response: &mut Response) {
    let session = &laravel::config().session.cookie;
    let headers = response.headers_mut();
    let kept: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|value| {
            let name = value
                .to_str()
                .ok()
                .and_then(|cookie| cookie.split_once('='))
                .map(|(name, _)| name.trim());

            name != Some(session.as_str()) && name != Some("XSRF-TOKEN")
        })
        .cloned()
        .collect();

    headers.remove(header::SET_COOKIE);
    for value in kept {
        headers.append(header::SET_COOKIE, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_is_keyed_on_the_session_id_whichever_driver_keeps_it() {
        let id = "a".repeat(40);

        assert_eq!(session_id(&Driver::Memory, id.clone()), Some(id.clone()));
        assert_eq!(
            session_id(
                &Driver::Cookie,
                format!(r#"{{"id":"{id}","data":{{}},"expires":1}}"#)
            ),
            Some(id.clone())
        );
        // What another driver's cookie holds isn't a session in a cookie.
        assert_eq!(session_id(&Driver::Cookie, id), None);
        assert_eq!(session_id(&Driver::Database, "short".to_owned()), None);
        assert_eq!(
            session_id(&Driver::Cookie, r#"{"id":"../../etc"}"#.to_owned()),
            None
        );
    }
}
