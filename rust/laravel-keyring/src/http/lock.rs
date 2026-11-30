//! The middleware that runs ahead of the session: the session lock, and
//! ending a sign in's record when its session can't be saved.

use std::time::Duration;

use laravel::cache::{self, LockTimeout};
use laravel::http::{Method, Middleware, Next, Request, Response};

use super::BLOCKING;
use crate::login::{SignInRecord, unix_now};
use crate::sessions::{self, EndReason};

/// How long the lock is held at most, and how long a request waits for it:
/// Laravel's `block()` defaults, `session.block_lock_seconds` and
/// `session.block_wait_seconds`.
const LOCK_FOR: Duration = Duration::from_secs(10);
const WAIT_FOR: Duration = Duration::from_secs(10);

/// How often a waiting request tries the lock again, as Laravel's
/// `StartSession` does.
const BETWEEN_ATTEMPTS: Duration = Duration::from_millis(50);

/// The PHP package's `->block()`: the routes Keyring lists take a lock on
/// the session, keyed on the session cookie, so two requests with one
/// session ID run one after the other. Without it, two requests could each
/// spend the same state, or one write back a stale copy over the other's.
///
/// It runs ahead of `StartSession`, so the second request reads the session
/// only once the first has saved it. [`KeyringServiceProvider`](crate::KeyringServiceProvider)
/// puts it there, in the `web` group. The lock lives in the default cache
/// store, which has to support locks; the `memory` store is one process's
/// alone.
///
/// A request that can't take the lock within 10 seconds fails with a server
/// error, as the PHP package's does unless the app renders Laravel's
/// `LockTimeoutException` itself. laravel-rust would answer its own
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
        let blocks = request.current_route().is_some_and(|route| {
            BLOCKING
                .iter()
                .any(|(blocking, uri)| method == blocking && route.uri() == *uri)
        });

        // A browser with no session yet gets one with a new random ID, which
        // nothing else can be using.
        let session = laravel::config().session.cookie.clone();
        let Some(id) = request
            .cookie(&session)
            .filter(|id| id.len() == 40 && id.bytes().all(|byte| byte.is_ascii_alphanumeric()))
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

        let response = next.run(request).await;

        if response.status().is_server_error()
            && let Some(id) = record.take()
        {
            sessions::end(&id, EndReason::Revoked, unix_now()).await?;
        }

        Ok(response)
    }
}
