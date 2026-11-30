//! The X-Keyring-Test-Clock header: a request with it runs as if it were
//! that many seconds later. See contract/README.md.

use std::sync::OnceLock;
use std::time::Duration;

use laravel::Application;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::time::Timestamp;
use tokio::sync::Mutex;

const HEADER: &str = "x-keyring-test-clock";
const LONGEST: u64 = 999_999_999;

/// The application, for its clock. laravel-rust keeps one clock per
/// application, and only the `Application` handle can move it, so the
/// binary keeps a clone here before it serves.
pub static APP: OnceLock<Application> = OnceLock::new();

/// Moves the application's clock for a request that asks, and back after.
///
/// laravel-rust has no clock per request, so this moves the clock for the
/// whole application while the request runs, and a lock keeps two moved
/// requests from overlapping. A request without the header that runs at
/// the same time sees the moved clock too. The suite sends one request at
/// a time, so that never happens in a contract run.
#[derive(Debug, Default)]
pub struct MoveClock {
    moved: Mutex<()>,
}

impl Middleware for MoveClock {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(seconds) = request
            .header(HEADER)
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|seconds| *seconds <= LONGEST)
        else {
            return Ok(next.run(request).await);
        };

        let Some(app) = APP.get() else {
            return Ok(next.run(request).await);
        };

        let _moved = self.moved.lock().await;
        let later = Timestamp::now()
            .checked_add(Duration::from_secs(seconds))
            .map_err(|error| laravel::Error::msg(error.to_string()))?;

        app.travel_to(later);
        let response = next.run(request).await;
        app.travel_back();

        Ok(response)
    }
}
