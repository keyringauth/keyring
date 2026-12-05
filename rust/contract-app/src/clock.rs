//! The X-Keyring-Test-Clock header: a request with it runs as if it were
//! that many seconds later. See contract/README.md, and the PHP contract
//! app's MoveClock middleware, which this mirrors.

use std::sync::OnceLock;
use std::time::Duration;

use laravel::Application;
use laravel::http::{Json, Middleware, Next, Request, Response, StatusCode};
use laravel::time::Timestamp;
use serde_json::json;
use tokio::sync::Mutex;

const HEADER: &str = "x-keyring-test-clock";

/// The application, for its clock. Laravel for Rust keeps one clock per
/// application, and only the `Application` handle can move it, so the
/// binary keeps a clone here before it serves.
pub static APP: OnceLock<Application> = OnceLock::new();

/// Moves the application's clock for a request that asks, and back after.
///
/// Laravel for Rust has no clock per request, so this moves the clock for the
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
        let Some(value) = request.header(HEADER) else {
            return Ok(next.run(request).await);
        };

        let Some(seconds) = seconds(value) else {
            let body = json!({ "message": "The clock header must be a whole number of seconds, 0 to 999999999." });

            return Ok(Response::new(Json(body)).with_status(StatusCode::BAD_REQUEST));
        };

        let Some(app) = APP.get() else {
            return Ok(next.run(request).await);
        };

        let _moved = self.moved.lock().await;
        let later = Timestamp::now()
            .checked_add(Duration::from_secs(seconds))
            .map_err(|error| laravel::Error::msg(error.to_string()))?;

        app.travel_to(later);

        // Back to the real time however the request ends, a client that
        // hangs up included: dropping the future drops the guard.
        let _back = TravelBack(app);

        Ok(next.run(request).await)
    }
}

/// Puts the application's clock back when dropped.
struct TravelBack<'a>(&'a Application);

impl Drop for TravelBack<'_> {
    fn drop(&mut self) {
        self.0.travel_back();
    }
}

/// The header's seconds: a plain whole number, 0 to 999,999,999, of one to
/// nine digits with no sign, fraction or exponent. Anything else is `None`.
fn seconds(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 9 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_a_plain_whole_number_of_seconds() {
        assert_eq!(seconds("0"), Some(0));
        assert_eq!(seconds("960"), Some(960));
        assert_eq!(seconds("999999999"), Some(999_999_999));
        assert_eq!(seconds("000000960"), Some(960));
    }

    #[test]
    fn anything_else_is_refused() {
        for value in [
            "960.5",
            "-5",
            "+960",
            "1e3",
            "",
            "0x10",
            "soon",
            "1000000000",
            " 960",
        ] {
            assert_eq!(seconds(value), None, "[{value}]");
        }
    }
}
