//! Why Keyring refused, as the PHP package's `RefusalReason`: the `reason`
//! its 422 and 429 JSON answers carry beside `message` and `errors`, so a
//! frontend can tell a throttle from a lockout or a wrong password without
//! reading the wording.
//!
//! A refusal is an `InvalidInput` (or the rate limiter's `TooManyAttempts`)
//! like any other, so a browser's form still gets its errors back. Its
//! reason is noted in the request's hidden context with its message, and the
//! renderers here add it to the JSON of the error with that message. An
//! application's own renderers for those types still come first.

use laravel::errors::Errors;
use laravel::http::{IntoResponse, Json, Request, StatusCode};
use laravel::rate_limit::TooManyAttempts;
use laravel::validation::InvalidInput;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Why Keyring refused, as the PHP package's `RefusalReason`, which a
/// refusal's JSON carries as `reason`. It serializes as that string, such
/// as `"throttled"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The username and password, or the first factor, matched no account.
    InvalidCredentials,
    /// The answer to a step, a confirm or an enrollment was wrong.
    InvalidProof,
    /// Too many wrong codes for one sign in or enrollment.
    TooManyCodes,
    /// The sign in, step-up or enrollment ran out of time: start again.
    Expired,
    /// A rate limit refused it, for a while.
    Throttled,
    /// Too many failures in a row: a password reset lets the user in again.
    AccountLocked,
    /// Too many failures in a row on one sign-in method, which has to be
    /// set up again.
    FactorLocked,
    /// The account needs a sign-in method the application doesn't have.
    Unavailable,
}

/// The hidden context key a refusal's reason is noted under.
const NOTED: &str = "keyring.refusal";

/// A reason, with the message of the refusal it's for.
#[derive(Serialize, Deserialize)]
struct Noted {
    reason: RefusalReason,
    message: String,
}

/// Note why the request is refused with this message, for the renderers.
/// Outside a request there's nothing to answer, so nothing is noted.
pub(crate) fn note(reason: RefusalReason, message: &str) {
    if laravel::context::Context::current().is_some() {
        laravel::context::add_hidden(
            NOTED,
            Noted {
                reason,
                message: message.to_owned(),
            },
        );
    }
}

impl RefusalReason {
    /// The reason as the JSON says it, such as `throttled`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidProof => "invalid_proof",
            Self::TooManyCodes => "too_many_codes",
            Self::Expired => "expired",
            Self::Throttled => "throttled",
            Self::AccountLocked => "account_locked",
            Self::FactorLocked => "factor_locked",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Why Keyring refused with this error, for a renderer of your own for
/// `InvalidInput` or `TooManyAttempts`, which comes ahead of Keyring's and
/// so leaves the reason out unless it adds it. `None` for an error Keyring
/// didn't refuse with in this request, such as ordinary validation.
pub fn refusal_reason(error: &(dyn std::error::Error + 'static)) -> Option<RefusalReason> {
    noted(&error.to_string())
}

/// The reason noted for the refusal with this message.
fn noted(message: &str) -> Option<RefusalReason> {
    laravel::context::get_hidden::<Noted>(NOTED)
        .filter(|noted| noted.message == message)
        .map(|noted| noted.reason)
}

/// Answer JSON for a refusal Keyring noted a reason for as the framework
/// would, with the reason.
pub(crate) fn render(errors: &mut Errors) {
    errors.render(|invalid: &InvalidInput, request: &Request, status| {
        let message = invalid.to_string();
        let reason = noted(&message).filter(|_| request.expects_json())?;

        Some(
            (
                status,
                Json(json!({ "message": message, "errors": invalid, "reason": reason })),
            )
                .into_response(),
        )
    });
    errors.render(|refused: &TooManyAttempts, request: &Request, _| {
        let message = refused.to_string();
        let reason = noted(&message).filter(|_| request.expects_json())?;
        let wait: std::time::Duration = *refused.retry_after();
        let seconds = u64::try_from(wait.as_millis().div_ceil(1_000))
            .unwrap_or(u64::MAX)
            .max(1);
        let reset = u64::try_from(laravel::now().timestamp().as_second())
            .unwrap_or_default()
            .saturating_add(seconds);

        Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "message": message, "reason": reason })),
            )
                .into_response()
                .with_headers([
                    ("retry-after", seconds.to_string()),
                    ("x-ratelimit-limit", refused.limit().to_string()),
                    ("x-ratelimit-remaining", "0".to_owned()),
                    ("x-ratelimit-reset", reset.to_string()),
                ]),
        )
    });
}
