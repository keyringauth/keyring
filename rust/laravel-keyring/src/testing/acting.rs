//! Acting as a signed-in user who proved something, as the PHP package's
//! `InteractsWithKeyring`, with Laravel for Rust's test requests.

use laravel::testing::{TestRequest, TestResponse};
use serde_json::{Map, Value, json};

use super::factory::TestAuthenticator;
use crate::api::Assurance;
use crate::login::{Factor, Proof};

/// What a session pretends to have proved, and when: the PHP package's
/// `withAssurance()`, `verifiedWith()` and `freshAt()` chained, for
/// [`InteractsWithKeyring::with_proofs`].
///
/// ```no_run
/// # use laravel::testing::prelude::*;
/// # async fn test<U: laravel::auth::Authenticatable>(app: Application, user: U) {
/// use laravel_keyring::Assurance;
/// use laravel_keyring::testing::{InteractsWithKeyring, Proofs};
/// use laravel::time::ToSpan;
///
/// let an_hour_ago = laravel::now().checked_sub(1.hour()).unwrap();
///
/// app.delete("/account")
///     .acting_as(&user)
///     .with_proofs(Proofs::level(Assurance::Aal2).fresh_at(an_hour_ago))
///     .header("accept", "application/json")
///     .await
///     .assert_status(423);
/// # }
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct Proofs {
    level: Assurance,
    with: Vec<Proof>,
    at: Option<i64>,
}

impl Default for Proofs {
    /// A password, now: AAL1, as the PHP package's level starts.
    fn default() -> Self {
        Self::level(Assurance::Aal1)
    }
}

impl Proofs {
    /// Enough to reach the level: a password for AAL1, a password and an
    /// authenticator app's code for AAL2, and an attested security key that
    /// verified the user for AAL3. [`Assurance::None`] proves nothing.
    pub fn level(level: Assurance) -> Self {
        Self {
            level,
            with: Vec::new(),
            at: None,
        }
    }

    /// The password and each of these authenticators, for code that looks
    /// up which authenticator a session verified, such as a confirm of an
    /// email change for an established second factor. The level is
    /// whatever they reach, so a password and an app give AAL2.
    pub fn verified_with(authenticators: &[&TestAuthenticator]) -> Self {
        Self {
            level: Assurance::Aal1,
            with: authenticators
                .iter()
                .map(|authenticator| authenticator.proof.clone())
                .collect(),
            at: None,
        }
    }

    /// Have it all proved at this time, which matters for a fresh
    /// verification. Without it, it was proved as the request is made.
    pub fn fresh_at(mut self, at: impl Into<laravel::time::Timestamp>) -> Self {
        self.at = Some(at.into().as_second());
        self
    }

    /// The proofs, stamped with when.
    fn proofs(&self) -> Vec<Proof> {
        let at = self.at.unwrap_or_else(crate::login::unix_now);
        let password = Proof::new(Factor::Password);

        let proved = if self.with.is_empty() {
            match self.level {
                Assurance::None => Vec::new(),
                Assurance::Aal1 => vec![password],
                Assurance::Aal2 => vec![password, Proof::new(Factor::Totp)],
                Assurance::Aal3 => vec![Proof {
                    user_verified: true,
                    phishing_resistant: true,
                    device_bound: true,
                    attested: true,
                    ..Proof::new(Factor::SecurityKey)
                }],
            }
        } else {
            std::iter::once(password)
                .chain(self.with.iter().cloned())
                .collect()
        };

        proved
            .into_iter()
            .map(|proof| Proof { at, ..proof })
            .collect()
    }

    /// The session values that hold them, as Keyring keeps them.
    pub fn session(&self) -> Value {
        let verified: Map<String, Value> = self
            .proofs()
            .iter()
            .filter_map(crate::assurance::entry)
            .collect();

        json!({ (crate::assurance::KEY): verified })
    }
}

/// Test request methods for a signed-in user who proved something, as the
/// PHP package's `InteractsWithKeyring`, for Laravel for Rust's
/// [`TestRequest`]. Chain them after `acting_as`:
///
/// ```no_run
/// # use laravel::testing::prelude::*;
/// # async fn test<U: laravel::auth::Authenticatable>(app: Application, user: U) {
/// use laravel_keyring::Assurance;
/// use laravel_keyring::testing::InteractsWithKeyring;
///
/// app.get("/billing")
///     .acting_as(&user)
///     .with_assurance(Assurance::Aal2)
///     .await
///     .assert_ok();
/// # }
/// ```
///
/// A plain `acting_as(&user)` proves nothing, so routes behind
/// [`RequireFreshVerification`](crate::http::RequireFreshVerification),
/// including Keyring's own routes for managing sign-in methods, ask for
/// step-up: a JSON request gets a `423`, and any other is redirected to the
/// confirm page. A user with only a password also needs the password to
/// add their first second factor.
///
/// Each sets the session's proofs afresh, so to chain a level or
/// authenticators with a time, use [`with_proofs`](Self::with_proofs) and
/// [`Proofs::fresh_at`].
pub trait InteractsWithKeyring: Sized {
    /// Pretend the session proved enough to reach the level, just now.
    #[must_use]
    fn with_assurance(self, level: Assurance) -> Self {
        self.with_proofs(Proofs::level(level))
    }

    /// Pretend the session verified the password and these authenticators,
    /// just now.
    #[must_use]
    fn verified_with(self, authenticators: &[&TestAuthenticator]) -> Self {
        self.with_proofs(Proofs::verified_with(authenticators))
    }

    /// Pretend the session proved what `proofs` says.
    #[must_use]
    fn with_proofs(self, proofs: Proofs) -> Self;
}

impl InteractsWithKeyring for TestRequest {
    fn with_proofs(self, proofs: Proofs) -> Self {
        self.with_session(proofs.session())
    }
}

/// The code an authenticator app would show now on the application's
/// clock, as the PHP package's `totpCode()`, with the digest it was set up
/// with. `step` moves the time on by that many 30 second steps. Each code
/// works once, as in real life, so to use the same app again in a test,
/// travel 30 seconds or pass a later step.
///
/// # Panics
///
/// When the authenticator isn't an authenticator app.
#[track_caller]
pub fn totp_code(authenticator: &TestAuthenticator, step: i64) -> String {
    let secret = authenticator
        .secret
        .as_deref()
        .expect("only an authenticator app has codes");
    let algorithm = crate::login::totp::Algorithm::of(&authenticator.meta)
        .expect("the authenticator app's digest is SHA-1, SHA-256 or SHA-512");

    code(secret, algorithm, step)
}

/// The code an authenticator app set up with this base32 secret would show
/// now, with this digest (`sha1`, `sha256` or `sha512`).
///
/// # Panics
///
/// When the digest is none of those, or the secret isn't base32.
#[track_caller]
pub fn totp_code_for_secret(secret: &str, algorithm: &str, step: i64) -> String {
    let meta = Map::from_iter([("algorithm".to_owned(), Value::from(algorithm))]);
    let algorithm =
        crate::login::totp::Algorithm::of(&meta).expect("the digest is sha1, sha256 or sha512");

    code(secret, algorithm, step)
}

#[track_caller]
fn code(secret: &str, algorithm: crate::login::totp::Algorithm, step: i64) -> String {
    let key = crate::login::totp::base32_decode(secret).expect("the secret is base32");
    let now = crate::login::totp::timestep(crate::login::unix_now());

    crate::login::totp::code_at(&key, algorithm, now + step)
}

/// The validation errors a response gave, as the PHP package's
/// `sessionErrors()`: flashed to the session's `default` form for a
/// browser, or in the JSON body for a request that wants JSON.
/// Laravel for Rust's own `assert_invalid` and `assert_invalid_messages` check
/// them too; this reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionErrors(Map<String, Value>);

impl SessionErrors {
    /// The errors of a response.
    pub fn of(response: &TestResponse) -> Self {
        let mut errors = response
            .session("errors")
            .and_then(|forms| forms.get("default"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        if let Ok(Value::Object(body)) = serde_json::from_str::<Value>(&response.text())
            && let Some(Value::Object(json)) = body.get("errors")
        {
            errors.extend(json.clone());
        }

        Self(errors)
    }

    /// The field's first message, or an empty string, as a `MessageBag`'s
    /// `first()`.
    pub fn first(&self, field: &str) -> String {
        self.get(field).into_iter().next().unwrap_or_default()
    }

    /// Every message for the field.
    pub fn get(&self, field: &str) -> Vec<String> {
        self.0
            .get(field)
            .and_then(Value::as_array)
            .map(|messages| {
                messages
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The errors, by field.
    pub fn to_map(&self) -> Map<String, Value> {
        self.0.clone()
    }
}
