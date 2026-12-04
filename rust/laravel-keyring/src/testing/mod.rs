//! Helpers for an application's tests, with the `testing` feature, as the
//! PHP package's `Keyring\Testing` namespace: they let the tests exercise
//! the application's rules, such as who needs which factors and which
//! routes need step-up, without real codes, signatures or waiting. They're
//! shaped for Laravel for Rust's own test tooling: `#[laravel::test]`, its
//! [`TestRequest`](laravel::testing::TestRequest) and
//! [`TestResponse`](laravel::testing::TestResponse), and its HTTP client's
//! fake.
//!
//! Add the feature to the application's dev-dependencies only:
//!
//! ```toml
//! [dev-dependencies]
//! laravel-keyring = { version = "...", features = ["testing"] }
//! ```
//!
//! - [`fake`] decides factor checks, and [`KeyringFake`] asserts which
//!   were made.
//! - [`InteractsWithKeyring`] acts as a user who proved something, with
//!   [`Proofs`] for a level, real authenticators and a time.
//! - [`instant_timebox`] has refusals answer at once.
//! - [`AuthenticatorFactory`] adds authenticator rows for a user, and
//!   [`totp_code`] gives an authenticator app's code.
//! - [`SessionErrors`] reads the validation errors a response gave.
//! - [`VirtualAuthenticator`] answers Keyring's WebAuthn options with real
//!   signed responses, and [`VirtualManufacturer`] makes keys that attest.
//! - [`FakeIdentityProvider`] stands in for an identity provider, with
//!   really signed ID tokens.
//! - [`KeyringConformance`] checks the application's own setup still keeps
//!   Keyring's guarantees.

pub(crate) mod acting;
mod conformance;
pub(crate) mod factory;
pub(crate) mod fake;
pub(crate) mod idp;
pub(crate) mod timebox;
pub(crate) mod virtual_key;
mod x509;

pub use self::acting::{
    InteractsWithKeyring, Proofs, SessionErrors, totp_code, totp_code_for_secret,
};
pub use self::conformance::{Check, ConformanceReport, KeyringConformance, Outcome};
pub use self::factory::{AuthenticatorFactory, RECOVERY_CODES, TestAuthenticator};
pub use self::fake::{KeyringFake, fake};
pub use self::idp::{FakeIdentityProvider, SigningAlgorithm};
pub use self::timebox::{InstantTimebox, instant_timebox};
pub use self::virtual_key::{AttestationFormat, VirtualAuthenticator, VirtualManufacturer};
