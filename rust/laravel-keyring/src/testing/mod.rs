//! Helpers for an application's tests, with the `testing` feature, as the
//! PHP package's `Keyring\Testing` namespace: they let the tests exercise
//! the application's rules, such as who needs which factors and which
//! routes need step-up, without real codes, signatures or waiting. They're
//! shaped for laravel-rust's own test tooling: `#[laravel::test]`, its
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

pub(crate) mod fake;

pub use self::fake::{KeyringFake, fake};
