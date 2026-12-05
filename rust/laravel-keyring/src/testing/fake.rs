//! Factor checks decided by the test, as the PHP package's `Keyring::fake()`
//! and `KeyringFake`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::Application;

/// Decides factor checks in tests without real codes or signatures, so an
/// application's tests exercise its own rules rather than WebAuthn's, as
/// the PHP package's `KeyringFake`. Made with [`fake`].
///
/// - A factor it passes verifies with whatever is posted, even nothing:
///   its rules are skipped.
/// - A factor it fails always fails.
/// - Any factor it isn't told about is checked for real.
/// - Passing `sso` skips the provider's part, so no
///   `ProviderIdentityAccepted` is dispatched, and the verification has no
///   provider `amr` or `acr`. Use a
///   [`FakeIdentityProvider`](super::FakeIdentityProvider) to test those.
///
/// Identifying the user still happens for real: posting an unknown address
/// to `/login` fails even when `password` passes, and a passkey sign in
/// still needs an answer naming one of the user's passkeys. Rate limiting,
/// devices, risk and the policy all run as normal.
///
/// It also notes every factor check made once the account is known, faked
/// or real, for its assertions. A factor checked inside a request that does
/// something else, such as the password that adds a first second factor, is
/// checked for real and not noted, as in the PHP package.
#[derive(Debug, Default)]
pub struct KeyringFake {
    decisions: Mutex<HashMap<String, bool>>,
    checks: Mutex<Vec<(String, bool)>>,
}

impl KeyringFake {
    /// Pass these factors, by key, such as `totp` or `security-key`.
    pub fn pass<S: AsRef<str>>(&self, factors: impl IntoIterator<Item = S>) -> &Self {
        self.decide(factors, true)
    }

    /// Fail these factors, by key.
    pub fn fail<S: AsRef<str>>(&self, factors: impl IntoIterator<Item = S>) -> &Self {
        self.decide(factors, false)
    }

    fn decide<S: AsRef<str>>(&self, factors: impl IntoIterator<Item = S>, passes: bool) -> &Self {
        let mut decisions = self
            .decisions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        for factor in factors {
            decisions.insert(factor.as_ref().to_owned(), passes);
        }
        drop(decisions);

        self
    }

    /// `Some(true)` to pass the factor, `Some(false)` to fail it, `None` to
    /// check it for real.
    pub fn decision(&self, factor: &str) -> Option<bool> {
        self.decisions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(factor)
            .copied()
    }

    /// Note a factor check and how it went, faked or real.
    pub fn record(&self, factor: &str, verified: bool) {
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((factor.to_owned(), verified));
    }

    /// Every check noted so far, in order: the factor's key, and whether it
    /// verified.
    pub fn checks(&self) -> Vec<(String, bool)> {
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Assert the factor was checked and verified at least once.
    ///
    /// # Panics
    ///
    /// When it never verified.
    #[track_caller]
    pub fn assert_verified(&self, factor: &str) -> &Self {
        self.assert_checked(factor, true, None)
    }

    /// Assert the factor was checked and verified this many times.
    ///
    /// # Panics
    ///
    /// When it verified some other number of times.
    #[track_caller]
    pub fn assert_verified_times(&self, factor: &str, times: usize) -> &Self {
        self.assert_checked(factor, true, Some(times))
    }

    /// Assert the factor was checked and failed at least once.
    ///
    /// # Panics
    ///
    /// When it never failed.
    #[track_caller]
    pub fn assert_failed(&self, factor: &str) -> &Self {
        self.assert_checked(factor, false, None)
    }

    /// Assert the factor was checked and failed this many times.
    ///
    /// # Panics
    ///
    /// When it failed some other number of times.
    #[track_caller]
    pub fn assert_failed_times(&self, factor: &str, times: usize) -> &Self {
        self.assert_checked(factor, false, Some(times))
    }

    /// Assert the factor was never checked.
    ///
    /// # Panics
    ///
    /// When it was.
    #[track_caller]
    pub fn assert_not_checked(&self, factor: &str) -> &Self {
        assert_eq!(
            self.count(factor, None),
            0,
            "The [{factor}] factor was checked."
        );

        self
    }

    /// Assert no factor was checked.
    ///
    /// # Panics
    ///
    /// When one was, naming each.
    #[track_caller]
    pub fn assert_nothing_checked(&self) -> &Self {
        let mut checked: Vec<String> = self.checks().into_iter().map(|(key, _)| key).collect();
        checked.dedup();

        assert!(checked.is_empty(), "Factors were checked: {checked:?}.");

        self
    }

    #[track_caller]
    fn assert_checked(&self, factor: &str, verified: bool, times: Option<usize>) -> &Self {
        let count = self.count(factor, Some(verified));
        let outcome = if verified { "verified" } else { "failed" };

        match times {
            None => assert!(count > 0, "The [{factor}] factor never {outcome}."),
            Some(times) => assert_eq!(
                count, times,
                "The [{factor}] factor {outcome} {count} times instead of {times}."
            ),
        }

        self
    }

    fn count(&self, factor: &str, verified: Option<bool>) -> usize {
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(key, outcome)| {
                key == factor && verified.is_none_or(|wanted| *outcome == wanted)
            })
            .count()
    }
}

/// Decide the application's factor checks with a [`KeyringFake`] from now
/// on, as the PHP package's `Keyring::fake()`. Keep the handle for its
/// assertions:
///
/// ```no_run
/// # async fn test(app: laravel::Application) {
/// use laravel_keyring::testing;
///
/// let fake = testing::fake(&app);
/// fake.pass(["totp"]).fail(["email-code"]);
///
/// // ... sign in ...
///
/// fake.assert_verified("totp").assert_not_checked("recovery");
/// # }
/// ```
///
/// Calling it again starts a new fake in its place, with nothing decided
/// and nothing noted.
///
/// # Panics
///
/// In the `production` environment, where it would let wrong passwords and
/// codes sign in, as the PHP package throws a `LogicException`. A fake
/// swapped in by hand there is never asked either. Other environments may
/// use it, so a browser suite against `local` or `staging` works.
#[track_caller]
pub fn fake(app: &Application) -> Arc<KeyringFake> {
    assert!(
        !app.config().app.env.is_production(),
        "laravel_keyring::testing::fake() cannot be used in production, where it would let wrong \
        passwords and codes sign in. Only call it from your tests."
    );

    app.swap(KeyringFake::default())
}

/// The fake the test swapped in, outside production.
async fn active() -> Option<laravel::container::Inject<KeyringFake>> {
    if laravel::context::Context::current().is_none() || laravel::config().app.env.is_production() {
        return None;
    }

    laravel::container::resolve::<KeyringFake>().await.ok()
}

/// What the fake decided for the factor, if a test faked it.
pub(crate) async fn decision(factor: &str) -> Option<bool> {
    active().await?.decision(factor)
}

/// Note a check for the fake's assertions, if a test faked checks.
pub(crate) async fn record(factor: &str, verified: bool) {
    if let Some(fake) = active().await {
        fake.record(factor, verified);
    }
}
