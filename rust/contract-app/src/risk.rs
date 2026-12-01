//! Keyring's risk signals, each run only for a request whose
//! `X-Keyring-Test-Signals` header names it, as the PHP contract app's
//! `OnlyWhenAsked` runs them. Every test shares the one app, so a signal
//! that ran everywhere would change what every other test sees.

use std::sync::Arc;

use laravel_keyring::risk::signals::{
    CredentialStuffing, ImpossibleTravel, InactiveAccount, NewCountry, NewDevice,
    RecentlyChangedRecovery, RepeatedFactorFailures, SessionFingerprintChanged,
    SuccessAfterFailures,
};
use laravel_keyring::risk::{Assessing, Assessment, Checkpoint, Signal};

const HEADER: &str = "x-keyring-test-signals";

#[derive(Debug)]
struct OnlyWhenAsked {
    name: &'static str,
    signal: Arc<dyn Signal>,
}

impl Signal for OnlyWhenAsked {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        let asked = assessment
            .request
            .header(HEADER)
            .unwrap_or_default()
            .split(',')
            .any(|name| name.trim() == self.name);

        if asked {
            self.signal.assess(assessment)
        } else {
            Box::pin(async { Ok(None) })
        }
    }

    fn checkpoints(&self) -> &'static [Checkpoint] {
        self.signal.checkpoints()
    }
}

/// Every signal that runs without the network, by the name a request asks
/// for it with.
pub fn signals() -> Vec<Arc<dyn Signal>> {
    let signals: [(&'static str, Arc<dyn Signal>); 9] = [
        ("new_device", Arc::new(NewDevice::default())),
        ("new_country", Arc::new(NewCountry::default())),
        ("impossible_travel", Arc::new(ImpossibleTravel::default())),
        (
            "repeated_factor_failures",
            Arc::new(RepeatedFactorFailures::default()),
        ),
        (
            "success_after_failures",
            Arc::new(SuccessAfterFailures::default()),
        ),
        (
            "credential_stuffing",
            Arc::new(CredentialStuffing::default()),
        ),
        ("inactive_account", Arc::new(InactiveAccount::default())),
        (
            "recently_changed_recovery",
            Arc::new(RecentlyChangedRecovery::default()),
        ),
        (
            "session_fingerprint_changed",
            Arc::new(SessionFingerprintChanged::default()),
        ),
    ];

    signals
        .into_iter()
        .map(|(name, signal)| Arc::new(OnlyWhenAsked { name, signal }) as Arc<dyn Signal>)
        .collect()
}
