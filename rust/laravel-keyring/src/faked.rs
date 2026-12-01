//! Where Keyring asks whether a test decided a factor check, with the
//! `testing` feature's [`fake`](crate::testing::fake). Without the feature
//! every check is real, and nothing is noted.

/// `Some(true)` to pass the factor without its proof, `Some(false)` to
/// fail it, `None` to check it for real.
#[cfg(feature = "testing")]
pub(crate) async fn decision(factor: &str) -> Option<bool> {
    crate::testing::fake::decision(factor).await
}

#[cfg(not(feature = "testing"))]
#[allow(clippy::unused_async, reason = "the same as the testing feature's")]
pub(crate) async fn decision(_factor: &str) -> Option<bool> {
    None
}

/// Note a check of a known account's factor, faked or real.
#[cfg(feature = "testing")]
pub(crate) async fn record(factor: &str, verified: bool) {
    crate::testing::fake::record(factor, verified).await;
}

#[cfg(not(feature = "testing"))]
#[allow(clippy::unused_async, reason = "the same as the testing feature's")]
pub(crate) async fn record(_factor: &str, _verified: bool) {}
