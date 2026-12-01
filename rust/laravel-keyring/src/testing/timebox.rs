//! A timebox that never waits, as the PHP package's `InstantTimebox`.

use laravel::Application;

/// Swapped in by [`instant_timebox`]: refusals answer at once.
#[derive(Debug, Default)]
pub struct InstantTimebox;

/// Have the application's refusals answer at once from now on, rather than
/// waiting out `timebox` to hide how long the check took, as the PHP
/// package's `InteractsWithKeyring` swaps in its `InstantTimebox`. The
/// `timebox` setting itself stays as it is, so a check of it, such as
/// [`KeyringConformance`](super::KeyringConformance)'s, still reads it.
///
/// # Panics
///
/// In the `production` environment, where it would show how long each
/// refusal took.
#[track_caller]
pub fn instant_timebox(app: &Application) {
    assert!(
        !app.config().app.env.is_production(),
        "laravel_keyring::testing::instant_timebox() cannot be used in production."
    );

    app.swap(InstantTimebox);
}

/// Whether the test swapped in an instant timebox, outside production.
pub(crate) async fn instant() -> bool {
    laravel::context::Context::current().is_some()
        && !laravel::config().app.env.is_production()
        && laravel::container::resolve::<InstantTimebox>()
            .await
            .is_ok()
}
