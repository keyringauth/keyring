//! `KeyringConformance`: the checks an application runs against its own
//! setup, as the PHP package's `KeyringConformance` trait.

mod support;

use std::panic::AssertUnwindSafe;
use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel_keyring::testing::{self, Check, KeyringConformance, Outcome};

use self::support::{PASSWORD, User, Users};

/// The checks, for a new user with [`PASSWORD`] each time.
fn conformance() -> KeyringConformance<Users> {
    KeyringConformance::<Users>::new(
        || async {
            let email = format!("{}@example.test", laravel::str::random(12).to_lowercase());
            let id = support::user(&email).await?;

            Ok(Users.find(&id).await?.expect("the user"))
        },
        |user: &User| user.email.clone(),
    )
    .password(PASSWORD)
    // The tests hash cheaply, and so would production, as far as the
    // timing check knows.
    .production_hash_rounds(4)
}

/// Every feature the checks look at on, with the timebox as it ships and
/// refusals answering at once.
fn everything() -> Application {
    let app = support::configure(|keyring| {
        keyring.timebox = Duration::from_millis(500);
        keyring.features.email_changes = true;
        keyring.features.reset_passwords = true;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = everything)]
async fn a_setup_that_keeps_every_guarantee_passes(app: Application) -> laravel::Result<()> {
    testing::instant_timebox(&app);

    let report = conformance().run(&app).await;
    report.assert_passed();

    assert_eq!(report.outcomes.len(), Check::ALL.len());
    // Registration that hides who has an account needs a user type that
    // verifies its address, which the tests' users don't.
    let skipped: Vec<Check> = report
        .skipped()
        .into_iter()
        .map(|(check, _)| check)
        .collect();
    assert_eq!(skipped, [Check::RegistersATakenAddressLikeAFreeOne]);

    Ok(())
}

#[laravel::test(app = support::app)]
async fn checks_for_features_that_are_off_are_skipped(app: Application) -> laravel::Result<()> {
    let report = conformance().run(&app).await;

    let skipped: Vec<Check> = report
        .skipped()
        .into_iter()
        .map(|(check, _)| check)
        .collect();
    assert_eq!(
        skipped,
        [
            Check::RegistersATakenAddressLikeAFreeOne,
            Check::ProtectsEmailAndPassword,
            Check::LimitsHowOftenAnAccountIsSentAResetLink,
        ]
    );
    assert_eq!(
        report.outcome(Check::SignsInWithAPasswordOrAsksForMore),
        Some(&Outcome::Passed)
    );

    Ok(())
}

fn broken() -> Application {
    let app = support::configure(|keyring| {
        // A timebox shorter than a hash.
        keyring.timebox = Duration::from_millis(1);
        keyring.passwords.max = 32;
        keyring.passwords.throttle = Duration::ZERO;
        keyring.features.reset_passwords = true;
        // The tests' password action saves without asking whether it may.
        keyring.features.update_passwords = true;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = broken)]
async fn a_setup_that_breaks_a_guarantee_fails_its_check(app: Application) -> laravel::Result<()> {
    let report = conformance().production_hash_rounds(8).run(&app).await;

    let failed: Vec<Check> = report
        .failures()
        .into_iter()
        .map(|(check, _)| check)
        .collect();
    assert_eq!(
        failed,
        [
            Check::ProtectsEmailAndPassword,
            Check::TakesPasswordsOf64Characters,
            Check::LimitsHowOftenAnAccountIsSentAResetLink,
            Check::HoldsARefusalForLongerThanAPasswordHashTakes,
        ]
    );

    let panicked = std::panic::catch_unwind(AssertUnwindSafe(|| {
        report.assert_passed();
    }));
    let message = panicked
        .err()
        .and_then(|panic| panic.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    assert!(
        message.contains("- takes_passwords_of_64_characters:"),
        "{message}"
    );
    assert!(
        message.contains("The [password] attribute changed"),
        "{message}"
    );

    Ok(())
}

#[laravel::test(app = support::app)]
async fn one_check_runs_on_its_own(app: Application) -> laravel::Result<()> {
    assert_eq!(
        conformance()
            .check(&app, Check::RevokesTheSessionOnSignOut)
            .await,
        Outcome::Passed
    );

    Ok(())
}

/// A route of the application's own that starts a session outside the
/// `web` group, without Keyring's session middleware.
fn with_an_unchecked_route() -> Application {
    support::configure(|_| {})
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .middleware(laravel::session::StartSession)
                    .group(|route| {
                        route.get("/stateful", async || "stateful");
                    });
            });
        })
        .create()
}

#[laravel::test(app = with_an_unchecked_route)]
async fn a_route_with_a_session_but_no_session_check_fails(
    app: Application,
) -> laravel::Result<()> {
    let Outcome::Failed(message) = conformance()
        .check(&app, Check::ChecksTheSessionOnEverySignedInRoute)
        .await
    else {
        panic!("the route check passed");
    };
    assert!(message.contains("/api/stateful"), "{message}");

    assert_eq!(
        conformance()
            .acknowledge_unchecked_routes(&["/api/stateful"])
            .check(&app, Check::ChecksTheSessionOnEverySignedInRoute)
            .await,
        Outcome::Passed
    );

    Ok(())
}
