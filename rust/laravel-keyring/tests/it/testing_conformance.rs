//! `KeyringConformance`: the checks an application runs against its own
//! setup, as the PHP package's `KeyringConformance` trait.

use crate::support;

use std::panic::AssertUnwindSafe;
use std::time::Duration;

use laravel::auth::UserProvider;
use laravel::{Application, db};
use laravel_keyring::testing::{self, Check, KeyringConformance, Outcome};
use laravel_keyring::{KeyringConfig, pipeline};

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
    everything_and(|_| {})
}

/// [`everything`], with more of Keyring's config changed.
fn everything_and(more: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    let app = support::configure(|keyring| {
        keyring.timebox = Duration::from_millis(500);
        keyring.features.email_changes = true;
        keyring.features.reset_passwords = true;
        more(keyring);
    })
    .create();
    app.freeze_second();
    app
}

/// The checks that were skipped.
fn skipped(report: &testing::ConformanceReport) -> Vec<Check> {
    report
        .skipped()
        .into_iter()
        .map(|(check, _)| check)
        .collect()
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

/// The risk lock taken out on purpose.
fn without_the_risk_lock() -> Application {
    support::configure_with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| steps.dangerously_remove(pipeline::ENSURE_NOT_RISK_LOCKED))
        },
    )
    .create()
}

#[laravel::test(app = without_the_risk_lock)]
async fn a_dangerously_removed_step_fails_until_its_acknowledged(
    app: Application,
) -> laravel::Result<()> {
    let Outcome::Failed(message) = conformance()
        .check(&app, Check::KeepsItsMandatoryPipelineSteps)
        .await
    else {
        panic!("the pipeline check passed");
    };
    assert!(message.contains("EnsureNotRiskLocked"), "{message}");
    assert!(
        message.contains("acknowledge_dangerous_steps()"),
        "{message}"
    );

    // Acknowledging another step doesn't cover this one.
    assert!(matches!(
        conformance()
            .acknowledge_dangerous_steps(&[pipeline::DETERMINE_REQUIREMENT])
            .check(&app, Check::KeepsItsMandatoryPipelineSteps)
            .await,
        Outcome::Failed(_)
    ));
    assert_eq!(
        conformance()
            .acknowledge_dangerous_steps(&[pipeline::ENSURE_NOT_RISK_LOCKED])
            .check(&app, Check::KeepsItsMandatoryPipelineSteps)
            .await,
        Outcome::Passed
    );

    Ok(())
}

fn on_the_cache_registry() -> Application {
    everything_and(|keyring| keyring.sessions.driver = "cache".to_owned())
}

#[laravel::test(app = on_the_cache_registry)]
async fn the_session_checks_go_through_the_cache_registry(app: Application) -> laravel::Result<()> {
    testing::instant_timebox(&app);

    let report = conformance().run(&app).await;
    report.assert_passed();

    // Only the database driver notes announcements for the sweep.
    assert_eq!(
        skipped(&report),
        [
            Check::RegistersATakenAddressLikeAFreeOne,
            Check::CanNoteWhichEndedSessionsWereAnnounced,
        ]
    );
    // The checks used the cache, not the database driver's table.
    let rows = db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar::<i64>()
        .await?;
    assert_eq!(rows, Some(0));

    Ok(())
}

/// On MySQL, for users in a table that isn't there, so nothing takes the
/// row lock on the user: the `CREATE TABLE` that makes the sessions table
/// commits the test's transaction, and the row lock's can't open inside
/// what's left.
fn on_a_table_of_its_own() -> Application {
    everything_and(|keyring| {
        keyring.sessions.table = "app_sessions".to_owned();
        if support::database::driver() == support::database::Driver::MySql {
            keyring.session_user_type = "app:app_users".to_owned();
        }
    })
}

#[laravel::test(app = on_a_table_of_its_own)]
async fn the_session_checks_use_the_configured_table(app: Application) -> laravel::Result<()> {
    testing::instant_timebox(&app);
    db::query!("CREATE TABLE app_sessions AS SELECT * FROM keyring_sessions WHERE 1 = 0")
        .update()
        .await?;

    let report = conformance().run(&app).await;
    report.assert_passed();
    assert_eq!(
        skipped(&report),
        [Check::RegistersATakenAddressLikeAFreeOne]
    );

    let rows = db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar::<i64>()
        .await?;
    assert_eq!(rows, Some(0));

    // The table the registry is on, not keyring_sessions, is the one
    // looked at for the sweep's columns.
    db::query!("ALTER TABLE app_sessions DROP COLUMN announce_after")
        .update()
        .await?;
    assert!(matches!(
        conformance()
            .check(&app, Check::CanNoteWhichEndedSessionsWereAnnounced)
            .await,
        Outcome::Failed(_)
    ));

    Ok(())
}

fn under_a_prefix() -> Application {
    everything_and(|keyring| keyring.prefix = "/account".to_owned())
}

#[laravel::test(app = under_a_prefix)]
async fn the_checks_find_the_routes_under_a_prefix(app: Application) -> laravel::Result<()> {
    testing::instant_timebox(&app);

    let report = conformance().run(&app).await;
    report.assert_passed();
    assert_eq!(
        skipped(&report),
        [Check::RegistersATakenAddressLikeAFreeOne]
    );

    Ok(())
}

fn on_a_domain() -> Application {
    everything_and(|keyring| keyring.domain = Some("auth.example.test".to_owned()))
}

#[laravel::test(app = on_a_domain)]
async fn the_checks_find_the_routes_on_a_domain(app: Application) -> laravel::Result<()> {
    testing::instant_timebox(&app);

    let report = conformance().run(&app).await;
    report.assert_passed();
    assert_eq!(
        skipped(&report),
        [Check::RegistersATakenAddressLikeAFreeOne]
    );

    Ok(())
}

#[laravel::test(app = everything)]
async fn rounds_that_cant_hash_fail_the_timing_check(app: Application) -> laravel::Result<()> {
    let Outcome::Failed(message) = conformance()
        .production_hash_rounds(99)
        .check(&app, Check::HoldsARefusalForLongerThanAPasswordHashTakes)
        .await
    else {
        panic!("the timing check passed");
    };
    assert!(
        message.contains("couldn't be hashed at 99 rounds"),
        "{message}"
    );

    Ok(())
}
