//! `sessions.max`: a sign in past it ends the account's session that has
//! gone unused longest.

use std::sync::atomic::AtomicUsize;

use laravel::Application;

use super::*;
use crate::events::RegisteredSessionEnded;
use crate::test_support;

// The migrations are the ones the provider adds, loaded again here.
#[allow(clippy::duplicate_mod)]
fn app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_migrations(db::migrations!("database/migrations"))
        .with_envs(test_support::database::refreshed())
        .refresh_database()
        .create()
}

fn account(id: i64) -> Account {
    Account {
        id,
        kind: "App\\Models\\User".into(),
        session_kind: "sqlite:users".into(),
    }
}

fn owner() -> Account {
    account(1)
}

const IDLE: Idle = Idle {
    plain: 7_200,
    remembered: 1_209_600,
};

/// A sign in of `who` at `at`, kept to `max` sessions.
async fn sign_in_as(
    who: &Account,
    at: i64,
    max: Option<u32>,
    remembered: bool,
) -> laravel::Result<String> {
    start(Started {
        account: who,
        guard: "web",
        assurance: 1,
        device_id: None,
        ip: None,
        user_agent: None,
        now: at,
        expires_at: at + 30 * 86_400,
        remembered,
        max,
        idle: IDLE,
    })
    .await
}

async fn sign_in(at: i64, max: Option<u32>, remembered: bool) -> laravel::Result<String> {
    sign_in_as(&owner(), at, max, remembered).await
}

async fn end_reason(id: &str) -> laravel::Result<Option<String>> {
    Ok(
        db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {id}")
            .scalar::<Option<String>>()
            .await?
            .flatten(),
    )
}

/// The owner's open sessions, by ID.
async fn open(now: i64) -> laravel::Result<Vec<String>> {
    Ok(sorted(
        active(&owner(), now, IDLE)
            .await?
            .into_iter()
            .map(|record| record.id)
            .collect(),
    ))
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[test]
fn the_default_is_the_php_packages() {
    let config = crate::config::KeyringConfig::default();

    assert_eq!(config.sessions.max, Some(100));
}

#[laravel::test(app = app)]
async fn a_sign_in_past_the_limit_ends_the_session_unused_longest(
    _app: Application,
) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();
    let now = crate::login::unix_now();
    // The first to sign in was used since the second did, so the second has
    // gone unused longest.
    let used = sign_in(now - 300, Some(2), false).await?;
    let unused = sign_in(now - 200, Some(2), false).await?;
    touch(&used, now - 100).await?;
    let newest = sign_in(now, Some(2), false).await?;

    assert_eq!(open(now).await?, sorted(vec![used, newest]));
    assert_eq!(end_reason(&unused).await?.as_deref(), Some("session_limit"));
    let revoked_at = db::query!("SELECT revoked_at FROM keyring_sessions WHERE id = {unused}")
        .scalar::<Option<i64>>()
        .await?
        .flatten();
    assert_eq!(revoked_at, Some(now));
    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].reason, "session_limit");
    assert_eq!(announced[0].ended_at, now);

    Ok(())
}

#[laravel::test(app = app)]
async fn one_that_has_idled_out_goes_first(_app: Application) -> laravel::Result<()> {
    let now = crate::login::unix_now();
    // Remembered, so it hasn't idled out, though it was used longer ago.
    let remembered = sign_in(now - 10_000, Some(2), true).await?;
    let idled_out = sign_in(now - 8_000, Some(2), false).await?;
    let newest = sign_in(now, Some(2), false).await?;

    assert_eq!(
        end_reason(&idled_out).await?.as_deref(),
        Some("session_limit")
    );
    assert_eq!(end_reason(&remembered).await?, None);
    assert_eq!(end_reason(&newest).await?, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_limit_of_one_ends_every_other_session(_app: Application) -> laravel::Result<()> {
    let now = crate::login::unix_now();
    let first = sign_in(now - 20, None, false).await?;
    let second = sign_in(now - 10, None, false).await?;
    let last = sign_in(now, Some(1), false).await?;

    assert_eq!(open(now).await?, [last]);
    assert_eq!(end_reason(&first).await?.as_deref(), Some("session_limit"));
    assert_eq!(end_reason(&second).await?.as_deref(), Some("session_limit"));

    Ok(())
}

#[laravel::test(app = app)]
async fn no_limit_ends_nothing(_app: Application) -> laravel::Result<()> {
    let now = crate::login::unix_now();
    for at in 0..5 {
        sign_in(now - 10 + at, None, false).await?;
    }

    assert_eq!(open(now).await?.len(), 5);

    Ok(())
}

#[laravel::test(app = app)]
async fn another_accounts_sessions_are_left_alone(_app: Application) -> laravel::Result<()> {
    let now = crate::login::unix_now();
    let others = sign_in_as(&account(2), now - 100, None, false).await?;
    let own = sign_in(now, Some(1), false).await?;

    assert_eq!(open(now).await?, [own]);
    assert_eq!(end_reason(&others).await?, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn impersonated_sessions_neither_count_nor_end(_app: Application) -> laravel::Result<()> {
    let now = crate::login::unix_now();
    let admin = account(2);
    let parked = sign_in_as(&admin, now - 500, None, false).await?;
    let (impersonated, _) = start_impersonation(
        &owner(),
        &admin,
        &parked,
        "web",
        now - 500,
        now + 3_600,
        86_400,
    )
    .await?;
    let own = sign_in(now - 100, Some(2), false).await?;
    let newest = sign_in(now, Some(2), false).await?;

    assert_eq!(
        open(now).await?,
        sorted(vec![impersonated.clone(), own, newest])
    );

    let last = sign_in(now, Some(1), false).await?;
    assert_eq!(open(now).await?, sorted(vec![impersonated, last]));
    assert_eq!(end_reason(&parked).await?, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_revocation_that_fails_takes_the_sign_in_with_it(
    _app: Application,
) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();
    let now = crate::login::unix_now();
    let first = sign_in(now - 30, None, false).await?;
    let second = sign_in(now - 20, None, false).await?;
    let third = sign_in(now - 10, None, false).await?;

    let signing_in = crate::announce::faults::FAIL_AFTER
        .scope(AtomicUsize::new(1), sign_in(now, Some(1), false));

    assert!(signing_in.await.is_err());
    // The new record was taken back. The session ended before the failure,
    // the first by ID, stays ended, and is announced.
    let ended = sorted(vec![first, second, third]);
    assert_eq!(open(now).await?, ended[1..]);
    assert_eq!(
        end_reason(&ended[0]).await?.as_deref(),
        Some("session_limit")
    );
    let records = db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar::<i64>()
        .await?;
    assert_eq!(records, Some(3));
    assert_eq!(events.dispatched::<RegisteredSessionEnded>().len(), 1);

    Ok(())
}
