//! The console commands (`keyring:prune`, `keyring:sweep`,
//! `keyring:sign-out`, `keyring:import` and `keyring:install`), and the
//! registry's announcement of every session that ends, which the sweep
//! keeps up.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::event::{self, Event};
use laravel::testing::prelude::*;
use laravel_keyring::events::{EveryoneSignedOut, RegisteredSessionEnded, SessionsRevoked};
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, user};

const EMAIL: &str = "taylor@example.test";
const OTHER: &str = "jess@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Every announcement fails, as a listener that throws would.
async fn failing_listener(_: Event<RegisteredSessionEnded>) -> laravel::Result<()> {
    Err(laravel::Error::msg("the listener is broken"))
}

fn failing() -> Application {
    let app = support::configure(|_| {})
        .with_events(|events, _| {
            events.listen(failing_listener);
        })
        .create();
    app.freeze_second();
    app
}

/// One run of the sweep ends two sessions at most.
fn limited() -> Application {
    let app = support::configure(|keyring| keyring.sessions.sweep_limit = 2).create();
    app.freeze_second();
    app
}

fn sweeping() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.sweep_every = Some(Duration::from_secs(5 * 60));
    })
    .create();
    app.freeze_second();
    app
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

async fn signed_in<'a>(app: &'a Application, email: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(email, PASSWORD).await.assert_ok();
    browser
}

/// The user's one record: its end reason, whether it's announced, its
/// failed tries, and when it's next tried.
async fn record(user: i64) -> laravel::Result<(Option<String>, Option<i64>, i64, Option<i64>)> {
    let user = user.to_string();
    let row = db::query!(
        "SELECT end_reason, announced_at, announce_attempts, announce_after FROM keyring_sessions
        WHERE user_id = {user}"
    )
    .select_one()
    .await?
    .expect("a record");

    Ok((
        row.try_get("end_reason")?,
        row.try_get("announced_at")?,
        row.try_get("announce_attempts")?,
        row.try_get("announce_after")?,
    ))
}

// Announcements.

#[laravel::test(app = app)]
async fn signing_out_announces_the_session_that_ended(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app, EMAIL).await;
    let handle = browser.get("/user/sessions").await.json()["sessions"][0]["id"].clone();

    browser.post("/logout", Value::Null).await;

    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 1);
    assert_eq!(Value::from(announced[0].handle.clone()), handle);
    assert_eq!(announced[0].handles[0], announced[0].handle);
    assert_eq!(announced[0].user_id, id.to_string());
    assert_eq!(announced[0].user_type, support::session_user_type());
    assert_eq!(announced[0].guard, "web");
    assert_eq!(announced[0].ended_at, now());
    assert_eq!(announced[0].reason, "logged_out");

    let (reason, announced_at, attempts, _) = record(id).await?;
    assert_eq!(reason.as_deref(), Some("logged_out"));
    assert_eq!(announced_at, Some(now()));
    assert_eq!(attempts, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_announces_each_session_it_ended(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    user(EMAIL).await?;
    let mut first = signed_in(&app, EMAIL).await;
    signed_in(&app, EMAIL).await;
    signed_in(&app, EMAIL).await;

    first.delete("/user/sessions").await.assert_ok();

    events.assert_dispatched_times::<RegisteredSessionEnded>(2);
    events.assert_dispatched_where::<RegisteredSessionEnded>(|event| {
        event.reason == "signed_out_everywhere"
    });

    Ok(())
}

#[laravel::test(app = failing)]
async fn a_listener_that_fails_leaves_the_session_for_the_sweep(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app, EMAIL).await;

    // Signing out still works.
    browser
        .post("/logout", Value::Null)
        .await
        .assert_no_content();
    assert!(!browser.signed_in().await);

    let (reason, announced_at, attempts, after) = record(id).await?;
    assert_eq!(reason.as_deref(), Some("logged_out"));
    assert_eq!(announced_at, None);
    assert_eq!(attempts, 1);
    assert_eq!(after, Some(now() + 300));

    // Tried again once it's due, and put off for longer.
    app.travel(Duration::from_secs(301));
    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Ended 0 timed-out sessions, and announced 1 ended sessions again.",
        );

    let (_, announced_at, attempts, after) = record(id).await?;
    assert_eq!(announced_at, None);
    assert_eq!(attempts, 2);
    assert_eq!(after, Some(now() + 600));

    Ok(())
}

#[laravel::test(app = app)]
async fn the_sweep_announces_again_what_was_lost(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    let lost = user(EMAIL).await?;
    let recent = user(OTHER).await?;
    let given_up = user("sam@example.test").await?;
    signed_in(&app, EMAIL).await;
    signed_in(&app, OTHER).await;
    signed_in(&app, "sam@example.test").await;

    // Ended without its announcement going out: ten minutes ago, a moment
    // ago (perhaps still being announced) and two days ago.
    for (user, ago) in [(lost, 600), (recent, 60), (given_up, 2 * 86_400)] {
        let (user, at) = (user.to_string(), now() - ago);
        db::query!(
            "UPDATE keyring_sessions SET revoked_at = {at}, end_reason = 'password_changed'
            WHERE user_id = {user}"
        )
        .update()
        .await?;
    }

    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Ended 0 timed-out sessions, and announced 1 ended sessions again.",
        );

    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].user_id, lost.to_string());
    assert_eq!(announced[0].reason, "password_changed");
    assert_eq!(announced[0].ended_at, now() - 600);
    assert_eq!(record(lost).await?.1, Some(now()));
    assert_eq!(record(recent).await?.1, None);
    assert_eq!(record(given_up).await?.1, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_sweep_ends_sessions_that_timed_out(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    let idle = user(EMAIL).await?;
    let used = user(OTHER).await?;
    let mut idling = signed_in(&app, EMAIL).await;
    let mut using = signed_in(&app, OTHER).await;

    app.travel(Duration::from_secs(60 * 60));
    assert!(using.signed_in().await);
    app.travel(Duration::from_secs(60 * 60 + 1));

    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Ended 1 timed-out sessions, and announced 0 ended sessions again.",
        );

    assert_eq!(record(idle).await?.0.as_deref(), Some("idle"));
    assert_eq!(record(idle).await?.1, Some(now()));
    assert_eq!(record(used).await?.0, None);
    events.assert_dispatched_times::<RegisteredSessionEnded>(1);
    events.assert_dispatched_where::<RegisteredSessionEnded>(|event| {
        event.reason == "idle" && event.user_id == idle.to_string()
    });

    // The browser finds out on its next request.
    assert!(!idling.signed_in().await);

    // Past its absolute limit, a session has expired, whatever its use.
    app.travel(Duration::from_secs(30 * 24 * 60 * 60));
    app.command("keyring:sweep").await.assert_successful();
    assert_eq!(record(used).await?.0.as_deref(), Some("expired"));

    Ok(())
}

#[laravel::test(app = limited)]
async fn the_sweep_leaves_what_one_run_cant_take_for_the_next(
    app: Application,
) -> laravel::Result<()> {
    let _events = event::fake().only::<RegisteredSessionEnded>();

    for email in [EMAIL, OTHER, "sam@example.test"] {
        user(email).await?;
        signed_in(&app, email).await;
    }

    app.travel(Duration::from_secs(3 * 60 * 60));

    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains("Ended 2 timed-out sessions")
        .assert_error_output_contains(
            "More are left than one run may take (2 of each). The next run carries on.",
        );

    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains("Ended 1 timed-out sessions")
        .assert_error_output_missing("More are left");

    Ok(())
}

/// Whether the lock on each announced session's owner was free when its
/// announcement went out, in the order they went.
static LOCK_FREE: std::sync::Mutex<Vec<bool>> = std::sync::Mutex::new(Vec::new());

/// Tries the owner's lock, as Keyring names it, while the announcement is
/// out: a listener that ends one of the owner's sessions would need it.
async fn lock_checking_listener(event: Event<RegisteredSessionEnded>) -> laravel::Result<()> {
    use sha2::{Digest, Sha256};

    let key = format!(
        "keyring:sessions:{}",
        hex::encode(Sha256::digest(format!(
            "{}|{}",
            event.user_type, event.user_id
        )))
    );
    let free = laravel::cache::lock(&key, Duration::from_secs(1))?
        .get(|| async { Ok(()) })
        .await?
        .is_some();

    LOCK_FREE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(free);

    Ok(())
}

fn checking_the_lock() -> Application {
    let app = support::configure(|_| {})
        .with_events(|events, _| {
            events.listen(lock_checking_listener);
        })
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = checking_the_lock)]
async fn a_listener_runs_once_the_owners_lock_is_let_go(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, EMAIL).await;
    signed_in(&app, EMAIL).await;
    signed_in(&app, EMAIL).await;

    // Signing out everywhere else ends both under the owner's lock.
    first.delete("/user/sessions").await.assert_ok();

    let free = LOCK_FREE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(free, [true, true]);

    Ok(())
}

// Signing out.

#[laravel::test(app = app)]
async fn signing_everyone_out_ends_every_session_and_says_so_once(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake()
        .only::<RegisteredSessionEnded>()
        .only::<EveryoneSignedOut>();
    let first = user(EMAIL).await?;
    let second = user(OTHER).await?;
    let mut browser = signed_in(&app, EMAIL).await;
    signed_in(&app, OTHER).await;

    app.command("keyring:sign-out --all --force")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Signed everyone out. Each browser finds out on its next request.",
        );

    for id in [first, second] {
        let (reason, announced_at, _, _) = record(id).await?;
        assert_eq!(reason.as_deref(), Some("everyone_signed_out"));
        assert_eq!(announced_at, Some(now()));
    }

    let said = events.dispatched::<EveryoneSignedOut>();
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].at, now());
    events.assert_not_dispatched::<RegisteredSessionEnded>();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_everyone_out_asks_first(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app, EMAIL).await;

    app.command("keyring:sign-out --all")
        .expects_confirmation("Sign every user out of every session?", false)
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Nobody was signed out.");

    assert_eq!(record(id).await?.0, None);
    assert!(browser.signed_in().await);

    app.command("keyring:sign-out --all")
        .expects_confirmation("Sign every user out of every session?", true)
        .await
        .assert_successful();

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_lost_sign_out_of_everyone_is_said_again_by_the_sweep(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    signed_in(&app, EMAIL).await;

    app.command("keyring:sign-out --all --force")
        .await
        .assert_successful();
    let at = now();

    // As if the event never went out.
    db::query!("UPDATE keyring_sessions SET announced_at = NULL")
        .update()
        .await?;

    app.travel(Duration::from_secs(301));
    let events = event::fake()
        .only::<RegisteredSessionEnded>()
        .only::<EveryoneSignedOut>();
    app.command("keyring:sweep").await.assert_successful();

    let said = events.dispatched::<EveryoneSignedOut>();
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].at, at);
    events.assert_not_dispatched::<RegisteredSessionEnded>();
    assert_eq!(record(id).await?.1, Some(now()));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_one_user_out_ends_their_sessions_and_no_one_elses(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake()
        .only::<RegisteredSessionEnded>()
        .only::<SessionsRevoked<User>>();
    let id = user(EMAIL).await?;
    let other = user(OTHER).await?;
    let mut theirs = signed_in(&app, EMAIL).await;
    signed_in(&app, EMAIL).await;
    let mut others = signed_in(&app, OTHER).await;

    app.command("keyring:sign-out Taylor@Example.test")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!("Signed out {EMAIL} (ID {id}): 2 sessions ended."))
        // The tests' cache is the memory store, which another process
        // doesn't share.
        .assert_error_output_contains("The default cache store is this process's alone");

    assert!(!theirs.signed_in().await);
    assert!(others.signed_in().await);
    events.assert_dispatched_times::<RegisteredSessionEnded>(2);
    events.assert_dispatched_where::<RegisteredSessionEnded>(|event| {
        event.reason == "signed_out_everywhere" && event.user_id == id.to_string()
    });
    events.assert_dispatched_where::<SessionsRevoked<User>>(|event| {
        event.user.id == id && event.count == 2
    });

    // By ID too.
    signed_in(&app, OTHER).await;
    app.command(&format!("keyring:sign-out {other}"))
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Signed out {OTHER} (ID {other}): 2 sessions ended."
        ));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_name_that_could_be_two_people_signs_out_neither(
    app: Application,
) -> laravel::Result<()> {
    let first = user(EMAIL).await?;
    let named = user(&first.to_string()).await?;
    let mut browser = signed_in(&app, EMAIL).await;

    app.command(&format!("keyring:sign-out {first}"))
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(&format!(
            "[{first}] could be {EMAIL} (ID {first}) or {first} (ID {named}). Pass --id with the ID of the one you mean."
        ));
    assert!(browser.signed_in().await);

    app.command(&format!("keyring:sign-out {first} --id"))
        .await
        .assert_successful()
        .assert_error_output_contains(&format!("Signed out {EMAIL} (ID {first})"));
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_needs_one_user_or_everyone(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;

    for command in [
        "keyring:sign-out",
        "keyring:sign-out taylor@example.test --all",
    ] {
        app.command(command)
            .await
            .assert_exit_code(2)
            .assert_error_output_contains(
                "Name one user to sign out, or pass --all to sign out everyone.",
            );
    }

    app.command("keyring:sign-out nobody@example.test")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("No user has the ID or username [nobody@example.test].");

    Ok(())
}

// Pruning.

#[laravel::test(app = app)]
async fn pruning_forgets_what_is_past_its_time(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let day = 24 * 60 * 60;
    let stored = |ago: i64| {
        let at = laravel::time::Timestamp::from_second(now() - ago).unwrap();
        laravel::time::tz::Offset::UTC.to_datetime(at)
    };
    let (old, recent) = (stored(400 * day), stored(day));

    for (row, owner, at) in [("old", 1000_i64, old), ("recent", 2000, recent)] {
        let row = format!("{row:0>26}");
        db::query!(
            "INSERT INTO keyring_devices (id, authenticatable_type, authenticatable_id, token_hash,
                revoked_at, last_seen_at, created_at, updated_at)
            VALUES ({row}, {MORPH_CLASS}, {id}, {row}, {at}, {recent}, {at}, {at})"
        )
        .insert()
        .await?;
        db::query!(
            "INSERT INTO keyring_events (id, authenticatable_type, authenticatable_id, type, created_at)
            VALUES ({row}, {MORPH_CLASS}, {id}, 'signed_in', {at})"
        )
        .insert()
        .await?;
        db::query!(
            "INSERT INTO keyring_password_holds (id, authenticatable_type, authenticatable_id,
                lifted_at, created_at, updated_at)
            VALUES ({row}, {MORPH_CLASS}, {owner}, {at}, {at}, {at})"
        )
        .insert()
        .await?;
    }
    // An email change that expired unconfirmed long ago, and one that only
    // just did.
    for (row, at) in [("old", old), ("recent", recent)] {
        let row = format!("{row:0>26}");
        db::query!(
            "INSERT INTO keyring_pending_changes (id, authenticatable_type, authenticatable_id,
                attribute, value, confirm_token, revert_token, expires_at, created_at, updated_at)
            VALUES ({row}, {MORPH_CLASS}, {id}, 'email', 'encrypted', {row}, {row}, {at}, {at},
                {at})"
        )
        .insert()
        .await?;
    }
    db::query!(
        "INSERT INTO keyring_sign_in_changes (id, authenticatable_type, authenticatable_id,
            changed_at, password_set_at, created_at, updated_at)
        VALUES ('01old000000000000000000000', {MORPH_CLASS}, {id}, {old}, NULL, {old}, {old})"
    )
    .insert()
    .await?;

    // Two records that ended and were announced, and one that ended a
    // moment ago whose announcement is still to go out.
    signed_in(&app, EMAIL).await;
    signed_in(&app, EMAIL).await;
    let at = now();
    db::query!("UPDATE keyring_sessions SET revoked_at = {at}, announced_at = {at}")
        .update()
        .await?;
    signed_in(&app, EMAIL).await;
    db::query!("UPDATE keyring_sessions SET revoked_at = {at} WHERE revoked_at IS NULL")
        .update()
        .await?;

    app.command("keyring:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 1 [keyring_devices] records.")
        .assert_error_output_contains("Pruned 1 [keyring_pending_changes] records.")
        .assert_error_output_contains("Pruned 1 [keyring_events] records.")
        .assert_error_output_contains("Pruned 1 [keyring_sign_in_changes] records.")
        .assert_error_output_contains("Pruned 2 ended sessions.")
        .assert_error_output_contains("Pruned 1 [keyring_password_holds] records.");

    let count = |found: Option<i64>| found.unwrap_or_default();
    let gone = format!("{:0>26}", "old");
    assert_eq!(
        count(
            db::query!("SELECT COUNT(*) FROM keyring_devices WHERE id = {gone}")
                .scalar()
                .await?
        ),
        0
    );
    assert_eq!(
        count(
            db::query!("SELECT COUNT(*) FROM keyring_password_holds")
                .scalar()
                .await?
        ),
        1
    );
    assert_eq!(
        count(
            db::query!("SELECT COUNT(*) FROM keyring_sign_in_changes")
                .scalar()
                .await?
        ),
        0
    );
    // The one still to be announced is kept.
    assert_eq!(
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_sessions
                WHERE revoked_at IS NOT NULL AND replaced_by IS NULL"
            )
            .scalar()
            .await?
        ),
        1
    );

    app.command("keyring:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("No prunable [keyring_devices] records found.")
        .assert_error_output_contains("Pruned 0 ended sessions.");

    Ok(())
}

#[laravel::test(app = app)]
async fn pruning_keeps_an_ended_session_until_it_is_announced(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    signed_in(&app, EMAIL).await;
    let at = now();
    db::query!("UPDATE keyring_sessions SET revoked_at = {at}")
        .update()
        .await?;

    app.command("keyring:prune")
        .await
        .assert_error_output_contains("Pruned 0 ended sessions.");
    assert!(record(id).await?.0.is_none());

    // A day on, the sweep has given up on it.
    app.travel(Duration::from_secs(86_400));
    app.command("keyring:prune")
        .await
        .assert_error_output_contains("Pruned 1 ended sessions.");

    Ok(())
}

/// A session record, as `keyring_sessions` holds it: ending `expires_in`
/// seconds from now (negative for the past), revoked a minute ago for
/// `reason` and announced when `reason` is given, moved on to another when
/// `replaced`, and carried on from another when `carried_on`.
async fn session_record(
    id: &str,
    expires_in: i64,
    reason: Option<&str>,
    replaced: bool,
    carried_on: bool,
) -> laravel::Result<()> {
    let now = now();
    let expires_at = now + expires_in;
    let revoked_at = (reason.is_some() || replaced).then_some(now - 60);
    let announced_at = reason.map(|_| now - 60);
    let replaced_by = replaced.then_some("successor");
    let origin = carried_on.then_some("first");
    let started = now - 40 * 86_400;
    let user_type = support::session_user_type();

    db::query!(
        "INSERT INTO keyring_sessions (id, user_id, user_type, guard, authenticated_at,
            last_activity_at, expires_at, revoked_at, end_reason, announced_at, replaced_by,
            origin)
        VALUES ({id}, '1', {user_type}, 'web', {started}, {started}, {expires_at}, {revoked_at},
            {reason}, {announced_at}, {replaced_by}, {origin})"
    )
    .insert()
    .await?;

    Ok(())
}

#[laravel::test(app = app)]
async fn pruning_keeps_each_record_as_long_as_the_php_package_does(
    app: Application,
) -> laravel::Result<()> {
    let day = 86_400;

    // Kept: one "remember me" carried on to, until it expires; one that
    // timed out, until a day past its expiry; one never ended, until a day
    // past its expiry; and one that moved on, until it expires.
    session_record("carried-on-open", 100, Some("logged_out"), false, true).await?;
    session_record("idle-recent", -100, Some("idle"), false, false).await?;
    session_record("expired-recent", -100, Some("expired"), false, false).await?;
    session_record("open-recent", -100, None, false, false).await?;
    session_record("replaced-open", 100, None, true, false).await?;
    // Pruned: each of those once its time is up.
    session_record("carried-on-expired", -1, Some("logged_out"), false, true).await?;
    session_record("idle-old", -day - 1, Some("idle"), false, false).await?;
    session_record("open-old", -day - 1, None, false, false).await?;
    session_record("replaced-expired", -1, None, true, false).await?;

    // A sign-in change still inside established_after, and an email change
    // that ended inside keep_ended_for.
    let id = user(EMAIL).await?;
    let recent = laravel::time::tz::Offset::UTC
        .to_datetime(laravel::time::Timestamp::from_second(now() - day).unwrap());
    db::query!(
        "INSERT INTO keyring_sign_in_changes (id, authenticatable_type, authenticatable_id,
            changed_at, password_set_at, created_at, updated_at)
        VALUES ('01recent000000000000000000', {MORPH_CLASS}, {id}, {recent}, {recent}, {recent},
            {recent})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_pending_changes (id, authenticatable_type, authenticatable_id,
            attribute, value, confirm_token, revert_token, expires_at, cancelled_at, created_at,
            updated_at)
        VALUES ('01recent000000000000000000', {MORPH_CLASS}, {id}, 'email', 'encrypted', 'c',
            'r', {recent}, {recent}, {recent}, {recent})"
    )
    .insert()
    .await?;

    app.command("keyring:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 4 ended sessions.")
        .assert_error_output_contains("No prunable [keyring_sign_in_changes] records found.")
        .assert_error_output_contains("No prunable [keyring_pending_changes] records found.");

    let mut left: Vec<String> = db::query!("SELECT id FROM keyring_sessions")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get("id"))
        .collect::<laravel::Result<_>>()?;
    left.sort();
    assert_eq!(
        left,
        [
            "carried-on-open",
            "expired-recent",
            "idle-recent",
            "open-recent",
            "replaced-open"
        ]
    );

    Ok(())
}

// Scheduling.

#[laravel::test(app = sweeping)]
async fn prune_and_sweep_are_scheduled_as_the_php_package_schedules_them(
    app: Application,
) -> laravel::Result<()> {
    let listed = app.command("schedule:list --json").await;
    listed.assert_successful();
    let tasks: Value = serde_json::from_str(listed.output())?;
    let task = |command: &str| {
        tasks
            .as_array()
            .unwrap()
            .iter()
            .find(|task| {
                task["command"]
                    .as_str()
                    .is_some_and(|line| line.ends_with(command))
            })
            .cloned()
            .unwrap_or_else(|| panic!("{command} is scheduled"))
    };

    assert_eq!(task("keyring:sweep")["expression"], "*/5 * * * *");
    assert_eq!(task("keyring:sweep")["on_one_server"], true);
    assert_eq!(task("keyring:prune")["expression"], "0 3 * * *");

    Ok(())
}

#[laravel::test(app = app)]
async fn the_sweep_isnt_scheduled_until_it_is_set(app: Application) -> laravel::Result<()> {
    let listed = app.command("schedule:list --json").await;
    listed
        .assert_successful()
        .assert_output_missing("keyring:sweep");

    Ok(())
}

// Importing.

/// What Fortify writes: the value serialized as PHP does, then encrypted
/// with the application key.
fn fortify(value: &str) -> String {
    laravel::crypt::encrypt_string(&format!("s:{}:\"{value}\";", value.len())).unwrap()
}

const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const FORTIFY_CODES: [&str; 2] = ["abcdefghij-KLMNOPQRST", "ABCDEFGHIJ-klmnopqrst"];

async fn fortify_user(email: &str, confirmed: bool, codes: Option<&str>) -> laravel::Result<i64> {
    let id = user(email).await?;
    let secret = fortify(SECRET);
    let codes = codes.map(fortify);
    let confirmed =
        confirmed.then(|| laravel::time::Timestamp::from_second(1_700_000_000).unwrap());

    db::query!(
        "UPDATE users SET two_factor_secret = {secret}, two_factor_recovery_codes = {codes},
            two_factor_confirmed_at = {confirmed}
        WHERE id = {id}"
    )
    .update()
    .await?;

    Ok(id)
}

async fn factors(id: i64) -> laravel::Result<Vec<(String, Value)>> {
    db::query!(
        "SELECT factor, meta FROM keyring_authenticators WHERE authenticatable_id = {id}
        ORDER BY factor"
    )
    .select()
    .await?
    .iter()
    .map(|row| Ok((row.try_get("factor")?, row.try_get("meta")?)))
    .collect()
}

#[laravel::test(app = app)]
async fn fortifys_two_factor_columns_come_across_and_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let codes = serde_json::to_string(&FORTIFY_CODES)?;
    let id = fortify_user(EMAIL, true, Some(&codes)).await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_output_contains("Authenticator apps")
        .assert_output_contains("Recovery code sets");

    let imported = factors(id).await?;
    assert_eq!(imported.len(), 2);
    assert_eq!(imported[0].0, "recovery");
    assert_eq!(imported[1].0, "totp");
    assert_eq!(imported[1].1["imported_from"], "fortify");

    // The authenticator app is asked for, and its codes work.
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            serde_json::json!({ "code": code(0) }),
        )
        .await
        .assert_ok();

    // So do Fortify's recovery codes, as Fortify showed them.
    let mut other = Browser::new(&app, "Browser 2");
    other.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    other
        .post(
            "/login/challenge/recovery",
            serde_json::json!({ "code": FORTIFY_CODES[0] }),
        )
        .await
        .assert_ok();

    // Run again, nothing more comes across.
    let again = app.command("keyring:import fortify").await;
    again.assert_successful();
    assert!(
        again
            .output()
            .lines()
            .any(|line| line.contains("Already imported") && line.ends_with(" 1"))
    );
    assert_eq!(factors(id).await?.len(), 2);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_dry_run_writes_nothing(app: Application) -> laravel::Result<()> {
    let id = fortify_user(EMAIL, true, None).await?;

    app.command("keyring:import fortify --dry-run")
        .await
        .assert_successful()
        .assert_error_output_contains("Dry run: nothing was written.");

    assert!(factors(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_secret_never_confirmed_needs_fortifys_confirm_option(
    app: Application,
) -> laravel::Result<()> {
    let id = fortify_user(EMAIL, false, None).await?;

    app.command("keyring:import fortify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(&format!(
            "Failed user {id}: its secret was never confirmed and Fortify's confirm option can't be read."
        ));

    app.command("keyring:import fortify --fortify-confirm=on")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Skipped user {id}: its secret was never confirmed, so Fortify wasn't enforcing it."
        ));
    assert!(factors(id).await?.is_empty());

    app.command("keyring:import fortify --fortify-confirm=sometimes")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("--fortify-confirm must be \"on\" or \"off\".");

    app.command("keyring:import fortify --fortify-confirm=off")
        .await
        .assert_successful();
    assert_eq!(factors(id).await?.len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_secret_that_cant_be_read_keeps_the_user_challenged(
    app: Application,
) -> laravel::Result<()> {
    let id = fortify_user(EMAIL, true, None).await?;
    let unreadable = laravel::crypt::encrypt_string(SECRET)?;
    db::query!("UPDATE users SET two_factor_secret = {unreadable} WHERE id = {id}")
        .update()
        .await?;

    app.command("keyring:import fortify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(&format!(
            "Failed user {id}: its two factor secret or recovery codes can't be decrypted"
        ))
        .assert_error_output_contains(
            "Some factors could not be imported. Sort them out before removing Fortify.",
        );

    let stand_in = factors(id).await?;
    assert_eq!(stand_in.len(), 1);
    assert_eq!(stand_in[0].1["import_failed_from"], "fortify");

    // Still asked for a second factor, rather than let in on the password.
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    // Once it can be read, the stand-in is replaced.
    let secret = fortify(SECRET);
    db::query!("UPDATE users SET two_factor_secret = {secret} WHERE id = {id}")
        .update()
        .await?;
    app.command("keyring:import fortify")
        .await
        .assert_successful();

    let imported = factors(id).await?;
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].1["imported_from"], "fortify");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_with_sign_in_methods_already_keeps_them(app: Application) -> laravel::Result<()> {
    let id = fortify_user(EMAIL, true, None).await?;
    support::totp(id, MORPH_CLASS).await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Skipped user {id}: they already have sign-in methods in Keyring, so Fortify's are left out"
        ));
    assert_eq!(factors(id).await?.len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn importing_reads_the_providers_table_unless_told_otherwise(
    app: Application,
) -> laravel::Result<()> {
    fortify_user(EMAIL, true, None).await?;

    app.command("keyring:import fortify --dry-run")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Importing from [users]: each authenticator is filed under [{MORPH_CLASS}]"
        ))
        .assert_error_output_missing("isn't the provider's table");

    app.command("keyring:import fortify --dry-run --table=users")
        .await
        .assert_successful()
        .assert_error_output_missing("isn't the provider's table");

    app.command("keyring:import fortify --dry-run --table=accounts")
        .await
        .assert_error_output_contains("[accounts] isn't the provider's table ([users])");

    Ok(())
}

#[laravel::test(app = app)]
async fn only_fortify_can_be_imported(app: Application) -> laravel::Result<()> {
    app.command("keyring:import breeze")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Only \"fortify\" can be imported for now.");

    Ok(())
}

// Installing.

#[laravel::test(app = app)]
async fn installing_says_what_to_set(app: Application) -> laravel::Result<()> {
    app.command("keyring:install --factor=totp --feature=devices")
        .await
        .assert_successful()
        .assert_output_contains("keyring.features.devices = true;")
        .assert_output_contains("keyring.features.manage_authenticators = true;")
        .assert_output_missing("keyring.features.registration")
        .assert_output_contains(&format!(
            "set session_user_type (or KEYRING_SESSION_USER_TYPE) to the connection and table it writes, such as pgsql:users. It's {} now",
            support::session_user_type()
        ))
        .assert_error_output_contains("Keyring installed.");

    app.command("keyring:install --feature=email-changes")
        .await
        .assert_successful()
        .assert_output_contains("keyring.features.email_changes = true;")
        .assert_output_contains("change_emails_using()");

    app.command("keyring:install --feature=last-login-method")
        .await
        .assert_successful()
        .assert_output_contains("keyring.features.last_login_method = true;")
        .assert_output_contains("last_login_method::unencrypted_cookies()");

    app.command("keyring:install --feature=bearer-tokens")
        .await
        .assert_successful()
        .assert_output_contains("keyring.features.bearer_tokens = true;");

    app.command("keyring:install --factor=sms")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Unknown --factor: sms.");

    app.command("keyring:install --feature=webhooks")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Unknown --feature: webhooks.")
        .assert_error_output_contains(
            "security-log, impersonation, last-login-method, bearer-tokens.",
        );

    Ok(())
}

#[laravel::test(app = app)]
async fn installing_requires_a_second_factor_once_there_is_one(
    app: Application,
) -> laravel::Result<()> {
    // As the PHP command answers without being asked: yes, with a second
    // factor users can set up.
    app.command("keyring:install --factor=totp")
        .await
        .assert_successful()
        .assert_output_contains("keyring.enrollment_url = Some(\"/settings/security\".to_owned());")
        .assert_output_contains("RequireEnrollment::<Users>::new()")
        .assert_output_contains(
            "Build your page for adding a sign-in method at /settings/security",
        );

    app.command("keyring:install --factor=passkeys --require-second-factor")
        .await
        .assert_successful()
        .assert_output_contains("RequireEnrollment::<Users>::new()");

    app.command("keyring:install --factor=totp --optional-second-factor")
        .await
        .assert_successful()
        .assert_output_missing("enrollment_url")
        .assert_output_missing("RequireEnrollment")
        .assert_output_contains("Nothing makes users set up a second factor");

    // An emailed code isn't a second factor, so nothing is asked of anyone.
    app.command("keyring:install --factor=email-codes")
        .await
        .assert_successful()
        .assert_output_missing("RequireEnrollment");

    app.command("keyring:install --factor=email-codes --require-second-factor")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("an emailed code isn't one. Add --factor=totp");

    Ok(())
}
