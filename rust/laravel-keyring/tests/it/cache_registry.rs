//! The cache driver's own promises, as the PHP package's
//! `CacheSessionRegistry` makes them: a stale copy never undoes a
//! revocation or a move, of two calls revoking or replacing one record only
//! one wins, and signing everyone out is one key that covers whoever signed
//! in up to then.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel_keyring::registry::{
    CacheSessionRegistry, SessionChanges, SessionEndReason, SessionOwner, SessionRecord,
    SessionRegistry,
};

use self::support::{Browser, PASSWORD};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::configure(|keyring| keyring.sessions.driver = "cache".to_owned()).create();
    app.freeze_second();
    app
}

fn record(id: char, now: i64) -> SessionRecord {
    named(id.to_string().repeat(40), now)
}

fn named(id: String, now: i64) -> SessionRecord {
    SessionRecord {
        id,
        user_id: "1".to_owned(),
        user_type: "sqlite:users".to_owned(),
        guard: "web".to_owned(),
        device_id: Some("device".to_owned()),
        assurance: 1,
        ip: None,
        user_agent: None,
        authenticated_at: now,
        last_activity_at: now,
        expires_at: now + 3_600,
        revoked_at: None,
        replaced_by: None,
        replaced_at: None,
        remembered: false,
        origin: None,
        impersonator_id: None,
        impersonator_type: None,
        impersonator_session: None,
    }
}

fn owner() -> SessionOwner {
    SessionOwner {
        user_type: "sqlite:users".to_owned(),
        user_id: "1".to_owned(),
    }
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

#[laravel::test(app = app)]
async fn a_stale_copy_saved_over_a_revoked_record_doesnt_bring_it_back(
    _app: Application,
) -> laravel::Result<()> {
    let registry = CacheSessionRegistry::new(None);
    let now = now();
    let stale = record('a', now);
    registry.save(&stale).await?;

    let revoked = registry
        .revoke(&stale.id, SessionEndReason::Revoked, now)
        .await?
        .expect("revoked");
    assert_eq!(revoked.revoked_at, Some(now));

    // The second call is told nothing: the first one has it.
    assert!(
        registry
            .revoke(&stale.id, SessionEndReason::Revoked, now)
            .await?
            .is_none()
    );

    registry.save(&stale).await?;
    let found = registry.find(&stale.id).await?.expect("the record");
    assert_eq!(found.revoked_at, Some(now));
    assert!(registry.for_user(&owner(), now).await?.is_empty());

    Ok(())
}

/// How many times each race is run, and how many calls race in each.
const ROUNDS: usize = 20;
const CALLS: usize = 8;

/// Run `test` in the application on worker threads of its own, as a server
/// does, so the calls a test spawns at once really do run at once. The
/// test runtime `laravel::test` gives has one thread, where a call runs
/// until it waits, and calls that never wait run one after another.
fn at_once(test: impl AsyncFnOnce() -> laravel::Result<()>) -> laravel::Result<()> {
    let app = app();

    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(CALLS)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(app.scope(test))
}

/// A record's ID for a round and a call.
fn id(round: usize, call: usize) -> String {
    format!("{round:02}{call:02}{}", "x".repeat(36))
}

/// Spawn `CALLS` calls at once, and wait for each.
async fn race<T, F>(call: impl Fn(usize) -> F) -> Vec<T>
where
    F: Future<Output = laravel::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(CALLS));
    let handles: Vec<_> = (0..CALLS)
        .map(|n| {
            let barrier = barrier.clone();
            let call = call(n);
            laravel::task::spawn(async move {
                barrier.wait().await;
                call.await
            })
        })
        .collect();

    let mut outcomes = Vec::new();
    for handle in handles {
        outcomes.push(handle.await.expect("the call finished").expect("the call"));
    }
    outcomes
}

#[test]
fn of_calls_revoking_one_record_at_once_only_one_wins() -> laravel::Result<()> {
    at_once(async || {
        let registry = CacheSessionRegistry::new(None);
        let now = now();

        for round in 0..ROUNDS {
            let session = named(id(round, 0), now);
            registry.save(&session).await?;

            let revoked = race(|_| {
                let registry = registry.clone();
                let id = session.id.clone();
                async move { registry.revoke(&id, SessionEndReason::Revoked, now).await }
            })
            .await;

            assert_eq!(revoked.iter().flatten().count(), 1, "round {round}");
        }

        Ok(())
    })
}

#[test]
fn of_calls_replacing_one_record_at_once_only_one_wins() -> laravel::Result<()> {
    at_once(async || {
        let registry = CacheSessionRegistry::new(None);
        let now = now();

        for round in 0..ROUNDS {
            let old = named(id(round, 0), now);
            registry.save(&old).await?;

            let replaced = race(|call| {
                let registry = registry.clone();
                let old = old.id.clone();
                let successor = SessionRecord {
                    origin: Some(old.clone()),
                    ..named(id(round, call + 1), now)
                };
                async move {
                    let replaced = registry.replace(&old, &successor, true, now).await?;
                    Ok((successor.id, replaced))
                }
            })
            .await;

            let winners: Vec<&String> = replaced
                .iter()
                .filter(|(_, replaced)| *replaced)
                .map(|(id, _)| id)
                .collect();
            assert_eq!(winners.len(), 1, "round {round}");

            let moved = registry.find(&old.id).await?.expect("the old record");
            assert_eq!(moved.replaced_by.as_ref(), Some(winners[0]));

            let listed: Vec<String> = registry
                .for_user(&owner(), now)
                .await?
                .into_iter()
                .map(|session| session.id)
                .collect();
            assert_eq!(listed, [winners[0].clone()], "round {round}");

            // Out of the way of the next round.
            registry
                .revoke(winners[0], SessionEndReason::Revoked, now)
                .await?;
        }

        Ok(())
    })
}

#[test]
fn of_a_revocation_and_a_move_of_one_record_at_once_only_one_wins() -> laravel::Result<()> {
    at_once(async || {
        let registry = CacheSessionRegistry::new(None);
        let now = now();

        for round in 0..ROUNDS {
            let old = named(id(round, 0), now);
            registry.save(&old).await?;

            // Half the calls revoke it, half move it.
            let won = race(|call| {
                let registry = registry.clone();
                let old = old.id.clone();
                let successor = named(id(round, call + 1), now);
                async move {
                    if call % 2 == 0 {
                        Ok(registry
                            .revoke(&old, SessionEndReason::Revoked, now)
                            .await?
                            .is_some())
                    } else {
                        registry.replace(&old, &successor, true, now).await
                    }
                }
            })
            .await;

            assert_eq!(won.iter().filter(|won| **won).count(), 1, "round {round}");

            let found = registry.find(&old.id).await?.expect("the old record");
            assert!(found.revoked_at.is_some() || found.replaced_by.is_some());

            for session in registry.for_user(&owner(), now).await? {
                registry
                    .revoke(&session.id, SessionEndReason::Revoked, now)
                    .await?;
            }
        }

        Ok(())
    })
}

#[laravel::test(app = app)]
async fn a_record_is_replaced_once(_app: Application) -> laravel::Result<()> {
    let registry = CacheSessionRegistry::new(None);
    let now = now();
    let old = record('a', now);
    registry.save(&old).await?;
    let first = SessionRecord {
        origin: Some(old.id.clone()),
        ..record('b', now)
    };
    let second = SessionRecord {
        origin: Some(old.id.clone()),
        ..record('c', now)
    };

    assert!(registry.replace(&old.id, &first, true, now).await?);
    assert!(!registry.replace(&old.id, &second, true, now).await?);

    let moved = registry.find(&old.id).await?.expect("the old record");
    assert_eq!(moved.replaced_by.as_deref(), Some(first.id.as_str()));
    assert_eq!(moved.revoked_at, Some(now));
    assert!(registry.find(&second.id).await?.is_none());

    // A stale copy of the old record saved over it stays moved.
    registry.save(&old).await?;
    let still = registry.find(&old.id).await?.expect("the old record");
    assert_eq!(still.replaced_by.as_deref(), Some(first.id.as_str()));

    let listed: Vec<String> = registry
        .for_user(&owner(), now)
        .await?
        .into_iter()
        .map(|session| session.id)
        .collect();
    assert_eq!(listed, std::slice::from_ref(&first.id));

    // Replaced without being revoked, as "remember me" does, it's revoked
    // all the same, and handed back naming where it went.
    let third = record('d', now);
    assert!(registry.replace(&first.id, &third, false, now).await?);
    let ended = registry
        .revoke(&first.id, SessionEndReason::Revoked, now)
        .await?
        .expect("revoked");
    assert_eq!(ended.replaced_by.as_deref(), Some(third.id.as_str()));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_everyone_out_covers_who_signed_in_up_to_then(
    app: Application,
) -> laravel::Result<()> {
    let registry = CacheSessionRegistry::new(None);
    let before = now();
    let earlier = record('a', before);
    registry.save(&earlier).await?;

    registry.revoke_everyone(before).await?;
    app.travel(Duration::from_secs(1));
    let later = record('b', now());
    registry.save(&later).await?;

    assert_eq!(
        registry.find(&earlier.id).await?.unwrap().revoked_at,
        Some(before)
    );
    assert_eq!(registry.find(&later.id).await?.unwrap().revoked_at, None);
    assert!(
        registry
            .revoke(&earlier.id, SessionEndReason::Revoked, now())
            .await?
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn revoking_all_but_one_and_one_device(_app: Application) -> laravel::Result<()> {
    let registry = CacheSessionRegistry::new(None);
    let now = now();
    let kept = record('a', now);
    let other = record('b', now);
    let elsewhere = SessionRecord {
        device_id: Some("other".to_owned()),
        ..record('c', now)
    };

    for session in [&kept, &other, &elsewhere] {
        registry.save(session).await?;
    }

    let on_device = registry
        .revoke_device(&owner(), "other", SessionEndReason::DeviceRevoked, now)
        .await
        .map_err(|partial| partial.error)?;
    assert_eq!(on_device.len(), 1);
    assert_eq!(on_device[0].id, elsewhere.id);

    let revoked = registry
        .revoke_all(
            &owner(),
            Some(&kept.id),
            SessionEndReason::SignedOutEverywhere,
            now,
        )
        .await
        .map_err(|partial| partial.error)?;
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].id, other.id);

    let left = registry.for_user(&owner(), now).await?;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, kept.id);

    // A change to some fields leaves the rest.
    let mut changes = SessionChanges::default();
    changes.last_activity_at = Some(now + 5);
    registry.update(&kept.id, &changes).await?;
    let changed = registry.find(&kept.id).await?.unwrap();
    assert_eq!(changed.last_activity_at, now + 5);
    assert_eq!(changed.assurance, 1);
    assert_eq!(registry.prune(now).await?, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_from_before_records_named_their_table_is_no_session(
    _app: Application,
) -> laravel::Result<()> {
    let registry = CacheSessionRegistry::new(None);
    let id = "a".repeat(40);

    laravel::cache::put(
        &format!("keyring:sessions:{id}"),
        serde_json::json!({ "id": id, "user_id": "1" }),
        Duration::from_secs(60),
    )
    .await?;

    assert!(registry.find(&id).await?.is_none());

    Ok(())
}

/// The cache registry, with two devices to an account.
fn two_devices() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.driver = "cache".to_owned();
        keyring.devices.limit = Some(2);
    })
    .create();
    app.freeze_second();
    app
}

async fn device_ids() -> laravel::Result<Vec<String>> {
    laravel::db::query!("SELECT id FROM keyring_devices ORDER BY created_at, id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("id"))
        .collect()
}

#[laravel::test(app = app)]
async fn signing_out_another_device_ends_its_sessions_in_the_cache(
    app: Application,
) -> laravel::Result<()> {
    support::user(EMAIL).await?;
    let mut mine = Browser::new(&app, "Browser 1");
    mine.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let other = device_ids().await?.pop().expect("the other device");

    mine.delete(&format!("/user/devices/{other}"))
        .await
        .assert_ok()
        .assert_json_path("status", "device-revoked");

    // Its session is over, a copy of its cookie included, and mine isn't.
    assert!(!theirs.signed_in().await);
    assert!(mine.signed_in().await);
    let listed = mine.get("/user/sessions").await.json();
    assert_eq!(listed["sessions"].as_array().map(Vec::len), Some(1));

    Ok(())
}

#[laravel::test(app = two_devices)]
async fn a_new_device_past_the_limit_signs_the_oldest_out_of_the_cache(
    app: Application,
) -> laravel::Result<()> {
    support::user(EMAIL).await?;
    let mut oldest = Browser::new(&app, "Browser 1");
    oldest.sign_in(EMAIL, PASSWORD).await.assert_ok();
    app.travel(Duration::from_secs(60));
    let mut middle = Browser::new(&app, "Browser 2");
    middle.sign_in(EMAIL, PASSWORD).await.assert_ok();
    app.travel(Duration::from_secs(60));
    let mut newest = Browser::new(&app, "Browser 3");
    newest.sign_in(EMAIL, PASSWORD).await.assert_ok();

    assert!(!oldest.signed_in().await);
    assert!(middle.signed_in().await);
    assert!(newest.signed_in().await);

    Ok(())
}
