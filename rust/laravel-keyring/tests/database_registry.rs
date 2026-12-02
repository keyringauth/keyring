//! The database driver through [`SessionRegistry`], as an application's
//! driver that wraps it calls it: `save()` stores the whole record, as the
//! PHP package's `DatabaseSessionRegistry::save()` upserts it, and never
//! undoes what ended or moved one.

mod support;

use laravel::Application;
use laravel_keyring::registry::{
    DatabaseSessionRegistry, SessionEndReason, SessionRecord, SessionRegistry,
};

fn app() -> Application {
    let app = support::configure(|_| {}).create();
    app.freeze_second();
    app
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

fn record(id: char, now: i64) -> SessionRecord {
    SessionRecord {
        id: id.to_string().repeat(40),
        user_id: "1".to_owned(),
        user_type: support::session_user_type(),
        guard: "web".to_owned(),
        device_id: Some("device".to_owned()),
        assurance: 1,
        ip: Some("203.0.113.5".to_owned()),
        user_agent: Some("Browser 1".to_owned()),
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

/// Someone else's session, impersonating the user, on a record it moved to.
fn impersonated(id: char, now: i64) -> SessionRecord {
    SessionRecord {
        origin: Some("o".repeat(40)),
        impersonator_id: Some("7".to_owned()),
        impersonator_type: Some(support::session_user_type()),
        impersonator_session: Some("p".repeat(40)),
        ..record(id, now)
    }
}

/// A record copied in already ended and moved on, as a driver moving
/// records from another store would, stays ended, with every column it has.
#[laravel::test(app = app)]
async fn a_new_record_is_stored_whole(_app: Application) -> laravel::Result<()> {
    let registry = DatabaseSessionRegistry::default();
    let now = now();
    let ended = SessionRecord {
        revoked_at: Some(now - 10),
        replaced_by: Some("b".repeat(40)),
        replaced_at: Some(now - 10),
        remembered: true,
        ..impersonated('a', now - 60)
    };

    registry.save(&ended).await?;

    assert_eq!(registry.find(&ended.id).await?, Some(ended.clone()));
    assert!(
        registry
            .for_user(
                &laravel_keyring::registry::SessionOwner {
                    user_type: ended.user_type.clone(),
                    user_id: ended.user_id.clone(),
                },
                now,
            )
            .await?
            .is_empty()
    );

    Ok(())
}

/// A stored record has its columns written over by what's saved.
#[laravel::test(app = app)]
async fn a_stored_record_is_written_over(_app: Application) -> laravel::Result<()> {
    let registry = DatabaseSessionRegistry::default();
    let now = now();
    let stored = record('a', now);
    registry.save(&stored).await?;

    let changed = SessionRecord {
        device_id: Some("other".to_owned()),
        assurance: 2,
        ip: Some("198.51.100.7".to_owned()),
        user_agent: Some("Browser 2".to_owned()),
        last_activity_at: now + 30,
        expires_at: now + 7_200,
        remembered: true,
        ..impersonated('a', now)
    };
    registry.save(&changed).await?;

    assert_eq!(registry.find(&stored.id).await?, Some(changed));

    Ok(())
}

/// A stale copy saved over a record that ended, or moved on, since it was
/// read leaves it ended, or moved on. A copy with no origin or impersonator
/// doesn't clear the record's.
#[laravel::test(app = app)]
async fn a_stale_copy_doesnt_undo_what_ended_a_record(_app: Application) -> laravel::Result<()> {
    let registry = DatabaseSessionRegistry::default();
    let now = now();

    let revoked = impersonated('a', now);
    registry.save(&revoked).await?;
    registry
        .revoke(&revoked.id, SessionEndReason::Revoked, now)
        .await?
        .expect("revoked");

    let replaced = impersonated('b', now);
    let successor = record('c', now);
    registry.save(&replaced).await?;
    assert!(
        registry
            .replace(&replaced.id, &successor, false, now)
            .await?
    );

    for stale in [&revoked, &replaced] {
        let copy = SessionRecord {
            last_activity_at: now + 30,
            origin: None,
            impersonator_id: None,
            impersonator_type: None,
            impersonator_session: None,
            ..stale.clone()
        };
        registry.save(&copy).await?;
    }

    let found = registry.find(&revoked.id).await?.expect("the record");
    assert_eq!(found.revoked_at, Some(now));
    assert_eq!(found.last_activity_at, now + 30);
    assert_eq!(found.origin, revoked.origin);
    assert_eq!(found.impersonator_session, revoked.impersonator_session);

    let found = registry.find(&replaced.id).await?.expect("the record");
    assert_eq!(found.replaced_by.as_deref(), Some(successor.id.as_str()));
    assert_eq!(found.replaced_at, Some(now));
    assert_eq!(found.revoked_at, None);
    assert_eq!(found.impersonator_id, replaced.impersonator_id);

    Ok(())
}
