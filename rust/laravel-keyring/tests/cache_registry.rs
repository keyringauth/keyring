//! The cache driver's own promises, as the PHP package's
//! `CacheSessionRegistry` makes them: a stale copy never undoes a
//! revocation or a move, of two calls revoking or replacing one record only
//! one wins, and signing everyone out is one key that covers whoever signed
//! in up to then.

mod support;

use std::time::Duration;

use laravel::Application;
use laravel_keyring::registry::{
    CacheSessionRegistry, SessionChanges, SessionEndReason, SessionOwner, SessionRecord,
    SessionRegistry,
};

fn app() -> Application {
    let app = support::configure(|keyring| keyring.sessions.driver = "cache".to_owned()).create();
    app.freeze_second();
    app
}

fn record(id: char, now: i64) -> SessionRecord {
    SessionRecord {
        id: id.to_string().repeat(40),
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
