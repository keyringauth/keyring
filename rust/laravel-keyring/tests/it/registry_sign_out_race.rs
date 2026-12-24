//! Signing out everywhere, or off a device, on a registry other than the
//! database: a driver revokes what one listing found, so a record another
//! process moves to a new one between the listing and the revoke (a
//! "remember me" carrying the session on, in a process that doesn't share
//! the owner's lock) would leave the new record open. Keyring looks at the
//! owner's sessions again until none is left, as it does on the database.

use crate::support;

use std::sync::{Arc, Mutex, PoisonError};

use laravel::Application;
use laravel_keyring::registry::{
    CacheSessionRegistry, PartialRevocation, SessionChanges, SessionEndReason, SessionOwner,
    SessionRecord, SessionRegistry,
};

use self::support::{Browser, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";

/// The ID the moved record goes to.
fn successor() -> String {
    "s".repeat(40)
}

/// The cache driver, but its `revoke_all` and `revoke_device` list the
/// owner's sessions, then move the first they would revoke to a new record,
/// once, as a request in another process could between the listing and the
/// revokes, and then revoke what they listed. With `off_the_device`, the
/// new record is on no device, as a "remember me" cookie brought back
/// without the device's cookie at the device limit moves it.
#[derive(Debug, Clone)]
struct MovingOnce {
    inner: CacheSessionRegistry,
    moved: Arc<Mutex<bool>>,
    off_the_device: bool,
}

impl Default for MovingOnce {
    fn default() -> Self {
        Self {
            inner: CacheSessionRegistry::new(None),
            moved: Arc::new(Mutex::new(false)),
            off_the_device: false,
        }
    }
}

impl SessionRegistry for MovingOnce {
    async fn save(&self, session: &SessionRecord) -> laravel::Result<()> {
        self.inner.save(session).await
    }

    async fn find(&self, id: &str) -> laravel::Result<Option<SessionRecord>> {
        self.inner.find(id).await
    }

    async fn for_user(
        &self,
        owner: &SessionOwner,
        now: i64,
    ) -> laravel::Result<Vec<SessionRecord>> {
        self.inner.for_user(owner, now).await
    }

    async fn update(&self, id: &str, changes: &SessionChanges) -> laravel::Result<()> {
        self.inner.update(id, changes).await
    }

    async fn revoke(
        &self,
        id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> laravel::Result<Option<SessionRecord>> {
        self.inner.revoke(id, reason, now).await
    }

    async fn replace(
        &self,
        id: &str,
        successor: &SessionRecord,
        revoke: bool,
        now: i64,
    ) -> laravel::Result<bool> {
        self.inner.replace(id, successor, revoke, now).await
    }

    async fn revoke_all(
        &self,
        owner: &SessionOwner,
        except: Option<&str>,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        let listed: Vec<SessionRecord> = self
            .inner
            .for_user(owner, now)
            .await?
            .into_iter()
            .filter(|session| Some(session.id.as_str()) != except)
            .collect();

        self.revoke_listed(listed, reason, now).await
    }

    async fn revoke_device(
        &self,
        owner: &SessionOwner,
        device_id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        let listed: Vec<SessionRecord> = self
            .inner
            .for_user(owner, now)
            .await?
            .into_iter()
            .filter(|session| session.device_id.as_deref() == Some(device_id))
            .collect();

        self.revoke_listed(listed, reason, now).await
    }

    async fn revoke_everyone(&self, now: i64) -> laravel::Result<()> {
        self.inner.revoke_everyone(now).await
    }

    async fn prune(&self, now: i64) -> laravel::Result<u64> {
        self.inner.prune(now).await
    }
}

impl MovingOnce {
    /// Move the first of the listed sessions to a new record, the first
    /// time, then revoke what was listed.
    async fn revoke_listed(
        &self,
        listed: Vec<SessionRecord>,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        let first_time = !std::mem::replace(
            &mut *self.moved.lock().unwrap_or_else(PoisonError::into_inner),
            true,
        );

        if first_time && let Some(first) = listed.first() {
            let moved = SessionRecord {
                id: successor(),
                origin: Some(first.origin().to_owned()),
                device_id: if self.off_the_device {
                    None
                } else {
                    first.device_id.clone()
                },
                ..first.clone()
            };
            assert!(self.inner.replace(&first.id, &moved, false, now).await?);
        }

        let mut revoked = Vec::new();

        for session in listed {
            if let Some(session) = self.inner.revoke(&session.id, reason, now).await? {
                revoked.push(session);
            }
        }

        Ok(revoked)
    }
}

fn app() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.extend("moving", MovingOnce::default());
        keyring.sessions.driver = "moving".to_owned();
    })
    .create();
    app.freeze_second();
    app
}

fn moving_off_app() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.extend(
            "moving",
            MovingOnce {
                off_the_device: true,
                ..MovingOnce::default()
            },
        );
        keyring.sessions.driver = "moving".to_owned();
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = app)]
async fn a_record_moved_while_signing_out_everywhere_doesnt_stay_open(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut elsewhere = Browser::new(&app, "Browser 1");
    elsewhere.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut here = Browser::new(&app, "Browser 2");
    here.sign_in(EMAIL, PASSWORD).await.assert_ok();

    here.delete("/user/sessions").await.assert_ok();

    // Only this browser's session is left, and the record the other one
    // moved to ended too.
    let registry = CacheSessionRegistry::new(None);
    let owner = SessionOwner {
        user_type: support::session_user_type(),
        user_id: id.to_string(),
    };
    let now = laravel::now().timestamp().as_second();
    let moved = registry
        .find(&successor())
        .await?
        .expect("the moved record");
    assert!(moved.revoked_at.is_some(), "the moved record is still open");
    assert_eq!(registry.for_user(&owner, now).await?.len(), 1);
    assert!(here.signed_in().await);
    assert!(!elsewhere.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_moved_while_signing_out_a_device_doesnt_stay_open(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut mine = Browser::new(&app, "Browser 1");
    mine.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let other: String =
        laravel::db::query!("SELECT id FROM keyring_devices ORDER BY created_at DESC, id DESC")
            .scalar()
            .await?
            .expect("the other device");

    mine.delete(&format!("/user/devices/{other}"))
        .await
        .assert_ok();

    // The record the other device's session moved to ended too, and this
    // browser's session didn't.
    let registry = CacheSessionRegistry::new(None);
    let owner = SessionOwner {
        user_type: support::session_user_type(),
        user_id: id.to_string(),
    };
    let now = laravel::now().timestamp().as_second();
    let moved = registry
        .find(&successor())
        .await?
        .expect("the moved record");
    assert_eq!(moved.device_id.as_deref(), Some(other.as_str()));
    assert!(moved.revoked_at.is_some(), "the moved record is still open");
    assert_eq!(registry.for_user(&owner, now).await?.len(), 1);
    assert!(mine.signed_in().await);
    assert!(!theirs.signed_in().await);

    Ok(())
}

#[laravel::test(app = moving_off_app)]
async fn a_record_moved_off_a_device_while_signing_it_out_doesnt_stay_open(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut mine = Browser::new(&app, "Browser 1");
    mine.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let other: String =
        laravel::db::query!("SELECT id FROM keyring_devices ORDER BY created_at DESC, id DESC")
            .scalar()
            .await?
            .expect("the other device");

    mine.delete(&format!("/user/devices/{other}"))
        .await
        .assert_ok();

    // The other device's session moved to a record on no device after the
    // registry listed the device's, and before anything looked again: the
    // record it moved from was on the device, so it ended too.
    let registry = CacheSessionRegistry::new(None);
    let owner = SessionOwner {
        user_type: support::session_user_type(),
        user_id: id.to_string(),
    };
    let now = laravel::now().timestamp().as_second();
    let moved = registry
        .find(&successor())
        .await?
        .expect("the moved record");
    assert_eq!(moved.device_id, None);
    assert!(moved.revoked_at.is_some(), "the moved record is still open");
    assert_eq!(registry.for_user(&owner, now).await?.len(), 1);
    assert!(mine.signed_in().await);
    assert!(!theirs.signed_in().await);

    Ok(())
}
