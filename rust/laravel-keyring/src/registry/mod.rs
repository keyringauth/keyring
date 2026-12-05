//! The session registry, as the PHP package's `SessionRegistry` contract and
//! its drivers: where Keyring keeps track of signed-in sessions, separately
//! from Laravel for Rust's session driver, so they can be listed and revoked
//! whether sessions live in files, cookies, Redis or the database.
//!
//! `sessions.driver` picks the driver: `"database"`, the `keyring_sessions`
//! table ([`DatabaseSessionRegistry`]), on `sessions.connection` and
//! `sessions.table`; `"cache"`, a cache store ([`CacheSessionRegistry`]),
//! `sessions.store`; or one of the application's own, registered with
//! [`Sessions::extend`](crate::config::Sessions::extend). Each record is
//! stored as the PHP package stores it, so a PHP application and a Rust one
//! on the same table read each other's sessions.
//!
//! Every driver's sessions are announced as they end, as the PHP package's
//! `AnnouncingSessionRegistry` wraps every driver: a
//! [`RegisteredSessionEnded`](crate::events::RegisteredSessionEnded) for
//! each record a revocation returns, and an
//! [`EveryoneSignedOut`](crate::events::EveryoneSignedOut) for
//! [`revoke_everyone`](SessionRegistry::revoke_everyone). A driver only
//! stores and revokes; it never announces.
//!
//! ## Writing a driver
//!
//! Implement [`SessionRegistry`] and register it under a name, then set
//! `sessions.driver` to that name. The records are Keyring's: store each as
//! it's saved, and keep what the methods' docs promise, above all that a
//! revocation sticks (a stale copy saved over a revoked record mustn't bring
//! it back) and that of two calls revoking or replacing one record at the
//! same moment, only one wins.
//!
//! ```no_run
//! use laravel_keyring::registry::{
//!     PartialRevocation, SessionChanges, SessionEndReason, SessionOwner, SessionRecord,
//!     SessionRegistry,
//! };
//!
//! #[derive(Debug)]
//! struct DynamoSessions;
//!
//! impl SessionRegistry for DynamoSessions {
//!     async fn save(&self, session: &SessionRecord) -> laravel::Result<()> { todo!() }
//!     async fn find(&self, id: &str) -> laravel::Result<Option<SessionRecord>> { todo!() }
//!     async fn for_user(&self, owner: &SessionOwner, now: i64) -> laravel::Result<Vec<SessionRecord>> { todo!() }
//!     async fn update(&self, id: &str, changes: &SessionChanges) -> laravel::Result<()> { todo!() }
//!     async fn revoke(&self, id: &str, reason: SessionEndReason, now: i64) -> laravel::Result<Option<SessionRecord>> { todo!() }
//!     async fn replace(&self, id: &str, successor: &SessionRecord, revoke: bool, now: i64) -> laravel::Result<bool> { todo!() }
//!     async fn revoke_all(&self, owner: &SessionOwner, except: Option<&str>, reason: SessionEndReason, now: i64) -> Result<Vec<SessionRecord>, PartialRevocation> { todo!() }
//!     async fn revoke_device(&self, owner: &SessionOwner, device_id: &str, reason: SessionEndReason, now: i64) -> Result<Vec<SessionRecord>, PartialRevocation> { todo!() }
//!     async fn revoke_everyone(&self, now: i64) -> laravel::Result<()> { todo!() }
//!     async fn prune(&self, now: i64) -> laravel::Result<u64> { todo!() }
//! }
//!
//! laravel::Application::configure().with_config(|config, _| {
//!     let sessions = &mut config.section_mut::<laravel_keyring::KeyringConfig>().sessions;
//!
//!     sessions.extend("dynamo", DynamoSessions);
//!     sessions.driver = "dynamo".to_owned();
//! });
//! ```

mod cache;
mod database;

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::db;
use serde::{Deserialize, Serialize};

pub use self::cache::CacheSessionRegistry;
pub use self::database::DatabaseSessionRegistry;
pub use crate::sessions::EndReason as SessionEndReason;

/// A signed-in session's record, as the PHP package's `RegisteredSession`
/// stores it: the same fields, under the same names. Its ID is Keyring's
/// own, kept inside the session, so the session ID is never stored or
/// logged. It's a secret: whoever has it can come back as the session, so
/// it never leaves the server.
///
/// A session that moves to a new record leaves the old one behind, naming
/// the new one ([`replaced_by`](Self::replaced_by)). It's no longer a
/// session, but its ID can be told from one never issued, and followed to
/// the session it became. Every record a session moves through names the
/// first one ([`origin`](Self::origin)); the first names none.
///
/// Times are in seconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, db::FromRow)]
pub struct SessionRecord {
    pub id: String,
    /// The user's ID, as text.
    pub user_id: String,
    /// The connection and table the user's ID is unique in, as
    /// `connection:table`.
    pub user_type: String,
    pub guard: String,
    /// The device it signed in from, by its ID.
    pub device_id: Option<String>,
    /// The assurance level it's at: 0 to 3.
    pub assurance: u8,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub authenticated_at: i64,
    pub last_activity_at: i64,
    pub expires_at: i64,
    /// When it ended, if it has.
    #[serde(default)]
    pub revoked_at: Option<i64>,
    /// The record it moved to, if it has.
    #[serde(default)]
    pub replaced_by: Option<String>,
    #[serde(default)]
    pub replaced_at: Option<i64>,
    /// The user ticked "remember me".
    #[serde(default)]
    pub remembered: bool,
    /// The record it started on, when it's moved since.
    #[serde(default)]
    pub origin: Option<String>,
    /// Who is signed in to it as its user, when someone is impersonating
    /// them: their ID, their `connection:table`, and the record of their
    /// own session, parked meanwhile, which never leaves the server either.
    #[serde(default)]
    pub impersonator_id: Option<String>,
    #[serde(default)]
    pub impersonator_type: Option<String>,
    #[serde(default)]
    pub impersonator_session: Option<String>,
}

impl SessionRecord {
    /// The ID of the record this session started on, which every record it
    /// moves to keeps. The first record names none: its own ID is the origin.
    pub fn origin(&self) -> &str {
        self.origin.as_deref().unwrap_or(&self.id)
    }

    /// Whether someone else is signed in to it as its user.
    pub fn is_impersonated(&self) -> bool {
        self.impersonator_id.is_some()
    }

    /// Whether it can still be carried on, as the PHP package's
    /// `isActive()`: not ended, not moved on, and not past its end.
    pub fn is_active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.replaced_by.is_none() && self.expires_at > now
    }

    /// Whether it's one of this owner's.
    pub fn is_of(&self, owner: &SessionOwner) -> bool {
        self.user_id == owner.user_id && self.user_type == owner.user_type
    }

    /// Whose it is.
    pub fn owner(&self) -> SessionOwner {
        SessionOwner {
            user_type: self.user_type.clone(),
            user_id: self.user_id.clone(),
        }
    }
}

/// Whose sessions: the user's `connection:table` and their ID, as text, as
/// a [`SessionRecord`] names them. Two user models can have the same IDs,
/// so the ID alone isn't enough.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionOwner {
    pub user_type: String,
    pub user_id: String,
}

/// Some of a session's fields, changed with
/// [`update`](SessionRegistry::update), and only those, so a request can't
/// write back a stale copy of the rest. `None` leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionChanges {
    pub last_activity_at: Option<i64>,
    pub assurance: Option<u8>,
    pub device_id: Option<Option<String>>,
    pub ip: Option<Option<String>>,
    pub user_agent: Option<Option<String>>,
}

impl SessionChanges {
    /// Make the changes to a record, for a driver that reads the record,
    /// changes it and writes it back.
    pub fn apply(&self, record: &mut SessionRecord) {
        if let Some(at) = self.last_activity_at {
            record.last_activity_at = at;
        }

        if let Some(assurance) = self.assurance {
            record.assurance = assurance;
        }

        if let Some(device_id) = &self.device_id {
            record.device_id.clone_from(device_id);
        }

        if let Some(ip) = &self.ip {
            record.ip.clone_from(ip);
        }

        if let Some(user_agent) = &self.user_agent {
            record.user_agent.clone_from(user_agent);
        }
    }

    /// Whether it changes nothing.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A revocation of many records that failed part way, as the PHP package's
/// `PartialRevocation`: the records it did revoke, each as it now stands, so
/// they're still announced, and what went wrong.
#[derive(Debug)]
pub struct PartialRevocation {
    pub revoked: Vec<SessionRecord>,
    pub error: laravel::Error,
}

impl From<laravel::Error> for PartialRevocation {
    fn from(error: laravel::Error) -> Self {
        Self {
            revoked: Vec::new(),
            error,
        }
    }
}

/// Keeps track of signed-in sessions, as the PHP package's `SessionRegistry`
/// contract. Keyring's own are [`DatabaseSessionRegistry`] and
/// [`CacheSessionRegistry`]; see the module's docs for writing one.
///
/// What ends a session is given as `reason`, for a driver that keeps it, and
/// the time as `now`, which a driver stamps rather than reading the clock.
/// A driver never announces what it revokes: Keyring does, from what it
/// returns.
pub trait SessionRegistry: Debug + Send + Sync + 'static {
    /// Store a record, new or changed. A stale copy never undoes what ended
    /// the stored one: its `revoked_at`, `replaced_by` and `replaced_at`
    /// stick.
    fn save(&self, session: &SessionRecord) -> impl Future<Output = laravel::Result<()>> + Send;

    /// The record with this ID, whatever its state.
    fn find(&self, id: &str)
    -> impl Future<Output = laravel::Result<Option<SessionRecord>>> + Send;

    /// The owner's active sessions at `now` (neither revoked, replaced nor
    /// expired), most recently active first.
    fn for_user(
        &self,
        owner: &SessionOwner,
        now: i64,
    ) -> impl Future<Output = laravel::Result<Vec<SessionRecord>>> + Send;

    /// Change some of a record's fields, and only those.
    fn update(
        &self,
        id: &str,
        changes: &SessionChanges,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Revoke one record. Returns it as it now stands (`revoked_at` set), or
    /// `None` when this call revoked nothing: there's no such record, or it
    /// was revoked already. A record that was replaced but not revoked is
    /// revoked all the same, and returned with its `replaced_by`, which says
    /// the session carried on elsewhere. Of two calls revoking the same
    /// record at the same moment, only one is given it.
    fn revoke(
        &self,
        id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> impl Future<Output = laravel::Result<Option<SessionRecord>>> + Send;

    /// Move a session to a new record: store `successor`, and have the old
    /// one name it (`replaced_by`, `replaced_at`). Only a record that is
    /// neither revoked nor replaced can be, so of two calls replacing the
    /// same record at the same moment, one is told `false` and its
    /// successor isn't kept. With `revoke` the old record is revoked in the
    /// same step, and nothing finds it replaced without being revoked.
    fn replace(
        &self,
        id: &str,
        successor: &SessionRecord,
        revoke: bool,
        now: i64,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Revoke every active session of the owner but `except`. Returns the
    /// records this call revoked, each as it now stands. A driver that fails
    /// after revoking some returns them in a [`PartialRevocation`], so
    /// they're still announced.
    fn revoke_all(
        &self,
        owner: &SessionOwner,
        except: Option<&str>,
        reason: SessionEndReason,
        now: i64,
    ) -> impl Future<Output = Result<Vec<SessionRecord>, PartialRevocation>> + Send;

    /// Revoke the owner's active sessions on one device, as
    /// [`revoke_all`](Self::revoke_all) does.
    fn revoke_device(
        &self,
        owner: &SessionOwner,
        device_id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> impl Future<Output = Result<Vec<SessionRecord>, PartialRevocation>> + Send;

    /// Revoke every session of every user that signed in up to `now`,
    /// however many records each has moved through since. A sign in after it
    /// starts a session as usual.
    fn revoke_everyone(&self, now: i64) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Forget sessions that have expired or been revoked, and return how
    /// many. A replaced one is kept until it expires: it's how its ID is
    /// known to have been used up.
    fn prune(&self, now: i64) -> impl Future<Output = laravel::Result<u64>> + Send;
}

/// What the erased registry's methods return.
pub(crate) type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// What the erased registry's bulk revocations return.
pub(crate) type BoxedRevocation<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SessionRecord>, PartialRevocation>> + Send + 'a>>;

/// [`SessionRegistry`], object safe, so a driver can be kept behind an
/// `Arc`.
pub(crate) trait ErasedRegistry: Debug + Send + Sync {
    fn save<'a>(&'a self, session: &'a SessionRecord) -> Boxed<'a, ()>;
    fn find<'a>(&'a self, id: &'a str) -> Boxed<'a, Option<SessionRecord>>;
    fn for_user<'a>(&'a self, owner: &'a SessionOwner, now: i64) -> Boxed<'a, Vec<SessionRecord>>;
    fn update<'a>(&'a self, id: &'a str, changes: &'a SessionChanges) -> Boxed<'a, ()>;
    fn revoke<'a>(
        &'a self,
        id: &'a str,
        reason: SessionEndReason,
        now: i64,
    ) -> Boxed<'a, Option<SessionRecord>>;
    fn replace<'a>(
        &'a self,
        id: &'a str,
        successor: &'a SessionRecord,
        revoke: bool,
        now: i64,
    ) -> Boxed<'a, bool>;
    fn revoke_all<'a>(
        &'a self,
        owner: &'a SessionOwner,
        except: Option<&'a str>,
        reason: SessionEndReason,
        now: i64,
    ) -> BoxedRevocation<'a>;
    fn revoke_device<'a>(
        &'a self,
        owner: &'a SessionOwner,
        device_id: &'a str,
        reason: SessionEndReason,
        now: i64,
    ) -> BoxedRevocation<'a>;
    fn revoke_everyone(&self, now: i64) -> Boxed<'_, ()>;
    fn prune(&self, now: i64) -> Boxed<'_, u64>;
}

impl<T: SessionRegistry> ErasedRegistry for T {
    fn save<'a>(&'a self, session: &'a SessionRecord) -> Boxed<'a, ()> {
        Box::pin(SessionRegistry::save(self, session))
    }

    fn find<'a>(&'a self, id: &'a str) -> Boxed<'a, Option<SessionRecord>> {
        Box::pin(SessionRegistry::find(self, id))
    }

    fn for_user<'a>(&'a self, owner: &'a SessionOwner, now: i64) -> Boxed<'a, Vec<SessionRecord>> {
        Box::pin(SessionRegistry::for_user(self, owner, now))
    }

    fn update<'a>(&'a self, id: &'a str, changes: &'a SessionChanges) -> Boxed<'a, ()> {
        Box::pin(SessionRegistry::update(self, id, changes))
    }

    fn revoke<'a>(
        &'a self,
        id: &'a str,
        reason: SessionEndReason,
        now: i64,
    ) -> Boxed<'a, Option<SessionRecord>> {
        Box::pin(SessionRegistry::revoke(self, id, reason, now))
    }

    fn replace<'a>(
        &'a self,
        id: &'a str,
        successor: &'a SessionRecord,
        revoke: bool,
        now: i64,
    ) -> Boxed<'a, bool> {
        Box::pin(SessionRegistry::replace(self, id, successor, revoke, now))
    }

    fn revoke_all<'a>(
        &'a self,
        owner: &'a SessionOwner,
        except: Option<&'a str>,
        reason: SessionEndReason,
        now: i64,
    ) -> BoxedRevocation<'a> {
        Box::pin(SessionRegistry::revoke_all(
            self, owner, except, reason, now,
        ))
    }

    fn revoke_device<'a>(
        &'a self,
        owner: &'a SessionOwner,
        device_id: &'a str,
        reason: SessionEndReason,
        now: i64,
    ) -> BoxedRevocation<'a> {
        Box::pin(SessionRegistry::revoke_device(
            self, owner, device_id, reason, now,
        ))
    }

    fn revoke_everyone(&self, now: i64) -> Boxed<'_, ()> {
        Box::pin(SessionRegistry::revoke_everyone(self, now))
    }

    fn prune(&self, now: i64) -> Boxed<'_, u64> {
        Box::pin(SessionRegistry::prune(self, now))
    }
}

/// The drivers the application registered, by name, for `sessions.driver`
/// to pick from.
#[derive(Clone, Default)]
pub(crate) struct Drivers(Vec<(String, Arc<dyn ErasedRegistry>)>);

impl Drivers {
    pub(crate) fn insert(&mut self, name: String, registry: Arc<dyn ErasedRegistry>) {
        self.0.retain(|(registered, _)| *registered != name);
        self.0.push((name, registry));
    }

    fn get(&self, name: &str) -> Option<Arc<dyn ErasedRegistry>> {
        self.0
            .iter()
            .find(|(registered, _)| registered == name)
            .map(|(_, registry)| Arc::clone(registry))
    }
}

impl Debug for Drivers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

/// The registry `sessions.driver` picks, as the PHP package's
/// `SessionRegistryManager` resolves it. The database driver is kept apart,
/// as Keyring's session code works on its table directly, in the same
/// statements as before the registry had drivers, and keeps the sweep's
/// notes; every other driver is worked through [`SessionRegistry`]'s
/// methods.
#[derive(Debug, Clone)]
pub(crate) enum Registry {
    Database(DatabaseSessionRegistry),
    Other(Arc<dyn ErasedRegistry>),
}

/// The registry the configuration picks. The database one when there's no
/// configuration to ask, as in a test of the crate's own that runs without
/// the provider. An application's driver registered under a name wins over
/// Keyring's own of that name, as it does in the PHP package.
pub(crate) fn current() -> laravel::Result<Registry> {
    let config = laravel::context::Context::current()
        .is_some()
        .then(laravel::config);
    let Some(sessions) = config
        .as_ref()
        .and_then(|config| config.get::<crate::config::KeyringConfig>())
        .map(|keyring| &keyring.sessions)
    else {
        return Ok(Registry::Database(DatabaseSessionRegistry::default()));
    };

    if let Some(registry) = sessions.drivers.get(&sessions.driver) {
        return Ok(Registry::Other(registry));
    }

    match sessions.driver.as_str() {
        "database" => Ok(Registry::Database(DatabaseSessionRegistry::new(
            sessions.connection.clone(),
            sessions.table.clone(),
        ))),
        "cache" => Ok(Registry::Other(Arc::new(CacheSessionRegistry::new(
            sessions.store.clone(),
        )))),
        driver => Err(laravel::Error::msg(format!(
            "Keyring's session registry driver [{driver}] isn't registered: \"database\", \
             \"cache\", or one given to sessions.extend()."
        ))),
    }
}
