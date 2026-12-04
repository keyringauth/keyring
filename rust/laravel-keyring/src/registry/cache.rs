//! The cache driver, as the PHP package's `CacheSessionRegistry`: the
//! registry in a cache store (Redis, Valkey, ...), with no table. Use a
//! store every server shares that keeps what it's given: if the cache is
//! cleared, everyone is signed out.
//!
//! The keys are the PHP package's, under the store's own prefix:
//!
//! - `keyring:sessions:{id}`, the record, with the PHP package's field names;
//! - `keyring:sessions:{id}:revoked`, when it was revoked, and
//!   `keyring:sessions:{id}:replaced`, `{"by": ..., "at": ...}`, what
//!   replaced it: keys that saves never write, so a request saving a stale
//!   copy of its session can't undo a revocation or a move;
//! - `keyring:sessions:user:{sha1(user_type|user_id)}`, the owner's records
//!   by ID, each with when it expires;
//! - `keyring:sessions:everyone:revoked`, the moment up to which every
//!   session counts as revoked: the cache can't list every user's records,
//!   so signing everyone out is this one key;
//! - `keyring:sessions:lock:{sha1(user_type|user_id)}`, the lock that has
//!   revoking, moving and listing one owner's records take turns.
//!
//! Each record lasts in the cache until a minute past its expiry. What it
//! can't do, as the PHP package's can't: list sessions other than by owner,
//! so there's no sweep (each session is announced as it's ended, and one
//! that times out with no request to end it is never announced), and
//! nothing to prune, as the cache forgets on its own. Laravel for Rust's cache
//! keeps JSON where Laravel's keeps PHP's serialized arrays, so a PHP
//! application and a Rust one can't share a cache registry, though they
//! name the same keys.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use laravel::cache::{self, LockTimeout, Repository};
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};

use super::{
    PartialRevocation, SessionChanges, SessionEndReason, SessionOwner, SessionRecord,
    SessionRegistry,
};
use crate::login::unix_now;

/// How long the owner's lock is held at most, and waited for, as the PHP
/// package's: five seconds.
const LOCK_FOR: Duration = Duration::from_secs(5);

/// How long "everyone was signed out" lasts: the PHP package keeps it
/// forever, which Laravel for Rust's cache has no way to say.
const FOREVER: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

tokio::task_local! {
    /// The owners whose lock this task holds now, so a change made while
    /// holding it runs straight away rather than waiting on itself.
    static HOLDING: Mutex<HashSet<String>>;
}

/// Keeps the registry in a cache store: `sessions.store`, or the default
/// store. See the module's docs for what it keeps where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheSessionRegistry {
    store: Option<String>,
    prefix: String,
}

impl CacheSessionRegistry {
    /// The registry in the store named, or the default store.
    pub fn new(store: Option<String>) -> Self {
        Self {
            store,
            prefix: "keyring:sessions:".to_owned(),
        }
    }

    fn cache(&self) -> laravel::Result<Repository> {
        match &self.store {
            Some(store) => cache::store(store),
            None => cache::manager().default_store(),
        }
    }

    fn key(&self, id: &str) -> String {
        format!("{}{id}", self.prefix)
    }

    /// Revocations live in their own key, so saving a stale copy of the
    /// record can never undo one.
    fn revoked_key(&self, id: &str) -> String {
        format!("{}:revoked", self.key(id))
    }

    fn replaced_key(&self, id: &str) -> String {
        format!("{}:replaced", self.key(id))
    }

    /// When everyone was last signed out. No record's ID has a colon in it,
    /// so this is never mistaken for one.
    fn everyone_key(&self) -> String {
        format!("{}everyone:revoked", self.prefix)
    }

    fn index_key(&self, owner: &str) -> String {
        format!("{}user:{owner}", self.prefix)
    }

    /// What a user's list of sessions is kept under: the model and the ID,
    /// since two user models can have the same IDs.
    fn owner(user_type: &str, user_id: &str) -> String {
        hex::encode(Sha1::digest(format!("{user_type}|{user_id}")))
    }

    fn owner_of(session: &SessionRecord) -> String {
        Self::owner(&session.user_type, &session.user_id)
    }

    /// How long a record's keys last: a minute past its expiry.
    fn ttl(session: &SessionRecord) -> Duration {
        let seconds = session
            .expires_at
            .saturating_sub(unix_now())
            .saturating_add(60)
            .max(60);

        Duration::from_secs(u64::try_from(seconds).unwrap_or(60))
    }

    /// Run `work` holding the owner's lock, so revoking and moving one of a
    /// user's records, and changing the list of their records, take turns.
    /// Without it a revocation landing in the middle of a move could see the
    /// record moved, take it for a session carried on elsewhere, and leave
    /// nothing announced when the move then gives up. A call made while
    /// this task holds the lock already runs straight away.
    async fn owning<T, F, Fut>(&self, owner: &str, work: F) -> laravel::Result<T>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = laravel::Result<T>>,
    {
        let held = HOLDING
            .try_with(|holding| locked(holding).contains(owner))
            .unwrap_or(false);

        if held {
            return work().await;
        }

        let cache = self.cache()?;
        let lock = cache
            .lock(&format!("{}lock:{owner}", self.prefix), LOCK_FOR)
            .between_attempts(Duration::from_millis(50));
        let run = async {
            lock.block(LOCK_FOR)
                .get(|| async {
                    HOLDING.with(|holding| locked(holding).insert(owner.to_owned()));
                    let done = work().await;
                    HOLDING.with(|holding| locked(holding).remove(owner));

                    done
                })
                .await
        };

        if HOLDING.try_with(|_| ()).is_ok() {
            run.await
        } else {
            HOLDING.scope(Mutex::new(HashSet::new()), run).await
        }
    }

    /// The owner's records by ID, each with when it expires.
    async fn ids(&self, owner: &str) -> laravel::Result<BTreeMap<String, i64>> {
        Ok(self
            .cache()?
            .get::<BTreeMap<String, i64>>(&self.index_key(owner))
            .await?
            .unwrap_or_default())
    }

    /// Change the owner's list of records, holding their lock, leaving out
    /// any that have expired.
    async fn index(
        &self,
        owner: &str,
        change: impl FnOnce(&mut BTreeMap<String, i64>),
    ) -> laravel::Result<()> {
        self.owning(owner, || async {
            let now = unix_now();
            let mut ids = self.ids(owner).await?;
            change(&mut ids);
            ids.retain(|_, expires_at| *expires_at > now);

            let cache = self.cache()?;
            let key = self.index_key(owner);

            match ids.values().max().copied() {
                Some(last) => {
                    let seconds = last.saturating_sub(now).saturating_add(60);
                    let ttl = Duration::from_secs(u64::try_from(seconds).unwrap_or(60));
                    cache.put(&key, &ids, ttl).await
                }
                None => cache.forget(&key).await.map(drop),
            }
        })
        .await
    }

    /// Write into the record what its own keys say ended it.
    async fn stamp(
        &self,
        session: &SessionRecord,
        ended: Map<String, Value>,
    ) -> laravel::Result<()> {
        let cache = self.cache()?;
        let key = self.key(&session.id);

        if let Some(Value::Object(mut stored)) = cache.get::<Value>(&key).await? {
            stored.extend(ended);
            cache
                .put(&key, Value::Object(stored), Self::ttl(session))
                .await?;
        }

        Ok(())
    }

    /// [`revoke`](SessionRegistry::revoke), holding the owner's lock.
    async fn revoke_owned(&self, id: &str, now: i64) -> laravel::Result<Option<SessionRecord>> {
        let Some(session) = SessionRegistry::find(self, id).await? else {
            return Ok(None);
        };
        let cache = self.cache()?;
        let ttl = Self::ttl(&session);

        // Found revoked already, by its own keys or by signing everyone out:
        // what says so is written again in both places, with the time it
        // already has, so a store that dropped one of them gets it back.
        if let Some(revoked_at) = session.revoked_at {
            cache.add(&self.revoked_key(id), revoked_at, ttl).await?;
            self.stamp(
                &session,
                Map::from_iter([("revoked_at".to_owned(), json!(revoked_at))]),
            )
            .await?;

            return Ok(None);
        }

        // Lost to another call since it was found, which stamps the record
        // itself.
        if !cache.add(&self.revoked_key(id), now, ttl).await? {
            return Ok(None);
        }

        // The revoked key is what revokes it, and it's written. Had the copy
        // in the record failing undone this call, the record would be
        // revoked with nobody told.
        if let Err(error) = self
            .stamp(
                &session,
                Map::from_iter([("revoked_at".to_owned(), json!(now))]),
            )
            .await
        {
            laravel::report(error);
        }

        Ok(Some(SessionRecord {
            revoked_at: Some(now),
            ..session
        }))
    }

    /// [`replace`](SessionRegistry::replace), holding the owner's lock. The
    /// new record is stored first, so a request that finds the old one
    /// replaced always finds what replaced it. `add()` only writes a key
    /// that isn't there, which lets one of two requests through. A
    /// revocation that landed in the meantime wins: the new record goes.
    async fn replace_owned(
        &self,
        id: &str,
        successor: &SessionRecord,
        revoke: bool,
        now: i64,
    ) -> laravel::Result<bool> {
        let session = match SessionRegistry::find(self, id).await? {
            Some(session) if session.revoked_at.is_none() && session.replaced_by.is_none() => {
                session
            }
            _ => return Ok(false),
        };

        SessionRegistry::save(self, successor).await?;

        let cache = self.cache()?;
        let ttl = Self::ttl(&session);

        // Revoked before it's replaced, so it's never found replaced only.
        let replaced = (!revoke || cache.add(&self.revoked_key(id), now, ttl).await?)
            && cache
                .add(
                    &self.replaced_key(id),
                    json!({ "by": successor.id, "at": now }),
                    ttl,
                )
                .await?
            && (revoke || !cache.has(&self.revoked_key(id)).await?);

        if replaced {
            let mut ended = Map::from_iter([
                ("replaced_by".to_owned(), json!(successor.id)),
                ("replaced_at".to_owned(), json!(now)),
            ]);

            if revoke {
                ended.insert("revoked_at".to_owned(), json!(now));
            }

            self.stamp(&session, ended).await?;
        } else {
            // Only when another request revoked or replaced it since it was
            // found.
            cache.forget(&self.key(&successor.id)).await?;
        }

        // A replaced record is found by its ID, and never listed again.
        let unlisted = if replaced { id } else { &successor.id };
        self.index(&Self::owner_of(&session), |ids| {
            ids.remove(unlisted);
        })
        .await?;

        Ok(replaced)
    }

    /// Revoke each of the owner's active records `revoking` picks, one by
    /// one, so what's returned is what this call revoked: one another call
    /// got to first is left out. A record that fails doesn't stop the rest;
    /// once they've all been tried, the first failure is returned with what
    /// was revoked.
    async fn revoke_where(
        &self,
        owner: &SessionOwner,
        reason: SessionEndReason,
        now: i64,
        revoking: impl Fn(&SessionRecord) -> bool,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        let (mut revoked, mut failure) = (Vec::new(), None);

        for session in SessionRegistry::for_user(self, owner, now).await? {
            if !revoking(&session) {
                continue;
            }

            match SessionRegistry::revoke(self, &session.id, reason, now).await {
                Ok(Some(session)) => revoked.push(session),
                Ok(None) => {}
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }

        match failure {
            Some(error) => Err(PartialRevocation { revoked, error }),
            None => Ok(revoked),
        }
    }
}

fn locked(holding: &Mutex<HashSet<String>>) -> std::sync::MutexGuard<'_, HashSet<String>> {
    holding
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SessionRegistry for CacheSessionRegistry {
    /// That a record was revoked or replaced is kept twice: in a key of its
    /// own, which a stale copy saved over the record can't undo, and in the
    /// record, so a store that drops one of the keys and keeps the other
    /// doesn't bring the session back. What the record already says is kept
    /// when the copy being saved doesn't know it.
    async fn save(&self, session: &SessionRecord) -> laravel::Result<()> {
        let cache = self.cache()?;
        let key = self.key(&session.id);
        let stored = cache.get::<Value>(&key).await?;
        let mut data = serde_json::to_value(session)?;

        if let (Some(Value::Object(stored)), Value::Object(data)) = (&stored, &mut data) {
            for ended in ["revoked_at", "replaced_by", "replaced_at"] {
                if data.get(ended).is_none_or(Value::is_null) {
                    data.insert(
                        ended.to_owned(),
                        stored.get(ended).cloned().unwrap_or(Value::Null),
                    );
                }
            }
        }

        let ttl = Self::ttl(session);
        cache.put(&key, data, ttl).await?;

        if let Some(revoked_at) = session.revoked_at {
            cache
                .add(&self.revoked_key(&session.id), revoked_at, ttl)
                .await?;
        }

        let (id, expires_at) = (session.id.clone(), session.expires_at);
        self.index(&Self::owner_of(session), |ids| {
            ids.insert(id, expires_at);
        })
        .await
    }

    /// A record carries the time its session signed in from one record to
    /// the next, so everyone who was signed out stays signed out. One from
    /// before records said whose table their ID is one of can't be told
    /// apart from another model's, so it's no session.
    async fn find(&self, id: &str) -> laravel::Result<Option<SessionRecord>> {
        let cache = self.cache()?;
        let found = cache
            .many::<Value>([
                self.key(id),
                self.revoked_key(id),
                self.replaced_key(id),
                self.everyone_key(),
            ])
            .await?;
        let [data, revoked, replaced, everyone] = <[Option<Value>; 4]>::try_from(found)
            .map_err(|_| laravel::Error::msg("the cache didn't answer for every key"))?;

        let Some(data @ Value::Object(_)) = data else {
            return Ok(None);
        };

        if !data.get("user_type").is_some_and(Value::is_string) {
            return Ok(None);
        }

        let Ok(mut session) = serde_json::from_value::<SessionRecord>(data) else {
            return Ok(None);
        };

        let everyone = everyone.as_ref().and_then(Value::as_i64);
        session.revoked_at = revoked
            .as_ref()
            .and_then(Value::as_i64)
            .or(session.revoked_at)
            .or(everyone.filter(|at| session.authenticated_at <= *at));

        if let Some(replaced) = &replaced {
            if let Some(by) = replaced.get("by").and_then(Value::as_str) {
                session.replaced_by = Some(by.to_owned());
            }

            if let Some(at) = replaced.get("at").and_then(Value::as_i64) {
                session.replaced_at = Some(at);
            }
        }

        Ok(Some(session))
    }

    async fn for_user(
        &self,
        owner: &SessionOwner,
        now: i64,
    ) -> laravel::Result<Vec<SessionRecord>> {
        let mut sessions = Vec::new();

        for id in self
            .ids(&Self::owner(&owner.user_type, &owner.user_id))
            .await?
            .into_keys()
        {
            if let Some(session) = SessionRegistry::find(self, &id).await?
                && session.is_of(owner)
                && session.is_active(now)
            {
                sessions.push(session);
            }
        }

        sessions.sort_by_key(|session| std::cmp::Reverse(session.last_activity_at));

        Ok(sessions)
    }

    /// The cache has no partial writes, so this reads the record, changes it
    /// and writes it back. Revocations live in their own key, so this can
    /// never undo one.
    async fn update(&self, id: &str, changes: &SessionChanges) -> laravel::Result<()> {
        if let Some(mut session) = SessionRegistry::find(self, id).await? {
            changes.apply(&mut session);
            SessionRegistry::save(self, &session).await?;
        }

        Ok(())
    }

    /// Holding the owner's lock, so a move of the same record can't take
    /// the revocation for a session carried on elsewhere. Should the lock
    /// not come within its wait, the revocation goes ahead without it:
    /// ending the session matters more than announcing it. `add()` only
    /// writes a key that isn't there, so of two calls only one revokes the
    /// record and returns it.
    async fn revoke(
        &self,
        id: &str,
        _reason: SessionEndReason,
        now: i64,
    ) -> laravel::Result<Option<SessionRecord>> {
        let Some(found) = SessionRegistry::find(self, id).await? else {
            return Ok(None);
        };

        match self
            .owning(&Self::owner_of(&found), || self.revoke_owned(id, now))
            .await
        {
            Err(error) if error.is::<LockTimeout>() => self.revoke_owned(id, now).await,
            revoked => revoked,
        }
    }

    async fn replace(
        &self,
        id: &str,
        successor: &SessionRecord,
        revoke: bool,
        now: i64,
    ) -> laravel::Result<bool> {
        let Some(found) = SessionRegistry::find(self, id).await? else {
            return Ok(false);
        };

        self.owning(&Self::owner_of(&found), || {
            self.replace_owned(id, successor, revoke, now)
        })
        .await
    }

    async fn revoke_all(
        &self,
        owner: &SessionOwner,
        except: Option<&str>,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        self.revoke_where(owner, reason, now, |session| {
            Some(session.id.as_str()) != except
        })
        .await
    }

    async fn revoke_device(
        &self,
        owner: &SessionOwner,
        device_id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        self.revoke_where(owner, reason, now, |session| {
            session.device_id.as_deref() == Some(device_id)
        })
        .await
    }

    /// One key, the moment up to which every session counts as revoked.
    async fn revoke_everyone(&self, now: i64) -> laravel::Result<()> {
        self.cache()?.put(&self.everyone_key(), now, FOREVER).await
    }

    /// Records expire with their keys.
    async fn prune(&self, _now: i64) -> laravel::Result<u64> {
        Ok(0)
    }
}
