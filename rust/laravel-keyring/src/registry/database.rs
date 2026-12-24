//! The database driver, as the PHP package's `DatabaseSessionRegistry`:
//! the `keyring_sessions` table, or `sessions.table`, on the default
//! connection, or `sessions.connection`.
//!
//! Keyring's session code works on the table through this driver's own
//! statements, the ones it has always run, rather than through
//! [`SessionRegistry`]'s methods: each change is one statement that says
//! whether it changed the row, which is what keeps two requests racing for
//! one record honest without a row lock. The trait's methods are here for an
//! application's driver that wraps this one, and are built from the same
//! statements.

use laravel::db::{self, Builder, Values, col};

use super::{
    PartialRevocation, SessionChanges, SessionEndReason, SessionOwner, SessionRecord,
    SessionRegistry,
};

/// The table the PHP package's migration creates.
pub(crate) const TABLE: &str = "keyring_sessions";

/// How many sessions one statement of
/// [`open_ids_started_on`](DatabaseSessionRegistry::open_ids_started_on)
/// names, twice each: half the PHP package's `CHUNK` of 500.
const STARTED_CHUNK: usize = 250;

/// Every column a [`SessionRecord`] reads.
pub(crate) const COLUMNS: [&str; 19] = [
    "id",
    "user_id",
    "user_type",
    "guard",
    "device_id",
    "assurance",
    "ip",
    "user_agent",
    "authenticated_at",
    "last_activity_at",
    "expires_at",
    "revoked_at",
    "replaced_by",
    "replaced_at",
    "remembered",
    "origin",
    "impersonator_id",
    "impersonator_type",
    "impersonator_session",
];

/// Keeps the registry in a table: `keyring_sessions` on the default
/// connection unless it's given others, as `sessions.table` and
/// `sessions.connection` say. Keyring's migrations create
/// `keyring_sessions` on the default connection; a table under another
/// name, or on another connection, is the application's to create, with the
/// same columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseSessionRegistry {
    connection: Option<String>,
    table: String,
}

impl Default for DatabaseSessionRegistry {
    fn default() -> Self {
        Self::new(None, TABLE)
    }
}

impl DatabaseSessionRegistry {
    /// The registry in `table`, on the connection named, or the default one.
    pub fn new(connection: Option<String>, table: impl Into<String>) -> Self {
        Self {
            connection,
            table: table.into(),
        }
    }

    /// The table's name.
    pub(crate) fn name(&self) -> &str {
        &self.table
    }

    /// A query on the table. Built inside [`on`](Self::on), so it runs on the
    /// registry's connection.
    pub(crate) fn table(&self) -> Builder {
        db::table(self.table.as_str())
    }

    /// Run `work` with the registry's connection as the default one, so its
    /// queries and transactions run there. Nothing that announces runs
    /// inside: a listener's queries are the application's, on its own
    /// default connection.
    /// Boxed, so the futures of everything that reads or writes a session
    /// stay small.
    pub(crate) async fn on<F: Future>(&self, work: F) -> F::Output {
        let work = Box::pin(work);

        match &self.connection {
            Some(connection) => Box::pin(db::using_connection(connection.clone(), work)).await,
            None => work.await,
        }
    }

    /// A new record, with only the columns it fills: no origin on a record a
    /// session started on, and no impersonation columns on one nobody is
    /// impersonating, as the PHP package's `save()` leaves them out.
    pub(crate) async fn insert(&self, record: &SessionRecord) -> laravel::Result<()> {
        let mut row = db::values! {
            id: &record.id,
            user_id: &record.user_id,
            user_type: &record.user_type,
            guard: &record.guard,
            device_id: &record.device_id,
            assurance: record.assurance,
            ip: &record.ip,
            user_agent: &record.user_agent,
            authenticated_at: record.authenticated_at,
            last_activity_at: record.last_activity_at,
            expires_at: record.expires_at,
            remembered: record.remembered,
        };

        if let Some(origin) = &record.origin {
            row = row.set("origin", origin);
        }

        if record.impersonator_id.is_some() {
            row = row
                .set("impersonator_id", &record.impersonator_id)
                .set("impersonator_type", &record.impersonator_type)
                .set("impersonator_session", &record.impersonator_session);
        }

        self.on(async { self.table().insert(row).await }).await?;

        Ok(())
    }

    fn record(&self, id: &str) -> Builder {
        self.table().select(COLUMNS).filter(db::raw!("id = {id}"))
    }

    /// The record with this ID, whatever its state.
    pub(crate) async fn find(&self, id: &str) -> laravel::Result<Option<SessionRecord>> {
        self.on(async { self.record(id).first::<SessionRecord>().await })
            .await
    }

    /// Hold the record while deciding whether to end it or report reuse.
    pub(crate) async fn find_for_update(&self, id: &str) -> laravel::Result<Option<SessionRecord>> {
        self.on(async {
            self.record(id)
                .lock_for_update()
                .first::<SessionRecord>()
                .await
        })
        .await
    }

    /// Take a record back, as if it had never been written.
    pub(crate) async fn delete(&self, id: &str) -> laravel::Result<()> {
        self.on(async { self.table().filter(db::raw!("id = {id}")).delete().await })
            .await?;

        Ok(())
    }

    /// Change some of a record's columns, and only those.
    pub(crate) async fn change(&self, id: &str, changes: &SessionChanges) -> laravel::Result<()> {
        let mut values = Values::new();

        if let Some(at) = changes.last_activity_at {
            values = values.set("last_activity_at", at);
        }

        if let Some(assurance) = changes.assurance {
            values = values.set("assurance", assurance);
        }

        if let Some(device_id) = &changes.device_id {
            values = values.set("device_id", device_id);
        }

        if let Some(ip) = &changes.ip {
            values = values.set("ip", ip);
        }

        if let Some(user_agent) = &changes.user_agent {
            values = values.set("user_agent", user_agent);
        }

        if changes.is_empty() {
            return Ok(());
        }

        self.on(async {
            self.table()
                .filter(db::raw!("id = {id}"))
                .update(values)
                .await
        })
        .await?;

        Ok(())
    }

    /// Raise the level a record is at, and never lower it.
    pub(crate) async fn elevate(&self, id: &str, assurance: u8) -> laravel::Result<()> {
        self.on(async {
            self.table()
                .filter(db::raw!("id = {id} AND assurance < {assurance}"))
                .update(db::values! { assurance: assurance })
                .await
        })
        .await?;

        Ok(())
    }

    /// End a record for `reason` unless it has ended already, and say how
    /// many ended: one or none.
    pub(crate) async fn end(
        &self,
        id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> laravel::Result<u64> {
        let reason = reason.as_str();

        self.on(async {
            self.table()
                .filter(db::raw!("id = {id} AND revoked_at IS NULL"))
                .update(db::values! { revoked_at: now, end_reason: reason })
                .await
        })
        .await
    }

    /// End a record for `reason` unless it has ended or moved on already, and
    /// say how many ended: one or none.
    pub(crate) async fn end_open(
        &self,
        id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> laravel::Result<u64> {
        let reason = reason.as_str();

        self.on(async {
            self.table()
                .filter(db::raw!(
                    "id = {id} AND revoked_at IS NULL AND replaced_by IS NULL"
                ))
                .update(db::values! { revoked_at: now, end_reason: reason })
                .await
        })
        .await
    }

    /// The owner's records that can still be carried on, most recently
    /// active first.
    pub(crate) async fn active(
        &self,
        owner: &SessionOwner,
        now: i64,
    ) -> laravel::Result<Vec<SessionRecord>> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        self.on(async {
            self.table()
                .select(COLUMNS)
                .filter(db::raw!(
                    "user_type = {user_type} AND user_id = {user_id}
                    AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > {now}"
                ))
                .order_by(col("last_activity_at").desc())
                .use_write_connection()
                .get::<SessionRecord>()
                .await
        })
        .await
    }

    /// The user types this user ID has records under, ended or not, one per
    /// record.
    pub(crate) async fn user_types(&self, user_id: &str) -> laravel::Result<Vec<String>> {
        self.on(async {
            self.table()
                .select(["user_type"])
                .filter(db::raw!("user_id = {user_id}"))
                .pluck::<String>("user_type")
                .await
        })
        .await
    }

    /// The owner's records that can still be carried on and count toward
    /// `sessions.max`: none someone is impersonating them in, and not `kept`.
    /// Lock them as we count. Otherwise a sign-out can leave us trying
    /// to end a stale row, which MariaDB refuses under snapshot isolation.
    pub(crate) async fn counted(
        &self,
        owner: &SessionOwner,
        kept: &str,
        now: i64,
    ) -> laravel::Result<Vec<SessionRecord>> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        self.on(async {
            self.table()
                .select(COLUMNS)
                .filter(db::raw!(
                    "user_type = {user_type} AND user_id = {user_id}
                    AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > {now}
                    AND impersonator_id IS NULL AND id != {kept}"
                ))
                .order_by("id")
                .lock_for_update()
                .get::<SessionRecord>()
                .await
        })
        .await
    }

    /// The IDs of the owner's open records but `except`, by ID, from the
    /// database that was written to.
    pub(crate) async fn open_ids(
        &self,
        owner: &SessionOwner,
        except: &str,
    ) -> laravel::Result<Vec<String>> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        self.on(async {
            self.table()
                .filter(db::raw!(
                    "user_type = {user_type} AND user_id = {user_id}
                    AND revoked_at IS NULL AND replaced_by IS NULL AND id != {except}"
                ))
                .order_by("id")
                .use_write_connection()
                .pluck::<String>("id")
                .await
        })
        .await
    }

    /// The IDs of the owner's open records on these devices, by ID, from the
    /// database that was written to.
    pub(crate) async fn open_ids_on(
        &self,
        owner: &SessionOwner,
        devices: &[&str],
    ) -> laravel::Result<Vec<String>> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        self.on(async {
            self.table()
                .filter(db::raw!(
                    "user_type = {user_type} AND user_id = {user_id}
                    AND device_id IN ({...devices})
                    AND revoked_at IS NULL AND replaced_by IS NULL"
                ))
                .order_by("id")
                .use_write_connection()
                .pluck::<String>("id")
                .await
        })
        .await
    }

    /// The IDs of the owner's open records whose session has any record kept
    /// on these devices, open, moved on or ended, from the database that was
    /// written to. Every record a session moves to keeps the ID of the one it
    /// started on (`origin`), and the ones it moved from are kept until it
    /// expires, so this finds a session "remember me" moved off a device
    /// after it signed in there. Every record of a session keeps the expiry
    /// it started with, so one that has expired is of a session that's over.
    ///
    /// Each statement names a chunk of sessions, as the PHP package's
    /// registry names `CHUNK` records at most, so a device with a great many
    /// records stays inside a database's limit on bound values.
    pub(crate) async fn open_ids_started_on(
        &self,
        owner: &SessionOwner,
        devices: &[&str],
        now: i64,
    ) -> laravel::Result<Vec<String>> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        let started: Vec<String> = self
            .on(async {
                self.table()
                    .select(["id", "origin"])
                    .filter(db::raw!(
                        "user_type = {user_type} AND user_id = {user_id}
                        AND device_id IN ({...devices}) AND expires_at > {now}"
                    ))
                    .use_write_connection()
                    .get::<(String, Option<String>)>()
                    .await
            })
            .await?
            .into_iter()
            .map(|(id, origin)| origin.unwrap_or(id))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut ids = Vec::new();

        // Each statement names its chunk twice, by origin and by ID.
        for chunk in started.chunks(STARTED_CHUNK) {
            ids.extend(
                self.on(async {
                    self.table()
                        .filter(db::raw!(
                            "user_type = {user_type} AND user_id = {user_id}
                            AND (origin IN ({...chunk}) OR id IN ({...chunk}))
                            AND revoked_at IS NULL AND replaced_by IS NULL"
                        ))
                        .use_write_connection()
                        .pluck::<String>("id")
                        .await
                })
                .await?,
            );
        }

        Ok(ids)
    }

    /// The IDs of the open impersonations that parked this record.
    pub(crate) async fn parked_by(&self, parked: &str, now: i64) -> laravel::Result<Vec<String>> {
        self.on(async {
            self.table()
                .filter(db::raw!(
                    "impersonator_session = {parked} AND revoked_at IS NULL
                    AND replaced_by IS NULL AND expires_at > {now}"
                ))
                .pluck::<String>("id")
                .await
        })
        .await
    }

    /// Whether one of the owner's own sessions, not one someone is
    /// impersonating them in, was used after `since`.
    pub(crate) async fn used_since(
        &self,
        owner: &SessionOwner,
        now: i64,
        since: i64,
    ) -> laravel::Result<bool> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        let count = self
            .on(async {
                self.table()
                    .filter(db::raw!(
                        "user_type = {user_type} AND user_id = {user_id}
                        AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > {now}
                        AND impersonator_id IS NULL AND last_activity_at > {since}"
                    ))
                    .count()
                    .await
            })
            .await?;

        Ok(count > 0)
    }

    /// The open records for the owner's user ID under any other type, from
    /// the database that was written to. Two ranges rather than `<>`, each
    /// with the user ID, so SQLite, MySQL and PostgreSQL before 18 all read
    /// them from the `user_type, user_id` index.
    pub(crate) async fn elsewhere(
        &self,
        owner: &SessionOwner,
    ) -> laravel::Result<Vec<SessionRecord>> {
        let (user_id, user_type) = (&owner.user_id, &owner.user_type);

        self.on(async {
            self.table()
                .select(COLUMNS)
                .filter(db::raw!(
                    "((user_type < {user_type} AND user_id = {user_id})
                    OR (user_type > {user_type} AND user_id = {user_id}))
                    AND revoked_at IS NULL AND replaced_by IS NULL"
                ))
                .use_write_connection()
                .get::<SessionRecord>()
                .await
        })
        .await
    }

    /// Move an open record to `new`, a copy of it, and end it, in one
    /// transaction: a rotation, or with `seen`, the address and browser a
    /// risk step-up moved it for. The copy counts as used now, as the
    /// request moving it is using it, unless it had gone unused past `idle`:
    /// a route outside the session middleware can still move one, and that
    /// mustn't bring it back. Returns whether it moved: `false` when it had
    /// ended or moved on already.
    pub(crate) async fn move_to(
        &self,
        id: &str,
        new: &str,
        now: i64,
        seen: Option<(Option<&str>, Option<&str>)>,
        idle: crate::sessions::Idle,
    ) -> laravel::Result<bool> {
        let (yes, no) = (true, false);
        let kept = now.saturating_sub(idle.remembered);
        let plain = now.saturating_sub(idle.plain);

        self.on(async {
            db::transaction(async |_| {
                let replaced = self
                    .table()
                    .filter(db::raw!(
                        "id = {id} AND revoked_at IS NULL AND replaced_by IS NULL"
                    ))
                    .update(db::values! { replaced_by: new, replaced_at: now, revoked_at: now })
                    .await?;

                if replaced == 1 {
                    let (ip, user_agent) = match seen {
                        Some((ip, user_agent)) => (db::raw!("{ip}"), db::raw!("{user_agent}")),
                        None => (db::raw!("ip"), db::raw!("user_agent")),
                    };
                    let copy = self
                        .table()
                        .select(vec![
                            db::Selection::from(db::raw!("{new}")),
                            db::raw!("COALESCE(origin, id)").into(),
                            "user_id".into(),
                            "user_type".into(),
                            "guard".into(),
                            "device_id".into(),
                            "assurance".into(),
                            ip.into(),
                            user_agent.into(),
                            "authenticated_at".into(),
                            db::raw!(
                                "CASE WHEN (remembered = {yes} AND last_activity_at < {kept})
                                    OR (remembered = {no} AND last_activity_at < {plain})
                                THEN last_activity_at ELSE {now} END"
                            )
                            .into(),
                            "expires_at".into(),
                            "remembered".into(),
                            "impersonator_id".into(),
                            "impersonator_type".into(),
                            "impersonator_session".into(),
                        ])
                        .filter(db::raw!("id = {id}"));

                    self.table()
                        .insert_using(
                            [
                                "id",
                                "origin",
                                "user_id",
                                "user_type",
                                "guard",
                                "device_id",
                                "assurance",
                                "ip",
                                "user_agent",
                                "authenticated_at",
                                "last_activity_at",
                                "expires_at",
                                "remembered",
                                "impersonator_id",
                                "impersonator_type",
                                "impersonator_session",
                            ],
                            copy,
                        )
                        .await?;
                }

                Ok(replaced == 1)
            })
            .await
        })
        .await
    }

    /// Carry a remembered session on to `new`, as "remember me" does: a copy
    /// of the open record, at no level, with this request's address and
    /// browser, used now and remembered. The old record names it, and isn't
    /// ended. Returns whether it moved.
    pub(crate) async fn resume(
        &self,
        id: &str,
        new: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
        now: i64,
    ) -> laravel::Result<bool> {
        let remembered = true;

        self.on(async {
            db::transaction(async |_| {
                let replaced = self
                    .table()
                    .filter(db::raw!(
                        "id = {id} AND revoked_at IS NULL AND replaced_by IS NULL"
                    ))
                    .update(db::values! { replaced_by: new, replaced_at: now })
                    .await?;

                if replaced == 1 {
                    let copy = self
                        .table()
                        .select(vec![
                            db::Selection::from(db::raw!("{new}")),
                            db::raw!("COALESCE(origin, id)").into(),
                            "user_id".into(),
                            "user_type".into(),
                            "guard".into(),
                            "device_id".into(),
                            db::raw!("0").into(),
                            db::raw!("{ip}").into(),
                            db::raw!("{user_agent}").into(),
                            "authenticated_at".into(),
                            db::raw!("{now}").into(),
                            "expires_at".into(),
                            db::raw!("{remembered}").into(),
                        ])
                        .filter(db::raw!("id = {id}"));

                    self.table()
                        .insert_using(
                            [
                                "id",
                                "origin",
                                "user_id",
                                "user_type",
                                "guard",
                                "device_id",
                                "assurance",
                                "ip",
                                "user_agent",
                                "authenticated_at",
                                "last_activity_at",
                                "expires_at",
                                "remembered",
                            ],
                            copy,
                        )
                        .await?;
                }

                Ok(replaced == 1)
            })
            .await
        })
        .await
    }

    /// End every listed record that's still open, a statement each, so each
    /// says whether it ended that record. Returns those it ended, each as it
    /// now stands, or what it ended before a statement failed.
    async fn end_each(
        &self,
        ids: Vec<String>,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        let mut revoked = Vec::new();

        for id in ids {
            let ended = match self.end_open(&id, reason, now).await {
                Ok(ended) => ended,
                Err(error) => return Err(PartialRevocation { revoked, error }),
            };

            if ended > 0
                && let Ok(Some(record)) = self.find(&id).await
            {
                revoked.push(record);
            }
        }

        Ok(revoked)
    }
}

impl SessionRegistry for DatabaseSessionRegistry {
    /// The whole record, in one upsert, as the PHP package's `save()`: a new
    /// record is inserted as it is, ended or moved on included. One stored
    /// already has its columns written over, but never `revoked_at`,
    /// `replaced_by` or `replaced_at`, so a stale copy can't undo what ended
    /// it. An empty origin, and empty impersonation columns, are left out, so
    /// they're neither written nor cleared.
    async fn save(&self, session: &SessionRecord) -> laravel::Result<()> {
        let mut row = db::values! {
            id: &session.id,
            user_id: &session.user_id,
            user_type: &session.user_type,
            guard: &session.guard,
            device_id: &session.device_id,
            assurance: session.assurance,
            ip: &session.ip,
            user_agent: &session.user_agent,
            authenticated_at: session.authenticated_at,
            last_activity_at: session.last_activity_at,
            expires_at: session.expires_at,
            revoked_at: session.revoked_at,
            replaced_by: &session.replaced_by,
            replaced_at: session.replaced_at,
            remembered: session.remembered,
        };

        let mut updates = vec![
            "user_id",
            "user_type",
            "guard",
            "device_id",
            "assurance",
            "ip",
            "user_agent",
            "authenticated_at",
            "last_activity_at",
            "expires_at",
            "remembered",
        ];

        if let Some(origin) = &session.origin {
            row = row.set("origin", origin);
            updates.push("origin");
        }

        if session.impersonator_id.is_some() {
            row = row
                .set("impersonator_id", &session.impersonator_id)
                .set("impersonator_type", &session.impersonator_type)
                .set("impersonator_session", &session.impersonator_session);
            updates.extend([
                "impersonator_id",
                "impersonator_type",
                "impersonator_session",
            ]);
        }

        self.on(async { self.table().upsert(row, ["id"], updates).await })
            .await?;

        Ok(())
    }

    async fn find(&self, id: &str) -> laravel::Result<Option<SessionRecord>> {
        Self::find(self, id).await
    }

    async fn for_user(
        &self,
        owner: &SessionOwner,
        now: i64,
    ) -> laravel::Result<Vec<SessionRecord>> {
        self.active(owner, now).await
    }

    async fn update(&self, id: &str, changes: &SessionChanges) -> laravel::Result<()> {
        self.change(id, changes).await
    }

    async fn revoke(
        &self,
        id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> laravel::Result<Option<SessionRecord>> {
        if self.end(id, reason, now).await? == 0 {
            return Ok(None);
        }

        Self::find(self, id).await
    }

    async fn replace(
        &self,
        id: &str,
        successor: &SessionRecord,
        revoke: bool,
        now: i64,
    ) -> laravel::Result<bool> {
        let new = &successor.id;

        self.on(async {
            db::transaction(async |_| {
                let mut values = db::values! { replaced_by: new, replaced_at: now };

                if revoke {
                    values = values.set("revoked_at", now);
                }

                let replaced = self
                    .table()
                    .filter(db::raw!(
                        "id = {id} AND revoked_at IS NULL AND replaced_by IS NULL"
                    ))
                    .update(values)
                    .await?;

                if replaced == 1 {
                    self.insert(successor).await?;
                }

                Ok(replaced == 1)
            })
            .await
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
        let ids = self.open_ids(owner, except.unwrap_or("")).await?;

        self.end_each(ids, reason, now).await
    }

    async fn revoke_device(
        &self,
        owner: &SessionOwner,
        device_id: &str,
        reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        let ids = self.open_ids_on(owner, &[device_id]).await?;

        self.end_each(ids, reason, now).await
    }

    /// Marks each record for the one
    /// [`EveryoneSignedOut`](crate::events::EveryoneSignedOut) that
    /// announces them all, as Keyring's own sign-out of everyone does.
    async fn revoke_everyone(&self, now: i64) -> laravel::Result<()> {
        crate::announce::everyone(self, now).await
    }

    async fn prune(&self, now: i64) -> laravel::Result<u64> {
        crate::announce::prune_at(self, now).await
    }
}
