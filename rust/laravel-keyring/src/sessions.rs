//! Keyring's registry of signed-in sessions, the `keyring_sessions` table,
//! so a user can list where they're signed in on any session driver.
//!
//! Each record has an ID of its own, never the session ID: 40 random
//! characters kept inside the session, which never leave the server. What a
//! page shows and a revocation names is the record's handle, a keyed hash of
//! the ID it started on, as the PHP package makes it.
//!
//! Every change to which sessions an owner has (starting one, ending one or
//! all the others, moving one to a new record) runs under a lock on the
//! owner, as the PHP package's `Sessions::holding()` runs them under a row
//! lock on the user. See [`holding`]. A move to a new record, and a sign in
//! kept to `sessions.max`, take that row lock as well, so they and the PHP
//! side wait for each other: see [`holding_user_row`].

use std::collections::BTreeSet;
use std::sync::{LazyLock, Mutex, PoisonError, RwLock};
use std::time::Duration;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use laravel::cache::{self, LockTimeout};
use laravel::crypt::Encrypter;
use laravel::db;
use laravel::session::Session;
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::time::Instant;

use crate::account::Account;
use crate::registry::{
    self, DatabaseSessionRegistry, ErasedRegistry, PartialRevocation, Registry, SessionChanges,
};

/// The session key that holds the ID of the browser's record. The PHP
/// package's `Sessions::KEY`.
pub(crate) const KEY: &str = "keyring.session";

tokio::task_local! {
    /// The keys of the owners' locks [`holding`] holds for the change
    /// running now, each with when it lapses, which reaches what the change
    /// awaits, not a task it spawns.
    static HOLDING: Vec<(String, Timestamp)>;

    /// When the application's password action running now has to be done
    /// by ([`before_lock_lapses`]).
    static ACTING_UNTIL: Instant;
}

/// Put the session on the record `id`, and note it for Keyring's auth event
/// listeners ([`crate::auth_events`]).
pub(crate) async fn put_record(session: &Session, id: &str) {
    session.put(KEY, id);
    crate::auth_events::note_record(Some(id)).await;
}

/// A new record's details, from the sign-in request.
#[derive(Debug, Clone)]
pub(crate) struct Started<'a> {
    pub account: &'a Account,
    pub guard: &'a str,
    pub assurance: u8,
    /// The device the browser signed in from.
    pub device_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub now: i64,
    pub expires_at: i64,
    /// The user ticked "remember me".
    pub remembered: bool,
    /// How many sessions the account may have, `sessions.max`.
    pub max: Option<u32>,
    /// How long its sessions may go unused, for which to end first.
    pub idle: Idle,
}

/// A record, as the session middleware and the sessions list read it: the
/// registry's [`SessionRecord`].
pub(crate) use crate::registry::SessionRecord as Record;

/// The record `AuthenticateSession` found the request's session on, kept
/// on the request so a step-up asking whose it is doesn't look it up again.
#[derive(Debug, Clone)]
pub(crate) struct Checked(pub(crate) Record);

impl Record {
    pub(crate) fn belongs_to(&self, account: &Account) -> bool {
        self.user_id == account.session_user_id() && self.user_type == account.session_kind
    }

    /// Whether the record has gone unused for longer than it may by `now`:
    /// `idle`'s limit for it, the remembered one's when "remember me" was
    /// ticked.
    pub(crate) fn idled_out(&self, now: i64, idle: Idle) -> bool {
        now - self.last_activity_at > idle.limit(self.remembered)
    }

    /// Whether it ended by timing out, as the PHP package's `timedOut()`
    /// asks: revoked once it had expired, or had gone unused too long.
    pub(crate) fn timed_out(&self, idle: Idle) -> bool {
        self.revoked_at.is_some_and(|revoked_at| {
            self.expires_at <= revoked_at || self.idled_out(revoked_at, idle)
        })
    }
}

/// How long a session may go unused, in seconds, as the PHP package's
/// `idleLimit()`: `sessions.idle`, or `sessions.remember_idle` for one that
/// ticked "remember me". Held to the same limit as the rest, "remember me"
/// would bring nobody back who had been away longer than a session lasts
/// anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Idle {
    pub plain: i64,
    pub remembered: i64,
}

impl Idle {
    pub fn of(config: &crate::config::KeyringConfig) -> Self {
        let seconds =
            |duration: std::time::Duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);

        Self {
            plain: seconds(config.sessions.idle),
            remembered: seconds(config.sessions.remember_idle),
        }
    }

    /// As the application's config has them, or the defaults without one.
    pub fn configured() -> Self {
        let config = laravel::context::Context::current()
            .is_some()
            .then(laravel::config);

        config
            .as_ref()
            .and_then(|config| config.get::<crate::config::KeyringConfig>())
            .map_or_else(
                || Self::of(&crate::config::KeyringConfig::default()),
                Self::of,
            )
    }

    /// The same limit for both.
    #[cfg(test)]
    pub fn flat(seconds: i64) -> Self {
        Self {
            plain: seconds,
            remembered: seconds,
        }
    }

    pub fn limit(self, remembered: bool) -> i64 {
        if remembered {
            self.remembered
        } else {
            self.plain
        }
    }
}

/// A new record ID: 40 random letters and digits, as the PHP package's
/// `Str::random(40)` makes them.
pub(crate) fn new_id() -> String {
    laravel::str::random(40)
}

/// What a session goes by outside the server: HMAC-SHA256 of the ID of the
/// record it started on, with a key derived from the application key for
/// this purpose alone, as the PHP package's `KeyedHash` makes it. One per
/// key, the current key's first, so a handle given out before the key was
/// rotated still names its session.
pub(crate) fn handles(encrypter: &Encrypter, origin: &str) -> Vec<String> {
    encrypter
        .keys()
        .map(|key| keyed_hash(key, "session-handles", origin))
        .collect()
}

/// HMAC-SHA256 of `value` in hex, with a key derived from `key` with HKDF
/// and the purpose's name, as `KeyedHash::make()` does.
pub(crate) fn keyed_hash(key: &[u8], purpose: &str, value: &str) -> String {
    let mut derived = [0_u8; 32];
    Hkdf::<Sha256>::new(None, key)
        .expand(format!("keyring:{purpose}").as_bytes(), &mut derived)
        .expect("32 bytes is a valid HKDF-SHA256 output length");

    let mut mac =
        Hmac::<Sha256>::new_from_slice(&derived).expect("HMAC accepts keys of any length");
    mac.update(value.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// How long a change to an owner's sessions holds their lock at most, and
/// how long another waits for it: as long as the session lock's, waiting a
/// second and one more attempt past the hold, which a lock's expiry rounded
/// up to `DB_TIME_PRECISION` can run over.
const HOLD_FOR: Duration = Duration::from_secs(10);
const WAIT_FOR: Duration = HOLD_FOR
    .saturating_add(Duration::from_secs(1))
    .saturating_add(crate::http::BETWEEN_ATTEMPTS);

/// How long before the owner's lock lapses an application's password action
/// run under it (a change's or a reset's) has to be done: what follows it
/// under the lock, reading what it saved and using up the link, needs the
/// rest.
const ACTION_LEEWAY: Duration = Duration::from_secs(2);

#[cfg(test)]
tokio::task_local! {
    /// A shorter hold of the owner's lock, for a test that runs past it.
    pub(crate) static HOLD: Duration;
}

/// [`HOLD_FOR`], or the test's own [`HOLD`].
fn hold_for() -> Duration {
    #[cfg(test)]
    if let Ok(hold) = HOLD.try_with(|hold| *hold) {
        return hold;
    }

    HOLD_FOR
}

/// Run an application's password action under the owner's lock, which
/// [`holding`] took at `taken`, with a deadline [`ACTION_LEEWAY`] before
/// the lock lapses, so a slow step in it can't run on after the lock has
/// gone and let another change or reset in alongside, as a reset link used
/// twice. Have I Been Pwned is the slow step to expect, and a breach check
/// fits its wait to the deadline ([`acting_until`]). An action that runs
/// past it is stopped where it's waiting, and fails with [`OutOfTime`].
pub(crate) async fn before_lock_lapses<T>(
    taken: Instant,
    action: impl Future<Output = laravel::Result<T>>,
) -> laravel::Result<T> {
    let deadline = taken + hold_for().saturating_sub(ACTION_LEEWAY);

    tokio::time::timeout_at(deadline, ACTING_UNTIL.scope(deadline, action))
        .await
        .unwrap_or_else(|_| Err(laravel::Error::new(500, OutOfTime)))
}

/// A password action [`before_lock_lapses`] stopped at its deadline. Its
/// outcome is unknown: stopping it doesn't stop a write it had begun. A
/// statement already sent runs on at the database, and Laravel for Rust
/// finishes a commit in a task of its own, so the new password can land
/// after the action was stopped, and after Keyring has looked for it. A
/// change or reset that gets this treats the password as saved for what
/// it takes away from whoever knew the old one.
#[derive(Debug)]
pub(crate) struct OutOfTime;

impl std::fmt::Display for OutOfTime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "the password action ran out of time before the lock on the user lapsed, \
            and may still have saved the password",
        )
    }
}

impl std::error::Error for OutOfTime {}

/// When the application's password action running now has to be done by,
/// if one is running ([`before_lock_lapses`]).
pub(crate) fn acting_until() -> Option<Instant> {
    ACTING_UNTIL.try_with(|until| *until).ok()
}

/// Run a change to which sessions the owner has while holding a lock on the
/// owner, so it and any other wait for each other, as the PHP package's
/// `Sessions::holding()` does with a row lock on the user. Without it, a
/// revocation could find a record, lose the race to it moving to a new one,
/// and end only the old one; or signing out everywhere else could miss a
/// record inserted after its `UPDATE` began, as PostgreSQL's READ COMMITTED
/// lets it.
///
/// The lock is a cache lock keyed on the owner rather than a row lock: the
/// user's table is the application's, and Keyring has no row of its own per
/// user that's always there to lock. It works the same on every database,
/// and needs what the session lock needs already: a cache store with locks
/// that every server shares. Every change commits before the lock goes.
///
/// A change made inside another for the same owner, as an application's
/// password action that calls
/// [`force_remove_all_authenticators`](crate::force_remove_all_authenticators)
/// while a reset holds the lock, runs under the lock that's held
/// ([`HOLDING`]) rather than waiting on it: the cache lock isn't
/// re-entrant, so it would wait on itself. What it ends is announced when
/// the outer change lets go. Only while the lock is still the outer
/// change's, though: once it has lapsed, as it does for an outer change that
/// runs past [`HOLD_FOR`], the inner one takes it again, waiting for anyone
/// who took it meanwhile. A nested change has to run in the task the outer
/// one gave it, one after another: two run at once, as with `join!`, aren't
/// kept apart from each other.
pub(crate) async fn holding<T, F, Fut>(account: &Account, change: F) -> laravel::Result<T>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = laravel::Result<T>>,
{
    let key = lock_key(account);
    let now = laravel::now().timestamp();
    let still_held = HOLDING
        .try_with(|held| {
            held.iter()
                .any(|(held, lapses)| *held == key && now < *lapses)
        })
        .unwrap_or(false);

    if still_held {
        return change().await;
    }

    let hold = hold_for();
    let lock = cache::lock(&key, hold)?.between_attempts(crate::http::BETWEEN_ATTEMPTS);

    // What the change ended is announced once the lock has gone, so no
    // listener runs while it's held.
    let (changed, ended) =
        crate::announce::holding_back(Box::pin(lock.block(WAIT_FOR).get(move || {
            // Taken a moment before this, so it lapses a moment sooner
            // than this says: well inside the leeway a password action
            // leaves (`ACTION_LEEWAY`).
            let lapses = laravel::now()
                .timestamp()
                .checked_add(hold)
                .unwrap_or(Timestamp::MAX);
            let mut held = HOLDING.try_with(Clone::clone).unwrap_or_default();
            held.retain(|(held, _)| *held != key);
            held.push((key, lapses));

            HOLDING.scope(held, change())
        })))
        .await;
    crate::announce::revoked(ended).await;

    match changed {
        // Laravel for Rust answers its own `LockTimeout` with a `423`, which a
        // Keyring client reads as a step-up the request needs.
        Err(error) if error.is::<LockTimeout>() => Err(laravel::Error::msg(format!(
            "the lock on the user's sessions wasn't free within {} seconds",
            WAIT_FOR.as_secs()
        ))),
        changed => changed,
    }
}

/// The name of the lock on the owner's sessions.
fn lock_key(account: &Account) -> String {
    format!(
        "keyring:sessions:{}",
        hex::encode(Sha256::digest(format!(
            "{}|{}",
            account.session_kind, account.id
        )))
    )
}

/// How long [`holding_user_row`] waits for the user's row at most: well
/// within [`HOLD_FOR`], so the change still has time to run under the
/// owner's lock once it has the row. Whole seconds, as MySQL counts them.
const ROW_WAIT_FOR: Duration = Duration::from_secs(5);

#[cfg(test)]
tokio::task_local! {
    /// A shorter wait for the user's row, for a test that runs out of it.
    pub(crate) static ROW_WAIT: Duration;
}

/// Run `work` in a transaction on the default connection that first locks
/// the user's row for update, as the PHP package's `RowLock::hold($user)`
/// does under `Sessions::holding()` and around changes to sign-in methods.
/// [`holding`]'s cache lock keeps the changes on this side apart; only the
/// row lock keeps them apart from the PHP side's, when the two serve the
/// same users on one database. Without it, a session moving to a new record
/// here while the PHP side signs out everywhere could end up open on
/// PostgreSQL: the PHP side's locking read waits on the old record, skips
/// it once it has moved, and never sees the new one.
///
/// The row is the one `session_user_type` names, as `connection:table`: the
/// user's ID in the `id` column of that table, on the default connection,
/// locked `FOR UPDATE` as Laravel's `lockForUpdate()` locks it. It's waited
/// for [`ROW_WAIT_FOR`] at most: past that, the change fails without
/// running, rather than going ahead without the lock. SQLite has no row
/// locks (its writers take turns on the whole database), and a table that
/// isn't there is one the PHP side can't lock either, so on either `work`
/// runs as it is ([`user_table`]).
///
/// What `work` ends is announced once the owner's lock goes ([`holding`]),
/// after the commit. A record whose end rolled back with the transaction
/// isn't announced: the announcement reads the row, which isn't ended.
///
/// Boxed, so the futures of everything that moves a session stay small.
pub(crate) async fn holding_user_row<T, F>(account: &Account, work: F) -> laravel::Result<T>
where
    F: Future<Output = laravel::Result<T>>,
{
    let work = Box::pin(work);
    let Some((table, driver)) = Box::pin(user_table(account)).await? else {
        return work.await;
    };
    let id = account.id;

    Box::pin(db::transaction(async |_| {
        lock_row(driver, table, id).await?;

        work.await
    }))
    .await
}

/// Lock the user's row in `table` for update, in the transaction that's
/// open, waiting [`ROW_WAIT_FOR`] at most: PostgreSQL's `lock_timeout` for
/// the transaction, or MySQL's `innodb_lock_wait_timeout` for the
/// connection, put back as it was once the row is locked.
async fn lock_row(driver: db::Driver, table: &str, id: i64) -> laravel::Result<()> {
    let wait = row_wait();
    let locking = db::table(table)
        .select(["id"])
        .filter(db::raw!("id = {id}"))
        .lock_for_update()
        .pluck::<i64>("id");
    let timed_out = |error: laravel::Error| {
        error.context(format!(
            "Keyring couldn't lock user {id}'s row in {table}, waiting {} seconds at most",
            wait.as_secs()
        ))
    };

    if driver == db::Driver::Postgres {
        let millis = wait.as_millis().to_string();
        let was = db::query!("SELECT current_setting('lock_timeout')")
            .scalar::<String>()
            .await?
            .unwrap_or_else(|| "0".to_owned());
        db::query!("SELECT set_config('lock_timeout', {millis}, true)")
            .scalar::<String>()
            .await?;

        // A lock that timed out aborts the transaction, which rolls back
        // the setting with it.
        locking.await.map_err(timed_out)?;

        db::query!("SELECT set_config('lock_timeout', {was}, true)")
            .scalar::<String>()
            .await?;
    } else {
        let seconds = i64::try_from(wait.as_secs().max(1)).unwrap_or(i64::MAX);
        let was = db::query!("SELECT CAST(@@SESSION.innodb_lock_wait_timeout AS SIGNED)")
            .scalar::<i64>()
            .await?
            .unwrap_or(50);
        db::query!("SET SESSION innodb_lock_wait_timeout = {seconds}")
            .statement()
            .await?;

        // A lock that timed out leaves the transaction open, and the
        // setting outlives it, so it's put back either way.
        let locked = locking.await;
        let put_back = db::query!("SET SESSION innodb_lock_wait_timeout = {was}")
            .statement()
            .await;
        locked.map_err(timed_out)?;
        put_back?;
    }

    Ok(())
}

/// [`ROW_WAIT_FOR`], or the test's own [`ROW_WAIT`].
fn row_wait() -> Duration {
    #[cfg(test)]
    if let Ok(wait) = ROW_WAIT.try_with(|wait| *wait) {
        return wait;
    }

    ROW_WAIT_FOR
}

/// The tables [`user_table`] has found, by connection name, for the whole
/// process. A table that wasn't there is looked for again each time, so one
/// made after the application started is locked from then on.
static USER_TABLES: LazyLock<RwLock<BTreeSet<(String, String)>>> =
    LazyLock::new(|| RwLock::new(BTreeSet::new()));

/// The tables [`user_table`] has warned were missing, so each is warned of
/// once a process.
static MISSING_TABLES: LazyLock<Mutex<BTreeSet<(String, String)>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));

/// The table [`holding_user_row`] locks the user's row in, and the
/// default connection's driver, if it locks one. A table that isn't there
/// is warned of once, the first time it's found missing.
async fn user_table(account: &Account) -> laravel::Result<Option<(&str, db::Driver)>> {
    let Some((_, table)) = account.session_kind.rsplit_once(':') else {
        return Ok(None);
    };
    let connection = db::default_connection()?;
    let driver = connection.driver();

    if table.is_empty() || driver == db::Driver::Sqlite {
        return Ok(None);
    }

    let key = (connection.name().to_owned(), table.to_owned());
    let found = USER_TABLES
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&key);

    if !found {
        if !connection.schema().has_table(table).await? {
            let first = MISSING_TABLES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key);

            if first {
                tracing::warn!(
                    target: "keyring",
                    "Keyring found no table {table} on the {} connection, which session_user_type `{}` names, so it doesn't lock the user's row as the PHP package does: if the PHP package serves these users on this database, its changes to their sessions and sign-in methods won't wait for Keyring's.",
                    connection.name(),
                    account.session_kind
                );
            }

            return Ok(None);
        }

        USER_TABLES
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
    }

    Ok(Some((table, driver)))
}

/// Record a session that just signed in, and return the record's ID,
/// keeping the account to `sessions.max` sessions as the PHP package's
/// `Sessions::register()` does: past that, whichever has gone unused
/// longest ends, announced with the reason `session_limit`. Two sign ins at
/// once take turns under the owner's lock, so neither counts the sessions
/// without the other's.
///
/// With `sessions.max` on the database registry, the record is stored and
/// the others counted under the PHP package's row lock on the user too
/// ([`holding_user_row`]), as its `register()` does, so a sign in on each
/// side at once can't each count the sessions without the other's. Without
/// a limit, the PHP package stores the record as it is, and so does this.
///
/// A revocation that fails takes the whole sign in with it. Under the row
/// lock, with the registry on the default connection, its transaction rolls
/// back, the new record and the revocations included, and nothing is
/// announced. Otherwise (another driver, a `sessions.connection` of its
/// own, SQLite, or a user table that isn't there) the new record is taken
/// back before the lock
/// goes ([`withdraw`]), so it doesn't count toward the limit, and the
/// sessions ended before the failure stay ended and are announced, as the
/// PHP package does on a registry that announces straight away.
pub(crate) async fn start(started: Started<'_>) -> laravel::Result<String> {
    let account = started.account;
    let registry = registry::current()?;

    ensure_one_user_type(&registry, account, started.now).await?;

    holding(account, || async {
        let (max, idle, now) = (started.max, started.idle, started.now);
        let registering = async {
            let id = insert(&registry, started).await?;

            if let Some(max) = max
                && let Err(error) = keep_to(&registry, account, &id, max, idle, now).await
            {
                // A failure here is left to the one already being returned.
                let _ = withdraw(&id).await;

                return Err(error);
            }

            Ok(id)
        };

        match (&registry, max) {
            (Registry::Database(_), Some(_)) => holding_user_row(account, registering).await,
            _ => registering.await,
        }
    })
    .await
}

/// Fails closed, as reading the user's authenticators does for
/// `authenticatable_type`: an open, unexpired session for this user ID under
/// another `connection:table` with the same table means `session_user_type`
/// doesn't match what the PHP side writes for this user (`pgsql:users`
/// against `postgres:users`, say). Signing in anyway would split their
/// sessions in two, and the sessions list on each side would hide the
/// other's. Any open record that hasn't expired counts, however long it has
/// gone unused: `sessions.idle` here may not be the PHP side's, and a
/// mismatch should show while either side still has a session. Only the
/// database registry is looked at: it's the one the PHP side shares.
async fn ensure_one_user_type(
    registry: &Registry,
    account: &Account,
    now: i64,
) -> laravel::Result<()> {
    let Registry::Database(database) = registry else {
        return Ok(());
    };
    let kind = &account.session_kind;
    let stored = strays(database, &account.session_owner())
        .await?
        .into_iter()
        .find(|record| record.expires_at > now);

    match stored {
        Some(record) => {
            let (stored, table) = (&record.user_type, database.name());

            Err(laravel::Error::msg(format!(
                "Keyring refused to sign in user {}: {table} has open sessions for them under \
                 the type `{stored}`, but KeyringConfig::session_user_type is `{kind}`. Set it \
                 (or KEYRING_SESSION_USER_TYPE) to the `connection:table` the PHP package writes \
                 for this user. If `{kind}` is that, and `{stored}` was this application's old \
                 setting, move its sessions over: UPDATE {table} SET user_type = '{kind}' WHERE \
                 user_type = '{stored}'",
                account.id
            )))
        }
        None => Ok(()),
    }
}

/// Whether the owner has a session record. With the database registry, any
/// record counts, ended or not, under any `connection:table` for the same
/// table, as the PHP side may write another. Other registries keep only the
/// sessions that can still be carried on, so only those count there.
pub(crate) async fn ever_recorded(account: &Account, now: i64) -> laravel::Result<bool> {
    let owner = account.session_owner();

    match registry::current()? {
        Registry::Database(database) => {
            let table = table_of(&owner.user_type);

            Ok(database
                .user_types(&owner.user_id)
                .await?
                .iter()
                .any(|stored| table_of(stored) == table))
        }
        Registry::Other(other) => Ok(!other.for_user(&owner, now).await?.is_empty()),
    }
}

/// The owner's open records under another `connection:table` with the same
/// table: the same user, written under a `session_user_type` that doesn't
/// match. A type for another table is another user who has the same ID.
async fn strays(
    database: &DatabaseSessionRegistry,
    owner: &crate::registry::SessionOwner,
) -> laravel::Result<Vec<Record>> {
    let table = table_of(&owner.user_type);

    Ok(database
        .elsewhere(owner)
        .await?
        .into_iter()
        .filter(|record| table_of(&record.user_type) == table)
        .collect())
}

/// Stop the application booting on a `session_user_type` that isn't
/// `connection:table`, as the PHP package's `RegisteredSession::typeOf()`
/// writes it for an Eloquent user: without the table, nothing could take
/// the row lock on the user or find their sessions under another type, and
/// a mismatch with the PHP side would go unnoticed.
pub(crate) fn check_settings(config: &crate::config::KeyringConfig) -> laravel::Result<()> {
    let kind = &config.session_user_type;

    match kind.rsplit_once(':') {
        Some((connection, table)) if !connection.is_empty() && !table.is_empty() => Ok(()),
        _ => Err(laravel::Error::msg(format!(
            "Keyring: KeyringConfig::session_user_type is `{kind}`. Set it (or \
             KEYRING_SESSION_USER_TYPE) to the connection and table the user's ID is unique \
             in, as `connection:table`, such as `pgsql:users`: that's what the PHP package \
             writes, not the user's morph class."
        ))),
    }
}

/// The table a `connection:table` user type names.
fn table_of(user_type: &str) -> &str {
    user_type
        .rsplit_once(':')
        .map_or(user_type, |(_, table)| table)
}

/// End the owner's sessions past the `max` most recently used, leaving
/// `kept` (the one just started) and any someone is impersonating the user
/// in, for `session_limit`. One that has idled out is over already, so it
/// goes first. They're ended by ID, as the PHP package orders them.
async fn keep_to(
    registry: &Registry,
    account: &Account,
    kept: &str,
    max: u32,
    idle: Idle,
    now: i64,
) -> laravel::Result<u64> {
    let owner = account.session_owner();
    let keep = usize::try_from(max.saturating_sub(1)).unwrap_or(usize::MAX);

    end_while_found(
        registry,
        || async {
            let mut others = match registry {
                Registry::Database(database) => database.counted(&owner, kept, now).await?,
                Registry::Other(other) => other
                    .for_user(&owner, now)
                    .await?
                    .into_iter()
                    .filter(|record| !record.is_impersonated() && record.id != kept)
                    .collect(),
            };

            others.sort_by(|a, b| {
                a.idled_out(now, idle)
                    .cmp(&b.idled_out(now, idle))
                    .then(b.last_activity_at.cmp(&a.last_activity_at))
            });

            let mut past: Vec<String> = others
                .into_iter()
                .skip(keep)
                .map(|record| record.id)
                .collect();
            past.sort_unstable();

            Ok(past)
        },
        EndReason::SessionLimit,
        now,
    )
    .await
}

async fn insert(registry: &Registry, started: Started<'_>) -> laravel::Result<String> {
    let Started {
        account,
        guard,
        assurance,
        device_id,
        ip,
        user_agent,
        now,
        expires_at,
        remembered,
        ..
    } = started;
    let owner = account.session_owner();
    let record = Record {
        id: new_id(),
        user_id: owner.user_id,
        user_type: owner.user_type,
        guard: guard.to_owned(),
        device_id,
        assurance,
        ip,
        user_agent,
        authenticated_at: now,
        last_activity_at: now,
        expires_at,
        revoked_at: None,
        replaced_by: None,
        replaced_at: None,
        remembered,
        origin: None,
        impersonator_id: None,
        impersonator_type: None,
        impersonator_session: None,
    };

    save_new(registry, &record).await?;

    Ok(record.id)
}

/// Store a record that's new.
async fn save_new(registry: &Registry, record: &Record) -> laravel::Result<()> {
    match registry {
        Registry::Database(database) => database.insert(record).await,
        Registry::Other(other) => other.save(record).await,
    }
}

/// Record the session someone signs in to as `user`, as the PHP package's
/// `Sessions::startImpersonation()`, naming them and the record of their
/// own session, `parked`, which is left as it is to come back to. It proved
/// nothing, is never remembered, is on no device, and lasts until `until`
/// at most. It keeps no IP address or browser: they'd be the
/// impersonator's, and the record is the user's, listed to them. Returns
/// its ID and when it ends.
pub(crate) async fn start_impersonation(
    user: &Account,
    impersonator: &Account,
    parked: &str,
    guard: &str,
    now: i64,
    until: i64,
    absolute: i64,
) -> laravel::Result<(String, i64)> {
    let owner = user.session_owner();
    let by = impersonator.session_owner();
    let expires_at = now.saturating_add(absolute).min(until);
    let record = Record {
        id: new_id(),
        user_id: owner.user_id,
        user_type: owner.user_type,
        guard: guard.to_owned(),
        device_id: None,
        assurance: 0,
        ip: None,
        user_agent: None,
        authenticated_at: now,
        last_activity_at: now,
        expires_at,
        revoked_at: None,
        replaced_by: None,
        replaced_at: None,
        remembered: false,
        origin: None,
        impersonator_id: Some(by.user_id),
        impersonator_type: Some(by.user_type),
        impersonator_session: Some(parked.to_owned()),
    };

    save_new(&registry::current()?, &record).await?;

    Ok((record.id, expires_at))
}

/// End every impersonation that hasn't ended and parked this record, as
/// `revoked`, and say how many there were: a start from the record finds
/// one already running from it, which a session that hasn't seen it yet (a
/// copy from before it started, or one a request sent alongside wrote back)
/// can't tell from its own data. Whoever holds it goes back on their next
/// request, as when the user ends it from their list.
///
/// Only the database driver can look records up by the session they
/// parked, so on any other driver this finds none, as the PHP package has
/// no such guard on any driver.
pub(crate) async fn end_parked_by(parked: &str, now: i64) -> laravel::Result<usize> {
    let Registry::Database(database) = registry::current()? else {
        return Ok(0);
    };
    let running = database.parked_by(parked, now).await?;

    for id in &running {
        end(id, EndReason::Revoked, now).await?;
    }

    Ok(running.len())
}

/// Take back a record nobody used, as the PHP package's `withdraw()`: an
/// impersonation whose start couldn't be logged or handed over. The
/// database driver deletes it; any other revokes it, unannounced, as the
/// PHP package does.
pub(crate) async fn withdraw(id: &str) -> laravel::Result<()> {
    match registry::current()? {
        Registry::Database(database) => database.delete(id).await,
        Registry::Other(other) => other
            .revoke(id, EndReason::Revoked, crate::login::unix_now())
            .await
            .map(drop),
    }
}

/// Change some of a record's fields, and only those.
async fn change(id: &str, changes: SessionChanges) -> laravel::Result<()> {
    match registry::current()? {
        Registry::Database(database) => database.change(id, &changes).await,
        Registry::Other(other) => other.update(id, &changes).await,
    }
}

/// Note the level the session is at, for the sessions list, whichever way
/// it went: coming back from an impersonation lowers it.
pub(crate) async fn set_assurance(id: &str, assurance: u8) -> laravel::Result<()> {
    change(
        id,
        SessionChanges {
            assurance: Some(assurance),
            ..SessionChanges::default()
        },
    )
    .await
}

/// The record with this ID, whatever its state.
pub(crate) async fn find(id: &str) -> laravel::Result<Option<Record>> {
    match registry::current()? {
        Registry::Database(database) => database.find(id).await,
        Registry::Other(other) => other.find(id).await,
    }
}

/// Why a session ended, as the PHP package's `SessionEndReason` stores it
/// and [`RegisteredSessionEnded`](crate::events::RegisteredSessionEnded)
/// says it. Exported as `SessionEndReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// Ended without a more particular reason, as the session middleware ends
    /// one it finds unusable, or a sign in whose session couldn't be saved.
    Revoked,
    LoggedOut,
    SignedOutEverywhere,
    SignedInAgain,
    /// The device it was on was signed out.
    DeviceRevoked,
    /// The device it was on was signed out from the "this wasn't me" link.
    DeviceReported,
    DeviceLimit,
    /// It went unused longest when a sign in took the account past
    /// `sessions.max`.
    SessionLimit,
    /// The user was deleted, soft deleted or for good
    /// ([`user_deleted`](crate::user_deleted),
    /// [`user_soft_deleted`](crate::user_soft_deleted)).
    AccountDeleted,
    /// An identity provider told the application the user stopped using it
    /// with the application, or deleted their account there (Apple's
    /// `consent-revoked` and `account-delete`), and every session of
    /// theirs ended.
    ProviderSignedOut,
    Idle,
    Expired,
    OtherUser,
    /// A "remember me" cookie already used turned up again: two browsers
    /// held it, so the session ends for both.
    Reused,
    /// Two requests holding one record each tried to move it, and nothing
    /// says which is the owner's: neither carries on.
    Contested,
    PasswordChanged,
    /// The password was removed, by the user or the application.
    PasswordRemoved,
    PasswordReset,
    /// An email change applied, and signed out the account's other sessions.
    EmailChanged,
    /// The old address undid an email change, and signed out everywhere.
    EmailChangeUndone,
    /// The application, or a hidden registration's unverified address, no
    /// longer lets the user sign in.
    NotAllowed,
    /// A risk action signed it out, or a risk lock refused its "remember me"
    /// cookie.
    Risk,
    /// An impersonation ended: the session someone was signed in to as the
    /// user, and their own parked one when the browser was signed out
    /// rather than going back to it.
    ImpersonationEnded,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::LoggedOut => "logged_out",
            Self::SignedOutEverywhere => "signed_out_everywhere",
            Self::SignedInAgain => "signed_in_again",
            Self::DeviceRevoked => "device_revoked",
            Self::DeviceReported => "device_reported",
            Self::DeviceLimit => "device_limit",
            Self::SessionLimit => "session_limit",
            Self::AccountDeleted => "account_deleted",
            Self::ProviderSignedOut => "provider_signed_out",
            Self::Idle => "idle",
            Self::Expired => "expired",
            Self::OtherUser => "other_user",
            Self::Reused => "reused",
            Self::Contested => "contested",
            Self::PasswordChanged => "password_changed",
            Self::PasswordRemoved => "password_removed",
            Self::PasswordReset => "password_reset",
            Self::EmailChanged => "email_changed",
            Self::EmailChangeUndone => "email_change_undone",
            Self::NotAllowed => "not_allowed",
            Self::Risk => "risk",
            Self::ImpersonationEnded => "impersonation_ended",
        }
    }
}

/// End a record, for the reason given, and return how many records ended:
/// 0 when it had already ended, or moved to a new record, which keeps the
/// reason it ended for. One that ended is announced
/// ([`RegisteredSessionEnded`](crate::events::RegisteredSessionEnded)),
/// unless it was replaced.
pub(crate) async fn end(id: &str, reason: EndReason, now: i64) -> laravel::Result<u64> {
    let ended = match registry::current()? {
        Registry::Database(database) => {
            let ended = database.end(id, reason, now).await?;

            if ended > 0 {
                crate::announce::revoked(vec![crate::announce::Revoked::new(id, reason, now)])
                    .await;
            }

            ended
        }
        Registry::Other(other) => match other.revoke(id, reason, now).await? {
            Some(record) => {
                crate::announce::revoked(vec![crate::announce::Revoked::of(record, reason, now)])
                    .await;
                1
            }
            None => 0,
        },
    };

    Ok(ended)
}

/// How many times [`end_while_found`] and [`revoke_while_open`] find again
/// at most. Each time ends what it found or follows where it went, so this
/// is only a guard against a table someone else keeps writing a loop into.
/// Anything still open after the last is an error, never a quiet success.
const ROUNDS: usize = 64;

/// What [`end_while_found`] and [`revoke_while_open`] fail with when the
/// owner still has sessions open after [`ROUNDS`] rounds.
fn still_open() -> laravel::Error {
    laravel::Error::msg(format!(
        "The user still had sessions open after ending them {ROUNDS} times over."
    ))
}

/// End, for `reason`, every open record `find` turns up, and find again
/// until it turns up none, so what's announced is exactly what this call
/// ended (a record the session middleware ended meanwhile is its to
/// announce) and nothing open is left behind.
///
/// Finding again is what keeps it right without the owner's lock: the lock
/// is a cache lock, and with a store each process keeps to itself (such as
/// `memory`) a command's lock doesn't keep a web server's request from
/// moving a record between the find and the end. The record it moved to is
/// open, so the next find has it. PHP ended them in one statement under a
/// row lock.
///
/// One statement a record, as each says whether it ended that record:
/// Laravel for Rust has no `RETURNING` on every database. On a driver other
/// than the database, each is revoked through the registry, which says the
/// same. What was ended is announced even when a later statement fails,
/// then the failure is returned. Returns how many ended.
///
/// On the database, a record its statement found ended (or moved) already
/// isn't tried again in a later round. The record never opens again,
/// even if a caller's transaction still sees it in an earlier snapshot.
async fn end_while_found<F, Fut>(
    registry: &Registry,
    find: F,
    reason: EndReason,
    now: i64,
) -> laravel::Result<u64>
where
    F: Fn() -> Fut,
    Fut: Future<Output = laravel::Result<Vec<String>>>,
{
    let mut ended = Vec::new();
    let result = end_rounds(registry, &find, reason, now, &mut ended).await;

    announce_ended(ended, result).await
}

/// Announce what a call ended, and return how many, or its failure.
async fn announce_ended(
    ended: Vec<crate::announce::Revoked>,
    result: laravel::Result<()>,
) -> laravel::Result<u64> {
    let count = u64::try_from(ended.len()).unwrap_or(u64::MAX);
    crate::announce::revoked(ended).await;

    result.map(|()| count)
}

async fn end_rounds<F, Fut>(
    registry: &Registry,
    find: &F,
    reason: EndReason,
    now: i64,
    ended: &mut Vec<crate::announce::Revoked>,
) -> laravel::Result<()>
where
    F: Fn() -> Fut,
    Fut: Future<Output = laravel::Result<Vec<String>>>,
{
    let mut closed = BTreeSet::new();

    for round in 0..=ROUNDS {
        let mut ids = find().await?;
        ids.retain(|id| !closed.contains(id));

        #[cfg(test)]
        tests::pause().await;

        if ids.is_empty() {
            return Ok(());
        }

        if round == ROUNDS {
            return Err(still_open());
        }

        for id in ids {
            #[cfg(test)]
            crate::announce::faults::check()?;

            match registry {
                Registry::Database(database) => {
                    if database.end_open(&id, reason, now).await? > 0 {
                        ended.push(crate::announce::Revoked::new(id, reason, now));
                    } else {
                        closed.insert(id);
                    }
                }
                Registry::Other(other) => {
                    if let Some(record) = other.revoke(&id, reason, now).await? {
                        ended.push(crate::announce::Revoked::of(record, reason, now));
                    }
                }
            }
        }
    }

    Err(still_open())
}

/// Revoke, for `reason`, through a registry other than the database, with
/// `revoke` (its `revoke_all` or `revoke_device`), and look at the owner's
/// active sessions again until `open` says none it means to end is left, as
/// [`end_while_found`] does for the database. A driver revokes what one
/// listing found, so a record another process moved to a new one between
/// the listing and the revoke, when the owner's lock is a store that
/// process doesn't share, would leave the new one open. What every round
/// revoked is announced, even when a later one fails, then the failure is
/// returned. Returns how many ended.
async fn revoke_while_open<R, Fut, O, OpenFut>(
    other: &dyn ErasedRegistry,
    owner: &crate::registry::SessionOwner,
    open: O,
    revoke: R,
    reason: EndReason,
    now: i64,
) -> laravel::Result<u64>
where
    R: Fn() -> Fut,
    Fut: Future<Output = Result<Vec<Record>, PartialRevocation>>,
    O: Fn(Vec<Record>) -> OpenFut,
    OpenFut: Future<Output = laravel::Result<bool>>,
{
    let mut ended = Vec::new();
    let mut result = Err(still_open());

    for _ in 0..ROUNDS {
        let (revoked, failed) = match revoke().await {
            Ok(revoked) => (revoked, None),
            Err(PartialRevocation { revoked, error }) => (revoked, Some(error)),
        };
        ended.extend(
            revoked
                .into_iter()
                .map(|record| crate::announce::Revoked::of(record, reason, now)),
        );

        if let Some(error) = failed {
            result = Err(error);
            break;
        }

        let left = match other.for_user(owner, now).await {
            Ok(left) => open(left).await,
            Err(error) => Err(error),
        };
        match left {
            Ok(false) => {
                result = Ok(());
                break;
            }
            Ok(true) => {}
            Err(error) => {
                result = Err(error);
                break;
            }
        }
    }

    announce_ended(ended, result).await
}

/// Note that the session was used at `now`.
pub(crate) async fn touch(id: &str, now: i64) -> laravel::Result<()> {
    change(
        id,
        SessionChanges {
            last_activity_at: Some(now),
            ..SessionChanges::default()
        },
    )
    .await
}

/// The owner's records that can still be carried on, most recently active
/// first. One that has idled out is over, though its record only says so
/// once something comes across it.
pub(crate) async fn active(
    account: &Account,
    now: i64,
    idle: Idle,
) -> laravel::Result<Vec<Record>> {
    let owner = account.session_owner();

    let records = match registry::current()? {
        Registry::Database(database) => database.active(&owner, now).await?,
        Registry::Other(other) => other.for_user(&owner, now).await?,
    };

    Ok(records
        .into_iter()
        .filter(|record| !record.idled_out(now, idle))
        .collect())
}

/// Whether one of the owner's own sessions, not one someone is
/// impersonating them in, that can still be carried on was used after
/// `since`.
pub(crate) async fn used_since(account: &Account, now: i64, since: i64) -> laravel::Result<bool> {
    let owner = account.session_owner();

    match registry::current()? {
        Registry::Database(database) => database.used_since(&owner, now, since).await,
        Registry::Other(other) => Ok(other
            .for_user(&owner, now)
            .await?
            .iter()
            .any(|record| !record.is_impersonated() && record.last_activity_at > since)),
    }
}

/// The owner's session with this handle, if it's one that can still be
/// carried on, as the PHP package's `Sessions::find()`: only ever looked for
/// among the owner's own. A handle given under a previous application key
/// still counts. Every handle is compared, whichever matches, so how long it
/// takes doesn't say which.
pub(crate) async fn find_by_handle(
    account: &Account,
    handle: &str,
    encrypter: &Encrypter,
    now: i64,
    idle: Idle,
) -> laravel::Result<Option<Record>> {
    Ok(active(account, now, idle)
        .await?
        .into_iter()
        .find(|record| {
            // Counted rather than found, so every handle is compared.
            handles(encrypter, record.origin())
                .iter()
                .filter(|candidate| bool::from(candidate.as_bytes().ct_eq(handle.as_bytes())))
                .count()
                > 0
        }))
}

/// The record this one has become by now, following each move to a new
/// record. `None` when there's no record with the ID.
pub(crate) async fn latest(id: &str) -> laravel::Result<Option<Record>> {
    let mut record = find(id).await?;

    // A record is only ever replaced by a newer one, so this ends; the
    // bound only guards against a table someone else wrote a loop into.
    for _ in 0..64 {
        let Some(next) = record
            .as_ref()
            .and_then(|record| record.replaced_by.clone())
        else {
            break;
        };

        match find(&next).await? {
            Some(moved) => record = Some(moved),
            None => break,
        }
    }

    Ok(record)
}

/// End one of the owner's sessions for `reason`, wherever it is by now: a
/// confirm or signing out everywhere else may have moved it to another
/// record since it was listed. Returns whether a record ended here.
///
/// Holding the owner's lock, a move can't land between finding the latest
/// record and ending it. A record that moved anyway is followed: ending it
/// changes nothing once it has moved, so the latest is looked for again.
pub(crate) async fn revoke(
    account: &Account,
    record: &Record,
    reason: EndReason,
    now: i64,
) -> laravel::Result<bool> {
    holding(account, || async {
        // A record only ever moves to a newer one, so this ends; the bound
        // only guards against a table someone else wrote a loop into.
        for _ in 0..64 {
            let Some(latest) = latest(&record.id).await? else {
                return Ok(false);
            };

            if latest.revoked_at.is_some() && latest.replaced_by.is_none() {
                return Ok(false);
            }

            #[cfg(test)]
            tests::pause().await;

            if end(&latest.id, reason, now).await? > 0 {
                return Ok(true);
            }
        }

        Ok(false)
    })
    .await
}

/// End every one of the owner's sessions but `except`, for `reason`:
/// signing out everywhere else, or a new password. On the database, the
/// ones written for the user under another `session_user_type` end too
/// ([`strays`]), so a new password doesn't leave the PHP side's open.
/// Returns how many ended.
pub(crate) async fn revoke_others(
    account: &Account,
    except: Option<&str>,
    reason: EndReason,
    now: i64,
) -> laravel::Result<u64> {
    let owner = account.session_owner();
    let registry = registry::current()?;

    holding(account, || async {
        match &registry {
            Registry::Database(database) => {
                let except = except.unwrap_or("");

                end_while_found(
                    &registry,
                    || async {
                        let mut ids = database.open_ids(&owner, except).await?;
                        ids.extend(
                            strays(database, &owner)
                                .await?
                                .into_iter()
                                .map(|record| record.id)
                                .filter(|id| id != except),
                        );

                        Ok(ids)
                    },
                    reason,
                    now,
                )
                .await
            }
            Registry::Other(other) => {
                revoke_while_open(
                    &**other,
                    &owner,
                    |left| async move {
                        Ok(left.iter().any(|record| Some(record.id.as_str()) != except))
                    },
                    || other.revoke_all(&owner, except, reason, now),
                    reason,
                    now,
                )
                .await
            }
        }
    })
    .await
}

/// End the owner's sessions that signed in before `before`, in seconds
/// since the epoch, for `reason`, and keep the rest, as the PHP package's
/// `Sessions::signOutStartedBefore()`. On the database, the ones written for
/// the user under another `session_user_type` end too. Returns how many
/// ended.
pub(crate) async fn end_started_before(
    account: &Account,
    before: i64,
    reason: EndReason,
    now: i64,
) -> laravel::Result<u64> {
    let owner = account.session_owner();
    let registry = registry::current()?;

    holding(account, || async {
        end_while_found(
            &registry,
            || async {
                let records = match &registry {
                    Registry::Database(database) => {
                        let mut records = database.active(&owner, now).await?;
                        records.extend(strays(database, &owner).await?);
                        records
                    }
                    Registry::Other(other) => other.for_user(&owner, now).await?,
                };

                Ok(records
                    .into_iter()
                    .filter(|record| record.is_active(now) && record.authenticated_at < before)
                    .map(|record| record.id)
                    .collect())
            },
            reason,
            now,
        )
        .await
    })
    .await
}

/// End the owner's sessions on these devices, for `reason`: a device past
/// `devices.limit` is signed out everywhere. On the database, the ones
/// written for the user under another `session_user_type` end too.
///
/// With `signed_in_there`, every session that was on one of them in any
/// record before the one it's on now ends as well, as the PHP package's
/// `Sessions::revokeDevice()` does when a device is revoked or reported. A
/// "remember me" cookie brought back without the device's cookie moves its
/// session to the browser it came from, or to no device at the limit, so a
/// stolen copy never counts as the owner's device; revoking or reporting the
/// device it was taken from still ends it. Making room under
/// `devices.limit` leaves it be: that's the owner's device going, not a
/// copy's.
pub(crate) async fn end_on_devices(
    account: &Account,
    devices: &[&str],
    reason: EndReason,
    now: i64,
    signed_in_there: bool,
) -> laravel::Result<u64> {
    if devices.is_empty() {
        return Ok(0);
    }

    let owner = account.session_owner();
    let registry = registry::current()?;
    let on_devices = |record: &Record| {
        record
            .device_id
            .as_deref()
            .is_some_and(|device| devices.contains(&device))
    };

    holding(account, || async {
        match &registry {
            Registry::Database(database) => {
                end_while_found(
                    &registry,
                    || async {
                        let mut ids = database.open_ids_on(&owner, devices).await?;
                        ids.extend(
                            strays(database, &owner)
                                .await?
                                .into_iter()
                                .filter(on_devices)
                                .map(|record| record.id),
                        );
                        if signed_in_there {
                            ids.extend(database.open_ids_started_on(&owner, devices, now).await?);
                            ids.sort();
                            ids.dedup();
                        }

                        Ok(ids)
                    },
                    reason,
                    now,
                )
                .await
            }
            Registry::Other(other) => {
                let owner = &owner;

                revoke_while_open(
                    &**other,
                    owner,
                    |left| async move {
                        if left.iter().any(on_devices) {
                            return Ok(true);
                        }

                        Ok(signed_in_there
                            && !moved_off(&**other, owner, devices, &left).await?.is_empty())
                    },
                    || async {
                        let mut revoked = Vec::new();

                        for device in devices {
                            match other.revoke_device(owner, device, reason, now).await {
                                Ok(records) => revoked.extend(records),
                                Err(PartialRevocation {
                                    revoked: records,
                                    error,
                                }) => {
                                    revoked.extend(records);

                                    return Err(PartialRevocation { revoked, error });
                                }
                            }
                        }

                        if !signed_in_there {
                            return Ok(revoked);
                        }

                        // Looked for once the device's own are revoked, and
                        // again each round: a "remember me" resume can move
                        // a session to a new record on the device while
                        // they're revoked, then move it off.
                        let moved = match other.for_user(owner, now).await {
                            Ok(left) => moved_off(&**other, owner, devices, &left).await,
                            Err(error) => Err(error),
                        };
                        let moved = match moved {
                            Ok(moved) => moved,
                            Err(error) => return Err(PartialRevocation { revoked, error }),
                        };

                        for id in &moved {
                            match revoke_moved(&**other, id, reason, now).await {
                                Ok(record) => revoked.extend(record),
                                Err(error) => return Err(PartialRevocation { revoked, error }),
                            }
                        }

                        Ok(revoked)
                    },
                    reason,
                    now,
                )
                .await
            }
        }
    })
    .await
}

/// How many records of one session [`moved_off`] and [`revoke_moved`]
/// follow, as a bound: a session moves once for each "remember me" resume
/// and each new ID it's given, nowhere near this many before it expires.
const MOVES_FOLLOWED: usize = 1000;

/// The IDs of these open records of the owner's whose session was on one
/// of the devices in a record before, wherever each is now. Every record a
/// session moves to keeps the ID of the one it started on (`origin`), and
/// every record it moved from names the next (`replaced_by`) and is kept
/// until the session expires, so the way it came is followed from there.
async fn moved_off(
    other: &dyn ErasedRegistry,
    owner: &crate::registry::SessionOwner,
    devices: &[&str],
    sessions: &[Record],
) -> laravel::Result<Vec<String>> {
    let mut moved = Vec::new();

    for session in sessions {
        let Some(origin) = session.origin.as_deref() else {
            continue;
        };

        let mut record = other.find(origin).await?;
        for _ in 0..MOVES_FOLLOWED {
            let Some(found) = record.filter(|found| found.id != session.id) else {
                break;
            };
            if found.user_id != owner.user_id || found.user_type != owner.user_type {
                break;
            }
            if found
                .device_id
                .as_deref()
                .is_some_and(|device| devices.contains(&device))
            {
                moved.push(session.id.clone());
                break;
            }
            record = match &found.replaced_by {
                Some(next) => other.find(next).await?,
                None => None,
            };
        }
    }

    Ok(moved)
}

/// Revoke a record, and wherever it moved to if it moved before it was
/// revoked, so a session can't step off a record the moment it's ended.
/// Returns the record the session was still on, once revoked.
async fn revoke_moved(
    other: &dyn ErasedRegistry,
    id: &str,
    reason: EndReason,
    now: i64,
) -> laravel::Result<Option<Record>> {
    let mut id = id.to_owned();

    for _ in 0..MOVES_FOLLOWED {
        // One revoked already may have moved on as it ended, and the
        // session with it.
        let (revoked, next) = match other.revoke(&id, reason, now).await? {
            Some(record) => match record.replaced_by.clone() {
                Some(next) => (None, Some(next)),
                None => (Some(record), None),
            },
            None => (
                None,
                other.find(&id).await?.and_then(|record| record.replaced_by),
            ),
        };
        match next {
            Some(next) => id = next,
            None => return Ok(revoked),
        }
    }

    Ok(None)
}

/// Record the level a confirm reached, for the sessions list. A level only
/// goes up.
pub(crate) async fn elevate(id: &str, assurance: u8) -> laravel::Result<()> {
    match registry::current()? {
        Registry::Database(database) => database.elevate(id, assurance).await,
        Registry::Other(other) => match other.find(id).await? {
            Some(record) if record.assurance < assurance => {
                other
                    .update(
                        id,
                        &SessionChanges {
                            assurance: Some(assurance),
                            ..SessionChanges::default()
                        },
                    )
                    .await
            }
            _ => Ok(()),
        },
    }
}

/// Give the session a new ID and move its record to a new one, so a copy of
/// the session made before now stops working, as the PHP package's
/// `Sessions::rotate()` does after a confirm or signing out everywhere else.
/// Regenerating destroys the old session on the server, but a copy can
/// outlive that: a cookie session lives in the browser. So the record is
/// swapped for a new one, which keeps the session's handle, and the old one
/// ends: whoever holds the copy is signed out on their next request.
///
/// The session gets its new ID whatever happens to the record. When another
/// request holding the same record moved it first, nothing says which of
/// the two is the owner's, so wherever it went ends, and neither carries on.
/// When the swap or the new ID fails, the record the session is on is
/// revoked before the failure is returned, as the PHP package's
/// `revokeCurrent()` does: a copy is cut off, and so is this browser,
/// rather than both staying signed in.
///
/// Returns the record a contest ended, for the caller to say so
/// (`SessionContested`), as the PHP package's `contested()` does.
pub(crate) async fn rotate(
    account: &Account,
    session: &Session,
    now: i64,
) -> laravel::Result<Option<Record>> {
    let swapped = match session.get::<String>(KEY) {
        Some(id) => match swap(account, &id, now).await {
            Ok(Moved::To(new)) => {
                put_record(session, &new).await;
                Ok(None)
            }
            Ok(Moved::Contested(ended)) => Ok(ended.map(|ended| *ended)),
            Err(error) => Err(error),
        },
        None => Ok(None),
    };

    let regenerated = session.regenerate();

    if (swapped.is_err() || regenerated.is_err())
        && let Some(id) = session.get::<String>(KEY)
    {
        // A failure here is left to the one already being returned.
        let _ = end(&id, EndReason::Revoked, now).await;
    }

    let ended = swapped?;
    regenerated?;

    Ok(ended)
}

/// Where moving a record went.
#[derive(Debug)]
enum Moved {
    /// To a new record, by its ID.
    To(String),
    /// Another request moved or ended it first, which ends wherever it is
    /// now: that record, when this ended it, or `None` when it had ended
    /// some other way already.
    Contested(Option<Box<Record>>),
}

/// Note the address and browser a session's record has now seen, as the PHP
/// package's middleware does after a risk action that doesn't step up, so
/// the same change isn't acted on twice.
pub(crate) async fn note_seen(
    id: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> laravel::Result<()> {
    change(
        id,
        SessionChanges {
            ip: Some(ip.map(str::to_owned)),
            user_agent: Some(user_agent.map(str::to_owned)),
            ..SessionChanges::default()
        },
    )
    .await
}

/// How long a note that a risk step-up made a record lasts, as the PHP
/// package's `ReplacedSessions::REMEMBER_FOR`.
const STEPPED_UP_FOR: Duration = Duration::from_secs(300);

/// Move the session to a new record with the address and browser it has
/// now, for the risk step-up the session middleware makes on its own, as
/// the PHP package's `reregisterQuietly()`: only this request's copy of the
/// session forgets what it proved, so an older cookie, or a request that
/// overlapped this one and saves after it, holds the old record and is
/// signed out.
///
/// A browser's requests that arrive together after such a change all step
/// up, and only one of them moves the record. Each of the others joins the
/// record it moved to, when a risk step-up made that one, for the same
/// address and browser this request has, which differ from the record it
/// moved on from. Otherwise it carries on without a new record, and its
/// browser's next request finds the record it's on ended. Nothing here is
/// a contest: no record ends for it.
pub(crate) async fn reregister_quietly(
    account: &Account,
    session: &Session,
    record: &Record,
    ip: Option<&str>,
    user_agent: Option<&str>,
    now: i64,
) -> laravel::Result<()> {
    let new = new_id();

    // Noted before the record is stored, so a request stepping up alongside
    // never finds it unmarked. A store that's down notes nothing.
    let _ = cache::put(&stepped_up_key(&new), true, STEPPED_UP_FOR).await;

    let id = &record.id;
    let registry = registry::current()?;
    let idle = Idle::configured();
    let moved = holding(account, || async {
        match &registry {
            Registry::Database(database) => {
                holding_user_row(
                    account,
                    database.move_to(id, &new, now, Some((ip, user_agent)), idle),
                )
                .await
            }
            Registry::Other(other) => {
                replace_with(other.as_ref(), id, now, true, |successor| Record {
                    id: new.clone(),
                    ip: ip.map(str::to_owned),
                    user_agent: user_agent.map(str::to_owned),
                    last_activity_at: used_at(&successor, now, idle),
                    ..successor
                })
                .await
            }
        }
    })
    .await?;

    if moved {
        put_record(session, &new).await;
    } else if let Some(joined) = stepped_up_alongside(record, ip, user_agent, now).await? {
        put_record(session, &joined.id).await;
    }

    Ok(())
}

/// The record another request moved the session to as it stepped up
/// alongside this one, if it's still good, a risk step-up made it, and it
/// has the address and browser this request would have given it, which
/// differ from the record it moved on from. A record a rotation moved to,
/// or one "remember me" carried on to, is never joined.
async fn stepped_up_alongside(
    record: &Record,
    ip: Option<&str>,
    user_agent: Option<&str>,
    now: i64,
) -> laravel::Result<Option<Record>> {
    let Some(moved) = find(&record.id).await? else {
        return Ok(None);
    };
    let (Some(_), Some(next)) = (moved.revoked_at, moved.replaced_by.as_deref()) else {
        return Ok(None);
    };
    let Some(joined) = find(next).await? else {
        return Ok(None);
    };

    let active =
        joined.revoked_at.is_none() && joined.replaced_by.is_none() && joined.expires_at > now;
    let wanted = joined.ip.as_deref() == ip && joined.user_agent.as_deref() == user_agent;
    let changed = joined.ip != moved.ip || joined.user_agent != moved.user_agent;
    let stepped_up = matches!(
        cache::get::<bool>(&stepped_up_key(&joined.id)).await,
        Ok(Some(true))
    );

    Ok((active && wanted && changed && stepped_up).then_some(joined))
}

/// Hashed, so the cache holds no record IDs, as the PHP package's
/// `steppedUpKey()`.
fn stepped_up_key(id: &str) -> String {
    format!(
        "keyring:stepped-up-session:{}",
        hex::encode(Sha256::digest(id.as_bytes()))
    )
}

impl Moved {
    #[cfg(test)]
    fn new_record(self) -> Option<String> {
        match self {
            Self::To(new) => Some(new),
            Self::Contested(_) => None,
        }
    }
}

/// Move the record to a new one, as a step-up or "remember me" moves a
/// session, through whichever registry is configured: the new record's ID,
/// or `None` when it had ended or moved on already. For the conformance
/// check that a session keeps its handle when it moves.
#[cfg(feature = "testing")]
pub(crate) async fn move_for_check(
    account: &Account,
    id: &str,
    now: i64,
) -> laravel::Result<Option<String>> {
    Ok(match swap(account, id, now).await? {
        Moved::To(new) => Some(new),
        Moved::Contested(_) => None,
    })
}

/// Move the record to a new one.
async fn swap(account: &Account, id: &str, now: i64) -> laravel::Result<Moved> {
    holding(account, || move_record(account, id, now)).await
}

/// [`swap`] without the owner's lock, which its caller holds.
async fn move_record(account: &Account, id: &str, now: i64) -> laravel::Result<Moved> {
    let new = new_id();
    let idle = Idle::configured();

    let moved = match registry::current()? {
        Registry::Database(database) => {
            holding_user_row(account, database.move_to(id, &new, now, None, idle)).await?
        }
        Registry::Other(other) => {
            replace_with(other.as_ref(), id, now, true, |successor| Record {
                id: new.clone(),
                last_activity_at: used_at(&successor, now, idle),
                ..successor
            })
            .await?
        }
    };

    if moved {
        return Ok(Moved::To(new));
    }

    if let Some(latest) = latest(id).await?
        && end(&latest.id, EndReason::Contested, now).await? > 0
    {
        // The record this request was on too, when "remember me" carried it
        // on rather than ending it: left open, its browser's next request
        // would be taken for a used cookie. As the PHP package's
        // `contested()`.
        if latest.id != id {
            end(id, EndReason::Contested, now).await?;
        }

        return Ok(Moved::Contested(Some(Box::new(latest))));
    }

    Ok(Moved::Contested(None))
}

/// When a record a request moves to a new one was last used, as the PHP
/// package's `swapRecord()` has it: now, as the request is using it, so
/// the request's use isn't noted on the old record alone, which the move
/// revokes. Not one that had idled out, which a route outside the session
/// middleware can still move: that would bring it back.
fn used_at(record: &Record, now: i64, idle: Idle) -> i64 {
    if record.idled_out(now, idle) {
        record.last_activity_at
    } else {
        now
    }
}

/// Carry a remembered session on to a new record, as the PHP package's
/// `Sessions::resume()` does when "remember me" brings a browser back: a
/// copy of the old one, so it keeps the limits and the handle it started
/// with, with this request's address and browser, at no level (the cookie
/// proved nothing), and remembered. The old record names the new one but
/// isn't ended: whatever still holds it is a second browser with the same
/// cookies, which [`Record::replaced_by`] gives away.
///
/// Returns the new record's ID, or `None` when the old one couldn't be
/// replaced: a request sent alongside used the cookie first, or the session
/// was just revoked.
pub(crate) async fn resume(
    account: &Account,
    record: &Record,
    ip: Option<String>,
    user_agent: Option<String>,
    now: i64,
) -> laravel::Result<Option<String>> {
    let id = record.id.clone();
    let registry = registry::current()?;

    holding(account, || async move {
        let new = new_id();

        let moved = match &registry {
            Registry::Database(database) => {
                holding_user_row(
                    account,
                    database.resume(&id, &new, ip.as_deref(), user_agent.as_deref(), now),
                )
                .await?
            }
            Registry::Other(other) => {
                replace_with(other.as_ref(), &id, now, false, |successor| Record {
                    id: new.clone(),
                    assurance: 0,
                    ip,
                    user_agent,
                    last_activity_at: now,
                    remembered: true,
                    impersonator_id: None,
                    impersonator_type: None,
                    impersonator_session: None,
                    ..successor
                })
                .await?
            }
        };

        Ok(moved.then_some(new))
    })
    .await
}

/// Move a record to a new one through the registry, as the PHP package's
/// `swapRecord()` and `resume()` do: a copy of it as it's stored now, which
/// keeps the session's handle, changed by `make`, replaces it, and with
/// `revoke`, ends it. Returns whether it moved: `false` when there's no
/// such record, or it had ended or moved on already.
async fn replace_with(
    registry: &dyn ErasedRegistry,
    id: &str,
    now: i64,
    revoke: bool,
    make: impl FnOnce(Record) -> Record,
) -> laravel::Result<bool> {
    let Some(record) = registry.find(id).await? else {
        return Ok(false);
    };
    let origin = record.origin().to_owned();
    let successor = make(Record {
        origin: Some(origin),
        revoked_at: None,
        replaced_by: None,
        replaced_at: None,
        ..record
    });

    registry.replace(id, &successor, revoke, now).await
}

/// The record a request may join when the cookie it came with was used up
/// a moment ago, as the PHP package's `Sessions::overlapped()`: a browser
/// coming back often sends several requests at once, all with the same
/// cookie, and the first carries the session on. Only within `grace`
/// seconds of that, and only for the browser that did, by its user agent:
/// the same cookie from two browsers is two holders, however close
/// together.
pub(crate) async fn overlapped(
    replaced: &Record,
    user_agent: Option<&str>,
    grace: i64,
    now: i64,
) -> laravel::Result<Option<Record>> {
    let Some(next) = &replaced.replaced_by else {
        return Ok(None);
    };
    let replaced_at = find(&replaced.id)
        .await?
        .and_then(|record| record.replaced_at)
        .unwrap_or_default();

    if now - replaced_at >= grace {
        return Ok(None);
    }

    Ok(find(next)
        .await?
        .filter(|session| session.user_agent.as_deref() == user_agent))
}

/// End the session a record has become by now, holding the owner's lock so
/// a move can't slip in between finding it and ending it, as the PHP
/// package's `Sessions::endLatest()`. Returns the record that ended, or
/// `None` when there was nothing left to end.
pub(crate) async fn end_latest(
    account: &Account,
    record: &Record,
    reason: EndReason,
    now: i64,
) -> laravel::Result<Option<Record>> {
    holding(account, || async {
        let Some(latest) = latest(&record.id).await? else {
            return Ok(None);
        };

        if latest.revoked_at.is_some() || latest.replaced_by.is_some() || latest.expires_at <= now {
            return Ok(None);
        }

        end(&latest.id, reason, now).await?;

        Ok(Some(latest))
    })
    .await
}

/// End a record for `reason`, unless "remember me" carried it on to a new
/// one, as the PHP package's `Sessions::endOrReportReuse()` decides: then
/// it's returned, for the caller to say the reuse ([`reused`]), and nothing
/// ends here. One that moved and was revoked, or isn't the owner's, ends as
/// it is.
///
/// Decided under the owner's lock and holding the user's row, so a resume
/// on the PHP side, which takes the row alone, can't land between looking
/// and ending: it lands first and is returned, or waits and finds the
/// record ended. The record only ends while it hasn't moved, and is looked
/// at again when it moved in between, so a resume that landed anyway, where
/// there's no row to hold, is returned too rather than left open.
///
/// [`reused`]: crate::http::reused
pub(crate) async fn end_unless_carried_on(
    account: &Account,
    id: &str,
    reason: EndReason,
    now: i64,
) -> laravel::Result<Option<Record>> {
    holding(account, || {
        holding_user_row(account, async {
            for _ in 0..2 {
                let record = match registry::current()? {
                    Registry::Database(database) => database.find_for_update(id).await?,
                    Registry::Other(other) => other.find(id).await?,
                };
                let Some(record) = record else {
                    return Ok(None);
                };

                #[cfg(test)]
                tests::pause().await;

                if record.replaced_by.is_some() {
                    if record.revoked_at.is_none() && record.belongs_to(account) {
                        return Ok(Some(record));
                    }

                    end(id, reason, now).await?;

                    return Ok(None);
                }

                if end_open(id, reason, now).await? > 0 {
                    return Ok(None);
                }
            }

            Ok(None)
        })
    })
    .await
}

/// [`end`], but only while the record hasn't moved on: 0 when it had ended
/// or moved. Through a registry other than the database, which can't tell
/// the two apart in one step, it's [`end`].
async fn end_open(id: &str, reason: EndReason, now: i64) -> laravel::Result<u64> {
    let Registry::Database(database) = registry::current()? else {
        return end(id, reason, now).await;
    };

    let ended = database.end_open(id, reason, now).await?;

    if ended > 0 {
        crate::announce::revoked(vec![crate::announce::Revoked::new(id, reason, now)]).await;
    }

    Ok(ended)
}

/// Point a record at the device it's on, as "remember me" moves a session
/// to the browser it came back on.
pub(crate) async fn move_to_device(id: &str, device: Option<&str>) -> laravel::Result<()> {
    change(
        id,
        SessionChanges {
            device_id: Some(device.map(str::to_owned)),
            ..SessionChanges::default()
        },
    )
    .await
}

/// A user agent as a name people recognise, as the PHP package's
/// `Keyring::describeDevice()` names it: by the application's describer
/// ([`Devices::describe_using`](crate::config::Devices::describe_using))
/// when it gave one, else Keyring's own reading. `None` for no user agent.
pub(crate) fn describe_device(user_agent: Option<&str>) -> Option<String> {
    let agent = user_agent.filter(|agent| !agent.is_empty())?;

    let config = laravel::context::Context::current()
        .is_some()
        .then(laravel::config);
    let describer = config
        .as_ref()
        .and_then(|config| config.get::<crate::config::KeyringConfig>())
        .and_then(|keyring| keyring.devices.describer());

    match describer {
        Some(describer) => describe_with(describer, agent),
        None => describe_user_agent(agent),
    }
}

/// The application's name for a user agent. Its code runs in the middle of
/// a sign in, so one that panics is reported and gives no name, and a name
/// longer than a device's column holds is cut to fit.
fn describe_with(describer: &crate::config::DescribeDevices, agent: &str) -> Option<String> {
    let named = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| describer(agent)));

    match named {
        Ok(name) => name.map(|name| name.chars().take(255).collect()),
        Err(_) => {
            laravel::report(laravel::Error::msg(
                "Keyring: the describer given to devices.describe_using() panicked, so the \
                 device has no name.",
            ));
            None
        }
    }
}

/// A user agent as a name people recognise, like "Firefox on Windows", as
/// the PHP package's `UserAgent::describe()` names it: just enough parsing
/// for common browsers and platforms. `None` when neither the browser nor
/// the platform is one it knows. It's what names a device unless the
/// application gave [`Devices::describe_using`](crate::config::Devices::describe_using)
/// a describer of its own, which can fall back on it.
pub fn describe_user_agent(user_agent: &str) -> Option<String> {
    let agent = Some(user_agent).filter(|agent| !agent.is_empty())?;
    let has = |needle: &str| agent.contains(needle);

    // In the PHP package's order: the first that matches names it.
    let browser = [
        (
            "Edge",
            has("Edg/") || has("Edge/") || has("EdgA/") || has("EdgiOS/"),
        ),
        ("Opera", has("OPR/") || has("Opera")),
        ("Samsung Internet", has("SamsungBrowser")),
        ("Firefox", has("Firefox/") || has("FxiOS")),
        ("Chrome", has("Chrome/") || has("CriOS")),
        ("Safari", has("Safari/")),
    ]
    .into_iter()
    .find_map(|(name, found)| found.then_some(name));

    let platform = [
        ("iPhone", has("iPhone")),
        ("iPad", has("iPad")),
        ("Android", has("Android")),
        ("ChromeOS", has("CrOS")),
        ("Windows", has("Windows")),
        ("macOS", has("Macintosh") || has("Mac OS X")),
        ("Linux", has("Linux")),
    ]
    .into_iter()
    .find_map(|(name, found)| found.then_some(name));

    match (browser, platform) {
        (Some(browser), Some(platform)) => Some(format!("{browser} on {platform}")),
        (browser, platform) => browser.or(platform).map(str::to_owned),
    }
}

#[cfg(test)]
mod limit_tests;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use laravel::Application;
    use laravel::crypt::Cipher;
    use tokio::sync::Notify;

    use super::*;
    use crate::test_support::{self, Hold, Shared, Table};

    /// Where a test holds a revocation running in its task, once: after it
    /// has found the record, before it ends anything.
    #[derive(Clone, Default)]
    struct Pause {
        reached: Arc<Notify>,
        resume: Arc<Notify>,
        used: Arc<AtomicBool>,
    }

    tokio::task_local! {
        static PAUSE: Pause;
    }

    pub(super) async fn pause() {
        let Ok(pause) = PAUSE.try_with(Pause::clone) else {
            return;
        };

        if pause.used.swap(true, Ordering::SeqCst) {
            return;
        }

        pause.reached.notify_one();
        pause.resume.notified().await;
    }

    fn configure() -> laravel::foundation::ApplicationBuilder {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_migrations(crate::provider::migrations())
    }

    fn app() -> Application {
        configure()
            .with_envs(test_support::database::refreshed())
            .refresh_database()
            .create()
    }

    /// Requests on connections of their own, which commit as they would in
    /// production. The test starts it with [`Shared::start`], and has an
    /// owner of its own, from [`fresh_owner`].
    fn shared() -> Application {
        test_support::shared(configure())
    }

    fn owner() -> Account {
        owner_with(1)
    }

    fn owner_with(id: i64) -> Account {
        Account {
            id,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        }
    }

    /// An owner no other test on a shared database has.
    fn fresh_owner() -> Account {
        owner_with(test_support::fresh_id())
    }

    async fn started(now: i64) -> laravel::Result<String> {
        started_for(&owner(), now).await
    }

    async fn started_for(owner: &Account, now: i64) -> laravel::Result<String> {
        start(Started {
            account: owner,
            guard: "web",
            assurance: 1,
            device_id: None,
            ip: None,
            user_agent: None,
            now,
            expires_at: now + 3_600,
            remembered: false,
            max: None,
            idle: Idle::flat(7_200),
        })
        .await
    }

    async fn end_reason(id: &str) -> laravel::Result<Option<String>> {
        db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {id}")
            .scalar::<String>()
            .await
    }

    #[laravel::test(app = app)]
    async fn a_late_provider_sign_out_leaves_expired_sessions_for_the_sweep(
        _app: Application,
    ) -> laravel::Result<()> {
        let now = crate::login::unix_now();
        let mut former = owner();
        former.session_kind = "previous:users".to_owned();
        let expired = started_for(&former, now - 3_600).await?;
        let active = started_for(&former, now - 3_599).await?;

        let count =
            end_started_before(&owner(), now - 600, EndReason::ProviderSignedOut, now).await?;

        assert_eq!(count, 1);
        assert_eq!(
            find(&expired).await?.expect("expired record").revoked_at,
            None
        );
        assert_eq!(
            end_reason(&active).await?.as_deref(),
            Some("provider_signed_out")
        );

        Ok(())
    }

    // The request moving it is using it, and the use it notes goes on the
    // record it's on, which the move revokes.
    #[laravel::test(app = app)]
    async fn a_moved_record_counts_as_used_now(_app: Application) -> laravel::Result<()> {
        let now = crate::login::unix_now();
        let id = started(now).await?;

        let later = now + 119 * 60;
        let moved = swap(&owner(), &id, later).await?;
        let new = find(&moved.new_record().expect("moved"))
            .await?
            .expect("the record");

        assert_eq!(new.last_activity_at, later);

        Ok(())
    }

    // A route outside the session middleware never checks the idle limit,
    // so moving the session there mustn't bring one that idled out back.
    #[laravel::test(app = app)]
    async fn a_moved_record_that_had_idled_out_keeps_its_last_use(
        _app: Application,
    ) -> laravel::Result<()> {
        let now = crate::login::unix_now();
        let id = started(now).await?;

        let later = now + 121 * 60;
        let moved = swap(&owner(), &id, later).await?;
        let new = find(&moved.new_record().expect("moved"))
            .await?
            .expect("the record");

        assert_eq!(new.last_activity_at, now);
        assert!(new.idled_out(later, Idle::configured()));

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_contested_move_ends_the_record_remember_me_carried_on_from_too(
        _app: Application,
    ) -> laravel::Result<()> {
        let now = crate::login::unix_now();
        let id = started(now).await?;
        let record = find(&id).await?.expect("the record");
        let carried_on = resume(&owner(), &record, None, None, now)
            .await?
            .expect("carried on");

        // A copy still on the record it was carried on from moves it.
        let moved = swap(&owner(), &id, now).await?;

        assert!(moved.new_record().is_none());
        assert_eq!(end_reason(&carried_on).await?.as_deref(), Some("contested"));
        assert_eq!(end_reason(&id).await?.as_deref(), Some("contested"));

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_revocation_follows_a_record_that_moved_while_it_looked(
        _app: Application,
    ) -> laravel::Result<()> {
        let now = crate::login::unix_now();
        let id = started(now).await?;
        let record = find(&id).await?.expect("the record");
        let (owner, pause) = (owner(), Pause::default());

        let revoking = PAUSE.scope(
            pause.clone(),
            revoke(&owner, &record, EndReason::Revoked, now),
        );
        // Moved past the owner's lock, as nothing in Keyring moves one, so
        // only following it catches it.
        let moving = async {
            pause.reached.notified().await;
            let moved = move_record(&owner, &id, now).await;
            pause.resume.notify_one();
            moved
        };

        let (revoked, moved) = tokio::join!(revoking, moving);
        let successor = moved?.new_record().expect("the record moved");

        assert!(revoked?);
        assert_eq!(end_reason(&successor).await?.as_deref(), Some("revoked"));
        assert!(active(&owner, now, Idle::flat(7_200)).await?.is_empty());

        Ok(())
    }

    // An outer change that runs past its hold has lost the lock, and
    // someone else may have it by now: a change nested in it waits for them
    // rather than taking the lock to be its own still.
    #[laravel::test(app = app)]
    async fn a_change_nested_in_one_that_ran_past_its_hold_takes_the_lock_again(
        app: Application,
    ) -> laravel::Result<()> {
        app.freeze_second();
        let owner = owner();

        holding(&owner, || async {
            app.travel(HOLD_FOR + Duration::from_secs(1));
            let other = cache::lock(&lock_key(&owner), HOLD_FOR)?;
            assert!(other.acquire().await?, "the outer change's lock lapsed");

            let nested = holding(&owner, || async { Ok(()) });
            let waited = tokio::time::timeout(Duration::from_millis(300), nested).await;
            assert!(waited.is_err(), "the nested change waits for the lock");

            other.release().await?;
            holding(&owner, || async { Ok(()) }).await
        })
        .await
    }

    #[laravel::test(app = app)]
    async fn a_change_nested_in_one_still_holding_the_lock_runs_under_it(
        _app: Application,
    ) -> laravel::Result<()> {
        let owner = owner();

        holding(&owner, || async {
            let nested = holding(&owner, || async { Ok(()) });

            tokio::time::timeout(Duration::from_millis(300), nested)
                .await
                .expect("the nested change ran without waiting")
        })
        .await
    }

    // The action is stopped before the lock lapses, so nothing it does
    // after can run alongside a change that takes the lock next.
    #[laravel::test(app = app)]
    async fn a_password_action_that_runs_past_its_deadline_is_stopped_before_the_lock_lapses(
        _app: Application,
    ) -> laravel::Result<()> {
        let hold = Duration::from_millis(2_300);

        HOLD.scope(
            hold,
            holding(&owner(), || async {
                let taken = tokio::time::Instant::now();
                let acted = before_lock_lapses(taken, async {
                    tokio::time::sleep(Duration::from_secs(5)).await;

                    Ok(())
                })
                .await;

                assert!(acted.is_err_and(|error| error.is::<OutOfTime>()));
                assert!(taken.elapsed() < hold - ACTION_LEEWAY + Duration::from_millis(100));

                Ok(())
            }),
        )
        .await
    }

    #[laravel::test(app = app)]
    async fn a_move_waits_for_a_revocation_of_the_same_owner(
        _app: Application,
    ) -> laravel::Result<()> {
        let now = crate::login::unix_now();
        let id = started(now).await?;
        let record = find(&id).await?.expect("the record");
        let (owner, pause) = (owner(), Pause::default());

        let revoking = PAUSE.scope(
            pause.clone(),
            revoke(&owner, &record, EndReason::Revoked, now),
        );
        let moving = async {
            pause.reached.notified().await;
            let waited = Instant::now();

            let (moved, ()) = tokio::join!(swap(&owner, &id, now), async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                pause.resume.notify_one();
            });

            (moved, waited.elapsed())
        };

        let (revoked, (moved, waited)) = tokio::join!(revoking, moving);

        assert!(revoked?);
        // It waited for the revocation, then found the record ended: there's
        // no successor to carry on with.
        assert!(waited >= Duration::from_millis(200));
        assert_eq!(moved?.new_record(), None);
        assert_eq!(end_reason(&id).await?.as_deref(), Some("revoked"));
        assert!(active(&owner, now, Idle::flat(7_200)).await?.is_empty());

        Ok(())
    }

    #[laravel::test(app = shared)]
    async fn signing_out_everywhere_else_catches_a_session_moving_at_the_time(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let now = crate::login::unix_now();
        let owner = fresh_owner();
        let kept = started_for(&owner, now).await?;
        let other = started_for(&owner, now).await?;
        let pause = Pause::default();

        let signing_out = PAUSE.scope(
            pause.clone(),
            revoke_others(&owner, Some(&kept), EndReason::SignedOutEverywhere, now),
        );
        let moving = async {
            pause.reached.notified().await;

            let (moved, ()) = tokio::join!(swap(&owner, &other, now), async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                pause.resume.notify_one();
            });

            moved
        };

        let (ended, moved) = tokio::join!(signing_out, moving);
        let left: Vec<String> = active(&owner, now, Idle::flat(7_200))
            .await?
            .into_iter()
            .map(|record| record.id)
            .collect();

        assert_eq!(ended?, 1);
        assert_eq!(moved?.new_record(), None);
        assert_eq!(left, [kept]);

        Ok(())
    }

    #[laravel::test(app = shared)]
    async fn signing_out_everywhere_else_ends_where_a_session_moved_while_it_waited(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let now = crate::login::unix_now();
        let owner = fresh_owner();
        let kept = started_for(&owner, now).await?;
        let other = started_for(&owner, now).await?;
        let pause = Pause::default();

        let signing_out = PAUSE.scope(
            pause.clone(),
            revoke_others(&owner, Some(&kept), EndReason::SignedOutEverywhere, now),
        );
        // Moved past the owner's lock, on a connection of its own, and
        // committed before signing out goes on.
        let moving = async {
            pause.reached.notified().await;
            let moved = move_record(&owner, &other, now).await;
            pause.resume.notify_one();
            moved
        };

        let (ended, moved) = tokio::join!(signing_out, moving);
        let left: Vec<String> = active(&owner, now, Idle::flat(7_200))
            .await?
            .into_iter()
            .map(|record| record.id)
            .collect();
        let successor = moved?.new_record().expect("the record moved");
        let reason = end_reason(&successor).await?;

        assert_eq!(ended?, 1);
        assert_eq!(reason.as_deref(), Some("signed_out_everywhere"));
        assert_eq!(left, [kept]);

        Ok(())
    }

    // As `keyring:sign-out` signs a user out from a process of its own: with
    // a cache store each process keeps to itself, the owner's lock doesn't
    // keep a web request from moving a record after it was found. Finding
    // again catches where it went.
    #[laravel::test(app = shared)]
    async fn signing_out_everywhere_ends_a_record_moved_after_it_was_found(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let events = laravel::event::fake().only::<crate::events::RegisteredSessionEnded>();
        let now = crate::login::unix_now();
        let owner = fresh_owner();
        let first = started_for(&owner, now).await?;
        let second = started_for(&owner, now).await?;
        let pause = Pause::default();

        let signing_out = PAUSE.scope(
            pause.clone(),
            revoke_others(&owner, None, EndReason::SignedOutEverywhere, now),
        );
        // Moved past the owner's lock, between the find and the ends.
        let moving = async {
            pause.reached.notified().await;
            let moved = move_record(&owner, &second, now).await;
            pause.resume.notify_one();
            moved
        };

        let (ended, moved) = tokio::join!(signing_out, moving);
        let successor = moved?.new_record().expect("the record moved");

        assert_eq!(ended?, 2);
        assert!(active(&owner, now, Idle::flat(7_200)).await?.is_empty());
        assert_eq!(
            end_reason(&first).await?.as_deref(),
            Some("signed_out_everywhere")
        );
        assert_eq!(
            end_reason(&successor).await?.as_deref(),
            Some("signed_out_everywhere")
        );
        // The record that moved isn't announced: its session carried on on
        // the one it moved to, which is.
        events.assert_dispatched_times::<crate::events::RegisteredSessionEnded>(2);

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn what_was_ended_before_a_failure_is_still_announced(
        app: Application,
    ) -> laravel::Result<()> {
        use std::sync::atomic::AtomicUsize;

        // The announcement is stamped with the time it's made, compared with
        // `now` below, so a second mustn't tick over in between.
        app.freeze_second();
        let events = laravel::event::fake().only::<crate::events::RegisteredSessionEnded>();
        let now = crate::login::unix_now();
        for _ in 0..3 {
            started(now).await?;
        }

        let owned = owner();
        let signing_out = crate::announce::faults::FAIL_AFTER.scope(
            AtomicUsize::new(1),
            revoke_others(&owned, None, EndReason::SignedOutEverywhere, now),
        );

        assert!(signing_out.await.is_err());
        let ended: Vec<String> =
            db::query!("SELECT id FROM keyring_sessions WHERE revoked_at IS NOT NULL")
                .select()
                .await?
                .iter()
                .map(|row| row.try_get("id"))
                .collect::<laravel::Result<_>>()?;
        assert_eq!(ended.len(), 1);
        let announced = events.dispatched::<crate::events::RegisteredSessionEnded>();
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].reason, "signed_out_everywhere");
        let announced_at =
            db::query!("SELECT announced_at FROM keyring_sessions WHERE revoked_at IS NOT NULL")
                .scalar::<Option<i64>>()
                .await?
                .flatten();
        assert_eq!(announced_at, Some(now));

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_sweep_that_fails_part_way_announces_what_it_ended(
        _app: Application,
    ) -> laravel::Result<()> {
        use std::sync::atomic::AtomicUsize;

        let events = laravel::event::fake().only::<crate::events::RegisteredSessionEnded>();
        let now = crate::login::unix_now();
        // Signed in two hours ago, for an hour: expired.
        for _ in 0..3 {
            started(now - 7_200).await?;
        }

        let sweeping = crate::announce::faults::FAIL_AFTER.scope(
            AtomicUsize::new(2),
            crate::announce::sweep(1000, Idle::flat(3_600)),
        );

        assert!(sweeping.await.is_err());
        let announced = events.dispatched::<crate::events::RegisteredSessionEnded>();
        assert_eq!(announced.len(), 2);
        assert!(announced.iter().all(|event| event.reason == "expired"));

        Ok(())
    }

    // A revocation and a rotation of the same session, each on a
    // connection of its own, with the rotation held at the record's row
    // until the revocation has started too: wherever the session ends up,
    // it ends.
    #[laravel::test(app = shared)]
    async fn a_revocation_racing_a_rotation_ends_the_session_it_moved_to(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let now = crate::login::unix_now();
        let owner = fresh_owner();
        let id = started_for(&owner, now).await?;
        let record = find(&id).await?.expect("the record");
        let hold = Hold::default();

        let racing = async {
            hold.held().await;
            let revoking = async {
                hold.waiting(1).await;
                revoke(&owner, &record, EndReason::Revoked, now).await
            };
            let release = async {
                hold.waiting(1).await;
                hold.second_racer_reaches_its_lock().await;
                hold.release();
            };

            let (moved, revoked, ()) = tokio::join!(swap(&owner, &id, now), revoking, release);

            (moved, revoked)
        };
        let (held, (moved, revoked)) = tokio::join!(hold.run(Table::Sessions, &id), racing);
        held?;

        assert!(revoked?);
        if let Some(successor) = moved?.new_record() {
            assert_eq!(end_reason(&successor).await?.as_deref(), Some("revoked"));
        }
        assert!(active(&owner, now, Idle::flat(7_200)).await?.is_empty());

        Ok(())
    }

    // Signing out everywhere else while another session rotates, each on a
    // connection of its own, with the rotation held at the record's row
    // until signing out has started too. On PostgreSQL an `UPDATE` that
    // waited on the old record skips it once it has moved, and can't see
    // the new one, inserted after the `UPDATE` began: only the lock on the
    // owner makes signing out wait for the rotation to finish.
    #[laravel::test(app = shared)]
    async fn signing_out_everywhere_else_racing_a_rotation_ends_the_session_it_moved_to(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let now = crate::login::unix_now();
        let owner = fresh_owner();
        let kept = started_for(&owner, now).await?;
        let other = started_for(&owner, now).await?;
        let hold = Hold::default();

        let racing = async {
            hold.held().await;
            let signing_out = async {
                hold.waiting(1).await;
                revoke_others(&owner, Some(&kept), EndReason::SignedOutEverywhere, now).await
            };
            let release = async {
                hold.waiting(1).await;
                hold.second_racer_reaches_its_lock().await;
                hold.release();
            };

            let (moved, ended, ()) = tokio::join!(swap(&owner, &other, now), signing_out, release);

            (moved, ended)
        };
        let (held, (moved, ended)) = tokio::join!(hold.run(Table::Sessions, &other), racing);
        held?;
        let left: Vec<String> = active(&owner, now, Idle::flat(7_200))
            .await?
            .into_iter()
            .map(|record| record.id)
            .collect();

        assert_eq!(ended?, 1);
        if let Some(successor) = moved?.new_record() {
            assert_eq!(
                end_reason(&successor).await?.as_deref(),
                Some("signed_out_everywhere")
            );
        }
        assert_eq!(left, [kept]);

        Ok(())
    }

    /// As the PHP side's `Sessions::signOutEverywhere()`, under the row
    /// lock on the user: every open record of theirs ended in one
    /// statement.
    async fn php_signs_out_everywhere(owner: &Account, now: i64) -> laravel::Result<u64> {
        let (kind, user) = (owner.session_kind.clone(), owner.session_user_id());

        db::query!(
            "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = 'signed_out_everywhere'
            WHERE user_type = {kind} AND user_id = {user}
                AND revoked_at IS NULL AND replaced_by IS NULL"
        )
        .update()
        .await
    }

    // "Remember me" carrying the session on, as the PHP package's
    // `resume()` does, holding the user's row alone, lands after ending a
    // record has found it and before it ends it: where it holds the row
    // too, the resume waits and finds the record ended; where there's no
    // row to hold, the record has moved, and is followed. Either way
    // nothing carried on is left open.
    #[laravel::test(app = shared)]
    async fn ending_a_record_leaves_nothing_a_resume_landing_meanwhile_carried_on_open(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let id = started_for(&owner, now).await?;
        let Registry::Database(database) = registry::current()? else {
            unreachable!("the tests' registry is the database");
        };
        let pause = Pause::default();

        let ending = PAUSE.scope(
            pause.clone(),
            end_unless_carried_on(&owner, &id, EndReason::ImpersonationEnded, now),
        );
        let resuming = async {
            pause.reached.notified().await;
            let new = new_id();

            let (resumed, ()) = tokio::join!(
                holding_user_row(&owner, database.resume(&id, &new, None, None, now)),
                async {
                    Hold::default().waiting(1).await;
                    pause.resume.notify_one();
                }
            );

            resumed
        };

        let (carried_on, resumed) = tokio::join!(ending, resuming);
        let said = match &carried_on {
            Ok(Some(record)) => end_latest(&owner, record, EndReason::Reused, now).await,
            _ => Ok(None),
        };
        let left = active(&owner, now, Idle::flat(7_200)).await;
        test_support::drop_users().await?;

        // A resume that landed is said as a reuse; one that waited found
        // nothing to carry on.
        assert_eq!(resumed?, carried_on?.is_some());
        said?;
        assert!(left?.is_empty());

        Ok(())
    }

    // The PHP package signs out everywhere under a row lock on the user
    // (`RowLock::hold()`), with one locking read that can't see a record
    // inserted after it began. A move here waits for that lock, so it finds
    // the record already ended rather than moving it on past the sign out.
    #[laravel::test(app = shared)]
    async fn a_move_waits_for_the_php_packages_row_lock_on_the_user(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        // SQLite has no row locks: its writers take turns anyway.
        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let id = started_for(&owner, now).await?;

        let (moved, ended, waited) =
            test_support::behind_user_row(owner.id, swap(&owner, &id, now), async || {
                php_signs_out_everywhere(&owner, now).await
            })
            .await?;
        let left = active(&owner, now, Idle::flat(7_200)).await?;
        test_support::drop_users().await?;

        assert!(waited, "the move waited for the row lock on the user");
        assert_eq!(ended, 1);
        assert_eq!(moved?.new_record(), None);
        assert!(left.is_empty());

        Ok(())
    }

    // "Remember me" carrying a session on waits for the same lock, so the
    // record it would carry on from has ended by the time it looks.
    #[laravel::test(app = shared)]
    async fn resuming_waits_for_the_php_packages_row_lock_on_the_user(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let id = started_for(&owner, now).await?;
        let record = find(&id).await?.expect("the record");

        let (resumed, ended, waited) = test_support::behind_user_row(
            owner.id,
            resume(&owner, &record, None, None, now),
            async || php_signs_out_everywhere(&owner, now).await,
        )
        .await?;
        let left = active(&owner, now, Idle::flat(7_200)).await?;
        test_support::drop_users().await?;

        assert!(waited, "resuming waited for the row lock on the user");
        assert_eq!(ended, 1);
        assert_eq!(resumed?, None);
        assert!(left.is_empty());

        Ok(())
    }

    // The PHP package's `register()` counts a user's sessions against
    // `sessions.max` under the row lock on the user, and so does a sign in
    // here, so neither counts without the other's.
    #[laravel::test(app = shared)]
    async fn a_sign_in_kept_to_the_limit_waits_for_the_php_packages_row_lock_on_the_user(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        started_for(&owner, now).await?;
        let signing_in = start(Started {
            account: &owner,
            guard: "web",
            assurance: 1,
            device_id: None,
            ip: None,
            user_agent: None,
            now,
            expires_at: now + 3_600,
            remembered: false,
            max: Some(1),
            idle: Idle::flat(7_200),
        });

        let (signed_in, ended, waited) =
            test_support::behind_user_row(owner.id, signing_in, async || {
                php_signs_out_everywhere(&owner, now).await
            })
            .await?;
        let left = active(&owner, now, Idle::flat(7_200)).await?;
        test_support::drop_users().await?;

        assert!(waited, "the sign in waited for the row lock on the user");
        assert_eq!(ended, 1);
        let id = signed_in?;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, id);

        Ok(())
    }

    // Under the row lock, a sign in kept to the limit is one transaction, as
    // the PHP package's is: when ending a session fails, nothing it did is
    // kept, and nothing is announced.
    #[laravel::test(app = shared)]
    async fn a_sign_in_that_fails_under_the_row_lock_on_the_user_rolls_back_whole(
        app: Application,
    ) -> laravel::Result<()> {
        use std::sync::atomic::AtomicUsize;

        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let events = laravel::event::fake().only::<crate::events::RegisteredSessionEnded>();
        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let mut before = Vec::new();
        for _ in 0..3 {
            before.push(started_for(&owner, now).await?);
        }
        let signing_in = crate::announce::faults::FAIL_AFTER.scope(
            AtomicUsize::new(1),
            start(Started {
                account: &owner,
                guard: "web",
                assurance: 1,
                device_id: None,
                ip: None,
                user_agent: None,
                now,
                expires_at: now + 3_600,
                remembered: false,
                max: Some(1),
                idle: Idle::flat(7_200),
            }),
        );

        let failed = signing_in.await.is_err();
        let mut left: Vec<String> = active(&owner, now, Idle::flat(7_200))
            .await?
            .into_iter()
            .map(|record| record.id)
            .collect();
        test_support::drop_users().await?;

        assert!(failed);
        left.sort_unstable();
        before.sort_unstable();
        assert_eq!(left, before);
        assert!(
            events
                .dispatched::<crate::events::RegisteredSessionEnded>()
                .is_empty()
        );

        Ok(())
    }

    // A row the PHP side holds for longer than the wait fails the change,
    // rather than letting it go ahead without the lock.
    #[laravel::test(app = shared)]
    async fn a_move_that_cant_lock_the_users_row_in_time_fails(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let user = owner.id;
        let id = started_for(&owner, now).await?;
        let (held, done) = (Notify::new(), Notify::new());

        let php = db::transaction(async |tx| {
            db::query!(
                tx,
                "SELECT id FROM keyring_test_users WHERE id = {user} FOR UPDATE"
            )
            .select()
            .await?;
            held.notify_one();
            done.notified().await;

            Ok(())
        });
        let moving = async {
            held.notified().await;
            let started = Instant::now();
            let moved = ROW_WAIT
                .scope(Duration::from_secs(1), swap(&owner, &id, now))
                .await;
            done.notify_one();

            (moved, started.elapsed())
        };

        let (php, (moved, took)) = tokio::join!(php, moving);
        php?;
        let record = find(&id).await?.expect("the record");
        test_support::drop_users().await?;

        let error = moved.expect_err("the move failed").to_string();
        assert!(error.contains("couldn't lock user"), "{error}");
        assert!(took < Duration::from_secs(5), "it waited {took:?}");
        assert_eq!(record.revoked_at, None);
        assert_eq!(record.replaced_by, None);

        Ok(())
    }

    /// The wait for a lock the row lock sets: PostgreSQL's `lock_timeout`
    /// or MySQL's `innodb_lock_wait_timeout`.
    async fn lock_wait() -> laravel::Result<Option<String>> {
        match test_support::database::driver() {
            test_support::database::Driver::Postgres => {
                db::query!("SELECT current_setting('lock_timeout')")
                    .scalar::<String>()
                    .await
            }
            _ => {
                db::query!("SELECT CAST(@@SESSION.innodb_lock_wait_timeout AS CHAR)")
                    .scalar::<String>()
                    .await
            }
        }
    }

    /// Set [`lock_wait`] to `seconds`: for the transaction on PostgreSQL,
    /// for the connection on MySQL.
    async fn set_lock_wait(seconds: i64) -> laravel::Result<()> {
        if test_support::database::driver() == test_support::database::Driver::Postgres {
            let value = format!("{seconds}s");
            db::query!("SELECT set_config('lock_timeout', {value}, true)")
                .scalar::<String>()
                .await?;
        } else {
            db::query!("SET SESSION innodb_lock_wait_timeout = {seconds}")
                .statement()
                .await?;
        }

        Ok(())
    }

    // The wait for the row is the row lock's alone: the transaction it runs
    // in, or the connection, is left as it was, a wait of its own included.
    #[laravel::test(app = shared)]
    async fn the_wait_for_the_users_row_is_put_back_once_it_is_locked(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let owner = test_support::user_with_row().await?;
        let (before, during, after) = db::transaction(async |_| {
            let default = lock_wait().await?;
            set_lock_wait(7).await?;
            let before = lock_wait().await?;
            let during = holding_user_row(&owner, lock_wait()).await?;
            let after = lock_wait().await?;
            if let Some(default) = default.and_then(|wait| wait.parse::<i64>().ok()) {
                set_lock_wait(default).await?;
            }

            Ok((before, during, after))
        })
        .await?;
        test_support::drop_users().await?;

        assert!(matches!(before.as_deref(), Some("7" | "7s")), "{before:?}");
        assert_eq!(before, during);
        assert_eq!(before, after);

        Ok(())
    }

    // A wait that runs out puts it back too: on MySQL the setting is the
    // connection's, and outlives the transaction the lock failed in.
    #[laravel::test(app = shared)]
    async fn the_wait_for_the_users_row_is_put_back_when_it_runs_out(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let owner = test_support::user_with_row().await?;
        let user = owner.id;
        let (held, done) = (Notify::new(), Notify::new());

        let php = db::transaction(async |tx| {
            db::query!(
                tx,
                "SELECT id FROM keyring_test_users WHERE id = {user} FOR UPDATE"
            )
            .select()
            .await?;
            held.notify_one();
            done.notified().await;

            Ok(())
        });
        let waiting = async {
            held.notified().await;
            let waited = db::transaction(async |_| {
                let default = lock_wait().await?;
                set_lock_wait(7).await?;
                let before = lock_wait().await?;
                let locked = ROW_WAIT
                    .scope(
                        Duration::from_secs(1),
                        holding_user_row(&owner, async { Ok(()) }),
                    )
                    .await;
                let after = lock_wait().await?;
                if let Some(default) = default.and_then(|wait| wait.parse::<i64>().ok()) {
                    set_lock_wait(default).await?;
                }

                Ok((locked, before, after))
            })
            .await;
            done.notify_one();

            waited
        };

        let (php, waited) = tokio::join!(php, waiting);
        test_support::drop_users().await?;
        php?;
        let (locked, before, after) = waited?;

        let error = locked.expect_err("the lock ran out").to_string();
        assert!(error.contains("couldn't lock user"), "{error}");
        assert_eq!(before, after);

        Ok(())
    }

    // A user table that isn't there is skipped, and looked for again the
    // next time, so one made after the application started is locked from
    // then on, without a restart.
    #[laravel::test(app = shared)]
    async fn a_user_table_made_later_is_locked_from_then_on(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let driver = test_support::database::driver();

        if driver == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let owner = Account {
            session_kind: format!("{}:keyring_test_later_users", driver.connection()),
            ..fresh_owner()
        };
        let user = owner.id;
        db::query!("DROP TABLE IF EXISTS keyring_test_later_users")
            .statement()
            .await?;

        // Locking a row in a table that isn't there would fail.
        let ran = holding_user_row(&owner, async { Ok(true) }).await?;
        let missing = user_table(&owner).await?.is_none();

        db::query!("CREATE TABLE keyring_test_later_users (id BIGINT PRIMARY KEY)")
            .statement()
            .await?;
        db::query!("INSERT INTO keyring_test_later_users (id) VALUES ({user})")
            .insert()
            .await?;
        let (held, done) = (Notify::new(), Notify::new());
        let php = db::transaction(async |tx| {
            db::query!(
                tx,
                "SELECT id FROM keyring_test_later_users WHERE id = {user} FOR UPDATE"
            )
            .select()
            .await?;
            held.notify_one();
            done.notified().await;

            Ok(())
        });
        let locking = async {
            held.notified().await;
            let locked = ROW_WAIT
                .scope(
                    Duration::from_secs(1),
                    holding_user_row(&owner, async { Ok(()) }),
                )
                .await;
            done.notify_one();

            locked
        };

        let (php, locked) = tokio::join!(php, locking);
        db::query!("DROP TABLE IF EXISTS keyring_test_later_users")
            .statement()
            .await?;
        php?;

        assert!(ran);
        assert!(missing);
        let error = locked
            .expect_err("it waited for the row once the table was there")
            .to_string();
        assert!(error.contains("couldn't lock user"), "{error}");

        Ok(())
    }

    // Keep the write open until the other request is waiting for it.
    async fn during_session_update<T>(
        change: impl AsyncFnOnce() -> laravel::Result<u64>,
        request: impl Future<Output = laravel::Result<T>>,
    ) -> laravel::Result<T> {
        let (held, release) = (Notify::new(), Notify::new());
        let updating = db::transaction(async |_| {
            assert_eq!(change().await?, 1);
            held.notify_one();
            release.notified().await;

            Ok(())
        });
        let racing = async {
            held.notified().await;
            let (result, waited) = tokio::join!(request, async {
                let waited = Hold::default().waiting(1).await;
                release.notify_one();
                waited
            });
            assert!(waited, "the request waited for the session's row");

            result
        };

        let ((), result) = tokio::try_join!(updating, racing)?;
        Ok(result)
    }

    #[laravel::test(app = shared)]
    async fn a_session_can_end_while_another_request_notes_activity(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let id = started_for(&owner, now).await?;
        let carried_on = during_session_update(
            async || {
                db::query!(
                    "UPDATE keyring_sessions SET last_activity_at = last_activity_at + 1 WHERE id = {id}"
                )
                .update()
                .await
            },
            end_unless_carried_on(&owner, &id, EndReason::ImpersonationEnded, now),
        )
        .await;
        test_support::drop_users().await?;

        assert!(carried_on?.is_none());
        assert_eq!(
            end_reason(&id).await?.as_deref(),
            Some("impersonation_ended")
        );

        Ok(())
    }

    // Another request is ending a session when the sign in counts it.
    // A snapshot can show it as open after that request commits. MariaDB
    // then refuses the second write rather than letting it match no row.
    #[laravel::test(app = shared)]
    async fn a_session_ended_elsewhere_while_a_sign_in_keeps_to_the_limit_doesnt_fail_it(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let now = crate::login::unix_now();
        let owner = test_support::user_with_row().await?;
        let first = started_for(&owner, now).await?;
        let second = started_for(&owner, now).await?;
        let signed_in = during_session_update(
            async || {
                db::query!(
                    "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = 'signed_out'
                    WHERE id = {first}"
                )
                .update()
                .await
            },
            start(Started {
                account: &owner,
                guard: "web",
                assurance: 1,
                device_id: None,
                ip: None,
                user_agent: None,
                now,
                expires_at: now + 3_600,
                remembered: false,
                max: Some(1),
                idle: Idle::flat(7_200),
            }),
        )
        .await;
        test_support::drop_users().await?;
        let id = signed_in?;
        let left: Vec<String> = active(&owner, now, Idle::flat(7_200))
            .await?
            .into_iter()
            .map(|record| record.id)
            .collect();
        let reasons = (end_reason(&first).await?, end_reason(&second).await?);
        assert_eq!(left, [id]);
        assert_eq!(reasons.0.as_deref(), Some("signed_out"));
        assert_eq!(reasons.1.as_deref(), Some("session_limit"));

        Ok(())
    }

    // What the PHP package writes is always `connection:table`: anything
    // else, such as a morph class pasted in, would leave the row lock and
    // the check for other types with no table to go on.
    #[test]
    fn a_session_user_type_that_isnt_a_connection_and_table_stops_the_application_booting() {
        let mut config = crate::config::KeyringConfig {
            session_user_type: "pgsql:users".to_owned(),
            ..Default::default()
        };
        assert!(check_settings(&config).is_ok());

        for kind in ["App\\Models\\User", "users", "pgsql:", ":users", ""] {
            config.session_user_type = kind.to_owned();
            let error = check_settings(&config).expect_err(kind).to_string();

            assert!(error.contains("session_user_type"), "{kind}: {error}");
        }
    }

    #[test]
    fn ids_are_40_letters_and_digits() {
        let id = new_id();

        assert_eq!(id.len(), 40);
        assert!(id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_ne!(id, new_id());
    }

    #[test]
    fn handles_are_the_php_packages_keyed_hash_of_the_origin() {
        let encrypter =
            Encrypter::new("0123456789abcdef0123456789abcdef", Cipher::Aes256Cbc).unwrap();

        // hash_hmac('sha256', 'abc', hash_hkdf('sha256', $key, 32, 'keyring:session-handles'))
        assert_eq!(
            handles(&encrypter, "abc"),
            ["eea6ee4f09c1ebc55b8e5eac2dced39c41ebcac3448af9d302f1ab831b83428c"]
        );
    }

    #[test]
    fn devices_are_named_by_browser_and_platform() {
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        let edge = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0";

        assert_eq!(
            describe_device(Some(firefox)).as_deref(),
            Some("Firefox on Windows")
        );
        assert_eq!(
            describe_device(Some(edge)).as_deref(),
            Some("Edge on macOS")
        );
        assert_eq!(
            describe_device(Some("curl/8.0 (Linux)")).as_deref(),
            Some("Linux")
        );
        assert_eq!(
            describe_device(Some("KeyringContract/1.0 (Browser 7)")),
            None
        );
        assert_eq!(describe_device(Some("")), None);
        assert_eq!(describe_device(None), None);
    }

    #[test]
    fn a_record_idles_out_once_unused_for_longer_than_the_limit() {
        let record = Record {
            id: new_id(),
            user_id: "1".into(),
            user_type: "sqlite:users".into(),
            guard: "web".into(),
            device_id: None,
            assurance: 0,
            ip: None,
            user_agent: None,
            authenticated_at: 0,
            last_activity_at: 100,
            expires_at: 10_000,
            revoked_at: None,
            replaced_by: None,
            replaced_at: None,
            remembered: false,
            origin: None,
            impersonator_id: None,
            impersonator_type: None,
            impersonator_session: None,
        };

        assert!(!record.idled_out(160, Idle::flat(60)));
        assert!(record.idled_out(161, Idle::flat(60)));

        let remembered = Record {
            remembered: true,
            ..record.clone()
        };
        let idle = Idle {
            plain: 60,
            remembered: 600,
        };
        assert!(record.idled_out(161, idle));
        assert!(!remembered.idled_out(161, idle));
        assert!(remembered.idled_out(701, idle));
        assert_eq!(record.origin(), record.id);

        // Moved, as a registry other than the database's moves it, it
        // counts as used then, unless it had idled out.
        assert_eq!(used_at(&record, 160, Idle::flat(60)), 160);
        assert_eq!(used_at(&record, 161, Idle::flat(60)), 100);
    }
}
