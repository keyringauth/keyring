//! What the unit tests that race requests against each other share: an
//! application on a database outside any test's transaction, and a row
//! lock a test holds so its racers line up behind it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use laravel::Application;
use laravel::db;
use laravel::testing::MakesConsoleRequests;
use tokio::sync::Notify;

#[path = "../tests/support/database.rs"]
pub(crate) mod database;

use self::database::Driver;

/// The tests that race take turns: they count every connection waiting on
/// a lock in the database, so another test's waiters would throw the count
/// off. Held across awaits in tests that each have their own runtime, so
/// it's tokio's mutex rather than the standard library's.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The SQLite file of the test running on this thread, removed once it's
/// done.
pub(crate) struct SqliteFile(std::path::PathBuf);

impl Drop for SqliteFile {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

thread_local! {
    static FILE: std::cell::RefCell<Option<SqliteFile>> = const { std::cell::RefCell::new(None) };
}

/// An application on the database `KEYRING_TEST_DATABASE_URL` names, or on
/// a new SQLite file, outside any test's transaction: each request's
/// queries take a connection of their own and commit as they would in
/// production. [`Shared::start`] migrates it.
pub(crate) fn shared(configure: laravel::foundation::ApplicationBuilder) -> Application {
    let path = std::env::temp_dir().join(format!(
        "keyring-shared-{}.sqlite",
        laravel::str::ulid().to_string().to_lowercase()
    ));
    let envs = database::shared(&path);
    FILE.with(|file| *file.borrow_mut() = Some(SqliteFile(path)));

    configure.with_envs(envs).create()
}

/// A test on a [`shared`] application, holding its turn.
pub(crate) struct Shared {
    _turn: tokio::sync::MutexGuard<'static, ()>,
    _file: Option<SqliteFile>,
}

impl Shared {
    /// Wait for the turn, then migrate the database: the tables may be
    /// there already from an earlier run, on a server.
    pub(crate) async fn start(app: &Application) -> Self {
        let turn = TURN.lock().await;
        app.command("migrate --force").await.assert_successful();

        Self {
            _turn: turn,
            _file: FILE.with(|file| file.borrow_mut().take()),
        }
    }
}

/// A user ID no earlier run on the same server used, so a test on a shared
/// database never sees another's rows.
pub(crate) fn fresh_id() -> i64 {
    i64::from(getrandom::u32().expect("random bytes") >> 1)
}

/// A row lock a test holds in a transaction of its own, by writing the row
/// as Keyring's own changes do first, so whatever else writes the row waits
/// until the test lets go.
#[derive(Clone, Default)]
pub(crate) struct Hold {
    held: Arc<Notify>,
    release: Arc<Notify>,
}

/// The table a [`Hold`] locks a row of.
#[derive(Clone, Copy)]
pub(crate) enum Table {
    Sessions,
    Authenticators,
}

impl Hold {
    /// Lock the row with this ID, and keep it locked until [`release`]:
    /// run it beside the racers, and start them once [`held`] returns.
    ///
    /// [`release`]: Self::release
    /// [`held`]: Self::held
    pub(crate) async fn run(&self, table: Table, id: &str) -> laravel::Result<()> {
        let id = id.to_owned();

        db::transaction(async |tx| {
            let locked = match table {
                Table::Sessions => {
                    db::query!(
                        tx,
                        "UPDATE keyring_sessions SET last_activity_at = last_activity_at WHERE id = {id}"
                    )
                    .update()
                    .await?
                }
                Table::Authenticators => {
                    db::query!(
                        tx,
                        "UPDATE keyring_authenticators SET updated_at = updated_at WHERE id = {id}"
                    )
                    .update()
                    .await?
                }
            };
            assert_eq!(locked, 1, "the row to hold is there");

            self.held.notify_one();
            self.release.notified().await;

            Ok(())
        })
        .await
    }

    /// Wait until the row is locked.
    pub(crate) async fn held(&self) {
        self.held.notified().await;
    }

    /// Let go of the row.
    pub(crate) fn release(&self) {
        self.release.notify_one();
    }

    /// Wait until `count` connections wait on a lock in the database, or a
    /// second has passed: a racer that waits on something else, such as
    /// Keyring's own lock on the user, never shows up here. SQLite can't
    /// say, so there the racers get a moment to reach the lock.
    pub(crate) async fn waiting(&self, count: i64) {
        let started = Instant::now();

        while started.elapsed() < Duration::from_secs(1) {
            let waiting = match database::driver() {
                Driver::Sqlite => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    return;
                }
                Driver::Postgres => db::query!(
                    "SELECT COUNT(*) FROM pg_stat_activity
                    WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
                .scalar::<i64>()
                .await
                .ok()
                .flatten(),
                Driver::MySql => db::query!(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx AS trx
                    JOIN information_schema.processlist AS process ON process.id = trx.trx_mysql_thread_id
                    WHERE trx.trx_state = 'LOCK WAIT' AND process.db = DATABASE()"
                )
                .scalar::<i64>()
                .await
                .ok()
                .flatten(),
            };

            if waiting.unwrap_or(0) >= count {
                return;
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// Run two racers at once behind a lock on the row, let go once both wait
/// on it (or a second has passed), and count how many got through.
pub(crate) async fn race(
    table: Table,
    row: &str,
    one: impl Future<Output = laravel::Result<bool>>,
    two: impl Future<Output = laravel::Result<bool>>,
) -> laravel::Result<usize> {
    let hold = Hold::default();
    let racing = async {
        hold.held().await;
        let release = async {
            hold.waiting(2).await;
            hold.release();
        };
        let (one, two, ()) = tokio::join!(one, two, release);

        laravel::Result::Ok([one?, two?].into_iter().filter(|got| *got).count())
    };

    let (held, got) = tokio::join!(hold.run(table, row), racing);
    held?;

    got
}
