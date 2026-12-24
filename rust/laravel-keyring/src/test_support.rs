//! What the unit tests that race requests against each other share: an
//! application on a database outside any test's transaction, and a row
//! lock a test holds so its racers line up behind it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use laravel::Application;
use laravel::db;
use laravel::testing::MakesConsoleRequests;
use tokio::sync::Notify;

#[path = "../tests/it/support/database.rs"]
pub(crate) mod database;

use self::database::Driver;

/// The tests that race take turns: they count every connection waiting on
/// a lock in the database, so another test's waiters would throw the count
/// off. Held across awaits in tests that each have their own runtime, so
/// it's tokio's mutex rather than the standard library's. It only orders
/// the tests of one process: [`Lock`] does the same across processes that
/// share a server.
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
    /// The user IDs [`fresh_id`] gave out on this thread, whose rows
    /// [`Shared`] deletes once the test is done.
    static IDS: std::cell::RefCell<Vec<i64>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The name of the lock that makes two test runs against one server take
/// turns.
const LOCK: &str = "keyring_rust_test_race";

/// A lock on the server that one test holds for as long as it races, so
/// another run against the same database (another `cargo test`, say)
/// doesn't count this one's waiters, or the other way around. It lives in a
/// transaction of its own on a task of its own, and goes when the task
/// does. SQLite is a file of the test's own, so it has no lock.
struct Lock {
    release: Arc<Notify>,
}

impl Lock {
    async fn take(app: &Application) -> Option<Self> {
        if database::driver() == Driver::Sqlite {
            return None;
        }

        let (held, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let task = {
            let (app, held, release) = (app.clone(), held.clone(), release.clone());

            async move {
                let _ = app
                    .scope(async || {
                        db::transaction(async |tx| {
                            match database::driver() {
                                Driver::Postgres => {
                                    db::query!(
                                        tx,
                                        "SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext({LOCK}))) AS locked"
                                    )
                                    .scalar::<i32>()
                                    .await?;
                                }
                                _ => {
                                    db::query!(tx, "SELECT GET_LOCK({LOCK}, 600)")
                                        .scalar::<i64>()
                                        .await?;
                                }
                            }

                            held.notify_one();
                            release.notified().await;

                            Ok(())
                        })
                        .await
                    })
                    .await;
            }
        };

        // Waits for the lock, however long the other run takes to let go.
        tokio::spawn(task);
        held.notified().await;

        Some(Self { release })
    }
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
    lock: Option<Lock>,
    _turn: tokio::sync::MutexGuard<'static, ()>,
    _file: Option<SqliteFile>,
}

impl Shared {
    /// Wait for the turn and the server's lock, then migrate the database:
    /// the tables may be there already from an earlier run, on a server.
    /// Dropping it deletes the rows of the user IDs the test took from
    /// [`fresh_id`], and lets go of the lock.
    pub(crate) async fn start(app: &Application) -> Self {
        let turn = TURN.lock().await;
        let lock = Lock::take(app).await;
        app.command("migrate --force").await.assert_successful();

        Self {
            lock,
            _turn: turn,
            _file: FILE.with(|file| file.borrow_mut().take()),
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let ids = IDS.with(|ids| std::mem::take(&mut *ids.borrow_mut()));

        if !ids.is_empty() && database::driver() != Driver::Sqlite {
            // The test's runtime is in the middle of running this, so the
            // clean-up gets a runtime of its own, and an application of its
            // own to go with it: the test's connections belong to its
            // runtime, and wait forever on this one.
            let app = Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .with_envs(database::shared(std::path::Path::new("")))
                .create();
            let _ = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .expect("a runtime for the clean-up")
                            .block_on(app.scope(async || forget(&ids).await))
                    })
                    .join()
            });
        }

        if let Some(lock) = &self.lock {
            lock.release.notify_one();
        }
    }
}

/// Delete the rows of these users, from every table that has some.
async fn forget(ids: &[i64]) {
    for id in ids {
        let user = id.to_string();

        let _ = db::query!("DELETE FROM keyring_authenticators WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_devices WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_failure_counts WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_password_holds WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_pending_changes WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_sign_in_changes WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_events WHERE authenticatable_id = {id}")
            .delete()
            .await;
        let _ = db::query!("DELETE FROM keyring_sessions WHERE user_id = {user}")
            .delete()
            .await;
    }
}

/// A user ID no earlier run on the same server used, so a test on a shared
/// database never sees another's rows.
pub(crate) fn fresh_id() -> i64 {
    let id = i64::from(getrandom::u32().expect("random bytes") >> 1);
    IDS.with(|ids| ids.borrow_mut().push(id));

    id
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
            // Counted apart from the update: MySQL counts the rows an update
            // changes, and this one changes none.
            let found = match table {
                Table::Sessions => {
                    db::query!(
                        tx,
                        "UPDATE keyring_sessions SET last_activity_at = last_activity_at WHERE id = {id}"
                    )
                    .update()
                    .await?;
                    db::query!(tx, "SELECT COUNT(*) FROM keyring_sessions WHERE id = {id}")
                        .scalar::<i64>()
                        .await?
                }
                Table::Authenticators => {
                    db::query!(
                        tx,
                        "UPDATE keyring_authenticators SET updated_at = updated_at WHERE id = {id}"
                    )
                    .update()
                    .await?;
                    db::query!(tx, "SELECT COUNT(*) FROM keyring_authenticators WHERE id = {id}")
                        .scalar::<i64>()
                        .await?
                }
            };
            assert_eq!(found, Some(1), "the row to hold is there");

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

    /// Give a racer that waits on something the database can't show, such
    /// as Keyring's own lock on the user, a moment to get there, before the
    /// row is let go.
    pub(crate) async fn second_racer_reaches_its_lock(&self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Wait until `count` connections wait on a lock in the database, or a
    /// second has passed: a racer that waits on something else, such as
    /// Keyring's own lock on the user, never shows up here. SQLite can't
    /// say, so there the racers get a moment to reach the lock. Returns
    /// whether the database showed that many waiters.
    pub(crate) async fn waiting(&self, count: i64) -> bool {
        let started = Instant::now();

        let driver = database::driver();
        // MariaDB refreshes innodb_trx after 100 ms without a read.
        // Wait before the first look too, so a past wait can't count.
        let pause = match driver {
            Driver::Sqlite => Duration::from_millis(200),
            Driver::MySql => Duration::from_millis(150),
            Driver::Postgres => Duration::from_millis(10),
        };

        while started.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(pause).await;
            let waiting = match driver {
                Driver::Sqlite => return false,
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
                return true;
            }
        }

        false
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

/// The table the tests that share the PHP package's row lock on the user
/// lock their user's row in, standing in for the application's users.
const USERS: &str = "keyring_test_users";

/// An owner of the test's own whose `session_user_type` names [`USERS`],
/// with their row in it, made with the table if it isn't there. The test
/// drops the table with [`drop_users`] once it's done.
pub(crate) async fn user_with_row() -> laravel::Result<crate::account::Account> {
    let id = fresh_id();
    db::query!("CREATE TABLE IF NOT EXISTS keyring_test_users (id BIGINT PRIMARY KEY)")
        .statement()
        .await?;
    db::query!("INSERT INTO keyring_test_users (id) VALUES ({id})")
        .insert()
        .await?;

    Ok(crate::account::Account {
        id,
        kind: "App\\Models\\User".into(),
        session_kind: format!("{}:{USERS}", database::driver().connection()),
    })
}

/// Drop the table [`user_with_row`] made.
pub(crate) async fn drop_users() -> laravel::Result<()> {
    db::query!("DROP TABLE IF EXISTS keyring_test_users")
        .statement()
        .await?;

    Ok(())
}

/// Run `racer` while a transaction of the test's own holds the user's row,
/// as the PHP package's `RowLock::hold()` does, then `then` in it, and let
/// go once the racer waits on the row (or a second has passed). Returns
/// what the two returned, and whether the racer was still waiting when the
/// row was let go.
pub(crate) async fn behind_user_row<T, U>(
    user: i64,
    racer: impl Future<Output = T>,
    then: impl AsyncFnOnce() -> laravel::Result<U>,
) -> laravel::Result<(T, U, bool)> {
    let (held, release) = (Notify::new(), Notify::new());
    let done = std::sync::atomic::AtomicBool::new(false);

    let holding = db::transaction(async |tx| {
        db::query!(
            tx,
            "SELECT id FROM keyring_test_users WHERE id = {user} FOR UPDATE"
        )
        .select()
        .await?;
        held.notify_one();
        release.notified().await;

        then().await
    });
    let racing = async {
        held.notified().await;
        let running = async {
            let output = racer.await;
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            output
        };
        let releasing = async {
            Hold::default().waiting(1).await;
            let waited = !done.load(std::sync::atomic::Ordering::SeqCst);
            release.notify_one();
            waited
        };

        tokio::join!(running, releasing)
    };

    let (then, (output, waited)) = tokio::join!(holding, racing);

    Ok((output, then?, waited))
}
