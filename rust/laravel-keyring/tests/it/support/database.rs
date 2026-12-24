//! Which database the tests run on: SQLite in memory unless
//! `KEYRING_TEST_DATABASE_URL` names a PostgreSQL, MySQL or MariaDB database, such as
//! `postgres://postgres@127.0.0.1/keyring_rust_test`. The crate's unit tests
//! include this file too.
//!
//! A test that refreshes the database runs on a numbered copy of the named
//! database (`keyring_rust_test_unit_1` and so on), which Laravel for Rust creates
//! and migrates. A test that races connections against each other runs on
//! the named database itself, which has to exist, outside any test's
//! transaction.

#![allow(dead_code, reason = "each test binary uses some of the helpers")]

/// The variable that names the database.
pub const VARIABLE: &str = "KEYRING_TEST_DATABASE_URL";

/// The database the tests are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    Sqlite,
    Postgres,
    MySql,
}

impl Driver {
    /// The connection's name, as a Laravel app names it, which the default
    /// `session_user_type` starts with.
    pub fn connection(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "pgsql",
            Self::MySql => "mysql",
        }
    }
}

/// The URL `KEYRING_TEST_DATABASE_URL` sets, if it's set and not empty.
fn url() -> Option<String> {
    std::env::var(VARIABLE).ok().filter(|url| !url.is_empty())
}

/// The driver the tests run on.
///
/// # Panics
///
/// When the URL is for some other database.
pub fn driver() -> Driver {
    let Some(url) = url() else {
        return Driver::Sqlite;
    };

    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("postgres" | "postgresql") => Driver::Postgres,
        Some("mysql" | "mariadb") => Driver::MySql,
        Some("sqlite") => Driver::Sqlite,
        _ => panic!("{VARIABLE} expects a postgres://, mysql://, mariadb:// or sqlite:// URL"),
    }
}

/// `DB_CONNECTION` and `DATABASE_URL` for a test that refreshes its
/// database: SQLite in memory, or the named server's copies.
pub fn refreshed() -> [(&'static str, String); 2] {
    let url = url().unwrap_or_else(|| "sqlite::memory:".to_owned());

    [
        ("DB_CONNECTION", driver().connection().to_owned()),
        ("DATABASE_URL", url),
    ]
}

/// `DB_CONNECTION` and `DATABASE_URL` for a test whose requests race on
/// connections of their own and commit as they would in production: the
/// named database, or a new SQLite file at `sqlite`, since an in-memory
/// database is one connection's alone. The test migrates it.
pub fn shared(sqlite: &std::path::Path) -> [(&'static str, String); 2] {
    let url = url().unwrap_or_else(|| format!("sqlite://{}?mode=rwc", sqlite.display()));

    [
        ("DB_CONNECTION", driver().connection().to_owned()),
        ("DATABASE_URL", url),
    ]
}
