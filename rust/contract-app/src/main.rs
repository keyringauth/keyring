//! The Rust contract app: laravel-keyring served over HTTP for the suite in
//! contract/, set up as contract/README.md says, plus the test hooks under
//! /_keyring-test. contract/bin/run-rust builds and starts it.
//!
//! It reads, besides laravel-rust's own variables such as `APP_KEY` and
//! `SERVER_PORT`:
//!
//! - `KEYRING_CONTRACT_DATABASE`: the SQLite file it keeps everything in.
//!   `keyring-contract-app migrate --force` creates its tables.
//! - `KEYRING_CONTRACT_URL`: its `APP_URL`, the base of the URLs in its
//!   answers.

mod clock;
mod hooks;
mod users;

use std::process::ExitCode;

use laravel::Application;
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};

use crate::clock::{APP, MoveClock};
use crate::users::Users;

fn main() -> ExitCode {
    let mut env = vec![
        // Bound to this machine alone, whatever the environment says.
        ("SERVER_HOST", "127.0.0.1".to_owned()),
        ("APP_ENV", "local".to_owned()),
        // Database sessions and a database cache, as the PHP app has, so
        // sessions and rate limits outlive a request in the one SQLite file.
        ("DB_CONNECTION", "sqlite".to_owned()),
        ("SESSION_DRIVER", "database".to_owned()),
        ("CACHE_STORE", "database".to_owned()),
        // Nothing is ever emailed. laravel-rust has no mailer that keeps mail
        // in memory, as the PHP app's `array` mailer does, so anything sent
        // would only be written to the log.
        ("MAIL_MAILER", "log".to_owned()),
        // Keyring queues its security emails, so they go out as the request
        // runs, as the PHP app's sync queue sends them.
        ("QUEUE_CONNECTION", "sync".to_owned()),
    ];

    if let Ok(database) = std::env::var("KEYRING_CONTRACT_DATABASE") {
        env.push(("DATABASE_URL", format!("sqlite://{database}?mode=rwc")));
    }
    if let Ok(url) = std::env::var("KEYRING_CONTRACT_URL") {
        env.push(("APP_URL", url));
    }

    let app = Application::configure()
        .with_envs(env)
        .with_providers(|providers| {
            providers.add(KeyringServiceProvider::<Users>::new());
        })
        .with_config(|config, _| {
            // Every request comes from 127.0.0.1, so the limit on one address
            // would otherwise be reached by the suite as a whole. The limit
            // on one account still applies.
            let keyring = config.section_mut::<KeyringConfig>();
            keyring.limits.per_ip = Some(10_000);
            // The PHP contract app's user model, so the two write the same
            // rows.
            keyring.authenticatable_type = "Workbench\\App\\Models\\User".to_owned();
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Users) });
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_migrations(laravel::db::migrations!("database/migrations"))
        .with_middleware(|middleware, _| {
            middleware.prepend(MoveClock::default());
        })
        .with_routing(|routing, _| {
            routing.routes(hooks::routes);
        })
        .create();

    let _ = APP.set(app.clone());

    app.run()
}
