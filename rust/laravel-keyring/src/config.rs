//! Keyring's settings, with the defaults of the PHP package's config/keyring.php
//! for the parts this crate has ported so far.

use std::time::Duration;

use laravel::config::Env;

/// Keyring's config section. [`KeyringServiceProvider`](crate::KeyringServiceProvider)
/// sets the defaults, and an application changes them in `with_config`:
///
/// ```no_run
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<laravel_keyring::KeyringConfig>().home = "/home".into();
/// })
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct KeyringConfig {
    /// Where a sign in sends the user: the `redirect` of the JSON answer.
    pub home: String,
    /// The input field the login form sends the username in, and the field
    /// a refused sign in puts its error on.
    pub username: String,
    /// The guard name recorded with each session, as the PHP package keeps it.
    pub guard: String,
    /// What the sessions table records as the user's type, the PHP
    /// package's morph class. One user type per application, for now.
    pub user_type: String,
    /// Every refused sign in takes at least this long, so response timing
    /// doesn't reveal whether an account exists. Keep it comfortably longer
    /// than one password hash takes.
    pub timebox: Duration,
    pub limits: Limits,
    pub sessions: Sessions,
}

/// Sign-in attempts a minute.
#[derive(Debug, Clone)]
pub struct Limits {
    /// For one account, by the username typed. Every attempt counts.
    pub per_account: u32,
    /// For one IP address. `None` for no limit.
    pub per_ip: Option<u32>,
}

/// How long a signed-in session lasts in Keyring's registry.
#[derive(Debug, Clone)]
pub struct Sessions {
    /// After this long unused, the session ends.
    pub idle: Duration,
    /// This long after sign in, the session ends however it's used.
    pub absolute: Duration,
}

impl KeyringConfig {
    /// The defaults, as config/keyring.php has them. `KEYRING_HOME` changes
    /// the redirect without code.
    pub fn from_env(env: &Env) -> Self {
        Self {
            home: env
                .get("KEYRING_HOME")
                .unwrap_or_else(|| "/dashboard".to_owned()),
            username: "email".to_owned(),
            guard: "web".to_owned(),
            user_type: "users".to_owned(),
            timebox: Duration::from_millis(500),
            limits: Limits {
                per_account: 5,
                per_ip: Some(20),
            },
            sessions: Sessions {
                idle: Duration::from_secs(2 * 60 * 60),
                absolute: Duration::from_secs(30 * 24 * 60 * 60),
            },
        }
    }
}

impl Default for KeyringConfig {
    fn default() -> Self {
        Self::from_env(&Env::default())
    }
}
