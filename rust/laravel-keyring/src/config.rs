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
    /// What `keyring_authenticators` and `keyring_failure_counts` record as
    /// the user's type, in `authenticatable_type`. The PHP package writes the
    /// user model's morph class there (`$user->getMorphClass()`): its class
    /// name, such as `App\Models\User`, or its alias in the morph map. Set it
    /// to what the PHP side writes when the two share a database.
    ///
    /// A user ID with authenticators under any other type refuses to sign
    /// in, with an error that names both, rather than signing in on the
    /// password alone: one user type per application, for now.
    pub authenticatable_type: String,
    /// What `keyring_sessions` records as the user's type, in `user_type`.
    /// The PHP package writes the connection and table the user's ID is
    /// unique in, as `connection:table` (`RegisteredSession::typeOf()`),
    /// such as `pgsql:users`. `KEYRING_SESSION_USER_TYPE` sets it without
    /// code; the default is the `DB_CONNECTION` and the `users` table.
    pub session_user_type: String,
    /// Every refused sign in takes at least this long, so response timing
    /// doesn't reveal whether an account exists. Keep it comfortably longer
    /// than one password hash takes.
    pub timebox: Duration,
    pub limits: Limits,
    pub sessions: Sessions,
    /// How long a sign in that proved its password waits for its second
    /// factor before it has to start again: the PHP package's
    /// `pending_logins.keep_for`.
    pub pending_logins: Duration,
    /// How many 30 second steps either side of now an authenticator app's
    /// code may be from: 1 takes the step before and after as well, for a
    /// clock that's a little off, and 0 only the current step's, as OWASP
    /// ASVS 5.0.0 (6.5.5) asks. Nothing wider is accepted.
    pub totp_window: u8,
    pub webauthn: WebAuthn,
    pub devices: Devices,
    /// How recently the user must have proved who they are to change how
    /// they're signed in on Keyring's own routes, such as signing out their
    /// other sessions: the PHP package's `changes_middleware`,
    /// `keyring.fresh:15m`. Older than this, those routes answer `423`
    /// naming the confirm page. `None` lets them through on any signed-in
    /// session, as an empty `changes_middleware` does. It doesn't reach an
    /// application's own routes: [`RequireFreshVerification`](crate::http::RequireFreshVerification)
    /// there goes by the window it was given.
    pub changes_fresh_for: Option<Duration>,
}

/// The browsers each account signs in from, as the PHP package's `devices`
/// section has them, with `Features::devices()` on.
#[derive(Debug, Clone)]
pub struct Devices {
    /// The device cookie's name. `None` names it `known_device` over plain
    /// HTTP. Where the app is served over HTTPS (`APP_URL` or the session's
    /// `secure` setting says so) it's `__Host-known_device`, or
    /// `__Secure-known_device` when the session cookie is shared with
    /// subdomains (`session.domain`) or kept to a path other than `/`
    /// (`session.path`). Whatever its name, the cookie goes with the
    /// session cookie's domain and path, `/` when that's empty.
    pub cookie: Option<String>,
    /// How long the browser keeps the cookie: 400 days, the most browsers
    /// allow.
    pub cookie_lifetime: Duration,
    /// How many devices an account keeps. A new one past this takes the
    /// place of the one seen longest ago, which is signed out everywhere
    /// and forgotten. `None` for no limit.
    pub limit: Option<u32>,
}

/// How passkeys are checked, as the PHP package's `webauthn` section and
/// its `WebAuthn::passkeys()` factor have them.
#[derive(Debug, Clone)]
pub struct WebAuthn {
    /// The relying party ID passkeys are made for: a host, such as
    /// `example.com`. `None` takes `APP_URL`'s host, and `localhost` when
    /// there's none. `KEYRING_WEBAUTHN_RP_ID` sets it without code.
    pub relying_party_id: Option<String>,
    /// The origins a passkey's answer may come from, as full URLs. Empty
    /// takes `APP_URL`'s origin. One that isn't a full URL, or whose host the
    /// relying party ID isn't (or a parent domain of), stops the application
    /// booting.
    pub origins: Vec<String>,
    /// How long the browser waits for the user, sent as the options'
    /// `timeout`.
    pub timeout: Duration,
    /// How long the options of a sign in with a passkey alone can be
    /// answered for: never shorter than `timeout`, so a prompt that's still
    /// open isn't answered too late.
    pub login_options_for: Duration,
    /// Whether a passkey has to verify the user, with a PIN or biometric,
    /// as `WebAuthn::passkeys()` asks by default. With it off, as
    /// `requireUserVerification(false)` turns it off, a passkey that only
    /// checked the user was there counts as one factor, and the policy asks
    /// for another.
    pub require_user_verification: bool,
}

/// The rate limits on signing in, as the PHP package's `limits` section has
/// them.
///
/// Browsers the account has signed in from, known by the device cookie,
/// count apart from everyone else's: a minute's attempts of their own, and
/// of the failures in a row the rest may only make `consecutive_elsewhere`,
/// so someone guessing elsewhere can't use the whole cap up for the owner.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Sign-in attempts a minute for one account, and for one username as
    /// typed. Every attempt counts.
    pub per_account: u32,
    /// Sign-in attempts a minute from one IP address. `None` for no limit.
    pub per_ip: Option<u32>,
    /// Failures in a row on an account's password, however slowly they
    /// come: 100 is the most NIST SP 800-63B-4 allows. Kept in the
    /// `keyring_failure_counts` table, and at the cap the password is
    /// refused until the count is cleared. `None` for no cap.
    pub consecutive: Option<u32>,
    /// How many of those failures in a row browsers the account hasn't
    /// signed in from may make, which keeps the rest for the owner's own.
    /// `None` lets them make all of them.
    pub consecutive_elsewhere: Option<u32>,
    /// How long a username's own failures in a row are remembered after the
    /// first, in the cache: a name nobody has has no row to count them in.
    pub remember_names_for: Duration,
    /// Each lockout lasts twice as long as the one before, up to this.
    pub longest_lock: Duration,
    /// The longest lockout of a whole IP address, so one person can't keep
    /// everyone on it out for long.
    pub longest_ip_lock: Duration,
    /// With this many lockouts in a day, an account is refused as it would
    /// be at the cap of failures in a row. `None` never holds one.
    pub lock_after: Option<u32>,
    /// Requests a minute from one IP address for the options of a sign in
    /// with a passkey alone, the PHP package's `keyring-login-options`
    /// limiter. The login page asks for them on every load, so it's well
    /// above `per_ip`. `None` for no limit.
    pub login_options: Option<u32>,
    /// Signing out everywhere else a minute from one session, kept across
    /// the records it moves to: the PHP package's `keyring-session-changes`
    /// limiter, six a minute. A request on a session that has ended draws
    /// on one count of this many for all such sessions of the user's.
    /// `None` for no limit.
    pub session_changes: Option<u32>,
    /// The same a minute from all the user's sessions together, thirty, so
    /// signing in again and again doesn't buy more. `None` for no limit.
    pub session_changes_per_user: Option<u32>,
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
    /// the redirect, and `KEYRING_SESSION_USER_TYPE` the sessions' user
    /// type, without code.
    pub fn from_env(env: &Env) -> Self {
        let connection = env
            .get::<String>("DB_CONNECTION")
            .unwrap_or_else(|| "postgres".to_owned());

        Self {
            home: env
                .get("KEYRING_HOME")
                .unwrap_or_else(|| "/dashboard".to_owned()),
            username: "email".to_owned(),
            guard: "web".to_owned(),
            authenticatable_type: "App\\Models\\User".to_owned(),
            session_user_type: env
                .get("KEYRING_SESSION_USER_TYPE")
                .unwrap_or_else(|| format!("{connection}:users")),
            timebox: Duration::from_millis(500),
            limits: Limits {
                per_account: 5,
                per_ip: Some(20),
                consecutive: Some(100),
                consecutive_elsewhere: Some(80),
                remember_names_for: Duration::from_secs(30 * 24 * 60 * 60),
                longest_lock: Duration::from_secs(24 * 60 * 60),
                longest_ip_lock: Duration::from_secs(15 * 60),
                lock_after: None,
                login_options: Some(60),
                session_changes: Some(6),
                session_changes_per_user: Some(30),
            },
            sessions: Sessions {
                idle: Duration::from_secs(2 * 60 * 60),
                absolute: Duration::from_secs(30 * 24 * 60 * 60),
            },
            pending_logins: Duration::from_secs(10 * 60),
            totp_window: 1,
            webauthn: WebAuthn {
                relying_party_id: env.get("KEYRING_WEBAUTHN_RP_ID"),
                origins: Vec::new(),
                timeout: Duration::from_secs(60),
                login_options_for: Duration::from_secs(5 * 60),
                require_user_verification: true,
            },
            devices: Devices {
                cookie: None,
                cookie_lifetime: Duration::from_secs(400 * 24 * 60 * 60),
                limit: Some(50),
            },
            changes_fresh_for: Some(Duration::from_secs(15 * 60)),
        }
    }
}

impl Default for KeyringConfig {
    fn default() -> Self {
        Self::from_env(&Env::default())
    }
}
