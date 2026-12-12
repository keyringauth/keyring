//! An application with Keyring for the integration tests: users in a
//! `users` table, a database migrated for each test (SQLite in memory, or
//! the server `KEYRING_TEST_DATABASE_URL` names; see [`database`]), and the
//! memory cache and session drivers.

#![allow(dead_code, reason = "the tests don't use every helper")]

pub mod attestation;
pub mod database;
pub mod idp;
pub mod passkey;

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, Authenticate, RequestGuard, UserProvider};
use laravel::container::Inject;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{IntoResponse, Json, Request, StatusCode};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel::validation::InvalidInput;
use laravel_keyring::http::{RequireAssurance, RequireFreshVerification};
use laravel_keyring::{
    ChangesEmails, CreatesNewUsers, Input, KeyringConfig, KeyringServiceProvider,
    ResetsUserPasswords, UpdatesUserPasswords,
};
use serde_json::{Value, json};

// The application's own tables the tests need, such as `users`, shared with
// the test applications that have a user type of their own.
laravel::db::migrations!(pub fn migrations = "tests/it/support/migrations");

pub const PASSWORD: &str = "correct horse battery staple";

/// The morph class the tests' authenticators are stored under.
pub const MORPH_CLASS: &str = "App\\Models\\User";

/// What `keyring_sessions.user_type` holds for the tests' users by default:
/// the connection's name and the `users` table.
pub fn session_user_type() -> String {
    format!("{}:users", database::driver().connection())
}

#[derive(Clone, db::FromRow)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub password: Option<PasswordHash>,
    pub remember_token: Option<String>,
}

// Security emails go to the user's address.
impl laravel::notification::ReceivesMail for User {
    fn mail_address(&self) -> Option<laravel::mail::Address> {
        Some(laravel::mail::Address::new(&self.email))
    }
}

impl Authenticatable for User {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        self.remember_token.as_deref()
    }
}

pub struct Users;

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &i64) -> laravel::Result<Option<User>> {
        db::query!("SELECT id, email, password, remember_token FROM users WHERE id = {id}")
            .select_one_as()
            .await
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        db::query!("SELECT id, email, password, remember_token FROM users WHERE email = {email}")
            .select_one_as()
            .await
    }

    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        let (id, password) = (user.id, password.as_str());
        db::query!("UPDATE users SET password = {password} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }

    // Fails for addresses at broken.test, as a database that's gone away
    // would, so a test can see what a sign out does when the guard's part
    // fails.
    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        if user.email.ends_with("@broken.test") {
            return Err(laravel::Error::msg("the remember token can't be stored"));
        }

        let id = user.id;
        db::query!("UPDATE users SET remember_token = {token} WHERE id = {id}")
            .update()
            .await?;

        Ok(())
    }
}

/// The tests' account actions: an address and a password of at least
/// eight characters, confirmed, and nothing more.
pub struct Accounts;

impl Accounts {
    fn password(input: &Input) -> laravel::Result<String> {
        let password = input
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default();

        if password.chars().count() < 8 {
            return Err(InvalidInput::new()
                .with(
                    "password",
                    "The password field must be at least 8 characters.",
                )
                .into());
        }
        if input.get("password_confirmation").and_then(Value::as_str) != Some(password) {
            return Err(InvalidInput::new()
                .with(
                    "password",
                    "The password field confirmation does not match.",
                )
                .into());
        }

        Ok(password.to_owned())
    }

    async fn save(user: &User, input: &Input) -> laravel::Result<()> {
        let hash = laravel::hash::make(Self::password(input)?).await?;

        Users.update_password(user, &hash).await
    }
}

impl CreatesNewUsers<User> for Accounts {
    async fn validate(&self, input: Input) -> laravel::Result<Input> {
        if input
            .get("email")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(InvalidInput::new()
                .with("email", "The email field is required.")
                .into());
        }
        Self::password(&input)?;

        Ok(input)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let email = input["email"].as_str().unwrap_or_default().to_lowercase();
        let hash = laravel::hash::make(Self::password(&input)?).await?;
        let hash = hash.as_str();

        db::query!("INSERT INTO users (email, password) VALUES ({email}, {hash})")
            .insert()
            .await?;

        Users
            .find_for_login(&email)
            .await?
            .ok_or_else(|| laravel::Error::msg("the new user wasn't saved"))
    }
}

impl ResetsUserPasswords<User> for Accounts {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        Self::save(user, &input).await
    }
}

impl UpdatesUserPasswords<User> for Accounts {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        Self::save(user, &input).await
    }
}

// Saving an address checks that a Keyring flow is changing it, as an
// application's own model would.
impl ChangesEmails<User> for Accounts {
    async fn validate(&self, _user: &User, input: Input) -> laravel::Result<String> {
        match input.get("email").and_then(Value::as_str) {
            Some(email) if email.contains('@') => Ok(email.trim().to_lowercase()),
            _ => Err(InvalidInput::new()
                .with("email", "The email field must be a valid email address.")
                .into()),
        }
    }

    fn email(&self, user: &User) -> String {
        user.email.clone()
    }

    async fn update(&self, user: &User, email: &str, verified: bool) -> laravel::Result<()> {
        laravel_keyring::protection::guard(&["email"])?;
        let id = user.id;

        // A cancellation landing in the middle of a confirmation, as one
        // that skipped the lock on the user would.
        if email.ends_with("@cancels.test") {
            let now = laravel::now();
            db::query!(
                "UPDATE keyring_pending_changes SET cancelled_at = {now}, revertable_until = expires_at
                WHERE authenticatable_id = {id} AND applied_at IS NULL AND cancelled_at IS NULL
                    AND reverted_at IS NULL"
            )
            .update()
            .await?;
        }

        if verified {
            let now = laravel::now();
            db::query!(
                "UPDATE users SET email = {email}, email_verified_at = {now} WHERE id = {id}"
            )
            .update()
            .await?;
        } else {
            db::query!("UPDATE users SET email = {email} WHERE id = {id}")
                .update()
                .await?;
        }

        // Another request holding this user's sessions moves each to a new
        // record while the confirmation runs, as a copy of the cookie sent
        // alongside it would.
        if email.ends_with("@contested.test") {
            let (owner, now) = (id.to_string(), laravel::now().timestamp().as_second());
            let records = db::query!(
                "SELECT id FROM keyring_sessions
                WHERE user_id = {owner} AND revoked_at IS NULL AND replaced_by IS NULL"
            )
            .select()
            .await?;

            for record in &records {
                let (old, new): (String, String) =
                    (record.try_get("id")?, laravel::str::random(40));
                db::query!(
                    "UPDATE keyring_sessions SET replaced_by = {new}, replaced_at = {now}, revoked_at = {now}
                    WHERE id = {old}"
                )
                .update()
                .await?;
                db::query!(
                    "INSERT INTO keyring_sessions
                        (id, origin, user_id, user_type, guard, device_id, assurance, ip, user_agent,
                            authenticated_at, last_activity_at, expires_at, remembered)
                    SELECT {new}, COALESCE(origin, id), user_id, user_type, guard, device_id, assurance,
                        ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered
                    FROM keyring_sessions WHERE id = {old}"
                )
                .insert()
                .await?;
            }
        }

        // A failure once the address is saved, as an application's own work
        // after its write might fail.
        if email.ends_with("@fails-after-save.test") {
            return Err(laravel::Error::msg("the profile service is down"));
        }

        Ok(())
    }
}

pub fn app() -> Application {
    configure(|_| {}).create()
}

/// The application with Keyring's config changed.
pub fn configure(keyring: impl FnOnce(&mut KeyringConfig) + 'static) -> ApplicationBuilder {
    configure_with(keyring, |provider| provider)
}

/// The application with Keyring's config changed, and the provider given
/// more, such as a code factor.
pub fn configure_with(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> ApplicationBuilder {
    unrefreshed(keyring, provider)
        .with_envs(database::refreshed())
        .refresh_database()
}

/// The application in the `production` environment, where Laravel for Rust
/// won't refresh a database: on a new SQLite file of its own (whatever
/// `KEYRING_TEST_DATABASE_URL` says), which the test migrates with
/// `migrate --force`. The file is left in the temporary directory.
pub fn production(keyring: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    let path = std::env::temp_dir().join(format!(
        "keyring-production-{}.sqlite",
        laravel::str::ulid().to_string().to_lowercase()
    ));

    unrefreshed(keyring, |provider| provider)
        .with_envs([
            ("DB_CONNECTION", "sqlite".to_owned()),
            (
                "DATABASE_URL",
                format!("sqlite://{}?mode=rwc", path.display()),
            ),
            ("APP_ENV", "production".to_owned()),
        ])
        .create()
}

fn unrefreshed(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            // The account actions, for a test that turns their features on.
            providers.add(provider(
                KeyringServiceProvider::<Users>::new()
                    .create_users_using(Accounts)
                    .reset_user_passwords_using(Accounts)
                    .update_user_passwords_using(Accounts)
                    .change_emails_using(Accounts),
            ));
        })
        .with_config(move |config, _| {
            let config = config.section_mut::<KeyringConfig>();
            // Refusals answer at once: what the timebox hides isn't under test.
            config.timebox = std::time::Duration::ZERO;
            // The authenticator routes, which start off.
            config.features.manage_authenticators = true;
            // Devices, which start off.
            config.features.devices = true;
            keyring(config);
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Users) });
            app.singleton(|_| async { Ok(HeaderKeys) });
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_migrations(migrations())
        // The test client's own address is a trusted proxy, so a request
        // with X-Forwarded-For came through one, as a `HeaderLocator`
        // needs. No test sends one otherwise.
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["127.0.0.1"]);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/own-login", own_login);
                route.post("/own-logout", own_logout);
                route.post("/rewrite-pending", rewrite_pending);
                // A page of the application's that fails.
                route.get("/broken", broken);
                // An application's own route that needs a verification from
                // the last five minutes, such as deleting the account.
                route
                    .middleware(RequireFreshVerification::<Users>::within(
                        std::time::Duration::from_secs(5 * 60),
                    ))
                    .group(|route| {
                        route.get("/danger", danger);
                        route.delete("/danger", danger);
                    });
                // Routes of the application's own that need an assurance
                // level, as `keyring:aal1`, `keyring:aal2`, `keyring:aal3`,
                // `keyring:aal2,device-bound` and
                // `keyring:aal2,phishing-resistant`.
                route
                    .middleware(RequireAssurance::<Users>::aal1())
                    .group(|route| {
                        route.get("/aal1", danger);
                    });
                route
                    .middleware(RequireAssurance::<Users>::aal2())
                    .group(|route| {
                        route.get("/aal2", danger);
                    });
                route
                    .middleware(RequireAssurance::<Users>::aal3())
                    .group(|route| {
                        route.get("/aal3", danger);
                    });
                route
                    .middleware(RequireAssurance::<Users>::aal2().device_bound())
                    .group(|route| {
                        route.get("/aal2-device-bound", danger);
                    });
                route
                    .middleware(RequireAssurance::<Users>::aal2().phishing_resistant())
                    .group(|route| {
                        route.get("/aal2-phishing-resistant", danger);
                    });
            });
            // Routes of the application's own whose user a request guard
            // gives (`Authenticate::via()`), behind Keyring's gates.
            routing.web(|route| {
                route
                    .middleware(Authenticate::via::<HeaderKeys>())
                    .middleware(RequireFreshVerification::<Users>::new())
                    .group(|route| {
                        route.get("/via/fresh", acting);
                    });
                route
                    .middleware(Authenticate::via::<HeaderKeys>())
                    .middleware(RequireAssurance::<Users>::aal2())
                    .group(|route| {
                        route.get("/via/aal2", acting);
                    });
            });
            // The same outside the `web` group, where there's no session.
            routing.api(|route| {
                route
                    .middleware(RequireFreshVerification::<Users>::new())
                    .group(|route| {
                        route.get("/sessionless", danger);
                    });
                route
                    .middleware(RequireAssurance::<Users>::aal2())
                    .group(|route| {
                        route.get("/aal2-sessionless", danger);
                    });
            });
        })
}

/// A request guard that takes the user whose ID is in the `x-test-key`
/// header, as an API key would name its owner.
pub struct HeaderKeys;

impl RequestGuard for HeaderKeys {
    type User = User;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<User>> {
        let Some(id) = request
            .header("x-test-key")
            .and_then(|key| key.parse::<i64>().ok())
        else {
            return Ok(None);
        };

        Users.find(&id).await
    }
}

/// Who the request is acting as.
async fn acting(auth: Auth<User>) -> laravel::Result<String> {
    let user = auth.user().await?.ok_or_else(|| laravel::abort(401))?;

    Ok(user.id.to_string())
}

async fn broken() -> laravel::Result<StatusCode> {
    Err(laravel::Error::msg("the page is broken"))
}

async fn danger() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[laravel::input]
struct OwnLogin {
    email: String,
    #[serde(default)]
    remember: bool,
}

/// An application's own sign in, past Keyring: `Auth::login` called
/// directly, as a social login would.
async fn own_login(
    auth: Auth<User>,
    users: Inject<Users>,
    request: Request,
) -> laravel::Result<StatusCode> {
    let input: OwnLogin = request.parse()?;
    let user = users
        .find_for_login(&input.email)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

    auth.login(&user).remember(input.remember).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// An application's own sign out, past Keyring: `Auth::logout` called
/// directly.
async fn own_logout(auth: Auth<User>) -> laravel::Result<StatusCode> {
    auth.logout().await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Change the pending login in the session, as someone with the application
/// key could: `{ "field": "guard", "value": "api" }` sets a field of it,
/// `{ "garbage": true }` puts something else in its place,
/// `{ "tamper": true }` flips a character of its ciphertext, and
/// `{ "restore": "..." }` puts back one `"read": true` answered with, as an
/// earlier copy of the session sent back would.
async fn rewrite_pending(
    session: laravel::session::Session,
    request: Request,
) -> laravel::Result<laravel::http::Response> {
    const KEY: &str = "keyring.attempt.login";

    let input: Value = request.parse()?;
    let payload: String = session.get(KEY).expect("a pending login");

    if input["read"].as_bool() == Some(true) {
        return Ok(Json(json!({ "pending": payload })).into_response());
    }

    if let Some(earlier) = input["restore"].as_str() {
        session.put(KEY, earlier.to_owned());
    } else if input["garbage"].as_bool() == Some(true) {
        session.put(KEY, "not a pending login".to_owned());
    } else if input["tamper"].as_bool() == Some(true) {
        let mut tampered = payload.into_bytes();
        let middle = tampered.len() / 2;
        tampered[middle] = if tampered[middle] == b'A' { b'B' } else { b'A' };
        session.put(KEY, String::from_utf8(tampered).unwrap());
    } else {
        let mut pending: Value = laravel::crypt::decrypt(&payload)?;
        pending[input["field"].as_str().unwrap()] = input["value"].clone();
        session.put(KEY, laravel::crypt::encrypt(&pending)?);
    }

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A user with no password, who only the application's own sign in
/// (`/own-login`) signs in.
pub async fn user_without_password(email: &str) -> laravel::Result<i64> {
    db::query!("INSERT INTO users (email) VALUES ({email})")
        .insert()
        .await?;

    Ok(db::query!("SELECT id FROM users WHERE email = {email}")
        .scalar::<i64>()
        .await?
        .expect("the user was just added"))
}

/// A user who signs in with [`PASSWORD`].
pub async fn user(email: &str) -> laravel::Result<i64> {
    let hash = laravel::hash::make(PASSWORD).await?;
    let hash = hash.as_str();

    db::query!("INSERT INTO users (email, password) VALUES ({email}, {hash})")
        .insert()
        .await?;

    Ok(db::query!("SELECT id FROM users WHERE email = {email}")
        .scalar::<i64>()
        .await?
        .expect("the user was just added"))
}

/// The base32 secret every test authenticator app is given: RFC 6238's
/// SHA-1 test key.
pub const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// Give the user a confirmed authenticator app, stored under `kind` as the
/// PHP package stores one: the secret encrypted, the digest in `meta`.
/// Returns its ID.
pub async fn totp(id: i64, kind: &str) -> laravel::Result<String> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let secret = laravel::crypt::encrypt_string(TOTP_SECRET)?;
    let meta = json!({ "algorithm": "sha1" });
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'totp', 'Authenticator app', {secret}, {meta}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

/// The authenticator app's code for the 30 second step `offset` steps from
/// now on the application's clock, worked out here from RFC 6238 rather
/// than with the crate's own code.
pub fn code(offset: i64) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let step = laravel::now().timestamp().as_second().div_euclid(30) + offset;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(b"12345678901234567890").unwrap();
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let at = usize::from(digest[19] & 0x0f);
    let binary = u32::from_be_bytes([
        digest[at] & 0x7f,
        digest[at + 1],
        digest[at + 2],
        digest[at + 3],
    ]);

    format!("{:06}", binary % 1_000_000)
}

/// Give the user an authenticator app with its own digest and base32
/// secret. Returns its ID.
pub async fn totp_with(id: i64, algorithm: &str, secret: &str) -> laravel::Result<String> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let secret = laravel::crypt::encrypt_string(secret)?;
    let meta = json!({ "algorithm": algorithm });
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'totp', 'Authenticator app', {secret}, {meta}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

/// A code for the step `offset` steps from now, for a key and digest,
/// worked out here from RFC 6238 rather than with the crate's own code.
pub fn code_for(algorithm: &str, key: &[u8], offset: i64) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    fn digest<M: Mac + KeyInit>(key: &[u8], step: i64) -> Vec<u8> {
        let mut mac = <M as KeyInit>::new_from_slice(key).unwrap();
        mac.update(&step.to_be_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    let step = laravel::now().timestamp().as_second().div_euclid(30) + offset;
    let digest = match algorithm {
        "sha256" => digest::<Hmac<sha2::Sha256>>(key, step),
        "sha512" => digest::<Hmac<sha2::Sha512>>(key, step),
        _ => digest::<Hmac<sha1::Sha1>>(key, step),
    };
    let at = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        digest[at] & 0x7f,
        digest[at + 1],
        digest[at + 2],
        digest[at + 3],
    ]);

    format!("{:06}", binary % 1_000_000)
}

/// The keyed hash the PHP package keeps a recovery code under, made with
/// `key`.
pub fn recovery_hash(key: &[u8], code: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, key)
        .expand(b"keyring:recovery-codes", &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(code.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// Give the user a set of recovery codes with this secret (a JSON list of
/// hashes). Returns its ID.
pub async fn recovery_set(id: i64, hashes: &[String]) -> laravel::Result<String> {
    let secret = laravel::crypt::encrypt_string(&serde_json::to_string(hashes)?)?;
    let row = laravel::str::ulid().to_string().to_lowercase();
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'recovery', 'Recovery codes', {secret}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

/// Give the user a set of recovery codes, and return them.
pub async fn recovery_codes(id: i64) -> laravel::Result<Vec<String>> {
    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let set = laravel_keyring::RecoveryCodes::generate(&encrypter)?;
    let secret = laravel::crypt::encrypt_string(&set.secret)?;
    let row = laravel::str::ulid().to_string().to_lowercase();
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'recovery', 'Recovery codes', {secret}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(set.codes)
}

/// Make `keyring_sessions` refuse an `INSERT` or `UPDATE` of a row the
/// condition holds for, as a registry that's gone away would: a trigger
/// called `name`, in the database's own dialect. The condition reads the
/// row as `NEW`.
///
/// On MySQL creating a trigger commits the test's transaction, and
/// Laravel for Rust rebuilds the database before the next test borrows it.
pub async fn refuse_sessions(name: &str, event: &str, when: &str) -> laravel::Result<()> {
    refuse("keyring_sessions", name, event, when).await
}

/// [`refuse_sessions`], for any of Keyring's tables.
pub async fn refuse(table: &str, name: &str, event: &str, when: &str) -> laravel::Result<()> {
    let statements = match database::driver() {
        database::Driver::Sqlite => vec![format!(
            "CREATE TRIGGER {name} BEFORE {event} ON {table} WHEN {when}
            BEGIN SELECT RAISE(ABORT, 'the registry is down'); END"
        )],
        database::Driver::Postgres => vec![
            format!(
                "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql
                AS $$ BEGIN RAISE EXCEPTION 'the registry is down'; END $$"
            ),
            format!(
                "CREATE TRIGGER {name} BEFORE {event} ON {table}
                FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION {name}()"
            ),
        ],
        database::Driver::MySql => vec![format!(
            "CREATE TRIGGER {name} BEFORE {event} ON {table} FOR EACH ROW
            BEGIN IF {when} THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'the registry is down'; END IF; END"
        )],
    };

    for statement in statements {
        ddl(statement).await?;
    }

    Ok(())
}

/// Remove a trigger [`refuse_sessions`] added.
pub async fn accept_sessions(name: &str) -> laravel::Result<()> {
    accept("keyring_sessions", name).await
}

/// Remove a trigger [`refuse`] added.
pub async fn accept(table: &str, name: &str) -> laravel::Result<()> {
    let statement = match database::driver() {
        database::Driver::Postgres => format!("DROP TRIGGER {name} ON {table}"),
        database::Driver::Sqlite | database::Driver::MySql => format!("DROP TRIGGER {name}"),
    };

    ddl(statement).await
}

/// Change the schema in the test's transaction. Unprepared, as MySQL can't
/// prepare a trigger. MySQL commits the transaction before the change, and
/// everything after it would commit as it ran, which the application's own
/// transactions, savepoints in the test's, can't do: so a transaction
/// starts again for them.
async fn ddl(statement: String) -> laravel::Result<()> {
    let connection = db::default_connection()?;
    connection
        .query(db::AssertSqlSafe(statement))
        .unprepared()
        .await?;

    if database::driver() == database::Driver::MySql {
        connection.query("START TRANSACTION").unprepared().await?;
    }

    Ok(())
}

/// A lowercase Crockford-base32 ULID from its millisecond timestamp and 80-bit payload.
pub fn ulid_from_parts(millisecond: u64, random: u128) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let value = (u128::from(millisecond) << 80) | (random & ((1 << 80) - 1));
    let mut out = [0_u8; 26];
    for (index, slot) in out.iter_mut().enumerate() {
        let shift = (25 - index) * 5;
        *slot = ALPHABET[((value >> shift) & 0x1f) as usize];
    }

    String::from_utf8(out.to_vec()).expect("Crockford base32 is ASCII")
}

/// One browser: it keeps the cookies each answer sets, and sends a user
/// agent of its own.
pub struct Browser<'a> {
    app: &'a Application,
    user_agent: String,
    last: Option<TestResponse>,
    /// Every cookie the browser holds, by name, as the application gave it
    /// (decrypted): a cookie stays until an answer replaces or removes it,
    /// not only for the request after the answer that set it.
    jar: Vec<(String, String)>,
}

impl<'a> Browser<'a> {
    pub fn new(app: &'a Application, user_agent: &str) -> Self {
        Self {
            app,
            user_agent: user_agent.to_owned(),
            last: None,
            jar: Vec::new(),
        }
    }

    /// The cookie the browser holds under this name.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.jar
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every cookie the browser holds, by name.
    pub fn cookies(&self) -> Vec<(String, String)> {
        self.jar.clone()
    }

    /// Hold a cookie, as a browser given it some other way would: copied
    /// from another, or kept from before.
    pub fn hold(&mut self, name: &str, value: &str) {
        self.jar.retain(|(held, _)| held != name);
        self.jar.push((name.to_owned(), value.to_owned()));
    }

    /// Drop a cookie, as a browser whose session cookie ran out does.
    pub fn drop_cookie(&mut self, name: &str) {
        self.jar.retain(|(held, _)| held != name);
    }

    /// Keep the cookies an answer set, and drop the ones it removed.
    fn keep(&mut self, response: &TestResponse) {
        for header in response.headers().get_all("set-cookie") {
            let Ok(header) = header.to_str() else {
                continue;
            };
            let mut parts = header.split(';').map(str::trim);
            let Some((name, value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
                continue;
            };
            let removed = value.is_empty()
                || parts.any(|attribute| {
                    let attribute = attribute.to_ascii_lowercase();
                    attribute
                        .strip_prefix("max-age=")
                        .is_some_and(|age| age.parse::<i64>().is_ok_and(|age| age <= 0))
                        || attribute.starts_with("expires=") && attribute.contains("1970")
                });

            self.jar.retain(|(held, _)| held != name);

            if !removed && let Some(value) = response.cookie(name) {
                self.jar.push((name.to_owned(), value));
            }
        }
    }

    pub async fn get(&mut self, uri: &str) -> &TestResponse {
        let request = self.app.get(uri);
        self.send(request).await
    }

    pub async fn post(&mut self, uri: &str, body: Value) -> &TestResponse {
        let request = self.app.post(uri).json(body);
        self.send(request).await
    }

    pub async fn put(&mut self, uri: &str, body: Value) -> &TestResponse {
        let request = self.app.put(uri).json(body);
        self.send(request).await
    }

    pub async fn delete(&mut self, uri: &str) -> &TestResponse {
        let request = self.app.delete(uri);
        self.send(request).await
    }

    pub async fn delete_with(&mut self, uri: &str, body: Value) -> &TestResponse {
        let request = self.app.delete(uri).json(body);
        self.send(request).await
    }

    /// The last answer the browser got.
    pub fn last(&self) -> &TestResponse {
        self.last.as_ref().expect("the browser has sent a request")
    }

    /// The session cookie the last answer set, as the browser holds it: a
    /// copy of it is a stolen session.
    pub fn session_cookie(&self) -> String {
        self.last()
            .cookie(&laravel::config().session.cookie)
            .expect("the last answer set the session cookie")
    }

    pub async fn sign_in(&mut self, email: &str, password: &str) -> &TestResponse {
        self.post("/login", json!({ "email": email, "password": password }))
            .await
    }

    pub async fn send(&mut self, request: TestRequest) -> &TestResponse {
        self.send_for_page(request.header("accept", "application/json"))
            .await
    }

    /// Send a request as a browser asks for a page, without asking for
    /// JSON.
    pub async fn send_for_page(&mut self, request: TestRequest) -> &TestResponse {
        let mut request = request.header("user-agent", &self.user_agent);

        for (name, value) in &self.jar {
            request = request.cookie(name, value);
        }

        let response = request.await;
        self.keep(&response);

        self.last.insert(response)
    }

    /// Whether the browser is signed in, asked as a frontend would.
    pub async fn signed_in(&mut self) -> bool {
        let status = self.get("/user/sessions").await.status();
        assert!(
            status == 200 || status == 401,
            "the sessions list answered {status}"
        );

        status == 200
    }
}
