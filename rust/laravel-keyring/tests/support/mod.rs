//! An application with Keyring for the integration tests: users in a
//! `users` table, an in-memory SQLite database migrated for each test, and
//! the memory cache and session drivers.

#![allow(dead_code, reason = "each test file uses some of the helpers")]

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{Request, StatusCode};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};
use serde::Deserialize;
use serde_json::{Value, json};

pub const PASSWORD: &str = "correct horse battery staple";

/// The morph class the tests' authenticators are stored under.
pub const MORPH_CLASS: &str = "App\\Models\\User";

#[derive(Clone, db::FromRow)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub password: Option<PasswordHash>,
    pub remember_token: Option<String>,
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

pub fn app() -> Application {
    configure(|_| {}).create()
}

/// The application with Keyring's config changed.
pub fn configure(keyring: impl FnOnce(&mut KeyringConfig) + 'static) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_providers(|providers| {
            providers.add(KeyringServiceProvider::<Users>::new());
        })
        .with_config(move |config, _| {
            let config = config.section_mut::<KeyringConfig>();
            // Refusals answer at once: what the timebox hides isn't under test.
            config.timebox = std::time::Duration::ZERO;
            keyring(config);
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Users) });
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_migrations(db::migrations!("tests/support/migrations"))
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/own-login", own_login);
            });
        })
        .refresh_database()
}

#[derive(Deserialize)]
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

/// Give the user a confirmed authenticator app, stored under `kind`.
pub async fn totp(id: i64, kind: &str) -> laravel::Result<()> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let (confirmed, now) = (laravel::now(), laravel::now());

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'totp', 'Authenticator app', {confirmed}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

/// One browser: it keeps the cookies each answer sets, and sends a user
/// agent of its own.
pub struct Browser<'a> {
    app: &'a Application,
    user_agent: String,
    last: Option<TestResponse>,
}

impl<'a> Browser<'a> {
    pub fn new(app: &'a Application, user_agent: &str) -> Self {
        Self {
            app,
            user_agent: user_agent.to_owned(),
            last: None,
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

    pub async fn sign_in(&mut self, email: &str, password: &str) -> &TestResponse {
        self.post("/login", json!({ "email": email, "password": password }))
            .await
    }

    pub async fn send(&mut self, request: TestRequest) -> &TestResponse {
        let mut request = request
            .header("accept", "application/json")
            .header("user-agent", &self.user_agent);

        if let Some(last) = &self.last {
            request = request.with_cookies_from(last);
        }

        self.last.insert(request.await)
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
