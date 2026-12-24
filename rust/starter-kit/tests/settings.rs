//! The starter kit's own settings, from the environment:
//! `PASSWORD_SIGN_IN`, `EMAIL_SIGN_IN` and `LAST_LOGIN_METHOD`.

use laravel::Application;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;

use keyring_starter_kit::users::{User, Users};
use laravel::auth::UserProvider;

/// The app with the settings given, on top of the kit's defaults, and no
/// second factor needed.
fn configured(settings: &[(&'static str, &'static str)]) -> ApplicationBuilder {
    let mut envs = vec![
        ("DB_CONNECTION", "sqlite"),
        ("DATABASE_URL", "sqlite::memory:"),
        ("REQUIRE_SECOND_FACTOR", "false"),
        ("PASSWORD_SIGN_IN", "true"),
        ("EMAIL_SIGN_IN", "false"),
        ("LAST_LOGIN_METHOD", "false"),
    ];
    envs.extend_from_slice(settings);

    keyring_starter_kit::configure(
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs(envs),
    )
    .refresh_database()
}

fn defaults() -> Application {
    configured(&[]).create()
}

fn email_sign_in() -> Application {
    configured(&[("EMAIL_SIGN_IN", "true")]).create()
}

fn last_login_method() -> Application {
    configured(&[("LAST_LOGIN_METHOD", "true")]).create()
}

fn passwordless() -> Application {
    configured(&[("PASSWORD_SIGN_IN", "false"), ("EMAIL_SIGN_IN", "true")]).create()
}

/// Without passwords, and a second factor for everyone.
fn passwordless_with_a_second_factor() -> Application {
    configured(&[
        ("PASSWORD_SIGN_IN", "false"),
        ("EMAIL_SIGN_IN", "true"),
        ("REQUIRE_SECOND_FACTOR", "true"),
    ])
    .create()
}

/// Give the user a sign-in method of `factor`, confirmed, with the columns
/// given. Its secret or key is never checked: it's here for what the user
/// has, not to sign in with.
async fn add_authenticator(
    user: &User,
    factor: &str,
    secret: Option<String>,
    credential_id: Option<String>,
) -> laravel::Result<()> {
    let (row, id) = (laravel::str::ulid().to_string().to_lowercase(), user.id);
    let kind = "App\\Models\\User";
    let public_key = credential_id.as_ref().map(|_| "{}");
    let meta = json!({ "algorithm": "sha1" });
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, credential_id,
                public_key, meta, is_default, confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, {factor}, 'Mine', {secret}, {credential_id}, {public_key},
            {meta}, true, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

/// The login page, as an Inertia visit with the app's asset version.
async fn login_page(app: &Application) -> TestResponse {
    let first = app.get("/login").header("x-inertia", "true").await;
    let Some(version) = first.header("x-inertia-version").map(str::to_owned) else {
        return first;
    };

    app.get("/login")
        .header("x-inertia", "true")
        .header("x-inertia-version", version)
        .await
}

/// A user with a verified address and a password.
async fn verified_user(email: &str) -> laravel::Result<User> {
    let hash = laravel::hash::make("correct horse battery staple").await?;
    let (hash, now) = (hash.as_str(), keyring_starter_kit::users::now());

    db::query!(
        "INSERT INTO users (name, email, email_verified_at, password, created_at, updated_at)
        VALUES ('Taylor', {email}, {now}, {hash}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Users
        .find_for_login(email)
        .await?
        .expect("the user was just added"))
}

#[laravel::test(app = defaults)]
async fn by_default_users_sign_in_with_a_password_and_not_an_emailed_code(
    app: Application,
) -> laravel::Result<()> {
    login_page(&app)
        .await
        .assert_ok()
        .assert_json_path("component", "auth/login")
        .assert_json_path("props.canSignInWithPassword", true)
        .assert_json_path("props.emailSignIn", serde_json::Value::Null)
        .assert_json_missing_path("props.lastLoginMethod")
        .assert_json_path("props.passwords", true);

    Ok(())
}

#[laravel::test(app = email_sign_in)]
async fn email_sign_in_puts_the_code_on_the_login_page(app: Application) -> laravel::Result<()> {
    login_page(&app)
        .await
        .assert_ok()
        .assert_json_path("props.canSignInWithPassword", true)
        .assert_json_path("props.emailSignIn.sent", false)
        .assert_json_path("props.emailSignIn.length", 8);

    Ok(())
}

#[laravel::test(app = last_login_method)]
async fn last_login_method_puts_the_method_on_the_login_page(
    app: Application,
) -> laravel::Result<()> {
    // Nothing's remembered in a browser that hasn't signed in yet.
    login_page(&app)
        .await
        .assert_ok()
        .assert_json_path("props.lastLoginMethod", serde_json::Value::Null);

    Ok(())
}

#[laravel::test]
async fn the_app_wont_start_without_passwords_or_email_sign_in() {
    let app = configured(&[("PASSWORD_SIGN_IN", "false")]).create();

    let error = app
        .boot()
        .await
        .expect_err("an app with no way in can't boot");

    assert!(error.to_string().contains("EMAIL_SIGN_IN"), "{error}");
}

#[laravel::test(app = passwordless)]
async fn without_passwords_there_are_no_password_routes_or_pages(
    app: Application,
) -> laravel::Result<()> {
    let user = verified_user("verified@example.com").await?;

    login_page(&app)
        .await
        .assert_ok()
        .assert_json_path("props.canSignInWithPassword", false)
        .assert_json_path("props.emailSignIn.sent", false)
        .assert_json_path("props.passwords", false);

    app.post("/login")
        .header("accept", "application/json")
        .json(
            json!({ "email": "verified@example.com", "password": "correct horse battery staple" }),
        )
        .await
        .assert_status(404);
    app.get("/settings/password")
        .acting_as(&user)
        .await
        .assert_status(404);
    app.put("/user/password")
        .acting_as(&user)
        .header("accept", "application/json")
        .json(json!({
            "current_password": "correct horse battery staple",
            "password": "saffron kettle orbit meadow",
            "password_confirmation": "saffron kettle orbit meadow",
        }))
        .await
        .assert_status(404);

    Ok(())
}

#[laravel::test(app = passwordless)]
async fn without_passwords_registering_takes_a_name_and_an_address(
    app: Application,
) -> laravel::Result<()> {
    app.post("/register")
        .header("accept", "application/json")
        .json(json!({ "name": "Taylor", "email": "taylor@example.com" }))
        .await
        .assert_successful();
    app.assert_database_has(
        "users",
        json!({ "email": "taylor@example.com", "password": null, "email_verified_at": null }),
    )
    .await;

    Ok(())
}

#[test]
fn email_sign_in_keeps_the_emailed_codes_own_settings() {
    use keyring_starter_kit::StarterKit;
    use laravel_keyring::KeyringConfig;
    use laravel_keyring::config::EmailCodes;

    let mut keyring = KeyringConfig::default();
    keyring.email_codes = Some(EmailCodes::as_extra_step().with_link());

    let settings = StarterKit {
        require_second_factor: true,
        password_sign_in: true,
        email_sign_in: true,
        last_login_method: false,
    };
    settings.configure_keyring(&mut keyring);

    let codes = keyring.email_codes.expect("emailed codes are on");
    assert!(codes.sign_in && codes.link, "{codes:?}");
}

#[laravel::test(app = passwordless_with_a_second_factor)]
async fn without_passwords_the_required_second_factor_is_a_passkey(
    app: Application,
) -> laravel::Result<()> {
    // An emailed code isn't a factor, so an authenticator app beside it is
    // one factor, not two.
    let totp = verified_user("totp@example.com").await?;
    let secret = laravel::crypt::encrypt_string("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")?;
    add_authenticator(&totp, "totp", Some(secret), None).await?;
    app.get("/dashboard")
        .acting_as(&totp)
        .await
        .assert_redirect_to("/settings/security");

    // A passkey that checks it's you is two on its own.
    let passkey = verified_user("passkey@example.com").await?;
    let credential = laravel::str::ulid().to_string().to_lowercase();
    add_authenticator(&passkey, "passkey", None, Some(credential)).await?;
    app.get("/dashboard").acting_as(&passkey).await.assert_ok();

    Ok(())
}

#[laravel::test(app = defaults)]
async fn with_passwords_registering_needs_one(app: Application) -> laravel::Result<()> {
    for form in [
        json!({ "name": "Taylor", "email": "taylor@example.com" }),
        json!({
            "name": "Taylor",
            "email": "taylor@example.com",
            "password": "",
            "password_confirmation": "",
        }),
    ] {
        app.post("/register")
            .header("accept", "application/json")
            .json(form)
            .await
            .assert_status(422)
            .assert_invalid(&["password"]);
    }
    app.assert_database_missing("users", json!({ "email": "taylor@example.com" }))
        .await;

    Ok(())
}

#[laravel::test(app = passwordless)]
async fn without_passwords_a_posted_password_is_ignored(app: Application) -> laravel::Result<()> {
    app.post("/register")
        .header("accept", "application/json")
        .json(json!({
            "name": "Taylor",
            "email": "taylor@example.com",
            "password": "saffron kettle orbit meadow",
            "password_confirmation": "saffron kettle orbit meadow",
        }))
        .await
        .assert_successful();
    app.assert_database_has(
        "users",
        json!({ "email": "taylor@example.com", "password": null }),
    )
    .await;

    Ok(())
}
