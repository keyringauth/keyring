//! The starter kit's own routes: who reaches the dashboard and the settings
//! pages, and what registering checks. Keyring's routes have the crate's
//! own tests and the contract suite.

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;

use keyring_starter_kit::users::{User, Users};

fn configured(require_second_factor: bool) -> ApplicationBuilder {
    keyring_starter_kit::configure(
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs([
                ("DB_CONNECTION", "sqlite"),
                ("DATABASE_URL", "sqlite::memory:"),
                (
                    "REQUIRE_SECOND_FACTOR",
                    if require_second_factor {
                        "true"
                    } else {
                        "false"
                    },
                ),
            ]),
    )
    .refresh_database()
}

/// As it starts: a second factor for everyone.
fn app() -> Application {
    configured(true).create()
}

/// With `REQUIRE_SECOND_FACTOR=false`.
fn optional_second_factor() -> Application {
    configured(false).create()
}

/// Registration that signs new users in straight away, before they've
/// verified their address: then the app's own pages send them to verify
/// it.
fn signing_in_unverified_users() -> Application {
    configured(false)
        .with_config(|config, _| {
            let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
            keyring.registration.reveal_taken = true;
            keyring.registration.verified_before_sign_in = false;
        })
        .create()
}

/// A user, with their address verified or not.
async fn user(email: &str, verified: bool) -> laravel::Result<User> {
    let hash = laravel::hash::make("correct horse battery staple").await?;
    let (hash, now) = (hash.as_str(), keyring_starter_kit::users::now());
    let verified_at = verified.then_some(now.clone());

    db::query!(
        "INSERT INTO users (name, email, email_verified_at, password, created_at, updated_at)
        VALUES ('Taylor', {email}, {verified_at}, {hash}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Users
        .find_for_login(email)
        .await?
        .expect("the user was just added"))
}

/// Give the user an authenticator app, as adding one leaves it: their
/// second factor.
async fn enrolled(user: &User) -> laravel::Result<()> {
    let (row, id) = (laravel::str::ulid().to_string().to_lowercase(), user.id);
    let kind = "App\\Models\\User";
    let secret = laravel::crypt::encrypt_string("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")?;
    let meta = json!({ "algorithm": "sha1" });
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'totp', 'Authenticator app', {secret}, {meta}, true,
            {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

/// An Inertia visit, with the asset version the app has, so it isn't sent
/// for a full page load instead.
async fn visit(app: &Application, path: &str, user: &User) -> TestResponse {
    let first = app
        .get(path)
        .acting_as(user)
        .header("x-inertia", "true")
        .await;
    let Some(version) = first.header("x-inertia-version").map(str::to_owned) else {
        return first;
    };

    app.get(path)
        .acting_as(user)
        .header("x-inertia", "true")
        .header("x-inertia-version", version)
        .await
}

#[laravel::test(app = app)]
async fn a_guest_is_sent_to_the_login_page(app: Application) -> laravel::Result<()> {
    for path in [
        "/dashboard",
        "/settings/profile",
        "/settings/password",
        "/settings/security",
        "/settings/sessions",
    ] {
        app.get(path).await.assert_redirect_to("/login");
    }

    // A JSON request gets a 401 instead.
    app.get("/dashboard")
        .header("accept", "application/json")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_who_hasnt_verified_their_address_is_signed_out(
    app: Application,
) -> laravel::Result<()> {
    // As registration hides who has an account, Keyring signs them out:
    // they sign in from the browser that opened the link, which verifies.
    let user = user("unverified@example.com", false).await?;

    app.get("/dashboard")
        .acting_as(&user)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = signing_in_unverified_users)]
async fn a_user_who_hasnt_verified_their_address_is_sent_to_verify_it(
    app: Application,
) -> laravel::Result<()> {
    let user = user("unverified@example.com", false).await?;

    for path in ["/dashboard", "/settings/profile", "/settings/security"] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_redirect_to("/email/verify");
    }

    app.get("/dashboard")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(403);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_verified_user_reaches_the_dashboard_and_profile(
    app: Application,
) -> laravel::Result<()> {
    let user = user("verified@example.com", true).await?;
    enrolled(&user).await?;

    for (path, component) in [
        ("/dashboard", "dashboard"),
        ("/settings/profile", "settings/profile"),
    ] {
        visit(&app, path, &user)
            .await
            .assert_ok()
            .assert_json_path("component", component)
            .assert_json_path("props.auth.user.email", "verified@example.com");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn the_settings_that_change_how_a_user_signs_in_ask_for_a_fresh_verification(
    app: Application,
) -> laravel::Result<()> {
    // Signed in with nothing Keyring checked in this session, as when the
    // last verification has run out.
    let user = user("stale@example.com", true).await?;
    enrolled(&user).await?;

    for path in [
        "/settings/password",
        "/settings/security",
        "/settings/sessions",
    ] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_redirect_contains("/confirm");

        app.get(path)
            .acting_as(&user)
            .header("accept", "application/json")
            .await
            .assert_status(423);
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_without_a_second_factor_is_sent_to_add_one(
    app: Application,
) -> laravel::Result<()> {
    let user = user("password-only@example.com", true).await?;

    for path in ["/dashboard", "/settings/profile", "/settings/password"] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_redirect_to("/settings/security");
    }

    app.get("/dashboard")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first")
        .assert_json_path("redirect", "/settings/security");

    // The page they're sent to is let through, to its own fresh
    // verification.
    app.get("/settings/security")
        .acting_as(&user)
        .await
        .assert_redirect_contains("/confirm");

    Ok(())
}

#[laravel::test(app = optional_second_factor)]
async fn with_the_switch_off_a_password_is_enough(app: Application) -> laravel::Result<()> {
    let user = user("password-only@example.com", true).await?;

    visit(&app, "/dashboard", &user)
        .await
        .assert_ok()
        .assert_json_path("component", "dashboard");

    Ok(())
}

#[laravel::test(app = app)]
async fn registering_refuses_an_address_that_isnt_one(app: Application) -> laravel::Result<()> {
    for email in [
        "taylor@example.com, other@example.com",
        "taylor @example.com",
        "taylor@exa@mple.com",
        "Taylor <taylor@example.com>",
        "taylor@example.com;",
        "taylor\u{7}@example.com",
    ] {
        app.post("/register")
            .header("accept", "application/json")
            .json(json!({
                "name": "Taylor",
                "email": email,
                "password": "correct horse battery staple",
                "password_confirmation": "correct horse battery staple",
            }))
            .await
            .assert_status(422)
            .assert_json_path(
                "errors.email.0",
                "The email field must be a valid email address.",
            );
    }

    Ok(())
}
