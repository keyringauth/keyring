//! Apps and users without passwords: the password factor off, the
//! application's `allow_passwords_when()`, and registering without a
//! password, as the PHP package's `Keyring::allowPasswordsWhen()` and its
//! registration with `EmailCode::asSignIn()`.

use crate::support;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::testing::prelude::*;
use laravel::validation::InvalidInput;
use laravel_keyring::config::EmailCodes;
use laravel_keyring::{CreatesNewUsers, Input};
use serde_json::Value;

use self::support::{Browser, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";

/// No password factor, codes that sign in, and every flow that deals in
/// passwords turned on.
fn passwordless() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.factors.password = false;
            keyring.email_codes = Some(EmailCodes::as_sign_in());
            keyring.features.registration = true;
            // Without email verification here, registration says when an
            // address is taken.
            keyring.registration.reveal_taken = true;
            keyring.features.reset_passwords = true;
            keyring.features.update_passwords = true;
        },
        |provider| provider.create_users_using(WithoutPasswords),
    )
    .create();
    app.freeze_second();
    app
}

/// Registration without the password factor, and no way to sign in by
/// email.
fn no_way_in() -> Application {
    support::configure_with(
        |keyring| {
            keyring.factors.password = false;
            keyring.features.registration = true;
            keyring.registration.reveal_taken = true;
        },
        |provider| provider.create_users_using(WithoutPasswords),
    )
    .create()
}

/// Passwords for everyone but addresses at nopasswords.test.
fn some_without() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            keyring.features.update_passwords = true;
            keyring.limits.per_account = 100;
        },
        |provider| {
            provider.allow_passwords_when(|user: &User| !user.email.ends_with("@nopasswords.test"))
        },
    )
    .create();
    app.freeze_second();
    app
}

/// A registration action that takes an address alone.
struct WithoutPasswords;

impl CreatesNewUsers<User> for WithoutPasswords {
    async fn validate(&self, input: Input) -> laravel::Result<Input> {
        match input.get("email").and_then(Value::as_str) {
            Some(email) if !email.is_empty() => Ok(input),
            _ => Err(InvalidInput::new()
                .with("email", "The email field is required.")
                .into()),
        }
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let email = input["email"].as_str().unwrap_or_default().to_lowercase();

        db::query!("INSERT INTO users (email) VALUES ({email})")
            .insert()
            .await?;

        Users
            .find_for_login(&email)
            .await?
            .ok_or_else(|| laravel::Error::msg("the new user wasn't saved"))
    }
}

#[laravel::test(app = passwordless)]
async fn without_the_password_factor_nothing_saves_one(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/forgot-password").await.assert_not_found();
    browser
        .post("/reset-password", json!({}))
        .await
        .assert_not_found();
    browser
        .put("/user/password", json!({}))
        .await
        .assert_not_found();
    browser
        .delete_with("/user/password", json!({}))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = passwordless)]
async fn the_login_page_says_there_are_no_passwords_and_email_sign_in_is_on(
    app: Application,
) -> laravel::Result<()> {
    let page = Browser::new(&app, "Browser 1").get("/login").await.json();

    assert_eq!(page["props"]["canResetPassword"], false);
    assert_eq!(page["props"]["canSignInWithPassword"], false);
    assert_eq!(
        page["props"]["emailSignIn"],
        json!({ "length": 8, "sent": false, "expiresAt": null })
    );

    Ok(())
}

#[laravel::test(app = support::app)]
async fn the_login_page_has_no_email_sign_in_unless_its_on(
    app: Application,
) -> laravel::Result<()> {
    let page = Browser::new(&app, "Browser 1").get("/login").await.json();

    assert_eq!(page["props"]["emailSignIn"], Value::Null);
    assert_eq!(page["props"]["canSignInWithPassword"], true);

    Ok(())
}

#[laravel::test(app = passwordless)]
async fn registering_takes_no_password(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    // Signed in straight away with nothing proved, as for any action that
    // saves no password.
    browser
        .post("/register", json!({ "email": EMAIL }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    let saved = Users.find_for_login(EMAIL).await?.expect("the new user");
    assert!(saved.password.is_none());

    Ok(())
}

#[laravel::test(app = no_way_in)]
async fn registering_without_passwords_or_email_sign_in_saves_nobody(
    app: Application,
) -> laravel::Result<()> {
    Browser::new(&app, "Browser 1")
        .post("/register", json!({ "email": EMAIL }))
        .await
        .assert_status(500);

    assert!(Users.find_for_login(EMAIL).await?.is_none());

    Ok(())
}

#[laravel::test(app = some_without)]
async fn a_password_the_app_refuses_fails_as_a_wrong_one(app: Application) -> laravel::Result<()> {
    user("ada@nopasswords.test").await?;
    user(EMAIL).await?;

    Browser::new(&app, "Browser 1")
        .sign_in("ada@nopasswords.test", PASSWORD)
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_credentials");
    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = some_without)]
async fn a_user_the_app_refuses_a_password_cant_set_or_be_held_over_one(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("ada@nopasswords.test").await?;
    let ada = Users.find(&id).await?.expect("the user");

    assert!(!laravel_keyring::allows_password(&ada));
    assert!(!laravel_keyring::has_password(&ada));
    assert!(!laravel_keyring::require_password_change(&ada, None).await?);

    Ok(())
}

#[laravel::test(app = some_without)]
async fn a_reset_link_is_refused_for_a_user_the_app_refuses_a_password(
    app: Application,
) -> laravel::Result<()> {
    user("ada@nopasswords.test").await?;
    let before = db::query!("SELECT password FROM users WHERE email = 'ada@nopasswords.test'")
        .scalar::<String>()
        .await?;
    crate::accounts::php_reset_link("ada@nopasswords.test", 0).await?;
    let mut form = crate::accounts::reset_form("saffron kettle orbit meadow");
    form["email"] = json!("ada@nopasswords.test");

    Browser::new(&app, "Browser 1")
        .post("/reset-password", form)
        .await
        .assert_unprocessable()
        .assert_json_path("errors.email.0", "This password reset token is invalid.");

    let after = db::query!("SELECT password FROM users WHERE email = 'ada@nopasswords.test'")
        .scalar::<String>()
        .await?;
    assert_eq!(before, after);

    Ok(())
}

#[laravel::test(app = some_without)]
async fn a_user_the_app_refuses_a_password_cant_change_it(app: Application) -> laravel::Result<()> {
    let id = user("ada@nopasswords.test").await?;
    let mut key = support::passkey::VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    browser
        .put(
            "/user/password",
            json!({ "password": "saffron kettle orbit meadow", "password_confirmation": "saffron kettle orbit meadow" }),
        )
        .await
        .assert_not_found();
    browser
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = some_without)]
async fn taking_away_a_password_the_account_didnt_count_on_starts_no_freeze(
    _app: Application,
) -> laravel::Result<()> {
    let changed = async || {
        db::query!("SELECT changed_at FROM keyring_sign_in_changes")
            .scalar::<Option<laravel::time::Timestamp>>()
            .await
            .map(Option::flatten)
    };
    let id = user("ada@nopasswords.test").await?;
    let ada = Users.find(&id).await?.expect("the user");

    assert!(laravel_keyring::force_remove_password(&ada).await?);
    assert!(changed().await?.is_none());

    // One it counted on does.
    let id = user("taylor@example.test").await?;
    let taylor = Users.find(&id).await?.expect("the user");

    assert!(laravel_keyring::force_remove_password(&taylor).await?);
    assert!(changed().await?.is_some());

    Ok(())
}
