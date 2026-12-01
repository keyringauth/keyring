//! Registration, password resets, password changes and holds, for what the
//! contract suite can't reach: links and holds the PHP package stored,
//! registration that says when an address is taken, and what a change or a
//! reset leaves in the tables.

mod support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{Browser, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";
const NEW_PASSWORD: &str = "saffron kettle orbit meadow";

/// A reset token, and its hash as the PHP package's broker stores it:
/// `password_hash()` with bcrypt, made by PHP.
const TOKEN: &str = "2f1b9a6c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd";
const TOKEN_HASH: &str = "$2y$04$iGWzEZKt50aDYRUVMHZ5VeveUAAirOLfAs6nsTMcV3Bk7T4irbc92";

fn resets() -> Application {
    let app = support::configure(|keyring| {
        keyring.features.reset_passwords = true;
        keyring.features.update_passwords = true;
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(1);
    })
    .create();
    app.freeze_second();
    app
}

fn revealing() -> Application {
    support::configure(|keyring| {
        keyring.features.registration = true;
        keyring.registration.reveal_taken = true;
    })
    .create()
}

/// Store a reset link for the address as the PHP side does, made `ago`
/// seconds before now.
async fn php_reset_link(email: &str, ago: i64) -> laravel::Result<()> {
    // As a civil time, which binds as the column's own type on every
    // database, and as `Y-m-d H:i:s` on SQLite.
    let made = laravel::time::tz::Offset::UTC.to_datetime(
        laravel::time::Timestamp::from_second(laravel::now().timestamp().as_second() - ago)
            .unwrap(),
    );

    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({email}, {TOKEN_HASH}, {made})"
    )
    .insert()
    .await?;

    Ok(())
}

fn reset_form(password: &str) -> serde_json::Value {
    json!({ "token": TOKEN, "email": EMAIL, "password": password, "password_confirmation": password })
}

async fn the_user() -> laravel::Result<User> {
    use laravel::auth::UserProvider;

    Ok(Users.find_for_login(EMAIL).await?.expect("the user"))
}

#[laravel::test(app = resets)]
async fn a_reset_link_the_php_package_stored_resets_the_password_once(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    php_reset_link(EMAIL, 60).await?;
    let mut signed_in = Browser::new(&app, "Browser 1");
    signed_in.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_ok()
        .assert_json_path("status", "password-reset")
        .assert_json_path("page", "login");

    // Signed out everywhere, and the link is used up.
    assert!(!signed_in.signed_in().await);
    let left = db::query!("SELECT COUNT(*) FROM password_reset_tokens")
        .scalar::<i64>()
        .await?;
    assert_eq!(left, Some(0));

    Browser::new(&app, "Browser 3")
        .sign_in(EMAIL, NEW_PASSWORD)
        .await
        .assert_ok();

    let reason = db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL ORDER BY authenticated_at LIMIT 1"
    )
    .scalar::<String>()
    .await?;
    assert_eq!(reason.as_deref(), Some("password_reset"));

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_reset_link_older_than_an_hour_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    php_reset_link(EMAIL, 61 * 60).await?;

    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.email.0", "This password reset token is invalid.");

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_reset_lifts_the_lock_failures_in_a_row_put_on_the_password(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The cap of one failure in a row: the password is refused from now on.
    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(429);

    php_reset_link(EMAIL, 0).await?;
    browser
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_ok();

    browser.sign_in(EMAIL, NEW_PASSWORD).await.assert_ok();

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_change_lifts_a_hold_and_keeps_the_password_it_was_placed_over(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let before = the_user().await?.password.expect("a password");
    assert!(
        laravel_keyring::require_password_change(&the_user().await?, Some("Found in a breach"))
            .await?
    );
    assert!(laravel_keyring::requires_password_change(&the_user().await?).await?);
    assert_eq!(
        laravel_keyring::password_change_reason(&the_user().await?)
            .await?
            .as_deref(),
        Some("Found in a breach")
    );

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.get("/user/sessions").await.assert_forbidden();

    browser
        .put(
            "/user/password",
            json!({
                "current_password": PASSWORD,
                "password": NEW_PASSWORD,
                "password_confirmation": NEW_PASSWORD,
            }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "password-updated");

    assert!(!laravel_keyring::requires_password_change(&the_user().await?).await?);
    let kept =
        db::query!("SELECT password FROM keyring_password_holds WHERE lifted_at IS NOT NULL")
            .scalar::<String>()
            .await?;
    assert_eq!(kept.as_deref(), Some(before.as_str()));
    browser.get("/user/sessions").await.assert_ok();

    // A reset back to it goes through, and puts the hold back in force.
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(PASSWORD))
        .await
        .assert_ok();
    assert!(laravel_keyring::requires_password_change(&the_user().await?).await?);

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_user_without_a_password_is_never_held(_app: Application) -> laravel::Result<()> {
    support::user_without_password(EMAIL).await?;

    assert!(!laravel_keyring::require_password_change(&the_user().await?, None).await?);
    assert!(!laravel_keyring::requires_password_change(&the_user().await?).await?);

    Ok(())
}

#[laravel::test(app = revealing)]
async fn registration_that_says_when_an_address_is_taken_signs_new_users_in(
    app: Application,
) -> laravel::Result<()> {
    let form =
        json!({ "email": EMAIL, "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD });
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/register", form.clone())
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    Browser::new(&app, "Browser 2")
        .post("/register", form)
        .await
        .assert_unprocessable()
        .assert_json_path("errors.email.0", "The email has already been taken.");

    Ok(())
}

#[laravel::test(app = support::app)]
async fn the_flows_are_only_there_once_they_are_turned_on(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/register").await.assert_not_found();
    browser.get("/forgot-password").await.assert_not_found();
    browser
        .get("/login")
        .await
        .assert_json_path("props.canRegister", false)
        .assert_json_path("props.canResetPassword", false);

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_first_password_set_from_a_session_is_dated_until_a_reset(
    app: Application,
) -> laravel::Result<()> {
    let id = support::user_without_password(EMAIL).await?;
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
            json!({ "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD }),
        )
        .await
        .assert_ok();

    // Whoever holds the session could have chosen it, so it isn't
    // established until it's had a while.
    let set_at = || async {
        db::query!("SELECT password_set_at FROM keyring_sign_in_changes")
            .scalar::<Option<laravel::time::Timestamp>>()
            .await
            .map(Option::flatten)
    };
    assert!(set_at().await?.is_some());

    // A reset proves the address, and with it whoever chose the password.
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(PASSWORD))
        .await
        .assert_ok();
    assert!(set_at().await?.is_none());

    Ok(())
}
