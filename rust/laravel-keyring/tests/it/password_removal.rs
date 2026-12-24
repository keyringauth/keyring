//! Removing the password: `DELETE /user/password`, the PHP package's
//! `PasswordChanges::remove()`, and `force_remove_password()`, its
//! `forceRemove()`. The contract suite covers the route's answers; these
//! cover what it leaves in the tables and the log.

use crate::support;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{Browser, MORPH_CLASS, PASSWORD, Users, passkey::VirtualPasskey, user};

const EMAIL: &str = "taylor@example.test";

fn changes() -> Application {
    let app = support::configure(|keyring| {
        keyring.features.update_passwords = true;
        keyring.features.reset_passwords = true;
        keyring.limits.per_account = 100;
    })
    .create();
    app.freeze_second();
    app
}

/// The user with a passkey the account has had for eight days, and a
/// browser signed in with it.
async fn with_passkey(app: &Application) -> laravel::Result<(i64, VirtualPasskey, Browser<'_>)> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let added = laravel::time::tz::Offset::UTC.to_datetime(
        laravel::time::Timestamp::from_second(
            laravel::now().timestamp().as_second() - 8 * 24 * 60 * 60,
        )
        .unwrap(),
    );
    db::query!("UPDATE keyring_authenticators SET created_at = {added}")
        .update()
        .await?;

    let mut browser = Browser::new(app, "Browser 1");
    sign_in_with(&mut browser, &mut key).await;

    Ok((id, key, browser))
}

async fn sign_in_with(browser: &mut Browser<'_>, key: &mut VirtualPasskey) {
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
}

async fn hash() -> laravel::Result<Option<String>> {
    Ok(
        db::query!("SELECT password FROM users WHERE email = {EMAIL}")
            .scalar::<Option<String>>()
            .await?
            .flatten(),
    )
}

/// The security log's entry types, oldest first.
async fn logged() -> laravel::Result<Vec<String>> {
    db::query!("SELECT type FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("type"))
        .collect()
}

async fn end_reasons() -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL AND replaced_by IS NULL"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("end_reason"))
    .collect()
}

#[laravel::test(app = changes)]
async fn removing_it_saves_no_hash_and_ends_the_other_sessions(
    app: Application,
) -> laravel::Result<()> {
    let (_, mut key, mut browser) = with_passkey(&app).await?;
    let mut elsewhere = Browser::new(&app, "Browser 2");
    sign_in_with(&mut elsewhere, &mut key).await;

    browser
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_ok()
        .assert_json_path("status", "password-removed")
        .assert_json_path("message", "Your password has been removed.");

    assert_eq!(hash().await?.as_deref(), Some(""));
    assert_eq!(end_reasons().await?, ["password_removed"]);
    assert!(browser.signed_in().await);
    assert!(!elsewhere.signed_in().await);
    assert!(logged().await?.contains(&"password_removed".to_owned()));

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_empty_hash_is_no_password(app: Application) -> laravel::Result<()> {
    db::query!("INSERT INTO users (email, password) VALUES ({EMAIL}, '')")
        .insert()
        .await?;
    let id = Users.find_for_login(EMAIL).await?.expect("the user").id;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    sign_in_with(&mut browser, &mut key).await;

    browser
        .delete_with("/user/password", json!({ "current_password": "" }))
        .await
        .assert_not_found();
    // A first password, which needs no current one.
    browser
        .put(
            "/user/password",
            json!({ "password": "saffron kettle orbit meadow", "password_confirmation": "saffron kettle orbit meadow" }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = changes)]
async fn its_refused_when_nothing_left_could_sign_in(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.password.0",
            "You need to keep at least one way to sign in that meets your account's security requirements.",
        );

    assert!(hash().await?.is_some_and(|hash| !hash.is_empty()));
    assert!(
        logged()
            .await?
            .contains(&"password_removal_refused".to_owned())
    );

    Ok(())
}

#[laravel::test(app = changes)]
async fn its_refused_while_a_new_passkey_settles_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    sign_in_with(&mut browser, &mut key).await;

    let answer = browser
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_unprocessable();

    assert_eq!(answer.json()["frozen"]["reason"], "new-authenticator");
    assert_eq!(answer.json()["frozen"]["skip"], json!([]));
    assert!(answer.json()["errors"]["password"][0].is_string());

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_wrong_current_password_is_an_invalid_proof(app: Application) -> laravel::Result<()> {
    let (_, _, mut browser) = with_passkey(&app).await?;

    browser
        .delete_with("/user/password", json!({ "current_password": "not it" }))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "invalid_proof")
        .assert_json_path("errors.current_password.0", "The password is incorrect.");

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_established_password_removed_starts_the_freeze_over(
    app: Application,
) -> laravel::Result<()> {
    let (_, _, mut browser) = with_passkey(&app).await?;

    browser
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_ok();

    let changed = db::query!("SELECT changed_at FROM keyring_sign_in_changes")
        .scalar::<Option<laravel::time::Timestamp>>()
        .await?
        .flatten();
    assert!(changed.is_some());

    Ok(())
}

#[laravel::test(app = changes)]
async fn the_app_can_take_it_away_whatever_is_left(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let taylor = Users.find(&id).await?.expect("the user");

    assert!(laravel_keyring::force_remove_password(&taylor).await?);

    assert_eq!(hash().await?.as_deref(), Some(""));
    assert!(!browser.signed_in().await);
    assert_eq!(end_reasons().await?, ["password_removed"]);
    assert!(logged().await?.contains(&"password_removed".to_owned()));

    Ok(())
}

#[laravel::test(app = changes)]
async fn taking_away_a_password_nobody_has_does_nothing(_app: Application) -> laravel::Result<()> {
    let id = support::user_without_password(EMAIL).await?;
    let taylor = Users.find(&id).await?.expect("the user");

    assert!(!laravel_keyring::force_remove_password(&taylor).await?);
    assert!(!logged().await?.contains(&"password_removed".to_owned()));

    Ok(())
}

#[laravel::test(app = changes)]
async fn removing_it_lifts_a_hold(app: Application) -> laravel::Result<()> {
    let (id, _, mut browser) = with_passkey(&app).await?;
    let taylor = Users.find(&id).await?.expect("the user");
    laravel_keyring::require_password_change(&taylor, None).await?;
    let kind = MORPH_CLASS;

    browser
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_ok();

    let held = db::query!(
        "SELECT COUNT(*) FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND lifted_at IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(held, Some(0));

    Ok(())
}

/// Hold the user with a passkey, then take the password away: they remove
/// it themselves, or the app forces it off. Returns their browser, signed in
/// with the passkey (signed out by a forced removal).
async fn held_then_removed(app: &Application, forced: bool) -> laravel::Result<Browser<'_>> {
    let (id, _, mut browser) = with_passkey(app).await?;
    let taylor = Users.find(&id).await?.expect("the user");
    assert!(laravel_keyring::require_password_change(&taylor, None).await?);

    if forced {
        assert!(laravel_keyring::force_remove_password(&taylor).await?);
    } else {
        browser
            .delete_with("/user/password", json!({ "current_password": PASSWORD }))
            .await
            .assert_ok();
    }

    let taylor = Users.find(&id).await?.expect("the user");
    assert_eq!(hash().await?.as_deref(), Some(""));
    assert!(!laravel_keyring::requires_password_change(&taylor).await?);

    Ok(browser)
}

async fn held() -> laravel::Result<bool> {
    let taylor = Users.find_for_login(EMAIL).await?.expect("the user");

    laravel_keyring::requires_password_change(&taylor).await
}

/// A removal lifts the hold but keeps the password it was placed over, so
/// a reset back to it puts the hold back, though there was no password to
/// be the same as.
async fn a_reset_back_to_the_held_password_holds_them_again(
    app: &Application,
    forced: bool,
) -> laravel::Result<()> {
    use crate::accounts::{php_reset_link, reset_form};
    use laravel::event;
    use laravel_keyring::events::PasswordChangeRequired;

    held_then_removed(app, forced).await?;
    let events = event::fake().only::<PasswordChangeRequired<support::User>>();

    php_reset_link(EMAIL, 0).await?;
    Browser::new(app, "Browser 2")
        .post("/reset-password", reset_form(PASSWORD))
        .await
        .assert_ok();

    assert!(held().await?);
    events.assert_dispatched::<PasswordChangeRequired<support::User>>();

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_reset_back_to_the_held_password_after_removing_it_holds_them_again(
    app: Application,
) -> laravel::Result<()> {
    a_reset_back_to_the_held_password_holds_them_again(&app, false).await
}

#[laravel::test(app = changes)]
async fn a_reset_back_to_the_held_password_after_a_forced_removal_holds_them_again(
    app: Application,
) -> laravel::Result<()> {
    a_reset_back_to_the_held_password_holds_them_again(&app, true).await
}

async fn a_reset_to_another_password_leaves_the_hold_lifted(
    app: &Application,
    forced: bool,
) -> laravel::Result<()> {
    use crate::accounts::{NEW_PASSWORD, php_reset_link, reset_form};

    held_then_removed(app, forced).await?;

    php_reset_link(EMAIL, 0).await?;
    Browser::new(app, "Browser 2")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_ok();

    assert!(!held().await?);

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_reset_to_another_password_after_removing_it_leaves_the_hold_lifted(
    app: Application,
) -> laravel::Result<()> {
    a_reset_to_another_password_leaves_the_hold_lifted(&app, false).await
}

#[laravel::test(app = changes)]
async fn a_reset_to_another_password_after_a_forced_removal_leaves_the_hold_lifted(
    app: Application,
) -> laravel::Result<()> {
    a_reset_to_another_password_leaves_the_hold_lifted(&app, true).await
}

#[laravel::test(app = changes)]
async fn setting_the_held_password_after_removing_it_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = held_then_removed(&app, false).await?;

    browser
        .put(
            "/user/password",
            json!({ "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.password.0",
            "You can't go back to that password. Choose another.",
        );
    assert_eq!(hash().await?.as_deref(), Some(""));

    Ok(())
}
