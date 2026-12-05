//! Signing in with a password, and what it leaves behind when it can't.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{
    Browser, MORPH_CLASS, PASSWORD, accept_sessions, refuse_sessions, session_user_type, totp, user,
};

async fn sessions() -> laravel::Result<i64> {
    Ok(db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar::<i64>()
        .await?
        .unwrap_or(0))
}

#[laravel::test(app = support::app)]
async fn a_password_signs_in_a_user_without_a_second_factor_and_records_the_session(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Firefox/140.0 (Windows)");

    browser
        .sign_in("Taylor@Example.test ", PASSWORD)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    assert!(browser.signed_in().await);

    let row =
        db::query!("SELECT user_id, user_type, guard, assurance, user_agent FROM keyring_sessions")
            .select_one()
            .await?
            .expect("the sign in was recorded");

    assert_eq!(row.try_get::<String>("user_id")?, id.to_string());
    assert_eq!(row.try_get::<String>("user_type")?, session_user_type());
    assert_eq!(row.try_get::<String>("guard")?, "web");
    assert_eq!(row.try_get::<i64>("assurance")?, 1);
    assert_eq!(
        row.try_get::<String>("user_agent")?,
        "Firefox/140.0 (Windows)"
    );

    Ok(())
}

#[laravel::test(app = support::app)]
async fn a_user_with_an_authenticator_app_gets_no_session_and_no_record_from_a_password(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The password is only the first step: the challenge page asks for the
    // rest.
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(202)
        .assert_json_path("status", "challenge")
        .assert_json_path("page", "challenge");

    assert!(!browser.signed_in().await);
    assert_eq!(sessions().await?, 0);

    Ok(())
}

#[laravel::test(app = support::app)]
async fn authenticators_stored_under_another_type_refuse_the_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    // As if authenticatable_type were set to what the sessions table keeps.
    totp(id, "sqlite:users").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in("taylor@example.test", PASSWORD).await;

    answer.assert_server_error();
    assert!(
        answer
            .error()
            .is_some_and(|error| error.to_string().contains("authenticatable_type")),
        "the error names the setting"
    );
    assert!(!browser.signed_in().await);
    assert_eq!(sessions().await?, 0);

    Ok(())
}

/// What the PHP package writes for a user on its `pgsql` connection.
const PHP_USER_TYPE: &str = "pgsql:users";

/// An open session the PHP side registered for the user.
async fn php_session(id: i64) -> laravel::Result<String> {
    stored_session(id, "php-session", PHP_USER_TYPE, None, 0, 3_600).await
}

/// A session registered for the user under `user_type`, on `device`, last
/// used `unused` seconds ago and ending in `expires_in`.
async fn stored_session(
    id: i64,
    record: &str,
    user_type: &str,
    device: Option<&str>,
    unused: i64,
    expires_in: i64,
) -> laravel::Result<String> {
    let user_id = id.to_string();
    let now = laravel::time::Timestamp::now().as_second();
    let (last_activity_at, expires_at) = (now - unused, now + expires_in);

    db::query!(
        "INSERT INTO keyring_sessions (id, user_id, user_type, guard, device_id, assurance,
            authenticated_at, last_activity_at, expires_at, remembered)
        VALUES ({record}, {user_id}, {user_type}, 'web', {device}, 1, {last_activity_at},
            {last_activity_at}, {expires_at}, false)"
    )
    .insert()
    .await?;

    Ok(record.to_owned())
}

/// Why the record ended, or `None` while it's open.
async fn ended(record: &str) -> laravel::Result<Option<String>> {
    db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE id = {record} AND revoked_at IS NOT NULL"
    )
    .scalar::<String>()
    .await
}

/// Laravel for Rust names its default connection `postgres`, where Laravel
/// names it `pgsql`: `session_user_type` left at that default doesn't match
/// what the PHP side writes.
fn on_another_connection_name() -> Application {
    support::configure(|keyring| keyring.session_user_type = "postgres:users".to_owned()).create()
}

fn on_the_php_connection_name() -> Application {
    support::configure(|keyring| keyring.session_user_type = PHP_USER_TYPE.to_owned()).create()
}

#[laravel::test(app = on_another_connection_name)]
async fn sessions_stored_under_another_connection_refuse_the_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    php_session(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in("taylor@example.test", PASSWORD).await;

    answer.assert_server_error();
    let error = answer.error().map(ToString::to_string).unwrap_or_default();
    assert!(
        error.contains("session_user_type is `postgres:users`")
            && error.contains("under the type `pgsql:users`"),
        "the error names both types: {error}"
    );
    assert!(
        error.contains(
            "UPDATE keyring_sessions SET user_type = 'postgres:users' WHERE user_type = 'pgsql:users'"
        ),
        "the error says how to move sessions left under an old setting: {error}"
    );
    assert!(!browser.signed_in().await);
    assert_eq!(sessions().await?, 1);

    Ok(())
}

// The type that sorts after the one in use, which the other half of the
// lookup finds.
#[laravel::test(app = on_the_php_connection_name)]
async fn sessions_stored_under_a_type_that_sorts_after_refuse_the_sign_in_too(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    stored_session(id, "rust-session", "postgres:users", None, 0, 3_600).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in("taylor@example.test", PASSWORD).await;

    answer.assert_server_error();
    let error = answer.error().map(ToString::to_string).unwrap_or_default();
    assert!(
        error.contains("session_user_type is `pgsql:users`")
            && error.contains("under the type `postgres:users`"),
        "the error names both types: {error}"
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

// Idle is judged by this side's `sessions.idle`, which may not be the PHP
// side's, so a session unused for long still shows the mismatch.
#[laravel::test(app = on_another_connection_name)]
async fn sessions_under_another_connection_refuse_the_sign_in_however_long_unused(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    stored_session(id, "idled-out", PHP_USER_TYPE, None, 30 * 86_400, 3_600).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_server_error();

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = on_another_connection_name)]
async fn sessions_under_another_connection_that_have_ended_dont_refuse_the_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    stored_session(id, "expired", PHP_USER_TYPE, None, 0, -1).await?;
    let revoked = stored_session(id, "revoked", PHP_USER_TYPE, None, 0, 3_600).await?;
    let replaced = stored_session(id, "replaced", PHP_USER_TYPE, None, 0, 3_600).await?;
    db::query!(
        "UPDATE keyring_sessions SET revoked_at = 1, end_reason = 'signed_out' WHERE id = {revoked}"
    )
    .update()
    .await?;
    db::query!("UPDATE keyring_sessions SET replaced_by = 'elsewhere', replaced_at = 1 WHERE id = {replaced}")
        .update()
        .await?;
    // Another table's user, who has the same ID.
    stored_session(id, "admin", "pgsql:admins", None, 0, 3_600).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = on_another_connection_name)]
async fn signing_out_everywhere_ends_the_sessions_under_another_connection_too(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    // The PHP side signed them in afterwards, under its own connection's
    // name, and another table's user has the same ID.
    let php = php_session(id).await?;
    let admin = stored_session(id, "admin", "pgsql:admins", None, 0, 3_600).await?;

    browser.delete("/user/sessions").await.assert_ok();

    assert_eq!(ended(&php).await?.as_deref(), Some("signed_out_everywhere"));
    assert_eq!(ended(&admin).await?, None);
    assert!(browser.signed_in().await);

    Ok(())
}

fn changes_passwords() -> Application {
    support::configure(|keyring| {
        keyring.session_user_type = "postgres:users".to_owned();
        keyring.features.update_passwords = true;
    })
    .create()
}

#[laravel::test(app = changes_passwords)]
async fn a_new_password_ends_the_sessions_under_another_connection_too(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    let php = php_session(id).await?;
    let new = "a new and much longer password";

    browser
        .put(
            "/user/password",
            json!({ "current_password": PASSWORD, "password": new, "password_confirmation": new }),
        )
        .await
        .assert_ok();

    assert_eq!(ended(&php).await?.as_deref(), Some("password_changed"));
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = on_another_connection_name)]
async fn signing_out_a_device_ends_its_sessions_under_another_connection_too(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut mine = Browser::new(&app, "Browser 1");
    mine.sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    let device = db::query!("SELECT id FROM keyring_devices ORDER BY created_at DESC, id DESC")
        .scalar::<String>()
        .await?
        .expect("a device");
    let php = stored_session(id, "php-session", PHP_USER_TYPE, Some(&device), 0, 3_600).await?;
    let elsewhere = stored_session(id, "php-elsewhere", PHP_USER_TYPE, None, 0, 3_600).await?;

    mine.delete(&format!("/user/devices/{device}"))
        .await
        .assert_ok();

    assert_eq!(ended(&php).await?.as_deref(), Some("device_revoked"));
    assert_eq!(ended(&elsewhere).await?, None);
    assert!(mine.signed_in().await);

    Ok(())
}

#[laravel::test(app = on_the_php_connection_name)]
async fn sessions_under_the_same_type_sign_in_and_sign_out_everywhere_together(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let php = php_session(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    browser.delete("/user/sessions").await.assert_ok();

    let ended = db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {php}")
        .scalar::<String>()
        .await?;
    assert_eq!(ended.as_deref(), Some("signed_out_everywhere"));
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = support::app)]
async fn an_unconfirmed_authenticator_asks_for_nothing_more(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    totp(id, MORPH_CLASS).await?;
    db::query!("UPDATE keyring_authenticators SET confirmed_at = NULL")
        .update()
        .await?;

    Browser::new(&app, "Browser 1")
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = support::app)]
async fn signing_out_ends_the_record(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    browser
        .post("/logout", json!({}))
        .await
        .assert_no_content()
        .assert_header("clear-site-data", "\"cache\", \"storage\"");

    assert!(!browser.signed_in().await);

    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("logged_out"));

    Ok(())
}

#[laravel::test(app = support::app)]
async fn signing_out_ends_the_record_even_when_the_guard_fails(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@broken.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("taylor@broken.test", PASSWORD)
        .await
        .assert_ok();

    // The provider can't store a new remember token.
    browser
        .post("/logout", json!({}))
        .await
        .assert_server_error();

    let ended = db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NOT NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(ended, Some(1));

    Ok(())
}

#[laravel::test(app = support::app)]
async fn signing_out_signs_the_browser_out_even_when_the_record_cant_be_ended(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    refuse_sessions("keep_sessions", "UPDATE", "NEW.revoked_at IS NOT NULL").await?;

    browser
        .post("/logout", json!({}))
        .await
        .assert_server_error();

    accept_sessions("keep_sessions").await?;

    // The session was emptied all the same. Its record is still open, so
    // the next request finds the browser signed out with nothing to check.
    assert!(!browser.signed_in().await);

    Ok(())
}
