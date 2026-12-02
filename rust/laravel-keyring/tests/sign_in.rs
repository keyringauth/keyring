//! Signing in with a password, and what it leaves behind when it can't.

mod support;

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
    let (record, user_id) = ("php-session".to_owned(), id.to_string());
    let now = laravel::time::Timestamp::now().as_second();
    let expires_at = now + 3_600;

    db::query!(
        "INSERT INTO keyring_sessions (id, user_id, user_type, guard, assurance,
            authenticated_at, last_activity_at, expires_at, remembered)
        VALUES ({record}, {user_id}, {PHP_USER_TYPE}, 'web', 1, {now}, {now}, {expires_at}, false)"
    )
    .insert()
    .await?;

    Ok(record)
}

/// laravel-rust names its default connection `postgres`, where Laravel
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
    assert!(!browser.signed_in().await);
    assert_eq!(sessions().await?, 1);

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
