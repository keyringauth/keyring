//! Signing in with a password, and what it leaves behind when it can't.

mod support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{Browser, MORPH_CLASS, PASSWORD, totp, user};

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
    assert_eq!(row.try_get::<String>("user_type")?, "sqlite:users");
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

    db::query!(
        "CREATE TRIGGER keep_sessions BEFORE UPDATE OF revoked_at ON keyring_sessions
        BEGIN SELECT RAISE(ABORT, 'records can''t be ended'); END"
    )
    .statement()
    .await?;

    browser
        .post("/logout", json!({}))
        .await
        .assert_server_error();

    db::query!("DROP TRIGGER keep_sessions").statement().await?;

    // The session was emptied all the same. Its record is still open, so
    // the next request finds the browser signed out with nothing to check.
    assert!(!browser.signed_in().await);

    Ok(())
}
