//! The session middleware and the sessions list: every signed-in request
//! checked against its record in Keyring's registry.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{Browser, PASSWORD, user};

const FIREFOX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Sessions that idle out after half an hour, well inside the session
/// driver's own two hours, which would otherwise forget the session first.
fn idles_quickly() -> Application {
    let app =
        support::configure(|keyring| keyring.sessions.idle = Duration::from_secs(30 * 60)).create();
    app.freeze_second();
    app
}

async fn signed_in_browser<'a>(app: &'a Application, email: &str) -> laravel::Result<Browser<'a>> {
    let mut browser = Browser::new(app, FIREFOX);
    browser.sign_in(email, PASSWORD).await.assert_ok();

    Ok(browser)
}

async fn end_reason() -> laravel::Result<Option<String>> {
    db::query!("SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL")
        .scalar::<String>()
        .await
}

fn assert_signed_out(answer: &laravel::testing::TestResponse) {
    answer
        .assert_status(401)
        .assert_exact_json(json!({
            "status": "signed-out",
            "message": "You've been signed out. Please sign in again.",
            "page": "login",
            "redirect": laravel::url::to("/login"),
        }))
        .assert_header("clear-site-data", "\"cache\", \"storage\"");
}

#[laravel::test(app = idles_quickly)]
async fn a_session_unused_for_the_idle_limit_is_signed_out(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = signed_in_browser(&app, "taylor@example.test").await?;

    app.travel(Duration::from_secs(30 * 60 + 1));

    assert_signed_out(browser.get("/user/sessions").await);
    assert_eq!(end_reason().await?.as_deref(), Some("idle"));
    // Signed out for good: the next request is a guest's.
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = idles_quickly)]
async fn using_a_session_keeps_it_from_idling_out(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = signed_in_browser(&app, "taylor@example.test").await?;

    app.travel(Duration::from_secs(20 * 60));
    assert!(browser.signed_in().await);

    // Past the half hour from signing in, but not from the last request.
    app.travel(Duration::from_secs(20 * 60));
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_revoked_session_is_signed_out_at_once(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = signed_in_browser(&app, "taylor@example.test").await?;
    let now = laravel::now().timestamp().as_second();

    db::query!("UPDATE keyring_sessions SET revoked_at = {now}, end_reason = 'revoked'")
        .update()
        .await?;

    assert_signed_out(browser.get("/user/sessions").await);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_session_whose_record_is_gone_is_signed_out_not_started_over(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = signed_in_browser(&app, "taylor@example.test").await?;

    db::query!("DELETE FROM keyring_sessions").delete().await?;

    assert_signed_out(browser.get("/user/sessions").await);

    let records = db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar::<i64>()
        .await?;
    assert_eq!(records, Some(0));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_in_the_application_does_itself_is_recorded(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, FIREFOX);

    browser
        .post("/own-login", json!({ "email": "taylor@example.test" }))
        .await
        .assert_no_content();

    let assurance = db::query!("SELECT assurance FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(assurance, Some(0));

    let sessions = browser.get("/user/sessions").await.json();
    assert_eq!(sessions["sessions"][0]["current"], true);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_remember_cookie_alone_starts_no_session(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;

    let remember = app
        .post("/own-login")
        .json(json!({ "email": "taylor@example.test", "remember": true }))
        .await
        .assert_no_content()
        .cookie("remember_web")
        .expect("the application's sign in remembers the browser");

    // The session has gone, as after the browser was closed. The cookie
    // signs the user in, and there's no record for it to carry on.
    let answer = app
        .get("/user/sessions")
        .header("accept", "application/json")
        .cookie("remember_web", &remember)
        .await;

    assert_signed_out(&answer);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_sessions_list_names_each_session_by_its_handle(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut first = signed_in_browser(&app, "taylor@example.test").await?;
    let mut second = Browser::new(&app, "KeyringContract/1.0 (Browser 2)");
    second
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    let answer = first.get("/user/sessions").await;
    answer.assert_ok().assert_json_count_at("sessions", 2);

    let sessions = answer.json()["sessions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let ids: Vec<String> = db::query!("SELECT id FROM keyring_sessions")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("id"))
        .collect::<Result<_, _>>()?;

    for session in &sessions {
        let handle = session["id"].as_str().unwrap_or_default();

        assert_eq!(handle.len(), 64);
        assert!(
            handle
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        // The handle never gives the record's ID away.
        assert!(ids.iter().all(|id| id.len() == 40 && id != handle));
        // The device it signed in from, by its ULID.
        let device = session["device"].as_str().unwrap_or_default();
        assert_eq!(device.len(), 26);
        assert!(
            device
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        );
        assert_eq!(session["ip"], "127.0.0.1");
        assert_eq!(session["impersonated"], false);
    }

    let current: Vec<_> = sessions
        .iter()
        .filter(|session| session["current"] == true)
        .collect();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0]["name"], "Firefox on Windows");

    let other: Vec<_> = sessions
        .iter()
        .filter(|session| session["current"] == false)
        .collect();
    assert_eq!(other[0]["name"], serde_json::Value::Null);

    Ok(())
}
