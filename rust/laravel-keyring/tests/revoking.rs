//! Ending the user's sessions: one of them by its handle, or every one but
//! this browser's. laravel-rust can't destroy another session by its ID, so
//! each ends by its record, and the browser on it is signed out on its very
//! next request, whatever brings it back.

mod support;

use laravel::Application;
use laravel::db;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::Value;

use self::support::{Browser, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// A browser signed in with the password, with a user agent of its own.
async fn signed_in<'a>(app: &'a Application, name: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, name);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

/// The browser's own session in the list, by its handle.
async fn own_handle(browser: &mut Browser<'_>) -> String {
    let sessions = browser.get("/user/sessions").await.json()["sessions"].clone();

    sessions
        .as_array()
        .into_iter()
        .flatten()
        .find(|session| session["current"] == true)
        .and_then(|session| session["id"].as_str())
        .expect("the browser's own session is listed")
        .to_owned()
}

fn assert_signed_out(answer: &TestResponse) {
    answer
        .assert_status(401)
        .assert_json_path("status", "signed-out")
        .assert_json_path("page", "login");
}

fn handles(answer: &TestResponse) -> Vec<Value> {
    answer.json()["sessions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|session| session["id"].clone())
        .collect()
}

#[laravel::test(app = app)]
async fn ending_one_other_session_signs_that_browser_out_alone(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;
    let mut third = signed_in(&app, "Browser 3").await;
    let theirs = own_handle(&mut second).await;

    first
        .delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "status": "session-revoked",
            "message": "That session has been signed out.",
        }));

    assert_signed_out(second.get("/user/sessions").await);
    assert!(first.signed_in().await);
    assert!(third.signed_in().await);

    let left = handles(first.get("/user/sessions").await);
    assert_eq!(left.len(), 2);
    assert!(!left.contains(&Value::String(theirs.clone())));

    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("revoked"));

    // It has ended, so it's not there to end again.
    first
        .delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = app)]
async fn ending_the_current_session_is_signing_out(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;
    let mine = own_handle(&mut first).await;

    first
        .delete(&format!("/user/sessions/{mine}"))
        .await
        .assert_no_content()
        .assert_header("clear-site-data", "\"cache\", \"storage\"");

    assert!(!first.signed_in().await);
    assert!(second.signed_in().await);

    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("logged_out"));

    Ok(())
}

#[laravel::test(app = app)]
async fn someone_elses_session_and_one_that_never_existed_are_a_404(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    user("stranger@example.test").await?;
    let mut stranger = Browser::new(&app, "Browser 1");
    stranger
        .sign_in("stranger@example.test", PASSWORD)
        .await
        .assert_ok();
    let mut mine = signed_in(&app, "Browser 2").await;
    let theirs = own_handle(&mut stranger).await;

    mine.delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_not_found();
    mine.delete(&format!("/user/sessions/{}", "0".repeat(64)))
        .await
        .assert_not_found();
    // Nothing that isn't shaped like a handle is looked for, a record's own
    // ID included.
    let id = db::query!("SELECT id FROM keyring_sessions LIMIT 1")
        .scalar::<String>()
        .await?
        .expect("a record");
    mine.delete(&format!("/user/sessions/{id}"))
        .await
        .assert_not_found();

    assert!(stranger.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_keeps_this_session_alone(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;
    let mut third = signed_in(&app, "Browser 3").await;
    let mine = own_handle(&mut first).await;
    let copy = first.session_cookie();

    first
        .delete("/user/sessions")
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "status": "sessions-revoked",
            "message": "You've been signed out everywhere else.",
        }));

    assert_signed_out(second.get("/user/sessions").await);
    assert_signed_out(third.get("/user/sessions").await);

    // This session carries on, on a new ID and record, under its handle.
    let left = first.get("/user/sessions").await;
    left.assert_ok();
    assert_eq!(handles(left), [Value::String(mine)]);
    assert_eq!(left.json()["sessions"][0]["current"], true);

    // A copy of its cookie from before doesn't get to stay.
    let stolen = app
        .get("/user/sessions")
        .header("accept", "application/json")
        .cookie(&laravel::config().session.cookie, &copy)
        .await;
    assert_eq!(stolen.status(), 401);

    let reasons = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE end_reason = 'signed_out_everywhere'"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(reasons, Some(2));

    Ok(())
}

/// A browser the application signed in itself, remembered with
/// laravel-rust's remember cookie. Returns the cookie.
async fn remembered(browser: &mut Browser<'_>) -> String {
    let answer = browser
        .post("/own-login", json!({ "email": EMAIL, "remember": true }))
        .await;
    answer.assert_no_content();

    answer
        .cookie("remember_web")
        .expect("the application's sign in remembers the browser")
}

#[laravel::test(app = app)]
async fn a_revoked_browser_is_signed_out_by_its_session_cookie_and_its_remember_cookie(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut remembering = Browser::new(&app, "Browser 1");
    let remember = remembered(&mut remembering).await;
    let mut other = signed_in(&app, "Browser 2").await;
    let theirs = own_handle(&mut remembering).await;

    other
        .delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_ok();

    // Its remember cookie alone, as after the browser was closed: nothing
    // carries the ended session on.
    let answer = app
        .get("/user/sessions")
        .header("accept", "application/json")
        .cookie("remember_web", &remember)
        .await;
    assert_signed_out(&answer);

    // And with both cookies, as it was left.
    assert_signed_out(remembering.get("/user/sessions").await);
    assert!(!remembering.signed_in().await);
    assert!(other.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_stops_remember_cookies_working(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut remembering = Browser::new(&app, "Browser 1");
    let remember = remembered(&mut remembering).await;
    let mut first = signed_in(&app, "Browser 2").await;

    first.delete("/user/sessions").await.assert_ok();

    // The user has a new remember token, so the cookie signs nobody in.
    let answer = app
        .get("/user/sessions")
        .header("accept", "application/json")
        .cookie("remember_web", &remember)
        .await;
    assert_eq!(answer.status(), 401);

    assert_signed_out(remembering.get("/user/sessions").await);
    assert!(first.signed_in().await);

    Ok(())
}
