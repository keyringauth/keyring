//! Ending the user's sessions: one of them by its handle, or every one but
//! this browser's. laravel-rust can't destroy another session by its ID, so
//! each ends by its record, and the browser on it is signed out on its very
//! next request, whatever brings it back.

mod support;

use std::time::Duration;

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

#[laravel::test(app = app)]
async fn anything_not_shaped_like_a_handle_is_a_404_before_asking_to_confirm(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(Duration::from_secs(16 * 60));

    for malformed in ["not-a-handle", &"A".repeat(64), &"0".repeat(63)] {
        browser
            .delete(&format!("/user/sessions/{malformed}"))
            .await
            .assert_not_found();
    }

    // One shaped like a handle is asked to confirm first.
    browser
        .delete(&format!("/user/sessions/{}", "0".repeat(64)))
        .await
        .assert_status(423);

    Ok(())
}

/// Two sign-outs everywhere else a minute from one session, and three from
/// all the user's.
fn few_changes() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.session_changes = Some(2);
        keyring.limits.session_changes_per_user = Some(3);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = few_changes)]
async fn signing_out_everywhere_else_is_limited_per_session_and_per_user(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;

    for _ in 0..2 {
        first.delete("/user/sessions").await.assert_ok();
    }
    // The session's own two, kept across the records it moved to.
    let refused = first.delete("/user/sessions").await;
    refused.assert_status(429);
    assert!(refused.headers().contains_key("retry-after"));

    // Another session has two of its own, but the user only one more.
    let mut second = signed_in(&app, "Browser 2").await;
    second.delete("/user/sessions").await.assert_ok();
    second.delete("/user/sessions").await.assert_status(429);

    // A minute later there's room again.
    app.travel(Duration::from_secs(60));
    second.delete("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = few_changes)]
async fn a_request_asked_to_confirm_isnt_counted_against_the_limit(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(Duration::from_secs(16 * 60));

    for _ in 0..3 {
        browser.delete("/user/sessions").await.assert_status(423);
    }

    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = few_changes)]
async fn a_session_that_was_signed_out_isnt_counted_against_the_owner(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut owner = signed_in(&app, "Browser 1").await;
    let mut other = signed_in(&app, "Browser 2").await;

    owner.delete("/user/sessions").await.assert_ok();
    // The other browser's requests are signed out before they're counted,
    // or they'd use up the user's three.
    assert_signed_out(other.delete("/user/sessions").await);
    for _ in 0..3 {
        other.delete("/user/sessions").await.assert_status(401);
    }

    owner.delete("/user/sessions").await.assert_ok();

    Ok(())
}

async fn remember_token() -> laravel::Result<Option<String>> {
    db::query!("SELECT remember_token FROM users WHERE email = {EMAIL}")
        .scalar::<String>()
        .await
}

#[laravel::test(app = app)]
async fn a_failed_sign_out_everywhere_still_gives_a_new_remember_token_and_moves_on(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remembered(&mut browser).await;
    // The application's own sign in proved nothing, so it confirms first.
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    let record = db::query!("SELECT id FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<String>()
        .await?
        .expect("the browser's record");
    let mut other = signed_in(&app, "Browser 2").await;
    let token = remember_token().await?;

    // The registry fails as the others are signed out.
    db::query!(
        "CREATE TRIGGER fail_sign_out BEFORE UPDATE ON keyring_sessions
        WHEN NEW.end_reason = 'signed_out_everywhere'
        BEGIN SELECT RAISE(FAIL, 'the registry is down'); END"
    )
    .update()
    .await?;

    browser.delete("/user/sessions").await.assert_server_error();

    // The token changed all the same, so no remember cookie brings another
    // browser back, and this browser moved on to a new record.
    assert_ne!(remember_token().await?, token);
    let moved = db::query!("SELECT replaced_by FROM keyring_sessions WHERE id = {record}")
        .scalar::<String>()
        .await?;
    assert!(moved.is_some());
    // What failed to end didn't.
    assert!(other.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_failed_move_to_a_new_record_ends_the_one_the_browser_is_on(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;

    // The registry fails as the session moves to a new record.
    db::query!(
        "CREATE TRIGGER fail_move BEFORE INSERT ON keyring_sessions
        WHEN NEW.origin IS NOT NULL
        BEGIN SELECT RAISE(FAIL, 'the registry is down'); END"
    )
    .update()
    .await?;

    browser.delete("/user/sessions").await.assert_server_error();

    // Rather than a copy of the session and this browser both carrying on
    // on the old record, neither does.
    let open = db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(open, Some(0));
    assert!(!browser.signed_in().await);

    Ok(())
}
