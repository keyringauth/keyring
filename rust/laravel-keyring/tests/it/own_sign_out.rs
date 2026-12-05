//! An application's own `Auth::logout()`, past Keyring: the session's
//! record ends as `logged_out`, as the PHP package's `Logout` listener
//! ends it.

use crate::support;

use laravel::Application;
use laravel::auth::Auth;
use laravel::db;
use laravel::http::{Request, StatusCode};
use laravel::session::Session;
use laravel_keyring::Sessions;
use laravel_keyring::events::RegisteredSessionEnded;
use serde_json::json;

use self::support::{Browser, PASSWORD, User, Users, user};

const TAYLOR: &str = "taylor@example.test";

fn app() -> Application {
    support::app()
}

/// Why each of the user's records that wasn't replaced ended, oldest
/// first, `None` for one still open.
async fn end_reasons(id: i64) -> laravel::Result<Vec<Option<String>>> {
    let user_id = id.to_string();

    db::query!(
        "SELECT end_reason FROM keyring_sessions
        WHERE user_id = {user_id} AND replaced_by IS NULL ORDER BY authenticated_at, id"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<Option<String>>("end_reason"))
    .collect()
}

async fn sessions_listed(browser: &mut Browser<'_>) -> usize {
    let answer = browser.get("/user/sessions").await;
    answer.assert_ok();

    answer.json()["sessions"]
        .as_array()
        .map(Vec::len)
        .unwrap_or_default()
}

#[laravel::test(app = app)]
async fn the_applications_own_sign_out_ends_the_sessions_record(
    app: Application,
) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut first = Browser::new(&app, "Browser 1");
    let mut second = Browser::new(&app, "Browser 2");
    first.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    second.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    assert_eq!(sessions_listed(&mut second).await, 2);
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();

    first
        .post("/own-logout", json!({}))
        .await
        .assert_status(204);

    assert!(!first.signed_in().await);
    assert_eq!(sessions_listed(&mut second).await, 1);
    let reasons = end_reasons(id).await?;
    assert_eq!(reasons.iter().flatten().collect::<Vec<_>>(), ["logged_out"]);
    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].reason, "logged_out");

    Ok(())
}

#[laravel::test(app = app)]
async fn keyrings_own_sign_out_is_announced_once(app: Application) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();

    browser.post("/logout", json!({})).await.assert_status(204);

    assert_eq!(end_reasons(id).await?, [Some("logged_out".to_owned())]);
    assert_eq!(events.dispatched::<RegisteredSessionEnded>().len(), 1);

    Ok(())
}

/// The application with a route of its own that moves the session to a new
/// record, as signing out everywhere else does, then signs out.
fn moving_app() -> Application {
    support::configure(|_| {})
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/move-and-logout", move_and_logout);
            });
        })
        .create()
}

async fn move_and_logout(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<StatusCode> {
    let user = auth.user().await?.ok_or_else(|| laravel::abort(401))?;
    Sessions::<Users>::sign_out_others(&user, &session, &request).await?;
    auth.logout().await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The record ended is the one the session is on when the application
/// signs out, not the one it was on when the request came in, as the PHP
/// package reads it when `Logout` fires.
#[laravel::test(app = moving_app)]
async fn the_applications_own_sign_out_ends_the_record_the_session_moved_to(
    app: Application,
) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();

    browser
        .post("/move-and-logout", json!({}))
        .await
        .assert_status(204);

    assert!(!browser.signed_in().await);
    // The first record moved on, and the one it moved to ended.
    assert_eq!(end_reasons(id).await?, [Some("logged_out".to_owned())]);
    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].reason, "logged_out");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_guest_signing_out_ends_nothing(app: Application) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut signed_in = Browser::new(&app, "Browser 1");
    signed_in.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    Browser::new(&app, "Browser 2")
        .post("/own-logout", json!({}))
        .await
        .assert_status(204);

    assert_eq!(end_reasons(id).await?, [None]);
    assert!(signed_in.signed_in().await);

    Ok(())
}
