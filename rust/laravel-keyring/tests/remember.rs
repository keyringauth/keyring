//! "Remember me": laravel-rust's remember cookie signs a browser back in,
//! and Keyring's `remembered_session` cookie says which session it carries
//! on, once.

mod support;

use laravel::Application;
use laravel::db;
use laravel::event;
use laravel::testing::prelude::*;
use laravel_keyring::events::{RememberMeReused, SessionResumed};

use self::support::{Browser, PASSWORD, User, user};

const EMAIL: &str = "taylor@example.test";

/// laravel-rust's remember cookie.
const GUARDS_COOKIE: &str = "remember_web";

/// Keyring's, over plain HTTP.
const KEYRINGS_COOKIE: &str = "remembered_session";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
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

async fn remember_me(browser: &mut Browser<'_>) {
    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
}

/// The browser's session is gone, as when it ran out, leaving only its
/// remember cookies.
fn lose_the_session(browser: &mut Browser<'_>) {
    browser.drop_cookie(&laravel::config().session.cookie);
}

#[laravel::test(app = app)]
async fn ticking_remember_me_ties_a_cookie_to_the_session(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    remember_me(&mut browser).await;

    assert!(browser.cookie(GUARDS_COOKIE).is_some());
    let record = browser.cookie(KEYRINGS_COOKIE).expect("Keyring's cookie");
    assert_eq!(record.len(), 40);
    let remembered = db::query!("SELECT remembered FROM keyring_sessions WHERE id = {record}")
        .scalar::<bool>()
        .await?;
    assert_eq!(remembered, Some(true));
    let listed = browser.get("/user/sessions").await.json();
    assert_eq!(listed["sessions"][0]["remembered"], true);

    Ok(())
}

#[laravel::test(app = app)]
async fn without_remember_me_there_is_no_cookie(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    assert!(browser.cookie(GUARDS_COOKIE).is_none());
    assert!(browser.cookie(KEYRINGS_COOKIE).is_none());
    lose_the_session(&mut browser);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn remember_me_carries_the_session_on_to_a_new_record(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<SessionResumed<User>>();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    let first = browser.cookie(KEYRINGS_COOKIE).unwrap().to_owned();
    let handle = browser.get("/user/sessions").await.json()["sessions"][0]["id"].clone();

    lose_the_session(&mut browser);
    assert!(browser.signed_in().await);

    // The same session by its handle, on a new record the cookie now names.
    let listed = browser.get("/user/sessions").await.json();
    assert_eq!(listed["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(listed["sessions"][0]["id"], handle);
    assert_eq!(listed["sessions"][0]["remembered"], true);
    let second = browser.cookie(KEYRINGS_COOKIE).unwrap().to_owned();
    assert_ne!(first, second);
    let replaced_by = db::query!("SELECT replaced_by FROM keyring_sessions WHERE id = {first}")
        .scalar::<String>()
        .await?;
    assert_eq!(replaced_by.as_deref(), Some(second.as_str()));
    events.assert_dispatched::<SessionResumed<User>>();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_remembered_session_comes_back_at_no_level(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;

    lose_the_session(&mut browser);
    assert!(browser.signed_in().await);

    let assurance = db::query!(
        "SELECT assurance FROM keyring_sessions WHERE revoked_at IS NULL AND replaced_by IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(assurance, Some(0));
    assert!(logged().await?.contains(&"session_resumed".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_copy_of_the_cookies_used_later_ends_the_session_for_both(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<RememberMeReused<User>>();
    user(EMAIL).await?;
    let mut owner = Browser::new(&app, "Browser 1");
    remember_me(&mut owner).await;
    let copied = owner.cookies();

    lose_the_session(&mut owner);
    assert!(owner.signed_in().await);

    // Someone else's browser, holding the cookies as they were.
    let mut thief = Browser::new(&app, "Browser 2");
    for (name, value) in &copied {
        thief.hold(name, value);
    }
    lose_the_session(&mut thief);

    assert!(!thief.signed_in().await);
    assert!(!owner.signed_in().await);
    events.assert_dispatched::<RememberMeReused<User>>();

    Ok(())
}

#[laravel::test(app = app)]
async fn the_browsers_other_requests_sent_alongside_join_the_session(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    lose_the_session(&mut browser);
    let held = browser.cookies();

    // Two requests sent at once, with the same cookies.
    let mut alongside = Browser::new(&app, "Browser 1");
    for (name, value) in &held {
        alongside.hold(name, value);
    }
    assert!(browser.signed_in().await);
    assert!(alongside.signed_in().await);

    // Both on the one session.
    let open = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL AND replaced_by IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(open, Some(1));
    assert_eq!(
        browser.cookie(KEYRINGS_COOKIE),
        alongside.cookie(KEYRINGS_COOKIE)
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_same_browser_after_the_grace_is_a_second_holder(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    lose_the_session(&mut browser);
    let held = browser.cookies();

    assert!(browser.signed_in().await);
    app.travel(std::time::Duration::from_secs(11));

    let mut late = Browser::new(&app, "Browser 1");
    for (name, value) in &held {
        late.hold(name, value);
    }
    assert!(!late.signed_in().await);
    assert!(logged().await?.contains(&"remember_me_reused".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_session_that_ended_isnt_brought_back(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    let mut other = Browser::new(&app, "Browser 2");
    other.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Signed out everywhere else, from another browser.
    other.delete("/user/sessions").await.assert_ok();
    lose_the_session(&mut browser);

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_remembered_session_outlasts_the_idle_timeout(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut remembered = Browser::new(&app, "Browser 1");
    remember_me(&mut remembered).await;
    let mut forgotten = Browser::new(&app, "Browser 2");
    forgotten.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Past `sessions.idle`, within `sessions.remember_idle`.
    app.travel(std::time::Duration::from_secs(3 * 60 * 60));
    lose_the_session(&mut remembered);

    assert!(remembered.signed_in().await);
    assert!(!forgotten.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_ends_remember_me_here_too(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;

    // The user's remember token changes, as in the PHP package, so this
    // browser's remember cookie goes with the others'.
    browser.delete("/user/sessions").await.assert_ok();
    assert!(browser.signed_in().await);
    lose_the_session(&mut browser);

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_takes_back_keyrings_cookie(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;

    browser.post("/logout", json!({})).await.assert_no_content();

    assert!(browser.cookie(KEYRINGS_COOKIE).is_none());
    assert!(browser.cookie(GUARDS_COOKIE).is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_step_up_moves_the_cookie_to_the_new_record(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    let before = browser.cookie(KEYRINGS_COOKIE).unwrap().to_owned();

    // Confirming it's them moves this session to a new record.
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    let after = browser.cookie(KEYRINGS_COOKIE).unwrap().to_owned();
    assert_ne!(before, after);
    lose_the_session(&mut browser);
    assert!(browser.signed_in().await);

    Ok(())
}
