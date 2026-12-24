//! "Remember me": Laravel for Rust's remember cookie signs a browser back in,
//! and Keyring's `remembered_session` cookie says which session it carries
//! on, once.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::event;
use laravel::testing::prelude::*;
use laravel_keyring::events::{
    NewDeviceSignedIn, RememberMeReused, SessionResumed, UnrecordedDeviceSignedIn,
};

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, totp, user};

const EMAIL: &str = "taylor@example.test";

/// Laravel for Rust's remember cookie.
const GUARDS_COOKIE: &str = "remember_web";

/// Keyring's, over plain HTTP.
const KEYRINGS_COOKIE: &str = "remembered_session";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

fn changing_passwords() -> Application {
    let app = support::configure(|keyring| keyring.features.update_passwords = true).create();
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

/// What outdates every remember cookie of the account keeps "remember me"
/// on the browser it was asked from, and on no other.
async fn stays_remembered(
    app: &Application,
    change: impl AsyncFnOnce(&mut Browser<'_>) -> laravel::Result<()>,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut other = Browser::new(app, "Browser 2");
    remember_me(&mut other).await;
    let mut browser = Browser::new(app, "Browser 1");
    remember_me(&mut browser).await;
    let before = browser.cookie(GUARDS_COOKIE).map(str::to_owned);

    change(&mut browser).await?;
    browser.last().assert_ok();
    assert_ne!(browser.cookie(GUARDS_COOKIE).map(str::to_owned), before);

    lose_the_session(&mut other);
    assert!(!other.signed_in().await);

    // The guard's cookie from before brings nothing back.
    let mut copy = Browser::new(app, "Browser 1");
    copy.hold(GUARDS_COOKIE, &before.expect("a remember cookie"));
    copy.hold(
        KEYRINGS_COOKIE,
        browser.cookie(KEYRINGS_COOKIE).expect("Keyring's cookie"),
    );
    assert!(!copy.signed_in().await);

    lose_the_session(&mut browser);
    assert!(browser.signed_in().await);

    Ok(())
}

fn changing_the_password(sign_out_others: bool) -> serde_json::Value {
    json!({
        "current_password": PASSWORD,
        "password": "a brand new password",
        "password_confirmation": "a brand new password",
        "sign_out_others": sign_out_others,
    })
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_keeps_remember_me_here(
    app: Application,
) -> laravel::Result<()> {
    stays_remembered(&app, async |browser| {
        browser.delete("/user/sessions").await;
        Ok(())
    })
    .await
}

#[laravel::test(app = changing_passwords)]
async fn changing_the_password_keeps_remember_me_here(app: Application) -> laravel::Result<()> {
    stays_remembered(&app, async |browser| {
        browser
            .put("/user/password", changing_the_password(true))
            .await;
        Ok(())
    })
    .await
}

#[laravel::test(app = changing_passwords)]
async fn changing_the_password_with_sign_out_others_off_keeps_remember_me_here(
    app: Application,
) -> laravel::Result<()> {
    stays_remembered(&app, async |browser| {
        browser
            .put("/user/password", changing_the_password(false))
            .await;
        Ok(())
    })
    .await
}

#[laravel::test(app = app)]
async fn signing_out_another_device_keeps_remember_me_here(
    app: Application,
) -> laravel::Result<()> {
    stays_remembered(&app, async |browser| {
        let devices = browser.get("/user/devices").await.json();
        let other = devices["devices"]
            .as_array()
            .and_then(|devices| devices.iter().find(|device| device["current"] == false))
            .and_then(|device| device["id"].as_str())
            .expect("another device")
            .to_owned();
        browser.delete(&format!("/user/devices/{other}")).await;
        Ok(())
    })
    .await
}

#[laravel::test(app = app)]
async fn expired_or_outdated_guard_cookies_are_not_renewed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    for (field, value) in [
        ("expires", json!(laravel::now().timestamp().as_second())),
        ("fingerprint", json!("old")),
    ] {
        let mut browser = Browser::new(&app, "Browser 1");
        remember_me(&mut browser).await;
        let mut sent: serde_json::Value =
            serde_json::from_str(browser.cookie(GUARDS_COOKIE).expect("a remember cookie"))
                .expect("the guard's JSON");
        sent[field] = value;
        let held = sent.to_string();
        browser.hold(GUARDS_COOKIE, &held);
        browser.delete("/user/sessions").await.assert_ok();
        assert!(
            browser.cookie(GUARDS_COOKIE).is_none_or(|now| now == held),
            "renewed with an invalid {field}"
        );
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn only_a_browser_that_sent_its_remember_cookie_is_given_another(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    // A copy of a remembered session's cookie alone.
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    browser.drop_cookie(GUARDS_COOKIE);
    browser.delete("/user/sessions").await.assert_ok();
    assert!(browser.cookie(GUARDS_COOKIE).is_none());

    // A session that isn't remembered, sending somebody's cookie along.
    let mut remembered = Browser::new(&app, "Browser 1");
    remember_me(&mut remembered).await;
    let sent = remembered
        .cookie(GUARDS_COOKIE)
        .expect("a remember cookie")
        .to_owned();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.hold(GUARDS_COOKIE, &sent);
    browser.delete("/user/sessions").await.assert_ok();
    assert_eq!(browser.cookie(GUARDS_COOKIE), Some(sent.as_str()));

    // One that isn't the guard's, and one that's somebody else's.
    for held in ["nonsense", r#"{"id":999,"token":"token"}"#] {
        let mut browser = Browser::new(&app, "Browser 1");
        remember_me(&mut browser).await;
        browser.hold(GUARDS_COOKIE, held);
        browser.delete("/user/sessions").await.assert_ok();
        assert!(browser.cookie(GUARDS_COOKIE).is_none_or(|now| now == held));
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn renewing_the_remember_cookie_is_a_login_to_the_application_but_not_to_keyring(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;

    let events = event::fake()
        .only::<laravel::auth::events::LoggedIn<User>>()
        .only::<laravel_keyring::events::Authenticated<User>>();
    browser.delete("/user/sessions").await.assert_ok();

    events.assert_dispatched::<laravel::auth::events::LoggedIn<User>>();
    events.assert_not_dispatched::<laravel_keyring::events::Authenticated<User>>();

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

async fn sessions_count() -> laravel::Result<i64> {
    Ok(db::query!("SELECT COUNT(*) FROM keyring_sessions")
        .scalar::<i64>()
        .await?
        .unwrap_or_default())
}

async fn failing_listener(_: laravel::event::Event<RememberMeReused<User>>) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

fn with_a_failing_listener() -> Application {
    let app = support::configure(|_| {})
        .with_events(|events, _| {
            events.listen(failing_listener);
        })
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = with_a_failing_listener)]
async fn a_reuse_whose_listener_fails_still_signs_the_browser_out(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut owner = Browser::new(&app, "Browser 1");
    remember_me(&mut owner).await;
    let copied = owner.cookies();
    lose_the_session(&mut owner);
    assert!(owner.signed_in().await);

    let mut thief = Browser::new(&app, "Browser 2");
    for (name, value) in &copied {
        thief.hold(name, value);
    }
    lose_the_session(&mut thief);
    let before = sessions_count().await?;

    // The used pair again: the listener fails the request.
    let status = thief.get("/user/sessions").await.status();
    assert_eq!(status, 500);

    // Its session was saved all the same, signed out: sent again, it's no
    // new sign in.
    assert!(!thief.signed_in().await);
    assert_eq!(sessions_count().await?, before);
    assert!(!owner.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_remembered_browser_back_on_a_page_that_fails_stays_signed_in(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    lose_the_session(&mut browser);

    let status = browser.get("/broken").await.status();
    assert_eq!(status, 500);

    assert!(browser.signed_in().await);
    let open = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL AND replaced_by IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(open, Some(1));

    Ok(())
}

/// Sessions end with the level they signed in at.
fn ending_on_lapse() -> Application {
    let app = support::configure(|keyring| keyring.sessions.end_on_lapse = true).create();
    app.freeze_second();
    app
}

#[laravel::test(app = ending_on_lapse)]
async fn where_sessions_end_on_lapse_remember_me_brings_nothing_back(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    let record = browser.cookie(KEYRINGS_COOKIE).unwrap().to_owned();
    lose_the_session(&mut browser);

    assert!(!browser.signed_in().await);
    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {record}")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("expired"));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_reuse_is_said_after_the_session_it_was_carried_on_to_timed_out(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<RememberMeReused<User>>();
    user(EMAIL).await?;
    let mut owner = Browser::new(&app, "Browser 1");
    remember_me(&mut owner).await;
    let copied = owner.cookies();
    lose_the_session(&mut owner);
    assert!(owner.signed_in().await);
    let carried_on = owner.cookie(KEYRINGS_COOKIE).unwrap().to_owned();

    // The session it was carried on to has since run out, as a sweep ends
    // one, without the user's remember token changing.
    let now = laravel::now().timestamp().as_second();
    db::query!(
        "UPDATE keyring_sessions SET revoked_at = {now}, expires_at = {now}, end_reason = 'expired'
        WHERE id = {carried_on}"
    )
    .update()
    .await?;

    let mut thief = Browser::new(&app, "Browser 2");
    for (name, value) in &copied {
        thief.hold(name, value);
    }
    lose_the_session(&mut thief);

    assert!(!thief.signed_in().await);
    events.assert_dispatched::<RememberMeReused<User>>();

    Ok(())
}

#[laravel::test(app = app)]
async fn remember_me_in_a_browser_the_account_hasnt_used_is_a_new_device(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<NewDeviceSignedIn<User>>();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    events.assert_dispatched_times::<NewDeviceSignedIn<User>>(1);

    lose_the_session(&mut browser);
    browser.drop_cookie("known_device");
    assert!(browser.signed_in().await);

    events.assert_dispatched_times::<NewDeviceSignedIn<User>>(2);
    let devices = db::query!("SELECT COUNT(*) FROM keyring_devices")
        .scalar::<i64>()
        .await?;
    assert_eq!(devices, Some(2));
    let listed = browser.get("/user/sessions").await.json();
    let current = db::query!("SELECT id FROM keyring_devices ORDER BY created_at DESC, id DESC")
        .scalar::<String>()
        .await?;
    assert_eq!(listed["sessions"][0]["device"], current.unwrap().as_str());

    Ok(())
}

/// One device to an account.
fn one_device() -> Application {
    let app = support::configure(|keyring| keyring.devices.limit = Some(1)).create();
    app.freeze_second();
    app
}

#[laravel::test(app = one_device)]
async fn at_the_device_limit_remember_me_makes_no_room(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<UnrecordedDeviceSignedIn<User>>();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;

    lose_the_session(&mut browser);
    browser.drop_cookie("known_device");
    assert!(browser.signed_in().await);

    events.assert_dispatched::<UnrecordedDeviceSignedIn<User>>();
    let devices = db::query!("SELECT COUNT(*) FROM keyring_devices WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(devices, Some(1));
    let listed = browser.get("/user/sessions").await.json();
    assert_eq!(listed["sessions"][0]["device"], serde_json::Value::Null);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_cookie_naming_another_users_record_brings_nobody_back(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    user("other@example.test").await?;
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs
        .post(
            "/login",
            json!({ "email": "other@example.test", "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let their_record = theirs.cookie(KEYRINGS_COOKIE).unwrap().to_owned();

    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    lose_the_session(&mut browser);
    browser.hold(KEYRINGS_COOKIE, &their_record);

    assert!(!browser.signed_in().await);
    assert!(theirs.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_cookie_naming_another_guards_record_brings_nobody_back(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    remember_me(&mut browser).await;
    let record = browser.cookie(KEYRINGS_COOKIE).unwrap().to_owned();
    db::query!("UPDATE keyring_sessions SET guard = 'admin' WHERE id = {record}")
        .update()
        .await?;

    lose_the_session(&mut browser);

    assert!(!browser.signed_in().await);
    let replaced = db::query!("SELECT replaced_by FROM keyring_sessions WHERE id = {record}")
        .scalar::<Option<String>>()
        .await?
        .flatten();
    assert_eq!(replaced, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn remember_me_ticked_with_the_password_is_kept_through_the_challenge(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_status(202);
    assert!(browser.cookie(KEYRINGS_COOKIE).is_none());
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    assert!(browser.cookie(GUARDS_COOKIE).is_some());
    let record = browser.cookie(KEYRINGS_COOKIE).expect("Keyring's cookie");
    let remembered = db::query!("SELECT remembered FROM keyring_sessions WHERE id = {record}")
        .scalar::<bool>()
        .await?;
    assert_eq!(remembered, Some(true));
    lose_the_session(&mut browser);
    assert!(browser.signed_in().await);

    Ok(())
}

fn moved_under_the_limit() -> Application {
    app()
}

fn moved_at_the_limit() -> Application {
    let app = support::configure(|keyring| keyring.devices.limit = Some(2)).create();
    app.freeze_second();
    app
}

fn moved_under_the_limit_on_the_cache() -> Application {
    let app = support::configure(|keyring| keyring.sessions.driver = "cache".to_owned()).create();
    app.freeze_second();
    app
}

fn moved_at_the_limit_on_the_cache() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.driver = "cache".to_owned();
        keyring.devices.limit = Some(2);
    })
    .create();
    app.freeze_second();
    app
}

/// A copy of the cookies of a browser that ticked "remember me" comes back
/// twice from a browser that keeps nothing, so its session moves off the
/// device it signed in on, and then again: to devices of its own, or with
/// `at_the_limit` to none. Then the owner revokes or reports the device it
/// was taken from, from another browser of theirs, and the copy is signed
/// out with it, while that browser stays.
async fn the_device_a_session_was_taken_from_goes(
    app: &Application,
    at_the_limit: bool,
    reported: bool,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, "Browser 1");
    remember_me(&mut browser).await;
    let original = db::query!("SELECT id FROM keyring_devices")
        .scalar::<String>()
        .await?
        .unwrap();
    let mut own = Browser::new(app, "Browser 2");
    own.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let mut copy = Browser::new(app, "Browser 3");
    for name in [GUARDS_COOKIE, KEYRINGS_COOKIE] {
        copy.hold(name, browser.cookie(name).unwrap());
    }
    assert!(copy.signed_in().await);
    lose_the_session(&mut copy);
    copy.drop_cookie("known_device");
    assert!(copy.signed_in().await);

    let listed = copy.get("/user/sessions").await.json();
    let mine = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["current"] == true)
        .unwrap()
        .clone();
    if at_the_limit {
        assert_eq!(mine["device"], serde_json::Value::Null);
    } else {
        assert!(mine["device"].is_string());
        assert_ne!(mine["device"], original.as_str());
    }

    if reported {
        let url = laravel_keyring::events::NewDeviceSignedIn {
            user: (),
            device: laravel_keyring::events::Device {
                id: original.clone(),
                name: None,
                location: None,
            },
        }
        .revoke_url(None)?;
        let link = url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|at| rest[at..].to_owned()))
            .unwrap();
        let props = Browser::new(app, "Mail").get(&link).await.json()["props"].clone();
        let answer = Browser::new(app, "Mail")
            .post(
                props["url"].as_str().unwrap(),
                json!({ "expires": props["expires"], "signature": props["signature"] }),
            )
            .await
            .json();
        assert_eq!(answer["status"], "device-reported");
    } else {
        own.delete(&format!("/user/devices/{original}"))
            .await
            .assert_ok();
    }

    assert!(!copy.signed_in().await);
    assert!(own.signed_in().await);

    Ok(())
}

#[laravel::test(app = moved_under_the_limit)]
async fn revoking_the_device_a_session_was_taken_from_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_a_session_was_taken_from_goes(&app, false, false).await
}

#[laravel::test(app = moved_under_the_limit)]
async fn reporting_the_device_a_session_was_taken_from_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_a_session_was_taken_from_goes(&app, false, true).await
}

#[laravel::test(app = moved_at_the_limit)]
async fn at_the_limit_revoking_the_device_a_session_was_taken_from_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_a_session_was_taken_from_goes(&app, true, false).await
}

#[laravel::test(app = moved_at_the_limit)]
async fn at_the_limit_reporting_the_device_a_session_was_taken_from_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_a_session_was_taken_from_goes(&app, true, true).await
}

#[laravel::test(app = moved_under_the_limit_on_the_cache)]
async fn on_the_cache_revoking_the_device_a_session_was_taken_from_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_a_session_was_taken_from_goes(&app, false, false).await
}

#[laravel::test(app = moved_at_the_limit_on_the_cache)]
async fn on_the_cache_at_the_limit_reporting_the_device_a_session_was_taken_from_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_a_session_was_taken_from_goes(&app, true, true).await
}

/// The device the browser's session is on, from its sessions list.
async fn current_device(browser: &mut Browser<'_>) -> serde_json::Value {
    let listed = browser.get("/user/sessions").await.json();

    listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["current"] == true)
        .unwrap()["device"]
        .clone()
}

/// A copy of the cookies of a browser that ticked "remember me" comes back
/// twice from a browser that keeps nothing, so its session moves to a
/// device of its own, then to another. Then the owner revokes the device it
/// passed through, neither the one it signed in on nor the one it's on now,
/// and the copy is signed out with it.
async fn a_device_a_session_moved_through_goes(app: &Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, "Browser 1");
    remember_me(&mut browser).await;
    let original = db::query!("SELECT id FROM keyring_devices")
        .scalar::<String>()
        .await?
        .unwrap();
    let mut own = Browser::new(app, "Browser 2");
    own.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let mut copy = Browser::new(app, "Browser 3");
    for name in [GUARDS_COOKIE, KEYRINGS_COOKIE] {
        copy.hold(name, browser.cookie(name).unwrap());
    }
    assert!(copy.signed_in().await);
    let passed = current_device(&mut copy).await;
    lose_the_session(&mut copy);
    copy.drop_cookie("known_device");
    assert!(copy.signed_in().await);
    let now = current_device(&mut copy).await;

    let passed = passed.as_str().expect("a device of its own").to_owned();
    assert!(now.is_string());
    assert_ne!(now, passed.as_str());
    assert_ne!(now, original.as_str());
    assert_ne!(passed, original);

    own.delete(&format!("/user/devices/{passed}"))
        .await
        .assert_ok();

    assert!(!copy.signed_in().await);
    assert!(own.signed_in().await);

    Ok(())
}

#[laravel::test(app = moved_under_the_limit)]
async fn revoking_a_device_a_session_moved_through_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    a_device_a_session_moved_through_goes(&app).await
}

#[laravel::test(app = moved_under_the_limit_on_the_cache)]
async fn on_the_cache_revoking_a_device_a_session_moved_through_signs_it_out(
    app: Application,
) -> laravel::Result<()> {
    a_device_a_session_moved_through_goes(&app).await
}

/// A copy of the cookies carried on in a browser of its own signs out the
/// device the session was taken from, and with it this browser, which is
/// answered as signing out its own device is.
async fn the_device_this_session_was_taken_from_goes_from_it(
    app: &Application,
    html: bool,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, "Browser 1");
    remember_me(&mut browser).await;
    let original = db::query!("SELECT id FROM keyring_devices")
        .scalar::<String>()
        .await?
        .unwrap();
    let mut own = Browser::new(app, "Browser 2");
    own.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let mut copy = Browser::new(app, "Browser 3");
    for name in [GUARDS_COOKIE, KEYRINGS_COOKIE] {
        copy.hold(name, browser.cookie(name).unwrap());
    }
    assert!(copy.signed_in().await);
    copy.get("/confirm").await.assert_ok();
    copy.post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    let path = format!("/user/devices/{original}");
    if html {
        let request = app.delete(&path).header("accept", "text/html");
        copy.send_for_page(request)
            .await
            .assert_redirect_to(laravel::url::to("/login"))
            .assert_session_has("status", "device-revoked");
    } else {
        let answer = copy.delete(&path).await;
        answer.assert_ok();
        let body = answer.json();
        assert_eq!(body["status"], "device-revoked");
        assert_eq!(body["page"], "login");
        assert!(body["redirect"].as_str().unwrap().ends_with("/login"));
    }

    assert!(!copy.signed_in().await);
    assert!(own.signed_in().await);

    Ok(())
}

#[laravel::test(app = moved_under_the_limit)]
async fn revoking_the_device_this_session_was_taken_from_signs_this_browser_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_this_session_was_taken_from_goes_from_it(&app, false).await
}

#[laravel::test(app = moved_under_the_limit)]
async fn revoking_the_device_this_session_was_taken_from_sends_a_browser_to_log_in(
    app: Application,
) -> laravel::Result<()> {
    the_device_this_session_was_taken_from_goes_from_it(&app, true).await
}

#[laravel::test(app = moved_under_the_limit_on_the_cache)]
async fn on_the_cache_revoking_the_device_this_session_was_taken_from_signs_this_browser_out(
    app: Application,
) -> laravel::Result<()> {
    the_device_this_session_was_taken_from_goes_from_it(&app, false).await
}

/// More sessions that signed in on a device and moved off it than one
/// statement names, so the database looks for them a chunk at a time.
#[laravel::test(app = moved_under_the_limit)]
async fn revoking_a_device_ends_more_moved_sessions_than_one_statement_names(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let (record, device) =
        db::query!("SELECT id, device_id FROM keyring_sessions ORDER BY authenticated_at, id")
            .select()
            .await?
            .first()
            .map(|row| {
                (
                    row.try_get::<String>("id").unwrap(),
                    row.try_get::<String>("device_id").unwrap(),
                )
            })
            .unwrap();
    let mut own = Browser::new(&app, "Browser 2");
    own.sign_in(EMAIL, PASSWORD).await.assert_ok();

    const MOVED: usize = 260;
    for i in 0..MOVED {
        let (started, now) = (format!("started-{i:03}"), format!("moved-{i:03}"));
        db::query!(
            "INSERT INTO keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance,
                ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered,
                replaced_by, replaced_at)
            SELECT {started}, NULL, user_id, user_type, guard, device_id, assurance, ip, user_agent,
                authenticated_at, last_activity_at, expires_at, remembered, {now}, last_activity_at
            FROM keyring_sessions WHERE id = {record}"
        )
        .insert()
        .await?;
        db::query!(
            "INSERT INTO keyring_sessions (id, origin, user_id, user_type, guard, device_id, assurance,
                ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered)
            SELECT {now}, {started}, user_id, user_type, guard, NULL, 0, ip, user_agent,
                authenticated_at, last_activity_at, expires_at, remembered
            FROM keyring_sessions WHERE id = {record}"
        )
        .insert()
        .await?;
    }

    own.delete(&format!("/user/devices/{device}"))
        .await
        .assert_ok();

    let open = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL AND replaced_by IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(open, Some(1), "only the owner's other browser is left");
    for i in [0, 249, 250, MOVED - 1] {
        let id = format!("moved-{i:03}");
        let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {id}")
            .scalar::<String>()
            .await?;
        assert_eq!(
            reason.as_deref(),
            Some("device_revoked"),
            "moved session {i}"
        );
    }
    assert!(own.signed_in().await);

    Ok(())
}
