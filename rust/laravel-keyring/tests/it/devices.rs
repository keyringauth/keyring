//! Devices: the browsers each account signs in from, known by the
//! `known_device` cookie, whose token `keyring_devices` keeps hashed.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

async fn devices() -> laravel::Result<Vec<(String, i64)>> {
    db::query!("SELECT id, authenticatable_id FROM keyring_devices ORDER BY authenticatable_id")
        .select()
        .await?
        .iter()
        .map(|row| Ok((row.try_get("id")?, row.try_get("authenticatable_id")?)))
        .collect()
}

/// The devices the user's sessions are on, in no particular order: the
/// tests' clock is frozen, so they all signed in at once.
async fn session_devices(user: i64) -> laravel::Result<Vec<Option<String>>> {
    let user = user.to_string();

    db::query!("SELECT device_id FROM keyring_sessions WHERE user_id = {user}")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get("device_id"))
        .collect()
}

#[laravel::test(app = app)]
async fn a_sign_in_gives_the_browser_a_device_cookie_as_the_php_package_sets_it(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer.assert_ok();

    let header = answer
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("known_device="))
        .expect("the answer sets the device cookie")
        .to_ascii_lowercase();
    assert!(header.contains("path=/"));
    assert!(header.contains("httponly"));
    assert!(header.contains("samesite=lax"));
    assert!(header.contains(&format!("max-age={}", 400 * 24 * 60 * 60)));

    let token = answer.cookie("known_device").expect("a token");
    assert_eq!(token.len(), 40);

    // Kept as its SHA-256, never as it is.
    let hashes = db::query!("SELECT token_hash FROM keyring_devices")
        .scalar::<String>()
        .await?;
    assert_ne!(hashes.as_deref(), Some(token.as_str()));
    assert_eq!(hashes.map(|hash| hash.len()), Some(64));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_in_again_from_the_browser_is_the_same_device(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let token = browser.last().cookie("known_device");
    browser.post("/logout", json!({})).await.assert_no_content();
    let again = browser.sign_in(EMAIL, PASSWORD).await;
    again.assert_ok();

    // A password alone proves no second factor, so the token stays.
    assert!(again.cookie("known_device").is_none());
    assert!(token.is_some());

    let devices = devices().await?;
    assert_eq!(devices.len(), 1);
    assert_eq!(
        session_devices(id).await?,
        [Some(devices[0].0.clone()), Some(devices[0].0.clone())]
    );

    let listed = browser.get("/user/sessions").await.json();
    assert_eq!(listed["sessions"][0]["device"], devices[0].0.as_str());

    Ok(())
}

#[laravel::test(app = app)]
async fn another_browser_is_another_device(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    assert_eq!(devices().await?.len(), 2);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_second_factor_gives_the_device_a_new_token(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let first = browser.last().cookie("known_device");
    browser.post("/logout", json!({})).await.assert_no_content();

    totp(id, MORPH_CLASS).await?;
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let answer = browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    answer.assert_ok();

    let second = answer.cookie("known_device");
    assert!(second.is_some());
    assert_ne!(first, second);
    assert_eq!(devices().await?.len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn everyone_on_the_browser_moves_to_a_new_token_together(
    app: Application,
) -> laravel::Result<()> {
    let taylor = user(EMAIL).await?;
    let other = user("other@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    // The other account's device gets a token of its own making, never the
    // one the browser sent, and Taylor's moves to it.
    browser
        .sign_in("other@example.test", PASSWORD)
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let devices = devices().await?;
    assert_eq!(
        devices.iter().map(|(_, owner)| *owner).collect::<Vec<_>>(),
        [taylor, other]
    );
    let hashes = db::query!("SELECT COUNT(DISTINCT token_hash) FROM keyring_devices")
        .scalar::<i64>()
        .await?;
    assert_eq!(hashes, Some(1));
    // Taylor signed in on the device she had.
    let sessions = session_devices(taylor).await?;
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0], sessions[1]);

    Ok(())
}

/// Two devices to an account.
fn two_devices() -> Application {
    let app = support::configure(|keyring| keyring.devices.limit = Some(2)).create();
    app.freeze_second();
    app
}

#[laravel::test(app = two_devices)]
async fn a_new_device_past_the_limit_takes_the_place_of_the_oldest(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut oldest = Browser::new(&app, "Browser 1");
    oldest.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let (forgotten, _) = devices().await?.remove(0);
    app.travel(std::time::Duration::from_secs(60));
    let mut middle = Browser::new(&app, "Browser 2");
    middle.sign_in(EMAIL, PASSWORD).await.assert_ok();
    app.travel(std::time::Duration::from_secs(60));
    Browser::new(&app, "Browser 3")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    assert_eq!(devices().await?.len(), 2);

    // The oldest device's row is gone, and its session ended for the limit.
    let kept = db::query!("SELECT COUNT(*) FROM keyring_devices WHERE id = {forgotten}")
        .scalar::<i64>()
        .await?;
    assert_eq!(kept, Some(0));
    let reason =
        db::query!("SELECT end_reason FROM keyring_sessions WHERE device_id = {forgotten}")
            .scalar::<String>()
            .await?;
    assert_eq!(reason.as_deref(), Some("device_limit"));

    assert!(!oldest.signed_in().await);
    assert!(middle.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_second_factors_new_token_leaves_another_browsers_devices_alone(
    app: Application,
) -> laravel::Result<()> {
    let taylor = user(EMAIL).await?;
    user("other@example.test").await?;
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs
        .sign_in("other@example.test", PASSWORD)
        .await
        .assert_ok();
    let before =
        db::query!("SELECT token_hash FROM keyring_devices WHERE authenticatable_id != {taylor}")
            .scalar::<String>()
            .await?;

    totp(taylor, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(1) }))
        .await
        .assert_ok();

    let after =
        db::query!("SELECT token_hash FROM keyring_devices WHERE authenticatable_id != {taylor}")
            .scalar::<String>()
            .await?;
    assert_eq!(before, after);
    assert_eq!(devices().await?.len(), 2);
    assert!(theirs.signed_in().await);

    Ok(())
}
