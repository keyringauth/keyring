//! The devices pages and what goes with them: listing and signing devices
//! out, trusting one, the "this wasn't me" link, the device cookie from
//! before the app was served over HTTPS, pruning, and the switch that turns
//! them all off.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::notification;
use laravel::testing::prelude::*;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use laravel_keyring::{KeyringConfig, Requirement, policy};
use serde_json::Value;
use sha2::Digest;

use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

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

async fn device_ids() -> laravel::Result<Vec<String>> {
    db::query!("SELECT id FROM keyring_devices ORDER BY created_at, id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("id"))
        .collect()
}

/// Sign in with the password and the authenticator app's code, ticking
/// "don't ask again on this device" with the code when `trust` says so.
async fn sign_in_with_code(browser: &mut Browser<'_>, step: i64, trust: bool) {
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": code(step), "trust": trust }),
        )
        .await
        .assert_ok();
}

#[laravel::test(app = app)]
async fn the_devices_list_shows_each_device_with_its_sessions(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = Browser::new(
        &app,
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
    );
    first.sign_in(EMAIL, PASSWORD).await.assert_ok();
    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    let listed = first.get("/user/devices").await.json();
    let devices = listed["devices"].as_array().unwrap();

    assert_eq!(devices.len(), 2);
    let mine = devices
        .iter()
        .find(|device| device["current"] == true)
        .expect("this browser's device");
    assert_eq!(mine["name"], "Firefox on Windows");
    assert_eq!(mine["description"], "Firefox on Windows");
    assert_eq!(mine["ip"], "127.0.0.1");
    assert_eq!(mine["location"], Value::Null);
    assert_eq!(mine["trusted"], false);
    assert_eq!(mine["sessions"], 1);
    assert!(mine["lastActiveAt"].as_str().unwrap().ends_with("+00:00"));
    let other = devices.iter().find(|device| device["current"] == false);
    assert_eq!(other.unwrap()["description"], "Unknown device");

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_another_device_ends_its_sessions(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut mine = Browser::new(&app, "Browser 1");
    mine.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let other = device_ids().await?.pop().unwrap();

    let answer = mine.delete(&format!("/user/devices/{other}")).await;
    answer.assert_ok();
    assert_eq!(
        answer.json(),
        json!({ "status": "device-revoked", "message": "That device has been signed out." })
    );

    assert!(!theirs.signed_in().await);
    assert!(mine.signed_in().await);
    let revoked = db::query!(
        "SELECT COUNT(*) FROM keyring_devices WHERE id = {other} AND revoked_at IS NOT NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(revoked, Some(1));
    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE device_id = {other}")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("device_revoked"));
    assert!(logged().await?.contains(&"device_revoked".to_owned()));

    // Gone from the list, and not there to sign out again.
    let listed = mine.get("/user/devices").await.json();
    assert_eq!(listed["devices"].as_array().unwrap().len(), 1);
    mine.delete(&format!("/user/devices/{other}"))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_this_device_signs_this_browser_out(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mine = device_ids().await?.pop().unwrap();

    let answer = browser.delete(&format!("/user/devices/{mine}")).await;
    answer.assert_ok();
    let body = answer.json();
    assert_eq!(body["status"], "device-revoked");
    assert_eq!(body["page"], "login");
    assert!(body["redirect"].as_str().unwrap().ends_with("/login"));

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn someone_elses_device_is_a_404_on_record(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    user("other@example.test").await?;
    Browser::new(&app, "Browser 2")
        .sign_in("other@example.test", PASSWORD)
        .await
        .assert_ok();
    let theirs = device_ids().await?.pop().unwrap();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .delete(&format!("/user/devices/{theirs}"))
        .await
        .assert_not_found();

    assert!(logged().await?.contains(&"access_refused".to_owned()));
    let revoked = db::query!(
        "SELECT COUNT(*) FROM keyring_devices WHERE id = {theirs} AND revoked_at IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(revoked, Some(1));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_every_other_device_keeps_this_one(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut mine = Browser::new(&app, "Browser 1");
    mine.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut theirs = Browser::new(&app, "Browser 2");
    theirs.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let answer = mine.delete("/user/devices").await;
    answer.assert_ok();
    assert_eq!(answer.json()["status"], "sessions-revoked");

    assert!(mine.signed_in().await);
    assert!(!theirs.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_in_with_two_factors_can_trust_the_device(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = browser.get("/login/challenge").await.json();
    assert_eq!(page["props"]["canTrustDevice"], true);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": code(0), "trust": true }),
        )
        .await
        .assert_ok();

    let listed = browser.get("/user/devices").await.json();
    assert_eq!(listed["devices"][0]["trusted"], true);
    let until = db::query!("SELECT trusted_until FROM keyring_devices")
        .scalar::<laravel::time::Timestamp>()
        .await?
        .unwrap();
    assert_eq!(
        until.as_second() - laravel::now().timestamp().as_second(),
        30 * 24 * 60 * 60
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn trust_asked_for_with_the_password_counts_once_the_code_is_right(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "trust": true }),
        )
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let listed = browser.get("/user/devices").await.json();
    assert_eq!(listed["devices"][0]["trusted"], true);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_password_alone_never_earns_trust(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "trust": true }),
        )
        .await
        .assert_ok();

    let listed = browser.get("/user/devices").await.json();
    assert_eq!(listed["devices"][0]["trusted"], false);

    Ok(())
}

/// Without `trust_for`, trust is never offered.
fn untrusting() -> Application {
    let app = support::configure(|keyring| keyring.devices.trust_for = None).create();
    app.freeze_second();
    app
}

#[laravel::test(app = untrusting)]
async fn without_trust_for_the_challenge_offers_no_trust(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = browser.get("/login/challenge").await.json();
    assert_eq!(page["props"]["canTrustDevice"], false);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": code(0), "trust": true }),
        )
        .await
        .assert_ok();

    let listed = browser.get("/user/devices").await.json();
    assert_eq!(listed["devices"][0]["trusted"], false);

    Ok(())
}

/// A policy that asks a trusted device for the password alone.
fn trusting() -> Application {
    let app = support::configure_with(
        |_: &mut KeyringConfig| {},
        |provider| {
            provider.policy(|_, attempt: &policy::Attempt| {
                if attempt.device().is_some_and(policy::Device::is_trusted) {
                    Requirement::aal1()
                } else {
                    Requirement::aal2().if_enrolled()
                }
            })
        },
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = trusting)]
async fn a_trusted_device_skips_the_second_factor_when_the_policy_says_so(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    sign_in_with_code(&mut browser, 0, true).await;
    browser.post("/logout", json!({})).await.assert_no_content();

    // The password is enough on this browser now.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    // Not on another.
    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_status(202);

    Ok(())
}

#[laravel::test(app = trusting)]
async fn signing_out_everywhere_else_stops_trusting_the_others(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut trusted = Browser::new(&app, "Browser 1");
    sign_in_with_code(&mut trusted, 0, true).await;
    let mut other = Browser::new(&app, "Browser 2");
    sign_in_with_code(&mut other, 1, false).await;

    other.delete("/user/sessions").await.assert_ok();

    // The trusted browser was signed out, and is asked for the code again.
    assert!(!trusted.signed_in().await);
    trusted.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_new_device_email_carries_the_this_wasnt_me_link(
    app: Application,
) -> laravel::Result<()> {
    let notifications = notification::fake();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let device = device_ids().await?.pop().unwrap();

    let sent = notifications.sent::<SecurityNotice>();
    let notice = sent
        .iter()
        .map(|sent| sent.notification())
        .find(|notice| notice.kind == NoticeKind::NewDevice)
        .expect("the new device email");
    let url = notice.url.clone().expect("a link");

    assert!(url.contains(&format!("/devices/{device}/report?expires=")));
    assert!(url.contains("&signature="));
    assert_eq!(notice.action(), Some("This wasn't me"));

    Ok(())
}

/// The path and query of the "this wasn't me" link for the only device.
async fn report_link() -> laravel::Result<String> {
    let device = device_ids().await?.pop().unwrap();
    let url = laravel_keyring::events::NewDeviceSignedIn {
        user: (),
        device: laravel_keyring::events::Device {
            id: device,
            name: None,
            location: None,
        },
    }
    .revoke_url(None)?;

    Ok(url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| rest[at..].to_owned()))
        .unwrap())
}

#[laravel::test(app = app)]
async fn the_report_link_opens_a_page_that_changes_nothing(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let link = report_link().await?;
    let (path, query) = link.split_once('?').unwrap();

    let mut stranger = Browser::new(&app, "Mail scanner");
    let page = stranger.get(&link).await;
    page.assert_ok();
    let body = page.json();

    assert_eq!(body["page"], "device-report");
    assert_eq!(body["props"]["device"], "Unknown device");
    assert_eq!(body["props"]["url"], path);
    assert!(query.contains(body["props"]["signature"].as_str().unwrap()));
    assert!(query.contains(body["props"]["expires"].as_str().unwrap()));
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_report_links_button_signs_the_device_out(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let link = report_link().await?;
    let props = Browser::new(&app, "Phone").get(&link).await.json()["props"].clone();

    let answer = Browser::new(&app, "Phone")
        .post(
            props["url"].as_str().unwrap(),
            json!({ "expires": props["expires"], "signature": props["signature"] }),
        )
        .await
        .json();

    assert_eq!(answer["status"], "device-reported");
    assert_eq!(answer["page"], "login");
    assert!(!browser.signed_in().await);
    let reason = db::query!("SELECT end_reason FROM keyring_sessions")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("device_reported"));
    assert!(logged().await?.contains(&"device_reported".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_report_link_tampered_with_or_posted_in_the_url_is_refused(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let link = report_link().await?;
    let (path, _) = link.split_once('?').unwrap();
    let mut stranger = Browser::new(&app, "Phone");

    stranger
        .get(&link.replace("expires=", "expires=1"))
        .await
        .assert_forbidden();
    // The signature in the URL rather than the body.
    stranger.post(&link, json!({})).await.assert_forbidden();
    stranger
        .post(path, json!({ "expires": "1", "signature": "nope" }))
        .await
        .assert_forbidden();

    assert!(browser.signed_in().await);
    assert!(logged().await?.contains(&"link_refused".to_owned()));

    Ok(())
}

/// Served over HTTPS, where the device cookie is `__Host-known_device`.
fn served_over_https() -> Application {
    let app = support::configure(|_| {})
        .with_config(|config, _| config.session.secure = Some(true))
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = served_over_https)]
async fn a_device_cookie_from_before_https_moves_to_its_prefixed_name(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let token = browser
        .cookie("__Host-known_device")
        .expect("the prefixed cookie")
        .to_owned();
    browser.post("/logout", json!({})).await.assert_no_content();

    // The browser still holds the cookie under the name it had over HTTP.
    browser.drop_cookie("__Host-known_device");
    browser.hold("known_device", &token);
    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer.assert_ok();

    // Found the same device, and given its token back under today's name.
    assert_eq!(device_ids().await?.len(), 1);
    assert_eq!(
        answer.cookie("__Host-known_device").as_deref(),
        Some(token.as_str())
    );
    assert!(browser.cookie("known_device").is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn pruning_forgets_devices_signed_out_or_unseen_for_long_enough(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let day = 24 * 60 * 60;
    // As the PHP package stores times: whole seconds in UTC, as a civil
    // time so SQLite gets `Y-m-d H:i:s` and the others a timestamp.
    let ago = |days: i64| {
        laravel::time::tz::Offset::UTC.to_datetime(
            laravel::time::Timestamp::from_second(
                laravel::now().timestamp().as_second() - days * day,
            )
            .unwrap(),
        )
    };

    for (row, revoked, seen) in [
        ("01a", Some(ago(31)), ago(31)),
        ("01b", Some(ago(29)), ago(29)),
        ("01c", None, ago(366)),
        ("01d", None, ago(364)),
    ] {
        let hash = format!("{row:0>64}");
        db::query!(
            "INSERT INTO keyring_devices
                (id, authenticatable_type, authenticatable_id, token_hash, last_seen_at, revoked_at,
                    created_at, updated_at)
            VALUES ({row}, {MORPH_CLASS}, {id}, {hash}, {seen}, {revoked}, {seen}, {seen})"
        )
        .insert()
        .await?;
    }

    let config = laravel::config().section::<KeyringConfig>().clone();
    assert_eq!(laravel_keyring::prune_devices(&config).await?, 2);
    // A ULID column pads them on PostgreSQL.
    let mut kept: Vec<String> = device_ids()
        .await?
        .iter()
        .map(|id| id.trim().to_owned())
        .collect();
    kept.sort();
    assert_eq!(kept, ["01b", "01d"]);

    Ok(())
}

/// Devices off, as the PHP package's config starts them.
fn without_devices() -> Application {
    let app = support::configure(|keyring| keyring.features.devices = false).create();
    app.freeze_second();
    app
}

#[laravel::test(app = without_devices)]
async fn with_devices_off_nothing_is_recorded_or_routed(app: Application) -> laravel::Result<()> {
    let notifications = notification::fake();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer.assert_ok();

    assert!(answer.cookie("known_device").is_none());
    assert!(device_ids().await?.is_empty());
    browser.get("/user/devices").await.assert_not_found();
    let listed = browser.get("/user/sessions").await.json();
    assert_eq!(listed["sessions"][0]["device"], Value::Null);
    notifications.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = app)]
async fn reporting_a_device_whose_owner_is_gone_still_ends_its_sessions(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let link = report_link().await?;
    let props = Browser::new(&app, "Phone").get(&link).await.json()["props"].clone();

    // The provider can't load the owner any more.
    db::query!("DELETE FROM users WHERE id = {id}")
        .delete()
        .await?;

    Browser::new(&app, "Phone")
        .post(
            props["url"].as_str().unwrap(),
            json!({ "expires": props["expires"], "signature": props["signature"] }),
        )
        .await
        .assert_ok();

    let reason = db::query!("SELECT end_reason FROM keyring_sessions")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("device_reported"));

    Ok(())
}

async fn failing_listener(
    _: laravel::event::Event<laravel_keyring::events::NewDeviceSignedIn<support::User>>,
) -> laravel::Result<()> {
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
async fn a_request_that_fails_after_a_new_device_token_still_gives_it_to_the_browser(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    assert_eq!(answer.status(), 500);

    let token = answer.cookie("known_device").expect("the device cookie");
    let hash = hex::encode(sha2::Sha256::digest(token.as_bytes()));
    let stored = db::query!("SELECT token_hash FROM keyring_devices")
        .scalar::<String>()
        .await?;
    assert_eq!(stored, Some(hash));

    Ok(())
}

/// Devices named by the application, as `Keyring::describeDevicesUsing()`:
/// its own name for its own app, a panic for one user agent, a name too
/// long for the column for another, and Keyring's own reading for the rest.
fn describing() -> Application {
    let app = support::configure(|keyring| {
        keyring.devices.describe_using(|agent| {
            if agent.contains("Panics") {
                panic!("the parser is down");
            }
            if agent.contains("Long") {
                return Some("x".repeat(300));
            }
            if agent.contains("MyApp/") {
                return Some("MyApp for iOS".to_owned());
            }
            laravel_keyring::describe_user_agent(agent)
        });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = describing)]
async fn the_application_can_name_devices_its_own_way(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut mine = Browser::new(&app, "MyApp/3.1 (iPhone; iOS 18.0)");
    mine.sign_in(EMAIL, PASSWORD).await.assert_ok();
    Browser::new(
        &app,
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
    )
    .sign_in(EMAIL, PASSWORD)
    .await
    .assert_ok();

    let listed = mine.get("/user/devices").await.json();
    let devices = listed["devices"].as_array().unwrap();
    let name = |current: bool| {
        devices
            .iter()
            .find(|device| device["current"] == current)
            .map(|device| device["name"].clone())
    };
    assert_eq!(name(true), Some(json!("MyApp for iOS")));
    assert_eq!(name(false), Some(json!("Firefox on Windows")));

    // The sessions list names it the same way.
    let sessions = mine.get("/user/sessions").await.json();
    let current = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["current"] == true)
        .cloned()
        .unwrap();
    assert_eq!(current["name"], "MyApp for iOS");

    // And the security log's new device entry.
    let logged: Vec<(String, Value)> =
        db::query!("SELECT type, meta FROM keyring_events WHERE type = 'new_device'")
            .select()
            .await?
            .iter()
            .map(|row| {
                Ok((
                    row.try_get::<String>("type")?,
                    row.try_get::<Value>("meta")?,
                ))
            })
            .collect::<laravel::Result<_>>()?;
    assert!(
        logged
            .iter()
            .any(|(kind, meta)| kind == "new_device" && meta["device"] == "MyApp for iOS"),
        "{logged:?}"
    );

    Ok(())
}

#[laravel::test(app = describing)]
async fn a_describer_that_panics_or_runs_long_never_fails_the_sign_in(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    Browser::new(&app, "Panics/1.0")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    Browser::new(&app, "Long/1.0")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    let names: Vec<Option<String>> = db::query!("SELECT name FROM keyring_devices")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get("name"))
        .collect::<laravel::Result<_>>()?;

    assert_eq!(names.len(), 2);
    assert!(names.contains(&None));
    assert!(names.contains(&Some("x".repeat(255))));

    Ok(())
}

/// The report link's button pressed in a browser, as Inertia submits the
/// page's form: the link's page is where it was pressed.
async fn press_report(app: &Application, browser: &mut Browser<'_>, link: &str) -> Value {
    let props = browser.get(link).await.json()["props"].clone();
    let request = app
        .post(props["url"].as_str().unwrap())
        .header("x-inertia", "true")
        .header("referer", laravel::url::to(link))
        // As Inertia's client asks.
        .header("accept", "text/html, application/xhtml+xml")
        .json(json!({ "expires": props["expires"], "signature": props["signature"] }));
    browser
        .send_for_page(request)
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to("/login"));

    props
}

#[laravel::test(app = app)]
async fn reporting_this_browsers_own_device_signs_it_out_and_tells_the_login_page(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let link = report_link().await?;

    press_report(&app, &mut browser, &link).await;

    // Not the `signed-out` the next request would find its ended session.
    browser.get("/login").await.assert_ok().assert_json_path(
        "props.status",
        "We've signed that device out. We recommend changing your password now.",
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn reporting_from_a_browser_still_signed_in_takes_the_status_home(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    let link = report_link().await?;
    let mut phone = Browser::new(&app, "Phone");
    phone.sign_in(EMAIL, PASSWORD).await.assert_ok();

    press_report(&app, &mut phone, &link).await;

    // The login page sends it home, the status kept for home to show.
    phone
        .get("/login")
        .await
        .assert_redirect_to(laravel::url::to("/dashboard"))
        .assert_session_has("status", "device-reported");
    assert!(phone.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_inertia_visit_refused_loads_the_page_in_full(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let link = report_link().await?;
    let (path, _) = link.split_once('?').unwrap();
    let inertia = |request: laravel::testing::TestRequest| {
        request
            .header("x-inertia", "true")
            .header("accept", "text/html, application/xhtml+xml")
    };
    let mut stranger = Browser::new(&app, "Phone");

    // The page, opened with a signature that's wrong, loads itself again,
    // in full, which shows the 403.
    let tampered = link.replace("expires=", "expires=1");
    stranger
        .send_for_page(inertia(app.get(&tampered)))
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(&tampered));
    stranger
        .send_for_page(app.get(&tampered))
        .await
        .assert_forbidden();

    // Its form, so refused, loads the page it's on.
    let request = inertia(app.post(path))
        .header("referer", laravel::url::to(&link))
        .json(json!({ "expires": "1", "signature": "nope" }));
    stranger
        .send_for_page(request)
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(&link));

    // JSON clients still get the error itself.
    stranger
        .post(path, json!({ "expires": "1", "signature": "nope" }))
        .await
        .assert_forbidden();
    assert!(browser.signed_in().await);

    Ok(())
}

/// A request as Inertia's client sends one.
fn as_inertia(request: laravel::testing::TestRequest) -> laravel::testing::TestRequest {
    request
        .header("x-inertia", "true")
        .header("accept", "text/html, application/xhtml+xml")
}

#[laravel::test(app = app)]
async fn a_refused_form_without_a_referer_loads_the_page_the_session_last_showed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    let link = report_link().await?;
    let (path, _) = link.split_once('?').unwrap();
    let mut stranger = Browser::new(&app, "Phone");
    let tampered = json!({ "expires": "1", "signature": "nope" });

    // The page, loaded in full: no view renders it here, but it's noted.
    stranger.send_for_page(app.get(&link)).await;
    stranger
        .send_for_page(as_inertia(app.post(path)).json(tampered.clone()))
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(&link));

    // Another page shown since, in another tab say: the 403 as it is.
    stranger.send_for_page(app.get("/login")).await;
    stranger
        .send_for_page(as_inertia(app.post(path)).json(tampered))
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_refused_form_from_another_page_or_site_keeps_its_error(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    let link = report_link().await?;
    let (path, _) = link.split_once('?').unwrap();
    let mut stranger = Browser::new(&app, "Phone");
    let tampered = json!({ "expires": "1", "signature": "nope" });

    for referer in [
        format!("https://elsewhere.test{link}"),
        laravel::url::to("/settings"),
        laravel::url::to(&link.replace("/devices/", "/devices/01j")),
    ] {
        let request = as_inertia(app.post(path))
            .header("referer", referer)
            .json(tampered.clone());
        stranger.send_for_page(request).await.assert_forbidden();
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn an_inertia_form_elsewhere_keeps_its_404(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let request = as_inertia(app.delete("/user/devices/01jzzzzzzzzzzzzzzzzzzzzzzz"))
        .header("referer", laravel::url::to("/settings/devices"));
    browser.send_for_page(request).await.assert_not_found();

    Ok(())
}

/// The report page answered as an Inertia page of the application's own
/// that's a `403`, as an `error_page()` gives one.
fn own_error_page() -> Application {
    let app = support::configure(|keyring| {
        keyring
            .pages
            .render_using("device-report", |_request, _props| {
                Ok(
                    laravel::http::Response::new(laravel::http::StatusCode::FORBIDDEN)
                        .with_header("x-inertia", "true"),
                )
            });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = own_error_page)]
async fn an_inertia_page_that_is_a_403_is_left_as_it_is(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    let link = report_link().await?;

    Browser::new(&app, "Phone")
        .send_for_page(as_inertia(app.get(&link)))
        .await
        .assert_forbidden()
        .assert_header("x-inertia", "true");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_refused_visit_that_asks_for_json_keeps_its_error(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    let link = report_link().await?;
    let tampered = link.replace("expires=", "expires=1");

    // `send` asks for JSON.
    Browser::new(&app, "Phone")
        .send(app.get(&tampered).header("x-inertia", "true"))
        .await
        .assert_forbidden();

    Ok(())
}
