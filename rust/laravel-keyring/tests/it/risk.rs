//! Risk signals, as the PHP package's `RiskEngine` runs them: at sign in
//! once the first factor is right, and on every signed-in request for the
//! signals that run there, with Keyring's own answer or the application's.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::event;
use laravel::http::client;
use laravel::notification;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::events::{FactorFailed, RiskAssessed, SessionEnded};
use laravel_keyring::location::{FakeLocator, FakeLocatorInProduction, HeaderLocator};
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use laravel_keyring::risk::signals::{
    BreachedPassword, CredentialStuffing, ImpossibleTravel, InactiveAccount, NewCountry, NewDevice,
    RecentlyChangedRecovery, RepeatedFactorFailures, SessionFingerprintChanged,
    SuccessAfterFailures,
};
use laravel_keyring::risk::{Action, Assessing, Assessment, Checkpoint, Finding, Level, Signal};
use laravel_keyring::security_log::{self, Entry};
use laravel_keyring::{KeyringConfig, Requirement, policy};
use serde_json::Value;
use sha1::Digest;

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, totp, user};

const EMAIL: &str = "taylor@example.test";

const LONDON: [(&str, &str); 4] = [
    ("CF-IPCountry", "GB"),
    ("CF-IPCity", "London"),
    ("CF-IPLatitude", "51.5072"),
    ("CF-IPLongitude", "-0.1276"),
];
const NEW_YORK: [(&str, &str); 4] = [
    ("CF-IPCountry", "US"),
    ("CF-IPCity", "New York"),
    ("CF-IPLatitude", "40.7128"),
    ("CF-IPLongitude", "-74.0060"),
];

const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
const FIREFOX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0";

/// A signal of the application's own, which always finds `score`.
#[derive(Debug)]
struct Always(u32);

impl Signal for Always {
    fn assess<'a>(&'a self, _: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move { Ok(Some(Finding::new("always", self.0, "Always."))) })
    }
}

/// The application with these signals, and Cloudflare's headers as its
/// locator.
fn with(signals: Vec<Arc<dyn Signal>>) -> Application {
    with_config(signals, |_| {})
}

fn with_config(
    signals: Vec<Arc<dyn Signal>>,
    more: impl FnOnce(&mut KeyringConfig) + 'static,
) -> Application {
    let app = support::configure(move |keyring| {
        keyring.risk.signals = signals;
        keyring.devices.locator = Some(Arc::new(HeaderLocator::cloudflare()));
        more(keyring);
    })
    .create();
    app.freeze_second();
    app
}

/// A time as the tables keep it, as Keyring writes them.
fn stored(time: laravel::time::Timestamp) -> laravel::time::civil::DateTime {
    laravel::time::tz::Offset::UTC.to_datetime(time)
}

/// 2000-01-01, as the tables keep it.
fn long_ago() -> laravel::time::civil::DateTime {
    stored(laravel::time::Timestamp::from_second(946_684_800).unwrap())
}

async fn user_record(email: &str) -> laravel::Result<User> {
    Ok(
        db::query!("SELECT id, email, password, remember_token FROM users WHERE email = {email}")
            .select_one_as::<User>()
            .await?
            .expect("the user"),
    )
}

/// The risk entries in the log, oldest first: their type and `meta`.
async fn risk_entries() -> laravel::Result<Vec<(String, Value)>> {
    db::query!("SELECT type, meta FROM keyring_events WHERE type LIKE 'risk_%' ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| {
            let meta = match row.try_get::<Option<Value>>("meta")? {
                Some(Value::String(text)) => serde_json::from_str(&text).unwrap_or_default(),
                Some(meta) => meta,
                None => Value::Null,
            };

            Ok((row.try_get("type")?, meta))
        })
        .collect()
}

/// Sign in with the password, sending these headers too.
async fn sign_in_from<'b>(
    browser: &'b mut Browser<'_>,
    app: &Application,
    headers: &[(&str, &str)],
) -> &'b TestResponse {
    // Through the trusted proxy a `HeaderLocator` reads them from.
    let mut request = app
        .post("/login")
        .json(json!({ "email": EMAIL, "password": PASSWORD }))
        .header("x-forwarded-for", "127.0.0.1");
    for (name, value) in headers {
        request = request.header(name, value);
    }

    browser.send(request).await
}

// Keyring's own answer, and the application's.

#[test]
fn levels_go_by_the_thresholds_in_the_config() {
    let levels = KeyringConfig::default().risk.levels;

    assert_eq!(Level::for_score(29, &levels), Level::Low);
    assert_eq!(Level::for_score(30, &levels), Level::Medium);
    assert_eq!(Level::for_score(60, &levels), Level::High);
    assert_eq!(Level::for_score(90, &levels), Level::Critical);
}

#[laravel::test(app = app_without_signals)]
async fn without_signals_a_sign_in_is_never_assessed(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let events = event::fake().only::<RiskAssessed<User>>();

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    events.assert_not_dispatched::<RiskAssessed<User>>();
    assert!(risk_entries().await?.is_empty());

    Ok(())
}

fn app_without_signals() -> Application {
    with(Vec::new())
}

fn medium() -> Application {
    with(vec![Arc::new(Always(30))])
}

#[laravel::test(app = medium)]
async fn a_medium_risk_is_announced_and_logged(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let events = event::fake().only::<RiskAssessed<User>>();

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    events.assert_dispatched_where::<RiskAssessed<User>>(|event| {
        event.checkpoint == Checkpoint::Login
            && event.risk.level == Level::Medium
            && event.action == Action::step_up()
    });

    Ok(())
}

#[laravel::test(app = medium)]
async fn a_step_up_asks_for_a_second_factor_a_trusted_device_would_skip(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Asked for anyway: the user has a second factor.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let logged = risk_entries().await?;
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].0, "risk_step_up");
    assert_eq!(
        logged[0].1,
        json!({ "checkpoint": "login", "score": 30, "reasons": ["Always."] })
    );

    Ok(())
}

/// A policy that asks a trusted device for the password alone.
fn trusting(attempt: &policy::Attempt) -> Requirement {
    if attempt.device().is_some_and(policy::Device::is_trusted) {
        Requirement::aal1()
    } else {
        Requirement::aal2().if_enrolled()
    }
}

fn with_policy(
    signals: Vec<Arc<dyn Signal>>,
    policy: impl Fn(&User, &policy::Attempt) -> Requirement + Send + Sync + 'static,
) -> Application {
    let app = support::configure_with(
        move |keyring| {
            keyring.risk.signals = signals;
            keyring.devices.locator = Some(Arc::new(HeaderLocator::cloudflare()));
        },
        |provider| provider.policy(policy),
    )
    .create();
    app.freeze_second();
    app
}

fn trusted_policy() -> Application {
    with_policy(vec![Arc::new(Always(30))], |_, attempt| trusting(attempt))
}

#[laravel::test(app = trusted_policy)]
async fn a_step_up_raises_what_a_trusted_device_is_asked(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": code(0), "trust": true }),
        )
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    // The device is trusted, and its policy asks only the password, but
    // risk asked for more.
    app.travel(31.seconds());
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    Ok(())
}

fn critical() -> Application {
    with(vec![Arc::new(Always(90))])
}

#[laravel::test(app = critical)]
async fn a_critical_risk_refuses_the_sign_in_as_a_wrong_password_would_be(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let events = event::fake().only::<FactorFailed<User>>();
    let notifications = notification::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["email"][0],
        "These credentials do not match our records."
    );
    assert!(!browser.signed_in().await);

    // The password was right: no wrong answer to announce.
    events.assert_not_dispatched::<FactorFailed<User>>();
    let logged = risk_entries().await?;
    assert_eq!(logged[0].0, "risk_denied");
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::SuspiciousActivity
            && sent.notification().reasons.as_deref() == Some("Always.")
    });

    Ok(())
}

#[laravel::test(app = critical)]
async fn a_refused_sign_in_counts_against_the_account(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in(EMAIL, PASSWORD)
            .await
            .assert_unprocessable();
    }

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(429);

    Ok(())
}

fn locking() -> Application {
    with_config(vec![Arc::new(Always(10))], |keyring| {
        keyring.risk.respond = Some(|risk, _| {
            if risk.has("always") {
                Action::allow().lock_for(Duration::from_secs(60 * 60))
            } else {
                Action::allow()
            }
        });
    })
}

#[laravel::test(app = locking)]
async fn a_lock_refuses_the_next_sign_ins_until_its_lifted(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The sign in that placed it goes ahead.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    assert_eq!(risk_entries().await?[0].0, "risk_locked");

    app.travel(61.seconds());
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable();

    laravel_keyring::unlock(&user_record(EMAIL).await?).await?;
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Ok(())
}

#[laravel::test(app = locking)]
async fn a_lock_runs_out(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    app.travel(61.minutes());
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Ok(())
}

#[laravel::test(app = locking)]
async fn a_lock_placed_during_a_sign_in_refuses_its_second_factor(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The password placed it, and the sign in waits for its code.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

// The signals at sign in.

fn new_device() -> Application {
    with(vec![Arc::new(NewDevice { score: 30 })])
}

#[laravel::test(app = new_device)]
async fn new_device_finds_a_browser_the_account_hasnt_used(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let logged = risk_entries().await?;
    assert_eq!(logged.len(), 1);
    assert_eq!(
        logged[0].1["reasons"],
        json!(["Signing in from a new device."])
    );

    Ok(())
}

fn locations() -> Application {
    with(vec![
        Arc::new(NewCountry::default()),
        Arc::new(ImpossibleTravel::default()),
    ])
}

#[laravel::test(app = locations)]
async fn a_device_keeps_where_the_locator_places_it(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    sign_in_from(&mut browser, &app, &LONDON).await.assert_ok();

    let devices = browser.get("/user/devices").await.json();
    assert_eq!(
        devices["devices"][0]["location"],
        json!({ "country": "GB", "city": "London", "latitude": 51.5072, "longitude": -0.1276 })
    );
    assert_eq!(
        devices["devices"][0]["description"],
        "Unknown device near London"
    );

    Ok(())
}

#[laravel::test(app = locations)]
async fn a_header_locator_only_trusts_headers_that_came_through_a_trusted_proxy(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    // Straight from a client, with no trusted proxy in the way: the kernel
    // drops its X-Forwarded-For, and the headers place nothing. The device
    // and the session both keep the address that connected.
    let mut stranger = Browser::new(&app, "Browser 1");
    let mut request = app
        .post("/login")
        .json(json!({ "email": EMAIL, "password": PASSWORD }))
        .with_ip([203, 0, 113, 9])
        .header("x-forwarded-for", "198.51.100.7");
    for (name, value) in LONDON {
        request = request.header(name, value);
    }
    stranger.send(request).await.assert_ok();
    let devices = stranger.get("/user/devices").await.json();
    assert_eq!(devices["devices"][0]["location"], Value::Null);
    assert_eq!(devices["devices"][0]["ip"], "203.0.113.9");
    let sessions = stranger.get("/user/sessions").await.json();
    assert_eq!(sessions["sessions"].as_array().map(Vec::len), Some(1));
    assert_eq!(sessions["sessions"][0]["ip"], "203.0.113.9");

    // From the trusted proxy, they do. Later, so its device is listed
    // first.
    app.travel(1.minutes());
    let mut proxied = Browser::new(&app, "Browser 2");
    sign_in_from(&mut proxied, &app, &LONDON).await.assert_ok();
    let devices = proxied.get("/user/devices").await.json();
    assert_eq!(devices["devices"][0]["location"]["city"], "London");

    Ok(())
}

#[laravel::test(app = locations)]
async fn new_country_and_impossible_travel_find_a_sign_in_an_ocean_away(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    sign_in_from(&mut browser, &app, &LONDON).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    app.travel(2.hours());
    sign_in_from(&mut browser, &app, &NEW_YORK)
        .await
        .assert_unprocessable();

    let logged = risk_entries().await?;
    assert_eq!(logged[0].0, "risk_denied");
    assert_eq!(
        logged[0].1["reasons"],
        json!([
            "Signing in from a new country (US).",
            "5570 km from the last sign in, 120 minutes later."
        ])
    );

    Ok(())
}

#[laravel::test(app = locations)]
async fn travel_that_could_be_made_in_time_is_nothing(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    sign_in_from(&mut browser, &app, &LONDON).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    // Paris, three hours later, in a country the account knows: 340 km
    // is no impossible journey.
    app.travel(3.hours());
    sign_in_from(
        &mut browser,
        &app,
        &[
            ("CF-IPCountry", "GB"),
            ("CF-IPLatitude", "48.8566"),
            ("CF-IPLongitude", "2.3522"),
        ],
    )
    .await
    .assert_ok();

    assert!(risk_entries().await?.is_empty());

    Ok(())
}

fn faked_locations() -> Application {
    with_config(
        vec![
            Arc::new(NewCountry::default()),
            Arc::new(ImpossibleTravel::default()),
        ],
        |keyring| {
            keyring.devices.locator = Some(Arc::new(
                FakeLocator::from_string(
                    "city=Leeds,country=GB,latitude=53.8,longitude=-1.55;\
                    city=São Paulo,country=BR,latitude=-23.55,longitude=-46.63",
                )
                .unwrap(),
            ));
        },
    )
}

#[laravel::test(app = faked_locations)]
async fn a_fake_locator_places_each_located_request_in_turn(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let devices = browser.get("/user/devices").await.json();
    assert_eq!(
        devices["devices"][0]["description"],
        "Unknown device near Leeds"
    );

    // Signing out isn't located, so the next sign in is in Brazil.
    browser.post("/logout", json!({})).await.assert_no_content();
    app.travel(2.hours());
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable();

    let logged = risk_entries().await?;
    assert_eq!(
        logged[0].1["reasons"][0],
        "Signing in from a new country (BR)."
    );

    Ok(())
}

fn faked_in_production() -> Application {
    support::production(|keyring| {
        keyring.devices.locator = Some(Arc::new(
            FakeLocator::new([json!({ "country": "GB" })]).unwrap(),
        ));
    })
}

#[laravel::test(app = faked_in_production)]
async fn a_fake_locator_in_production_is_reported_and_places_nothing(
    app: Application,
) -> laravel::Result<()> {
    app.command("migrate --force").await.assert_successful();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok()
        .assert_reported::<FakeLocatorInProduction>();

    let devices = browser.get("/user/devices").await.json();
    assert_eq!(devices["devices"][0]["location"], Value::Null);

    Ok(())
}

fn failures() -> Application {
    with(vec![Arc::new(RepeatedFactorFailures {
        score: 30,
        ..Default::default()
    })])
}

#[laravel::test(app = failures)]
async fn repeated_factor_failures_count_failed_second_factors(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let owner = user_record(EMAIL).await?;

    for _ in 0..10 {
        security_log::record(Entry::new("second_factor_failed").user(&owner)).await;
    }

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    let logged = risk_entries().await?;
    // Twice the threshold doubles the score.
    assert_eq!(logged[0].1["score"], 60);
    assert_eq!(
        logged[0].1["reasons"],
        json!(["10 failed second factors in the last 15m."])
    );

    Ok(())
}

fn after_failures() -> Application {
    with(vec![Arc::new(SuccessAfterFailures::default())])
}

#[laravel::test(app = after_failures)]
async fn success_after_failures_counts_since_the_last_sign_in(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in(EMAIL, "not the password")
            .await
            .assert_unprocessable();
    }

    app.travel(61.seconds());
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    // Counted from this sign in on.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let logged = risk_entries().await?;
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].0, "risk_step_up");
    assert_eq!(
        logged[0].1["reasons"],
        json!(["Signed in after 5 failed attempts in the last 1h."])
    );

    Ok(())
}

fn stuffing() -> Application {
    with(vec![Arc::new(CredentialStuffing::default())])
}

#[laravel::test(app = stuffing)]
async fn credential_stuffing_counts_other_accounts_that_failed_from_the_address(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    for other in 0..5 {
        let email = format!("other-{other}@example.test");
        user(&email).await?;
        // Twice each: an account counts once.
        for _ in 0..2 {
            Browser::new(&app, "Browser 2")
                .sign_in(&email, "not the password")
                .await
                .assert_unprocessable();
        }
    }

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    let logged = risk_entries().await?;
    assert_eq!(
        logged[0].1["reasons"],
        json!(["Failed attempts on 5 other accounts from this IP address in the last 1h."])
    );

    Ok(())
}

#[laravel::test(app = stuffing)]
async fn credential_stuffing_leaves_out_the_users_own_failures(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in(EMAIL, "not the password")
            .await
            .assert_unprocessable();
    }

    app.travel(61.seconds());
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    assert!(risk_entries().await?.is_empty());

    Ok(())
}

fn inactive() -> Application {
    with(vec![Arc::new(InactiveAccount::default())])
}

#[laravel::test(app = inactive)]
async fn inactive_account_finds_the_first_sign_in_for_a_long_while(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Nothing on record yet: a first sign in isn't a quiet account's.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    assert!(risk_entries().await?.is_empty());

    app.travel(91.days());
    let mut later = Browser::new(&app, "Browser 1");
    later.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let logged = risk_entries().await?;
    assert_eq!(logged[0].0, "risk_step_up");
    assert_eq!(
        logged[0].1["reasons"],
        json!(["The first sign in for 91 days."])
    );

    Ok(())
}

#[laravel::test(app = inactive)]
async fn inactive_account_says_nothing_while_a_session_is_in_use(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut kept = Browser::new(&app, "Browser 1");
    kept.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Used a minute ago, though it signed in long since.
    let seen = long_ago();
    db::query!("UPDATE keyring_devices SET last_seen_at = {seen}")
        .update()
        .await?;

    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    assert!(risk_entries().await?.is_empty());

    Ok(())
}

fn recovery_change() -> Application {
    with(vec![Arc::new(RecentlyChangedRecovery { score: 30 })])
}

#[laravel::test(app = recovery_change)]
async fn recently_changed_recovery_finds_an_email_address_changed_this_week(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let applied = long_ago();

    // Changed long ago: nothing.
    let kind = MORPH_CLASS;
    db::query!(
        "INSERT INTO keyring_pending_changes
            (id, authenticatable_type, authenticatable_id, attribute, value, confirm_token, revert_token,
                applied_at, expires_at, created_at, updated_at)
        VALUES ('01jdchange0000000000000001', {kind}, {id}, 'email', 'new@example.test', 'c', 'r',
            {applied}, {applied}, {applied}, {applied})"
    )
    .insert()
    .await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    assert!(risk_entries().await?.is_empty());

    // Changed back just now.
    let now = stored(laravel::now().timestamp());
    db::query!("UPDATE keyring_pending_changes SET reverted_at = {now}")
        .update()
        .await?;

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    assert_eq!(
        risk_entries().await?[0].1["reasons"],
        json!(["The email address changed recently."])
    );

    Ok(())
}

fn breached() -> Application {
    with(vec![Arc::new(BreachedPassword::default())])
}

/// The range Have I Been Pwned gives for the password: its own suffix,
/// seen `count` times, among padding.
fn range(password: &str, count: u32) -> (String, String) {
    let hash = hex::encode_upper(sha1::Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = hash.split_at(5);

    (
        prefix.to_owned(),
        format!("0000000000000000000000000000000000A:0\r\n{suffix}:{count}\r\n"),
    )
}

#[laravel::test(app = breached)]
async fn breached_password_holds_a_user_whose_password_is_in_a_breach(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let (prefix, body) = range(PASSWORD, 3);
    let http = client::fake().with("api.pwnedpasswords.com/range/*", body);

    // 40: asked for another factor, which the user doesn't have, and held.
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    http.assert_sent(|request| {
        request.url() == format!("https://api.pwnedpasswords.com/range/{prefix}")
            && request.header("add-padding") == Some("true")
    });
    let owner = user_record(EMAIL).await?;
    assert!(laravel_keyring::requires_password_change(&owner).await?);
    assert_eq!(
        laravel_keyring::password_change_reason(&owner)
            .await?
            .as_deref(),
        Some("breached_password")
    );
    assert_eq!(risk_entries().await?[0].0, "risk_password_change");

    Ok(())
}

#[laravel::test(app = breached)]
async fn breached_password_takes_padding_and_a_list_that_isnt_there_as_not_breached(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let (_, body) = range(PASSWORD, 0);
    let http = client::fake().with("api.pwnedpasswords.com/range/*", body);

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    drop(http);
    browser.post("/logout", json!({})).await.assert_no_content();

    let _down = client::fake().with("api.pwnedpasswords.com/range/*", 503);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    assert!(!laravel_keyring::requires_password_change(&user_record(EMAIL).await?).await?);
    assert!(risk_entries().await?.is_empty());

    Ok(())
}

// On signed-in requests.

fn fingerprint() -> Application {
    with(vec![Arc::new(SessionFingerprintChanged::default())])
}

/// A copy of the browser's cookies, sent from another browser.
fn stolen<'a>(app: &'a Application, browser: &Browser<'_>, user_agent: &str) -> Browser<'a> {
    let mut copy = Browser::new(app, user_agent);
    for (name, value) in browser.cookies() {
        copy.hold(&name, &value);
    }
    copy
}

#[laravel::test(app = fingerprint)]
async fn a_session_in_another_browser_forgets_what_it_proved(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, SAFARI);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let before = db::query!("SELECT id FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<String>()
        .await?;

    let mut copy = stolen(&app, &browser, FIREFOX);
    copy.get("/user/sessions").await.assert_ok();
    copy.delete("/user/sessions").await.assert_status(423);

    let logged = risk_entries().await?;
    assert_eq!(logged.len(), 1);
    assert_eq!(
        logged[0].1,
        json!({
            "checkpoint": "request",
            "score": 60,
            "reasons": ["The session moved from Safari on macOS to Firefox on Windows."]
        })
    );

    // A new record, with the browser it moved to.
    let after = db::query!(
        "SELECT user_agent FROM keyring_sessions WHERE revoked_at IS NULL AND replaced_by IS NULL"
    )
    .scalar::<String>()
    .await?;
    assert_eq!(after.as_deref(), Some(FIREFOX));
    let moved = db::query!("SELECT replaced_by FROM keyring_sessions WHERE id = {before}")
        .scalar::<Option<String>>()
        .await?
        .flatten();
    assert!(moved.is_some());

    Ok(())
}

fn fingerprint_on_the_cache() -> Application {
    with_config(
        vec![Arc::new(SessionFingerprintChanged::default())],
        |keyring| keyring.sessions.driver = "cache".to_owned(),
    )
}

/// A session used 119 minutes after it last was, one minute short of the
/// two hour idle limit, from another browser, and two minutes later again.
async fn steps_up_near_the_idle_limit(app: &Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, SAFARI);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut copy = stolen(app, &browser, FIREFOX);

    app.travel(Duration::from_secs(119 * 60));
    copy.get("/user/sessions").await.assert_ok();
    assert_eq!(risk_entries().await?.len(), 1);

    app.travel(Duration::from_secs(2 * 60));
    copy.get("/user/sessions").await.assert_ok();

    Ok(())
}

// The step-up's request uses the session, so its new record starts its
// idle time over, as resuming a remembered session does.
#[laravel::test(app = fingerprint)]
async fn a_request_step_up_counts_as_using_the_session(app: Application) -> laravel::Result<()> {
    steps_up_near_the_idle_limit(&app).await
}

#[laravel::test(app = fingerprint_on_the_cache)]
async fn a_request_step_up_counts_as_using_the_session_on_the_cache(
    app: Application,
) -> laravel::Result<()> {
    steps_up_near_the_idle_limit(&app).await
}

fn fingerprint_ends_on_lapse() -> Application {
    with_config(
        vec![Arc::new(SessionFingerprintChanged::default())],
        |keyring| keyring.sessions.end_on_lapse = true,
    )
}

#[laravel::test(app = fingerprint_ends_on_lapse)]
async fn a_request_step_up_signs_out_where_a_session_ends_with_its_level(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let events = event::fake().only::<SessionEnded<User>>();
    let mut browser = Browser::new(&app, SAFARI);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    stolen(&app, &browser, FIREFOX)
        .get("/user/sessions")
        .await
        .assert_status(401);

    events.assert_dispatched_where::<SessionEnded<User>>(|event| event.reason == "risk");

    Ok(())
}

fn fingerprint_critical() -> Application {
    with(vec![Arc::new(SessionFingerprintChanged { score: 90 })])
}

#[laravel::test(app = fingerprint_critical)]
async fn a_critical_risk_on_a_request_signs_out_everywhere(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, SAFARI);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let mut other = Browser::new(&app, SAFARI);
    other.sign_in(EMAIL, PASSWORD).await.assert_ok();

    stolen(&app, &browser, FIREFOX)
        .get("/user/sessions")
        .await
        .assert_status(401);

    assert!(!other.signed_in().await);
    let reasons = db::query!("SELECT end_reason FROM keyring_sessions")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<Option<String>>("end_reason"))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        reasons
            .iter()
            .all(|reason| reason.as_deref() == Some("risk"))
    );

    Ok(())
}

fn reauthenticating() -> Application {
    with_config(
        vec![Arc::new(SessionFingerprintChanged::default())],
        |keyring| {
            keyring.risk.respond = Some(|risk, at| match at {
                Checkpoint::Request if risk.is_elevated() => Action::reauthenticate(),
                _ => Action::allow(),
            });
        },
    )
}

#[laravel::test(app = reauthenticating)]
async fn an_application_can_sign_out_a_session_that_moved(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, SAFARI);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    stolen(&app, &browser, FIREFOX)
        .get("/user/sessions")
        .await
        .assert_status(401);

    assert_eq!(risk_entries().await?[0].0, "risk_reauthenticate");
    // The record ended for both copies.
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = fingerprint)]
async fn the_same_browser_carries_on(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, SAFARI);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser.delete("/user/sessions").await.assert_ok();
    assert!(risk_entries().await?.is_empty());

    Ok(())
}

// What a signal of the application's own is given.

#[derive(Debug)]
struct Inspecting;

impl Signal for Inspecting {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let user = assessment.user::<User>().expect("the application's user");
            let location = assessment.location().await;
            let attempt = assessment.attempt.expect("an attempt at sign in");

            Ok(Some(Finding::new(
                "inspected",
                0,
                format!(
                    "{} {} {} {}",
                    user.email,
                    assessment.is_new_device(),
                    attempt.factors().join(","),
                    location
                        .and_then(|location| location.get("country").cloned())
                        .unwrap_or_default()
                ),
            )))
        })
    }
}

fn inspecting() -> Application {
    with_config(vec![Arc::new(Inspecting)], |keyring| {
        keyring.risk.respond = Some(|_, _| Action::allow().notify());
    })
}

#[laravel::test(app = inspecting)]
async fn a_signal_of_the_applications_own_sees_the_user_the_attempt_and_the_location(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    sign_in_from(&mut browser, &app, &LONDON).await.assert_ok();

    assert_eq!(
        risk_entries().await?[0].1["reasons"],
        json!([format!("{EMAIL} true password \"GB\"")])
    );

    Ok(())
}

// Locks and denials elsewhere: passkeys, "remember me", resets and devices.

/// An hour's lock for anything a signal finds, wherever it's found.
fn lock_on_any_finding(risk: &laravel_keyring::risk::Risk, _: Checkpoint) -> Action {
    if risk.findings.is_empty() {
        Action::allow()
    } else {
        Action::allow().lock_for(Duration::from_secs(60 * 60))
    }
}

/// The options for a sign in with a passkey alone.
async fn passkey_options(browser: &mut Browser<'_>) -> Value {
    let answer = browser.get("/login/passkey/options").await;
    answer.assert_ok();

    answer.json()["options"].clone()
}

async fn sign_in_with_passkey<'b>(
    browser: &'b mut Browser<'_>,
    key: &mut VirtualPasskey,
) -> &'b TestResponse {
    let options = passkey_options(browser).await;

    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
}

#[laravel::test(app = locking)]
async fn a_lock_refuses_a_passkey_sign_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The sign in that placed it goes ahead.
    sign_in_with_passkey(&mut browser, &mut key)
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    let events = event::fake().only::<FactorFailed<User>>();
    let answer = sign_in_with_passkey(&mut browser, &mut key).await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["credential"][0],
        "These credentials do not match our records."
    );
    events.assert_not_dispatched::<FactorFailed<User>>();

    Ok(())
}

#[laravel::test(app = critical)]
async fn a_critical_risk_refuses_a_passkey_sign_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let events = event::fake().only::<FactorFailed<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    sign_in_with_passkey(&mut browser, &mut key)
        .await
        .assert_unprocessable();

    assert!(!browser.signed_in().await);
    events.assert_not_dispatched::<FactorFailed<User>>();
    assert_eq!(risk_entries().await?[0].0, "risk_denied");

    Ok(())
}

#[laravel::test(app = locking)]
async fn a_lock_signs_out_a_browser_remember_me_would_bring_back(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let events = event::fake().only::<SessionEnded<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let record = browser
        .cookie("remembered_session")
        .expect("Keyring's remember cookie")
        .to_owned();

    // The session runs out, and the remember cookie comes back.
    browser.drop_cookie(&laravel::config().session.cookie);
    browser.get("/user/sessions").await.assert_status(401);

    events.assert_dispatched_where::<SessionEnded<User>>(|event| event.reason == "risk");
    // The record "remember me" would carry on ended with it.
    let ended = db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {record}")
        .scalar::<Option<String>>()
        .await?
        .flatten();
    assert_eq!(ended.as_deref(), Some("risk"));

    Ok(())
}

fn locking_with_resets() -> Application {
    with_config(vec![Arc::new(Always(10))], |keyring| {
        keyring.risk.respond = Some(lock_on_any_finding);
        keyring.features.reset_passwords = true;
    })
}

#[laravel::test(app = locking_with_resets)]
async fn a_password_reset_lifts_a_lock(app: Application) -> laravel::Result<()> {
    const NEW_PASSWORD: &str = "saffron kettle orbit meadow";
    // A reset token, and its hash as the PHP package's broker stores it.
    const TOKEN: &str = "2f1b9a6c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd";
    const TOKEN_HASH: &str = "$2y$04$iGWzEZKt50aDYRUVMHZ5VeveUAAirOLfAs6nsTMcV3Bk7T4irbc92";

    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable();

    let made = stored(laravel::now().timestamp());
    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({EMAIL}, {TOKEN_HASH}, {made})"
    )
    .insert()
    .await?;
    browser
        .post(
            "/reset-password",
            json!({
                "token": TOKEN,
                "email": EMAIL,
                "password": NEW_PASSWORD,
                "password_confirmation": NEW_PASSWORD,
            }),
        )
        .await
        .assert_ok();

    browser.sign_in(EMAIL, NEW_PASSWORD).await.assert_ok();

    Ok(())
}

/// Whether the user's devices are trusted, one by one.
async fn trusted() -> laravel::Result<Vec<bool>> {
    db::query!("SELECT trusted_until FROM keyring_devices")
        .select()
        .await?
        .iter()
        .map(|row| {
            Ok(row
                .try_get::<Option<laravel::time::Timestamp>>("trusted_until")?
                .is_some())
        })
        .collect()
}

/// Sign in with the password and a code, asking to trust the device.
async fn sign_in_trusting(browser: &mut Browser<'_>) {
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": code(0), "trust": true }),
        )
        .await
        .assert_ok();
}

fn locking_at_sign_in() -> Application {
    with_config(vec![Arc::new(Always(10))], |keyring| {
        keyring.risk.respond = Some(lock_on_any_finding);
    })
}

#[laravel::test(app = locking_at_sign_in)]
async fn a_lock_placed_at_sign_in_keeps_trusted_devices(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    // The device is trusted, and the account let back in.
    let until = stored(laravel::now().timestamp() + 24.hours());
    db::query!("UPDATE keyring_devices SET trusted_until = {until}")
        .update()
        .await?;
    laravel_keyring::unlock(&user_record(EMAIL).await?).await?;

    // Locked again by this sign in, which only has the password: it may
    // not cost the owner their trusted devices.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    assert_eq!(risk_entries().await?.len(), 2);
    assert_eq!(trusted().await?, [true]);

    Ok(())
}

fn locking_on_requests() -> Application {
    with_config(
        vec![Arc::new(SessionFingerprintChanged::default())],
        |keyring| keyring.risk.respond = Some(lock_on_any_finding),
    )
}

#[laravel::test(app = locking_on_requests)]
async fn a_lock_placed_on_a_request_stops_trusting_devices(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, SAFARI);
    sign_in_trusting(&mut browser).await;
    assert_eq!(trusted().await?, [true]);

    stolen(&app, &browser, FIREFOX)
        .get("/user/sessions")
        .await
        .assert_ok();

    assert_eq!(risk_entries().await?[0].0, "risk_locked");
    assert_eq!(trusted().await?, [false]);
    browser.post("/logout", json!({})).await.assert_no_content();
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = fingerprint_ends_on_lapse)]
async fn a_request_step_up_keeps_a_session_signed_in_at_no_level(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, SAFARI);

    // The application's own sign in: Keyring saw nothing proved, so the
    // session has no level to lapse, and `end_on_lapse` doesn't end it.
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();
    browser.get("/user/sessions").await.assert_ok();

    stolen(&app, &browser, FIREFOX)
        .get("/user/sessions")
        .await
        .assert_ok();

    assert_eq!(risk_entries().await?[0].0, "risk_step_up");

    Ok(())
}

fn locking_with_sso() -> Application {
    with_config(vec![Arc::new(Always(10))], |keyring| {
        support::idp::configure(keyring);
        keyring.risk.respond = Some(lock_on_any_finding);
    })
}

#[laravel::test(app = locking_with_sso)]
async fn a_lock_refuses_a_sign_in_at_an_identity_provider(app: Application) -> laravel::Result<()> {
    use self::support::idp::{self, Idp, Key};

    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("old")]);
    let id = user(EMAIL).await?;
    idp::link(id, "taylor").await?;

    // The password placed the lock, and went ahead.
    let mut owner = Browser::new(&app, "Browser 1");
    owner.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let events = event::fake().only::<FactorFailed<User>>();
    let mut browser = Browser::new(&app, "Browser 2");
    let url = browser
        .get(&format!("/auth/{}/redirect", idp::NAME))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .expect("the URL to send the browser to")
        .to_owned();
    let (state, nonce) = idp::sent_to(&url);
    provider.give(idp::token(
        &key,
        &json!({ "alg": "ES256", "typ": "JWT", "kid": "old" }),
        &Value::Object(idp::claims(&nonce, "taylor")),
    ));

    let status = browser.get(&idp::callback(&state)).await.status();
    assert_ne!(status, 200);
    assert!(!browser.signed_in().await);
    // Refused after the provider's answer was right: no wrong answer to say.
    events.assert_not_dispatched::<FactorFailed<User>>();

    Ok(())
}

fn login_and_request() -> Application {
    with(vec![
        Arc::new(NewDevice::default()),
        Arc::new(SessionFingerprintChanged::default()),
    ])
}

#[laravel::test(app = login_and_request)]
async fn the_signals_at_a_checkpoint_are_listed_in_their_order(
    _app: Application,
) -> laravel::Result<()> {
    let config = laravel::config().section::<KeyringConfig>().clone();
    let login = laravel_keyring::risk::signals_for(&config, Checkpoint::Login);
    let request = laravel_keyring::risk::signals_for(&config, Checkpoint::Request);

    assert_eq!(login.len(), 1);
    assert_eq!(request.len(), 1);
    assert!(Arc::ptr_eq(&login[0], &config.risk.signals[0]));
    assert!(Arc::ptr_eq(&request[0], &config.risk.signals[1]));

    Ok(())
}
