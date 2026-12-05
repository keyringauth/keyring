//! Keyring's events, the security log they write and the emails they send,
//! as the PHP package's `RecordSecurityEvents` and
//! `SendSecurityNotifications` have them.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::event;
use laravel::notification;
use laravel::testing::prelude::*;
use laravel_keyring::events::{
    AccountLocked, Attempting, Authenticated, CloneSuspected, Confirmed, FactorChallenged,
    FactorFailed, FactorVerified, LoggedOut, NewDeviceSignedIn, Purpose, RateLimited,
    RecoveryCodeUsed, SessionEnded,
};
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use laravel_keyring::security_log::{self, Entry, Severity};
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, recovery_codes, totp, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Every email on, the clone warning too, which starts off.
fn every_notice() -> Application {
    let app = support::configure(|keyring| {
        keyring.notifications.clone_suspected = true;
    })
    .create();
    app.freeze_second();
    app
}

/// A cap of two failures in a row on the password.
fn capped() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(2);
    })
    .create();
    app.freeze_second();
    app
}

/// A row of the log, as the contract hook reads it.
#[derive(Debug, db::FromRow)]
struct Row {
    authenticatable_type: Option<String>,
    authenticatable_id: Option<i64>,
    kind: String,
    severity: String,
    factor: Option<String>,
    device_id: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    meta: Option<Value>,
}

impl Row {
    /// `meta`, which some drivers hand back as text.
    fn meta(&self) -> Value {
        match &self.meta {
            Some(Value::String(text)) => serde_json::from_str(text).unwrap(),
            Some(meta) => meta.clone(),
            None => Value::Null,
        }
    }
}

async fn rows() -> laravel::Result<Vec<Row>> {
    db::query!(
        "SELECT authenticatable_type, authenticatable_id, type AS kind, severity, factor, device_id,
            ip, user_agent, request_id, meta
        FROM keyring_events ORDER BY id"
    )
    .select_as::<Row>()
    .await
}

/// Wait a moment for work sent to the background.
async fn eventually(done: impl Fn() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    panic!("it didn't happen in time");
}

async fn kinds() -> laravel::Result<Vec<String>> {
    Ok(rows().await?.into_iter().map(|row| row.kind).collect())
}

async fn user_record(email: &str) -> laravel::Result<User> {
    Ok(
        db::query!("SELECT id, email, password, remember_token FROM users WHERE email = {email}")
            .select_one_as::<User>()
            .await?
            .expect("the user"),
    )
}

#[laravel::test(app = app)]
async fn a_sign_in_from_a_new_browser_is_logged_with_its_device(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0");

    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok()
        .assert_json_path("alerts", json!([]));

    let rows = rows().await?;
    let written: Vec<&str> = rows.iter().map(|row| row.kind.as_str()).collect();
    assert_eq!(written, ["signed_in", "new_device"]);

    let device: String = db::query!("SELECT id FROM keyring_devices")
        .scalar()
        .await?
        .expect("the device");
    let (signed_in, new_device) = (&rows[0], &rows[1]);

    assert_eq!(signed_in.authenticatable_type.as_deref(), Some(MORPH_CLASS));
    assert_eq!(signed_in.authenticatable_id, Some(id));
    assert_eq!(signed_in.severity, "info");
    assert_eq!(signed_in.factor, None);
    assert_eq!(signed_in.device_id.as_deref(), Some(device.as_str()));
    assert!(signed_in.ip.is_some());
    assert_eq!(
        signed_in.user_agent.as_deref(),
        Some("Mozilla/5.0 (Windows NT 10.0) Firefox/140.0")
    );
    assert_eq!(signed_in.meta(), json!({ "factors": ["password"] }));

    assert_eq!(new_device.severity, "notice");
    assert_eq!(new_device.device_id.as_deref(), Some(device.as_str()));
    assert_eq!(new_device.meta(), json!({ "device": "Firefox on Windows" }));

    // One request's entries share its ID.
    assert!(signed_in.request_id.is_some());
    assert_eq!(signed_in.request_id, new_device.request_id);

    // The same browser again is no new device.
    browser.post("/logout", json!({})).await.assert_status(204);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    assert_eq!(
        kinds().await?,
        ["signed_in", "new_device", "signed_out", "signed_in"]
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_request_id_is_the_applications_own_when_it_names_one(
    _app: Application,
) -> laravel::Result<()> {
    laravel::context::add("trace_id", "trace-1234");

    let entry = security_log::record(Entry::new("acme.exported").severity(Severity::Notice))
        .await
        .expect("kept in the table");

    assert_eq!(entry.request_id.as_deref(), Some("trace-1234"));
    assert_eq!(entry.severity, Severity::Notice);
    assert_eq!(entry.authenticatable_id, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_wrong_password_is_logged_on_the_account_and_a_name_nobody_has_on_nobody(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake().only::<FactorFailed<User>>();

    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    browser
        .sign_in("nobody@example.test", "wrong")
        .await
        .assert_unprocessable();

    let failed = events.dispatched::<FactorFailed<User>>();
    assert_eq!(failed.len(), 2);
    assert_eq!(failed[0].user.as_ref().map(|user| user.id), Some(id));
    assert_eq!(failed[0].factor, "password");
    assert_eq!(failed[0].username.as_deref(), Some(EMAIL));
    assert!(failed[0].attempt.is_some());
    assert!(failed[1].user.is_none() && failed[1].attempt.is_none());
    assert_eq!(failed[1].username.as_deref(), Some("nobody@example.test"));
    drop(events);

    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    browser
        .sign_in("nobody@example.test", "wrong")
        .await
        .assert_unprocessable();

    let rows = rows().await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].kind, "factor_failed");
    assert_eq!(rows[0].severity, "warning");
    assert_eq!(rows[0].authenticatable_id, Some(id));
    assert_eq!(rows[0].factor.as_deref(), Some("password"));
    assert_eq!(rows[1].kind, "factor_failed");
    assert_eq!(rows[1].authenticatable_id, None);
    assert_eq!(rows[1].authenticatable_type, None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_failed_second_factor_is_an_alert_and_an_email(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let notifications = notification::fake();

    // Signed in once on this browser, so it's a device the account knows.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);

    app.travel(2.seconds());

    // Someone else has the password, and not the code.
    let mut stranger = Browser::new(&app, "Browser 2");
    stranger.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    stranger
        .post("/login/challenge/totp", json!({ "code": "000000" }))
        .await
        .assert_unprocessable();

    let failed: Vec<Row> = rows()
        .await?
        .into_iter()
        .filter(|row| row.kind.ends_with("factor_failed"))
        .collect();
    assert_eq!(failed.len(), 2);
    assert_eq!(failed[0].kind, "factor_failed");
    assert_eq!(failed[1].kind, "second_factor_failed");
    assert_eq!(failed[1].factor.as_deref(), Some("totp"));
    assert_eq!(failed[1].authenticatable_id, Some(id));

    notifications.assert_sent_to_where::<SecurityNotice>(&user_record(EMAIL).await?, |sent| {
        sent.notification().kind == NoticeKind::SecondFactorFailed
            && sent
                .mail()
                .is_some_and(|email| email.subject() == "Someone entered your password")
    });

    // The owner signing in on their own browser is asked about it, once,
    // with a code from the next step.
    app.travel(30.seconds());
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let answer = browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    answer.assert_ok();
    let alerts = answer.json()["alerts"].clone();

    assert_eq!(alerts.as_array().map(Vec::len), Some(1));
    assert_eq!(alerts[0]["type"], "second_factor_failed");
    assert_eq!(alerts[0]["factor"], "totp");
    assert!(
        alerts[0]["at"]
            .as_str()
            .is_some_and(|at| at.ends_with("+00:00"))
    );

    let seen: i64 = db::query!(
        "SELECT COUNT(*) FROM keyring_events WHERE type = 'second_factor_failed' AND seen_at IS NOT NULL"
    )
    .scalar()
    .await?
    .unwrap_or(0);
    assert_eq!(seen, 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_new_browser_gets_no_alerts(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let user = user_record(EMAIL).await?;
    security_log::record(
        Entry::new("second_factor_failed")
            .user(&user)
            .factor("totp"),
    )
    .await;
    let _ = id;

    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok()
        .assert_json_path("alerts", json!([]));

    // Still unseen, for a browser the account had already used.
    assert_eq!(security_log::pull_alerts(&user, None).await.len(), 1);
    assert_eq!(security_log::pull_alerts(&user, None).await.len(), 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_lockout_is_logged_once_for_as_long_as_it_lasts(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    }
    for _ in 0..3 {
        browser.sign_in(EMAIL, PASSWORD).await.assert_status(429);
    }

    let locked: Vec<Row> = rows()
        .await?
        .into_iter()
        .filter(|row| row.kind == "locked_out")
        .collect();

    assert_eq!(locked.len(), 1);
    assert_eq!(locked[0].factor.as_deref(), Some("password"));
    assert_eq!(locked[0].authenticatable_id, None);
    assert!(locked[0].meta()["retry_after"].as_u64().is_some());

    Ok(())
}

#[laravel::test(app = capped)]
async fn failures_in_a_row_that_lock_the_account_say_so(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    user("someone@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let notifications = notification::fake();

    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    assert!(!kinds().await?.contains(&"account_locked".to_owned()));
    browser.sign_in(EMAIL, "wrong").await;

    let locked: Vec<Row> = rows()
        .await?
        .into_iter()
        .filter(|row| row.kind == "account_locked")
        .collect();
    assert_eq!(locked.len(), 1);
    assert_eq!(locked[0].authenticatable_id, Some(id));
    assert_eq!(locked[0].factor.as_deref(), Some("password"));
    assert_eq!(locked[0].severity, "warning");

    // Sent in the background, off the refused sign in's answer.
    let owner = user_record(EMAIL).await?;
    eventually(|| {
        notifications.sent::<SecurityNotice>().iter().any(|sent| {
            sent.notification().kind == NoticeKind::AccountLocked
                && sent.mail().is_some_and(|email| {
                    email.subject() == "Your account is locked" && email.has_to(&owner.email)
                })
        })
    })
    .await;

    // Once: what's refused from then on locks nothing more.
    let events = event::fake().only::<AccountLocked<User>>();
    browser.sign_in(EMAIL, "wrong").await;
    events.assert_not_dispatched::<AccountLocked<User>>();
    drop(events);

    // Another account's lock is its own, with the event to say so.
    let events = event::fake().only::<AccountLocked<User>>();
    browser
        .sign_in("someone@example.test", "wrong")
        .await
        .assert_unprocessable();
    browser.sign_in("someone@example.test", "wrong").await;
    events.assert_dispatched_where::<AccountLocked<User>>(|event| {
        event.user.email == "someone@example.test" && event.factor == "password"
    });

    Ok(())
}

#[laravel::test(app = app)]
async fn a_recovery_code_used_is_logged_with_how_many_are_left_and_emailed(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let codes = recovery_codes(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let notifications = notification::fake();
    let events = event::fake()
        .only::<RecoveryCodeUsed<User>>()
        .only::<Authenticated<User>>();

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/recovery", json!({ "code": codes[0] }))
        .await
        .assert_ok();

    events.assert_dispatched_where::<RecoveryCodeUsed<User>>(|event| {
        event.remaining == 7 && event.authenticator.factor == "recovery"
    });
    events.assert_dispatched_where::<Authenticated<User>>(|event| {
        event.attempt.factors() == ["password", "recovery"] && event.device.is_some()
    });
    drop(events);

    let mut other = Browser::new(&app, "Browser 2");
    other.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    other
        .post("/login/challenge/recovery", json!({ "code": codes[1] }))
        .await
        .assert_ok();

    let used = rows()
        .await?
        .into_iter()
        .find(|row| row.kind == "recovery_code_used")
        .expect("logged");
    assert_eq!(used.factor.as_deref(), Some("recovery"));
    assert_eq!(used.meta(), json!({ "remaining": 6 }));
    assert_eq!(used.severity, "notice");

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::RecoveryCodeUsed
            && sent.notification().remaining == Some(6)
    });

    Ok(())
}

#[laravel::test(app = every_notice)]
async fn a_passkey_whose_count_didnt_go_up_is_a_suspected_clone(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);

    let notifications = notification::fake();
    let events = event::fake().only::<CloneSuspected<User>>();

    // The server has seen 1. This answer says 1 again, as a copy would.
    key.counter = 0;
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable();

    events.assert_dispatched_where::<CloneSuspected<User>>(|event| {
        event.user.id == id && event.authenticator.factor == "passkey"
    });
    drop(events);

    // Without the fake, the log has it.
    key.counter = 0;
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable();

    let rows = rows().await?;
    let cloned = rows
        .iter()
        .find(|row| row.kind == "clone_suspected")
        .expect("logged");
    assert_eq!(cloned.severity, "critical");
    assert_eq!(cloned.factor.as_deref(), Some("passkey"));
    assert_eq!(cloned.authenticatable_id, Some(id));
    assert!(cloned.meta()["name"].is_string());
    // A failure of the passkey's owner, after the warning.
    let after = rows
        .iter()
        .skip_while(|row| row.kind != "clone_suspected")
        .nth(1)
        .expect("the failure");
    assert_eq!(after.kind, "factor_failed");
    assert_eq!(after.authenticatable_id, Some(id));

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::CloneSuspected
    });

    Ok(())
}

/// The password, then the challenge page's options for the passkey.
async fn passkey_challenge(browser: &mut Browser<'_>) -> Value {
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser.get("/login/challenge/passkey").await.json()["props"]["challenge"]["options"].clone()
}

#[laravel::test(app = every_notice)]
async fn a_second_factor_passkey_whose_count_didnt_go_up_is_a_suspected_clone(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = passkey_challenge(&mut browser).await;
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);

    let events = event::fake().only::<CloneSuspected<User>>();

    // The server has seen 1. This answer says 1 again, as a copy would.
    key.counter = 0;
    let options = passkey_challenge(&mut browser).await;
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.credential.0",
            "That didn't work. Check it and try again.",
        );

    assert!(!browser.signed_in().await);
    events.assert_dispatched_where::<CloneSuspected<User>>(|event| {
        event.user.id == id && event.authenticator.factor == "passkey"
    });

    Ok(())
}

#[laravel::test(app = app)]
async fn a_suspected_clone_isnt_emailed_unless_its_turned_on(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);

    let notifications = notification::fake();
    key.counter = 0;
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable();

    assert!(kinds().await?.contains(&"clone_suspected".to_owned()));
    assert!(
        notifications
            .sent::<SecurityNotice>()
            .iter()
            .all(|sent| sent.notification().kind != NoticeKind::CloneSuspected)
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_new_device_is_emailed_with_what_it_was(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();
    let events = event::fake().only::<NewDeviceSignedIn<User>>();
    let mut browser = Browser::new(&app, "Mozilla/5.0 (Macintosh) Safari/605.1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    events.assert_dispatched_where::<NewDeviceSignedIn<User>>(|event| {
        event.device.name.as_deref() == Some("Safari on macOS")
    });
    drop(events);

    let mut second = Browser::new(&app, "Mozilla/5.0 (Macintosh) Safari/605.1");
    second.sign_in(EMAIL, PASSWORD).await.assert_ok();

    notifications.assert_sent_times::<SecurityNotice>(1);
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        let notice = sent.notification();

        notice.kind == NoticeKind::NewDevice
            && notice.device.as_deref() == Some("Safari on macOS")
            && notice.ip.is_some()
            && sent.mail().is_some_and(|email| {
                email.subject() == "New sign-in to your account"
                    && email
                        .text()
                        .is_some_and(|text| text.contains("Device: Safari on macOS"))
            })
    });

    Ok(())
}

/// The new device email of the application's own, as a class of its own
/// for `new_device` in the PHP package's `Keyring::notifications()`.
fn own_new_device_email() -> Application {
    let app = support::configure(|keyring| {
        keyring.notifications.turn_off(NoticeKind::NewDevice).mail(
            NoticeKind::NewDevice,
            |notice| {
                laravel::mail::Message::new()
                    .subject("Was this you?")
                    .text(format!(
                        "Signed in on {}.",
                        notice.device.as_deref().unwrap_or("a browser")
                    ))
            },
        );
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = own_new_device_email)]
async fn one_kind_of_email_can_be_the_applications_own(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();
    let mut browser = Browser::new(&app, "Mozilla/5.0 (Macintosh) Safari/605.1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Giving it an email of its own turned it back on, as a class does.
    notifications.assert_sent_times::<SecurityNotice>(1);
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::NewDevice
            && sent.mail().is_some_and(|email| {
                email.subject() == "Was this you?"
                    && email.text() == Some("Signed in on Safari on macOS.")
            })
    });

    Ok(())
}

/// The new device email turned off, as `null` for `new_device`.
fn no_new_device_email() -> Application {
    let app = support::configure(|keyring| {
        keyring.notifications.turn_off(NoticeKind::NewDevice);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = no_new_device_email)]
async fn one_kind_of_email_can_be_turned_off(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    notifications.assert_sent_times::<SecurityNotice>(0);
    assert!(kinds().await?.contains(&"new_device".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn the_same_email_goes_out_a_few_times_an_hour_at_most(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();

    for browser in 0..7 {
        let mut browser = Browser::new(&app, &format!("Browser {browser}"));
        browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    }

    notifications.assert_sent_times::<SecurityNotice>(5);
    assert_eq!(
        kinds()
            .await?
            .iter()
            .filter(|kind| *kind == "new_device")
            .count(),
        7
    );

    Ok(())
}

fn quiet_about_new_devices() -> Application {
    let app = support::configure(|keyring| {
        keyring.notifications.new_device = false;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = quiet_about_new_devices)]
async fn an_email_turned_off_isnt_sent(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    notifications.assert_nothing_sent();
    // The log has it all the same.
    assert_eq!(kinds().await?, ["signed_in", "new_device"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_and_ending_sessions_are_logged(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut first = Browser::new(&app, "Browser 1");
    let mut second = Browser::new(&app, "Browser 2");
    first.sign_in(EMAIL, PASSWORD).await.assert_ok();
    second.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let sessions = first.get("/user/sessions").await.json()["sessions"].clone();
    let other = sessions
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["current"] == false)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Someone else's, or one that never was: refused, and on record.
    first
        .delete(&format!("/user/sessions/{}", "0".repeat(64)))
        .await
        .assert_not_found();
    first
        .delete(&format!("/user/sessions/{other}"))
        .await
        .assert_ok();
    // That browser is signed out on its next request.
    assert!(!second.signed_in().await);

    let events = event::fake().only::<LoggedOut<User>>();
    first.post("/logout", json!({})).await.assert_status(204);
    events.assert_dispatched_where::<LoggedOut<User>>(|event| event.user.id == id);
    drop(events);

    let rows = rows().await?;
    let refused = rows
        .iter()
        .find(|row| row.kind == "access_refused")
        .expect("logged");
    assert_eq!(
        refused.meta(),
        json!({ "resource": "session", "id": "0".repeat(64) })
    );
    let revoked = rows
        .iter()
        .find(|row| row.kind == "sessions_revoked")
        .expect("logged");
    assert_eq!(revoked.meta(), json!({ "count": 1 }));
    let ended = rows
        .iter()
        .find(|row| row.kind == "session_ended")
        .expect("logged");
    assert_eq!(ended.meta(), json!({ "reason": "revoked" }));
    assert_eq!(ended.authenticatable_id, Some(id));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_is_logged_with_how_many(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browsers: Vec<Browser<'_>> = (0..3)
        .map(|number| Browser::new(&app, &format!("Browser {number}")))
        .collect();
    for browser in &mut browsers {
        browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    }

    browsers[0].delete("/user/sessions").await.assert_ok();

    let revoked = rows()
        .await?
        .into_iter()
        .find(|row| row.kind == "sessions_revoked")
        .expect("logged");
    assert_eq!(revoked.meta(), json!({ "count": 2 }));

    Ok(())
}

#[laravel::test(app = app)]
async fn refusals_are_written_a_few_times_an_hour_and_then_say_so(
    _app: Application,
) -> laravel::Result<()> {
    for _ in 0..23 {
        security_log::record_refusal(
            Entry::new("access_refused").meta("resource", "session"),
            None,
        )
        .await;
    }

    let written = kinds().await?;
    assert_eq!(
        written
            .iter()
            .filter(|kind| *kind == "access_refused")
            .count(),
        20
    );
    assert_eq!(written.last().map(String::as_str), Some("refusals_limited"));
    assert_eq!(written.len(), 21);

    Ok(())
}

#[laravel::test(app = app)]
async fn activity_lists_the_users_own_newest_first_without_the_unlisted(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    user("someone@example.test").await?;
    let owner = user_record(EMAIL).await?;
    let someone = user_record("someone@example.test").await?;

    security_log::record(Entry::new("signed_in").user(&owner)).await;
    app.travel(1.seconds());
    security_log::record(Entry::new("acme.token_issued").user(&owner)).await;
    security_log::record(Entry::new("signed_out").user(&owner)).await;
    security_log::record(Entry::new("signed_in").user(&someone)).await;

    let activity = security_log::activity(&owner, 25).await?;
    let listed: Vec<&str> = activity
        .iter()
        .map(|entry| entry.event_type.as_str())
        .collect();
    assert_eq!(listed, ["signed_out", "acme.token_issued", "signed_in"]);

    assert_eq!(
        security_log::count(
            &owner,
            "signed_in",
            std::time::Duration::from_secs(60),
            None
        )
        .await,
        1
    );
    assert_eq!(
        security_log::count(
            &owner,
            "signed_in",
            std::time::Duration::from_secs(60),
            Some("signed_out")
        )
        .await,
        0
    );

    Ok(())
}

fn unlisting() -> Application {
    let app = support::configure(|keyring| {
        keyring.security_log.unlisted = vec![
            "acme.token_issued".into(),
            "Signed_Out ".into(),
            "signéd_out".into(),
        ];
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = unlisting)]
async fn unlisted_types_are_left_out_but_never_keyrings_own(
    _app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let owner = user_record(EMAIL).await?;

    security_log::record(Entry::new("acme.token_issued").user(&owner)).await;
    security_log::record(Entry::new("signed_out").user(&owner)).await;

    assert_eq!(
        security_log::unlisted_activity_types(),
        ["acme.token_issued"]
    );
    let listed: Vec<String> = security_log::activity(&owner, 25)
        .await?
        .into_iter()
        .map(|entry| entry.event_type)
        .collect();
    assert_eq!(listed, ["signed_out"]);

    Ok(())
}

fn without_the_table() -> Application {
    let app = support::configure(|keyring| {
        keyring.security_log.enabled = false;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = without_the_table)]
async fn without_the_table_nothing_is_written_to_it(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake().only::<Authenticated<User>>();

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // The events still go out.
    events.assert_dispatched::<Authenticated<User>>();
    assert!(rows().await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_in_and_a_confirm_dispatch_each_step(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake()
        .only::<Attempting>()
        .only::<FactorVerified<User>>()
        .only::<FactorChallenged<User>>()
        .only::<Authenticated<User>>()
        .only::<Confirmed<User>>();

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser.get("/login/challenge").await.assert_ok();
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let attempting = events.dispatched::<Attempting>();
    assert_eq!(
        attempting
            .iter()
            .map(|event| event.factor.as_str())
            .collect::<Vec<_>>(),
        ["password", "totp"]
    );
    assert!(
        attempting
            .iter()
            .all(|event| event.purpose == Purpose::Login)
    );

    let verified = events.dispatched::<FactorVerified<User>>();
    assert_eq!(verified.len(), 2);
    assert_eq!(verified[0].verification.factor, "password");
    assert_eq!(verified[0].authenticator.id, None);
    assert_eq!(verified[1].verification.factor, "totp");
    assert_eq!(verified[1].attempt.factors(), ["password", "totp"]);
    assert!(verified[1].authenticator.id.is_some());

    events.assert_dispatched_where::<FactorChallenged<User>>(|event| {
        event.authenticator.factor == "totp" && event.attempt.factors() == ["password"]
    });
    events.assert_dispatched_where::<Authenticated<User>>(|event| {
        event.user.id == id && event.attempt.purpose == Purpose::Login
    });

    // A confirm, a code and a password later.
    app.travel(16.minutes());
    browser.delete("/user/sessions").await.assert_status(423);
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/totp", json!({ "code": code(0) }))
        .await
        .assert_status(202);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    events.assert_dispatched_where::<Confirmed<User>>(|event| {
        event.attempt.purpose == Purpose::Confirm && event.attempt.factors() == ["totp", "password"]
    });
    events.assert_dispatched_times::<Authenticated<User>>(1);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_wrong_code_after_the_password_says_the_first_step_passed(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake().only::<FactorFailed<User>>();

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": "000000" }))
        .await
        .assert_unprocessable();

    events.assert_dispatched_where::<FactorFailed<User>>(|event| {
        event.factor == "totp"
            && event.after_password()
            && event.user.as_ref().is_some_and(|user| user.id == id)
            && event
                .authenticator
                .as_ref()
                .is_some_and(|authenticator| authenticator.factor == "totp")
    });

    Ok(())
}

fn few_options() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.login_options = Some(1);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = few_options)]
async fn a_full_limiter_is_logged_once_for_its_wait(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake().only::<RateLimited<User>>();

    browser.get("/login/passkey/options").await.assert_ok();
    browser
        .get("/login/passkey/options")
        .await
        .assert_status(429);

    events.assert_dispatched_where::<RateLimited<User>>(|event| {
        event.user.is_none()
            && event.limiter == "keyring-login-options"
            && event.route.as_deref() == Some("keyring.login.options")
            && event.retry_after > 0
    });
    drop(events);

    browser
        .get("/login/passkey/options")
        .await
        .assert_status(429);
    browser
        .get("/login/passkey/options")
        .await
        .assert_status(429);

    let limited: Vec<Row> = rows()
        .await?
        .into_iter()
        .filter(|row| row.kind == "rate_limited")
        .collect();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].meta()["limiter"], "keyring-login-options");
    assert_eq!(limited[0].meta()["route"], "keyring.login.options");

    Ok(())
}

fn short_idle() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.idle = std::time::Duration::from_secs(60 * 60);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = short_idle)]
async fn a_session_keyring_ends_says_why(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let events = event::fake().only::<SessionEnded<User>>();

    app.travel(61.minutes());
    assert!(!browser.signed_in().await);

    events.assert_dispatched_where::<SessionEnded<User>>(|event| {
        event.user.id == id && event.reason == "idle"
    });

    Ok(())
}

#[laravel::test(app = capped)]
async fn an_account_without_a_password_is_nobody_to_a_password(
    app: Application,
) -> laravel::Result<()> {
    support::user_without_password(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let notifications = notification::fake();
    let events = event::fake()
        .only::<FactorFailed<User>>()
        .only::<AccountLocked<User>>();

    for _ in 0..3 {
        browser.sign_in(EMAIL, "anything").await;
    }

    let failed = events.dispatched::<FactorFailed<User>>();
    assert!(!failed.is_empty());
    assert!(failed.iter().all(|event| event.attempt.is_none()
        && event.user.is_none()
        && event.authenticator.is_none()));
    events.assert_not_dispatched::<AccountLocked<User>>();
    drop(events);

    browser.sign_in(EMAIL, "anything").await;

    // Logged as a refusal that names nobody, never on the account.
    let rows = rows().await?;
    assert!(rows.iter().all(|row| row.authenticatable_id.is_none()));
    assert!(!rows.iter().any(|row| row.kind == "account_locked"));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    notifications.assert_nothing_sent();

    Ok(())
}

async fn refuse_failures(_event: event::Event<FactorFailed<User>>) -> laravel::Result<()> {
    Err(laravel::Error::msg("a listener that fails"))
}

fn capped_with_a_failing_listener() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(2);
    })
    .with_events(|events, _| {
        events.listen(refuse_failures);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = capped_with_a_failing_listener)]
async fn a_failure_is_counted_whatever_a_listener_does(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, "wrong").await.assert_status(500);
    browser.sign_in(EMAIL, "wrong").await.assert_status(500);

    // Two failures in a row used the cap up: the right password is refused.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(429);
    assert!(kinds().await?.contains(&"account_locked".to_owned()));

    Ok(())
}

fn many_addresses() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_ip = Some(1_000);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = many_addresses)]
async fn a_passkey_alone_that_fails_is_a_refusal_on_its_account(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..22 {
        let options = browser.get("/login/passkey/options").await.json()["options"].clone();
        let mut answer = key.assert(&options);
        // Signed for other options, so it's wrong.
        answer["response"]["signature"] = json!("AAAA");
        browser
            .post("/login/passkey", json!({ "credential": answer }))
            .await
            .assert_unprocessable();
    }

    let written = kinds().await?;
    assert_eq!(
        written
            .iter()
            .filter(|kind| *kind == "factor_failed")
            .count(),
        20
    );
    assert_eq!(written.last().map(String::as_str), Some("refusals_limited"));
    assert!(
        rows()
            .await?
            .iter()
            .all(|row| row.authenticatable_id == Some(id))
    );

    Ok(())
}

fn recording_networks() -> Application {
    let app = support::configure(|keyring| {
        keyring.record_ips_using = Some(|_| Some("203.0.113.0".to_owned()));
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = recording_networks)]
async fn the_address_kept_is_what_the_application_records(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    assert!(
        rows()
            .await?
            .iter()
            .all(|row| row.ip.as_deref() == Some("203.0.113.0"))
    );
    let kept: Vec<Option<String>> =
        db::query!("SELECT ip FROM keyring_sessions UNION ALL SELECT ip FROM keyring_devices")
            .select()
            .await?
            .iter()
            .map(|row| row.try_get::<Option<String>>("ip"))
            .collect::<laravel::Result<_>>()?;
    assert_eq!(
        kept,
        [
            Some("203.0.113.0".to_owned()),
            Some("203.0.113.0".to_owned())
        ]
    );
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().ip.as_deref() == Some("203.0.113.0")
    });

    Ok(())
}

/// The visitor's address read from a header the host sets, as an
/// application behind a proxy the framework can't trust that way does.
fn client_ip_from_a_header() -> Application {
    let app = support::configure(|keyring| {
        keyring.client_ip_using = Some(|request| {
            request
                .header("fly-client-ip")
                .and_then(|ip| ip.parse().ok())
                .unwrap_or_else(|| request.ip())
        });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = client_ip_from_a_header)]
async fn the_address_kept_is_the_client_ip_the_application_works_out(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .send(
            app.post("/login")
                .header("fly-client-ip", "198.51.100.7")
                .json(serde_json::json!({ "email": EMAIL, "password": PASSWORD })),
        )
        .await
        .assert_ok();

    assert!(
        rows()
            .await?
            .iter()
            .all(|row| row.ip.as_deref() == Some("198.51.100.7"))
    );
    let kept: Vec<Option<String>> =
        db::query!("SELECT ip FROM keyring_sessions UNION ALL SELECT ip FROM keyring_devices")
            .select()
            .await?
            .iter()
            .map(|row| row.try_get::<Option<String>>("ip"))
            .collect::<laravel::Result<_>>()?;
    assert_eq!(
        kept,
        [
            Some("198.51.100.7".to_owned()),
            Some("198.51.100.7".to_owned())
        ]
    );
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().ip.as_deref() == Some("198.51.100.7")
    });

    Ok(())
}
