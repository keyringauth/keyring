//! Mandatory steps given up on purpose, as the PHP package's
//! `Steps::dangerouslyReplace()` and `dangerouslyRemove()`, and the final
//! gate that refuses a verification a check didn't run for
//! (`VerificationRefused`).

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::testing::prelude::*;
use laravel::{cache, db, event};
use laravel_keyring::events::VerificationRefused;
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, risk};
use serde_json::Value;
use sha1::{Digest, Sha1};

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, user};

const EMAIL: &str = "taylor@example.test";

fn with(
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> Application {
    let app = support::configure_with(|_: &mut KeyringConfig| {}, provider).create();
    app.freeze_second();
    app
}

/// Put the user under a risk lock, as a risk action's `lock_for()` does.
async fn lock(id: i64) -> laravel::Result<()> {
    let key = format!(
        "keyring:risk-lock:{}",
        hex::encode(Sha1::digest(format!("{MORPH_CLASS}|{id}")))
    );

    cache::put(&key, true, Duration::from_secs(60 * 60)).await
}

/// The risk lock, checked the application's own way: here as Keyring
/// checks it, and marked as checked.
#[derive(Debug)]
struct OwnRiskLock;

impl Step for OwnRiskLock {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            context.risk_lock_checked = true;
            let user = context.user::<User>().expect("the application's user");

            Ok(if risk::is_locked(user).await? {
                Flow::Fail
            } else {
                Flow::Next
            })
        })
    }
}

fn own_risk_lock() -> Application {
    with(|provider| {
        provider.pipeline(|steps| {
            steps.dangerously_replace(pipeline::ENSURE_NOT_RISK_LOCKED, OwnRiskLock)
        })
    })
}

#[laravel::test(app = own_risk_lock)]
async fn a_dangerously_replaced_step_that_makes_the_check_lets_a_sign_in_complete(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let events = event::fake().only::<VerificationRefused<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    assert!(browser.signed_in().await);
    events.assert_not_dispatched::<VerificationRefused<User>>();

    assert_eq!(
        pipeline::dangerously_changed_steps(),
        [pipeline::ENSURE_NOT_RISK_LOCKED]
    );
    assert!(!pipeline::names().contains(&pipeline::ENSURE_NOT_RISK_LOCKED.to_owned()));

    // And it's the one refusing a user under a lock now.
    lock(id).await?;
    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable();

    Ok(())
}

fn without_the_risk_lock() -> Application {
    with(|provider| {
        provider.pipeline(|steps| steps.dangerously_remove(pipeline::ENSURE_NOT_RISK_LOCKED))
    })
}

#[laravel::test(app = without_the_risk_lock)]
async fn a_dangerously_removed_check_is_given_up_not_asked_for(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    lock(id).await?;
    let events = event::fake().only::<VerificationRefused<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    // As the PHP package: what it checked is up to the application now, so
    // the final gate doesn't ask for it.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    assert!(browser.signed_in().await);
    events.assert_not_dispatched::<VerificationRefused<User>>();
    assert_eq!(
        pipeline::dangerously_changed_steps(),
        [pipeline::ENSURE_NOT_RISK_LOCKED]
    );

    Ok(())
}

/// A step that takes back the risk lock's mark, as a request that got past
/// the check would leave it.
#[derive(Debug)]
struct ForgetsTheRiskLock;

impl Step for ForgetsTheRiskLock {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            context.risk_lock_checked = false;

            Ok(Flow::Next)
        })
    }
}

fn forgetting_the_risk_lock() -> Application {
    with(|provider| {
        provider.pipeline(|steps| steps.after(pipeline::ENSURE_NOT_RISK_LOCKED, ForgetsTheRiskLock))
    })
}

#[laravel::test(app = forgetting_the_risk_lock)]
async fn a_verification_a_check_didnt_run_for_is_refused_and_logged(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let events = event::fake().only::<VerificationRefused<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["email"][0],
        "These credentials do not match our records."
    );
    assert!(!browser.signed_in().await);

    events.assert_dispatched_where::<VerificationRefused<User>>(|event| {
        event.user.id == id
            && event.factor == "password"
            && event.skipped == [pipeline::ENSURE_NOT_RISK_LOCKED]
            && event.attempt.factors() == ["password"]
    });
    assert!(pipeline::dangerously_changed_steps().is_empty());

    Ok(())
}

#[derive(Debug, db::FromRow)]
struct Entry {
    kind: String,
    severity: String,
    factor: Option<String>,
    authenticatable_id: Option<i64>,
    meta: Option<Value>,
}

#[laravel::test(app = forgetting_the_risk_lock)]
async fn the_refusal_is_logged_as_critical_against_the_account(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable();

    let entries = db::query!(
        "SELECT type AS kind, severity, factor, authenticatable_id, meta
        FROM keyring_events WHERE type = 'verification_refused'"
    )
    .select_as::<Entry>()
    .await?;

    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(entry.kind, "verification_refused");
    assert_eq!(entry.severity, "critical");
    assert_eq!(entry.factor.as_deref(), Some("password"));
    assert_eq!(entry.authenticatable_id, Some(id));

    let meta = match &entry.meta {
        Some(Value::String(text)) => serde_json::from_str(text)?,
        Some(meta) => meta.clone(),
        None => Value::Null,
    };
    assert_eq!(meta, json!({ "skipped": ["EnsureNotRiskLocked"] }));

    Ok(())
}

fn without_the_requirement_step() -> Application {
    with(|provider| {
        provider.pipeline(|steps| steps.dangerously_remove(pipeline::DETERMINE_REQUIREMENT))
    })
}

#[laravel::test(app = without_the_requirement_step)]
async fn a_sign_in_without_the_requirement_step_is_asked_of_the_policy(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    support::totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The policy asks a user with an authenticator app for it, so the
    // password alone isn't enough: nothing required would sign them in.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    assert!(!browser.signed_in().await);

    // The challenge keeps what the policy asked.
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);
    assert_eq!(
        pipeline::dangerously_changed_steps(),
        [pipeline::DETERMINE_REQUIREMENT]
    );

    Ok(())
}

#[laravel::test(app = forgetting_the_risk_lock)]
async fn the_final_gate_waits_for_the_answer_that_completes_the_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    support::totp(id, MORPH_CLASS).await?;
    let events = event::fake().only::<VerificationRefused<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    // As the PHP package's `CompleteAttempt`: a password that leaves the
    // sign in short of its requirement is kept for the challenge page.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    events.assert_not_dispatched::<VerificationRefused<User>>();

    // The answer that would complete it is refused, as a wrong one is.
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);
    events.assert_dispatched_where::<VerificationRefused<User>>(|event| {
        event.user.id == id
            && event.factor == "totp"
            && event.skipped == [pipeline::ENSURE_NOT_RISK_LOCKED]
            && event.attempt.factors() == ["password", "totp"]
    });

    Ok(())
}

#[tokio::test]
async fn mandatory_steps_are_still_refused_at_boot_without_dangerously() {
    for change in [
        (|steps: pipeline::Steps| steps.replace(pipeline::ENSURE_NOT_RISK_LOCKED, OwnRiskLock))
            as fn(pipeline::Steps) -> pipeline::Steps,
        |steps| steps.remove(pipeline::DETERMINE_REQUIREMENT),
        |steps| steps.replace(pipeline::ENSURE_NOT_THROTTLED, OwnRiskLock),
    ] {
        let app =
            support::configure_with(|_| {}, move |provider| provider.pipeline(change)).create();

        let error = app.boot().await.expect_err("a refused change can't boot");

        assert!(error.to_string().contains("is mandatory"), "{error}");
    }
}

#[tokio::test]
async fn the_checks_fixed_in_keyrings_code_are_refused_at_boot_even_dangerously() {
    for change in [
        (|steps: pipeline::Steps| steps.dangerously_remove(pipeline::ENSURE_NOT_THROTTLED))
            as fn(pipeline::Steps) -> pipeline::Steps,
        |steps| steps.dangerously_replace(pipeline::VERIFY_FACTOR, OwnRiskLock),
        |steps| steps.dangerously_remove(pipeline::COMPLETE_ATTEMPT),
    ] {
        let app =
            support::configure_with(|_| {}, move |provider| provider.pipeline(change)).create();

        let error = app.boot().await.expect_err("a refused change can't boot");

        assert!(
            error
                .to_string()
                .contains("can't be dangerously replaced or removed"),
            "{error}"
        );
    }
}
