//! The challenge step: a password, then an authenticator app's code or a
//! recovery code, as the PHP package's challenge pages take them.

use crate::support;

use std::time::{Duration, Instant};

use laravel::Application;
use laravel::cache;
use laravel::db;
use laravel::http::Method;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};

use self::support::{
    Browser, MORPH_CLASS, PASSWORD, code, code_for, recovery_codes, recovery_hash, recovery_set,
    totp, totp_with, user,
};

const EMAIL: &str = "taylor@example.test";

/// The default settings, with the clock stopped at the start of a second,
/// so codes and waits come out exact.
fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// A cap of three failures in a row, with a minute's attempts out of the
/// way.
fn capped() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(3);
    })
    .create();
    app.freeze_second();
    app
}

/// Two attempts a minute, and an account held after one lockout in a day.
fn holding() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 2;
        keyring.limits.lock_after = Some(1);
    })
    .create();
    app.freeze_second();
    app
}

/// A user with an authenticator app. Returns their ID and the app's.
async fn user_with_totp(email: &str) -> laravel::Result<(i64, String)> {
    let id = user(email).await?;
    let app = totp(id, MORPH_CLASS).await?;

    Ok((id, app))
}

/// The password step, which asks for more.
async fn password_step(browser: &mut Browser<'_>, email: &str) {
    browser
        .sign_in(email, PASSWORD)
        .await
        .assert_status(202)
        .assert_json_path("status", "challenge")
        .assert_json_path("page", "challenge");
}

async fn answer<'b>(browser: &'b mut Browser<'_>, factor: &str, code: &str) -> &'b TestResponse {
    browser
        .post(
            &format!("/login/challenge/{factor}"),
            json!({ "code": code }),
        )
        .await
}

fn message(answer: &TestResponse, field: &str) -> String {
    answer.json()["errors"][field][0]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[laravel::test(app = app)]
async fn a_right_code_signs_in_at_aal2(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    let page = browser.get("/login/challenge").await;
    page.assert_ok()
        .assert_json_path("page", "challenge")
        .assert_json_path("props.purpose", "login")
        .assert_json_path("props.factor", "totp")
        .assert_json_path("props.authenticator.factor", "totp")
        .assert_json_path("props.challenge", json!([]))
        .assert_json_path("props.alternatives", json!([]));

    answer(&mut browser, "totp", &code(0))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    assert!(browser.signed_in().await);
    assert_eq!(
        db::query!("SELECT assurance FROM keyring_sessions")
            .scalar::<i64>()
            .await?,
        Some(2)
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_code_works_once_from_any_browser(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let (mut first, mut second) = (
        Browser::new(&app, "Browser 1"),
        Browser::new(&app, "Browser 2"),
    );
    password_step(&mut first, EMAIL).await;
    password_step(&mut second, EMAIL).await;
    let code = code(0);

    answer(&mut first, "totp", &code).await.assert_ok();

    let again = answer(&mut second, "totp", &code).await;
    again.assert_unprocessable();
    assert_eq!(
        message(again, "code"),
        "That didn't work. Check it and try again."
    );
    assert!(!second.signed_in().await);

    // The next step's code still works, and the one before it never will.
    answer(&mut second, "totp", &self::support::code(-1))
        .await
        .assert_unprocessable();
    answer(&mut second, "totp", &self::support::code(1))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn codes_from_one_step_either_side_of_now_work_and_none_from_further_off(
    app: Application,
) -> laravel::Result<()> {
    for (step, works) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
        let email = format!("user{}@example.test", step + 2);
        user_with_totp(&email).await?;
        let mut browser = Browser::new(&app, "Browser 1");
        password_step(&mut browser, &email).await;

        let status = answer(&mut browser, "totp", &code(step)).await.status();

        assert_eq!(
            status == 200,
            works,
            "a code from {step} steps off answered {status}"
        );
    }

    Ok(())
}

/// Codes for the current step only, as OWASP ASVS 5.0.0 (6.5.5) asks.
fn zero_window() -> Application {
    let app =
        support::configure(|keyring| keyring.factors.totp.as_mut().unwrap().window = 0).create();
    app.freeze_second();
    app
}

#[laravel::test(app = zero_window)]
async fn a_window_of_zero_takes_only_this_steps_code(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    answer(&mut browser, "totp", &code(-1))
        .await
        .assert_unprocessable();
    answer(&mut browser, "totp", &code(1))
        .await
        .assert_unprocessable();
    answer(&mut browser, "totp", &code(0)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_wrong_code_then_the_right_one_signs_in(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    let wrong = answer(&mut browser, "totp", "000000").await;
    wrong.assert_unprocessable();
    assert_eq!(
        message(wrong, "code"),
        "That didn't work. Check it and try again."
    );
    assert!(!browser.signed_in().await);

    // Pasted with a space, as apps show it.
    let right = code(0);
    answer(
        &mut browser,
        "totp",
        &format!("{} {}", &right[..3], &right[3..]),
    )
    .await
    .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_recovery_code_works_once_and_the_rest_count_down(
    app: Application,
) -> laravel::Result<()> {
    let (id, _) = user_with_totp(EMAIL).await?;
    let codes = recovery_codes(id).await?;
    let mut first = Browser::new(&app, "Browser 1");
    password_step(&mut first, EMAIL).await;

    first
        .get("/login/challenge")
        .await
        .assert_json_path("props.alternatives.0.factor", "recovery")
        .assert_json_path("props.alternatives.0.remaining", 8)
        .assert_json_path("props.alternatives.0.replace", false);

    // Typed in capitals, as it may be read off paper.
    answer(&mut first, "recovery", &codes[0].to_uppercase())
        .await
        .assert_ok();

    let mut second = Browser::new(&app, "Browser 2");
    password_step(&mut second, EMAIL).await;

    answer(&mut second, "recovery", &codes[0])
        .await
        .assert_unprocessable()
        .assert_json_path("errors.code.0", "That didn't work. Check it and try again.");

    second
        .get("/login/challenge/recovery")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "recovery")
        .assert_json_path("props.authenticator.remaining", 7)
        .assert_json_path("props.authenticator.replace", true)
        .assert_json_path("props.alternatives.0.factor", "totp");

    answer(&mut second, "recovery", &codes[1]).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_pending_login_ends_after_ten_minutes(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    app.travel(Duration::from_secs(9 * 60 + 59));
    browser.get("/login/challenge").await.assert_ok();

    app.travel(Duration::from_secs(2));

    let page = browser.get("/login/challenge").await;
    page.assert_unprocessable()
        .assert_json_path("page", "login")
        .assert_json_path(
            "errors.email.0",
            "Your sign in timed out. Please start again.",
        );

    answer(&mut browser, "totp", &code(0))
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_pending_login_ends_when_the_password_changes(app: Application) -> laravel::Result<()> {
    let (id, _) = user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    let hash = laravel::hash::make("a new password").await?;
    let hash = hash.as_str();
    db::query!("UPDATE users SET password = {hash} WHERE id = {id}")
        .update()
        .await?;

    answer(&mut browser, "totp", &code(0))
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_challenge_without_a_password_first_names_the_login_page(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/login/challenge")
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login")
        .assert_json_path_where("redirect", |redirect: String| redirect.ends_with("/login"));

    answer(&mut browser, "totp", &code(0))
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn another_users_pending_login_cant_be_finished_with_their_code(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let (_, mallorys) = user_with_totp("mallory@example.test").await?;
    // Mallory's app has a secret of its own.
    let secret = laravel::crypt::encrypt_string("JBSWY3DPEHPK3PXP")?;
    db::query!("UPDATE keyring_authenticators SET secret = {secret} WHERE id = {mallorys}")
        .update()
        .await?;
    let taylors = db::query!("SELECT id FROM keyring_authenticators WHERE id <> {mallorys}")
        .scalar::<String>()
        .await?
        .expect("Taylor has an authenticator app");

    let mut mallory = Browser::new(&app, "Browser 1");
    password_step(&mut mallory, "mallory@example.test").await;

    // Taylor's code, aimed at Taylor's app: an authenticator that isn't one
    // of the pending login's options is never checked, so the code is
    // checked against Mallory's own app, and is wrong for it.
    mallory
        .post(
            "/login/challenge/totp",
            json!({ "code": code(0), "authenticator": taylors }),
        )
        .await
        .assert_unprocessable();
    assert!(!mallory.signed_in().await);

    // Taylor's step wasn't spent on Mallory's attempt.
    let mut taylor = Browser::new(&app, "Browser 2");
    password_step(&mut taylor, EMAIL).await;
    answer(&mut taylor, "totp", &code(0)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_copy_of_the_session_from_before_the_password_has_no_pending_login(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let before = app.get("/login").await;

    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .send(app.get("/login").with_cookies_from(&before))
        .await;
    password_step(&mut browser, EMAIL).await;

    // Whoever planted or copied the session ID before the password was
    // proved doesn't share the progress: it moved to a new ID.
    app.post("/login/challenge/totp")
        .with_cookies_from(&before)
        .header("accept", "application/json")
        .json(json!({ "code": code(0) }))
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");

    answer(&mut browser, "totp", &code(0)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn the_sixth_code_in_a_minute_is_refused_even_when_right(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    for _ in 0..5 {
        answer(&mut browser, "totp", "000000")
            .await
            .assert_unprocessable();
    }

    let refused = answer(&mut browser, "totp", &code(0)).await;
    refused.assert_status(429);
    assert_eq!(
        message(refused, "code"),
        "Too many login attempts. Please try again in 60 seconds."
    );
    assert!(!browser.signed_in().await);

    // Its lock is the factor's own: the password still gets through.
    password_step(&mut Browser::new(&app, "Browser 2"), EMAIL).await;

    // And a minute later the code does too.
    app.travel(Duration::from_secs(60));
    answer(&mut browser, "totp", &code(0)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = capped)]
async fn failures_in_a_row_on_the_app_refuse_it_until_its_set_up_again(
    app: Application,
) -> laravel::Result<()> {
    let (_, authenticator) = user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    for _ in 0..3 {
        let wrong = answer(&mut browser, "totp", "000000").await;
        wrong.assert_unprocessable();
        assert_eq!(wrong.json()["reason"], "invalid_proof");
    }

    let row = db::query!(
        "SELECT factor, authenticator, failures FROM keyring_failure_counts WHERE factor = 'totp'"
    )
    .select_one()
    .await?
    .expect("the failures are counted against the app");
    assert_eq!(row.try_get::<String>("authenticator")?, authenticator);
    assert_eq!(row.try_get::<i64>("failures")?, 3);

    let refused = answer(&mut browser, "totp", &code(0)).await;
    refused.assert_status(429);
    assert_eq!(
        message(refused, "code"),
        "Too many failed attempts. Sign in another way, then remove this sign-in method and add it again."
    );
    assert_eq!(refused.json()["reason"], "factor_locked");

    // However long they wait.
    app.travel(Duration::from_secs(60 * 60));
    let mut later = Browser::new(&app, "Browser 2");
    password_step(&mut later, EMAIL).await;
    answer(&mut later, "totp", &code(0))
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = holding)]
async fn lock_after_never_holds_a_factor_that_only_comes_second(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    // Two wrong codes lock the app for a minute: one lockout, enough to hold
    // a password.
    answer(&mut browser, "totp", "000000")
        .await
        .assert_unprocessable();
    answer(&mut browser, "totp", "000000")
        .await
        .assert_unprocessable();
    answer(&mut browser, "totp", &code(0))
        .await
        .assert_status(429);

    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_failure_counts WHERE locked_at IS NOT NULL")
            .scalar::<i64>()
            .await?,
        Some(0)
    );

    app.travel(Duration::from_secs(60));
    answer(&mut browser, "totp", &code(0)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_that_isnt_a_code_is_a_validation_error(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    browser
        .post("/login/challenge/totp", json!({}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["code"]);
    browser
        .post("/login/challenge/totp", json!({ "code": "1".repeat(17) }))
        .await
        .assert_invalid(&["code"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_factor_the_user_doesnt_have_goes_back_to_the_default(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    browser
        .get("/login/challenge/recovery")
        .await
        .assert_redirect()
        .assert_header_contains("location", "/login/challenge");
    browser.get("/login/challenge/sms").await.assert_redirect();
    browser
        .post("/login/challenge/sms", json!({ "code": "123456" }))
        .await
        .assert_not_found();

    // Nothing to send for an authenticator app.
    browser
        .post("/login/challenge/totp/send", json!({}))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = support::app)]
async fn an_answer_waits_for_another_request_on_its_session(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let first = app
        .post("/login")
        .header("accept", "application/json")
        .json(json!({ "email": EMAIL, "password": PASSWORD }))
        .await;
    first.assert_status(202);
    let id = first
        .cookie(&laravel::config().session.cookie)
        .expect("the password step moved the browser to a new session");

    let lock = cache::lock(&format!("session:{id}"), Duration::from_secs(10))?;
    assert!(lock.acquire().await?);
    let started = Instant::now();

    let verify = async {
        let answer = app
            .post("/login/challenge/totp")
            .with_cookies_from(&first)
            .header("accept", "application/json")
            .json(json!({ "code": code(0) }))
            .await;

        (answer, started.elapsed())
    };
    let other_request = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        lock.release().await
    };

    let ((answer, answered_after), released) = tokio::join!(verify, other_request);

    assert!(released?);
    answer.assert_ok();
    assert!(answered_after >= Duration::from_millis(300));

    Ok(())
}

#[laravel::test(app = app)]
async fn the_page_shows_the_app_asked_for_and_an_answer_goes_to_the_one_shown(
    app: Application,
) -> laravel::Result<()> {
    let (id, first) = user_with_totp(EMAIL).await?;
    // Added later, so offered after it.
    app.travel(Duration::from_secs(1));
    let second = totp(id, MORPH_CLASS).await?;
    // The first app has a secret of its own, so only the second takes the
    // test code.
    let secret = laravel::crypt::encrypt_string("JBSWY3DPEHPK3PXP")?;
    db::query!("UPDATE keyring_authenticators SET secret = {secret} WHERE id = {first}")
        .update()
        .await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    browser
        .get("/login/challenge")
        .await
        .assert_json_path("props.authenticator.id", &first)
        .assert_json_path("props.alternatives.0.id", &second);

    // With two of a factor, an answer that names neither is aimed at the
    // one the page showed last.
    browser
        .get(&format!("/login/challenge/totp?authenticator={second}"))
        .await
        .assert_json_path("props.authenticator.id", &second);

    answer(&mut browser, "totp", &code(0)).await.assert_ok();

    Ok(())
}

/// The password step on a browser's own session: its answer, and the lock
/// the session's routes take.
async fn password_step_locked(app: &Application) -> laravel::Result<(TestResponse, cache::Lock)> {
    let first = app
        .post("/login")
        .header("accept", "application/json")
        .json(json!({ "email": EMAIL, "password": PASSWORD }))
        .await;
    first.assert_status(202);
    let id = first
        .cookie(&laravel::config().session.cookie)
        .expect("the password step moved the browser to a new session");

    let lock = cache::lock(&format!("session:{id}"), Duration::from_secs(10))?;
    assert!(lock.acquire().await?);

    Ok((first, lock))
}

/// Send a request on the session while another request holds its lock for
/// 300 milliseconds, and say how long it waited.
async fn waited(
    request: TestRequest,
    first: &TestResponse,
    lock: cache::Lock,
) -> laravel::Result<Duration> {
    let started = Instant::now();

    let sent = async {
        request
            .with_cookies_from(first)
            .header("accept", "application/json")
            .await;

        started.elapsed()
    };
    let other_request = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        lock.release().await
    };

    let (waited, released) = tokio::join!(sent, other_request);
    assert!(released?);

    Ok(waited)
}

#[laravel::test(app = support::app)]
async fn the_challenge_page_waits_for_another_request_on_its_session(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let (first, lock) = password_step_locked(&app).await?;

    let waited = waited(app.get("/login/challenge"), &first, lock).await?;

    assert!(waited >= Duration::from_millis(300), "{waited:?}");

    Ok(())
}

#[laravel::test(app = support::app)]
async fn a_head_request_for_the_challenge_page_waits_too(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let (first, lock) = password_step_locked(&app).await?;

    let waited = waited(app.request(Method::HEAD, "/login/challenge"), &first, lock).await?;

    assert!(waited >= Duration::from_millis(300), "{waited:?}");

    Ok(())
}

#[laravel::test(app = support::app)]
async fn sending_a_code_waits_for_another_request_on_its_session(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let (first, lock) = password_step_locked(&app).await?;

    let waited = waited(app.post("/login/challenge/totp/send"), &first, lock).await?;

    assert!(waited >= Duration::from_millis(300), "{waited:?}");

    Ok(())
}

/// A pending login that has been changed or replaced no longer stands: the
/// page and an answer both send the browser back to the password.
async fn assert_started_over(browser: &mut Browser<'_>) {
    browser
        .get("/login/challenge")
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");
    answer(browser, "totp", &code(0))
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");
    assert!(!browser.signed_in().await);
}

#[laravel::test(app = app)]
async fn a_pending_login_with_its_ciphertext_changed_doesnt_stand(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    browser
        .post("/rewrite-pending", json!({ "tamper": true }))
        .await
        .assert_status(204);

    assert_started_over(&mut browser).await;

    Ok(())
}

#[laravel::test(app = app)]
async fn something_else_in_its_place_isnt_a_pending_login(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    browser
        .post("/rewrite-pending", json!({ "garbage": true }))
        .await
        .assert_status(204);

    assert_started_over(&mut browser).await;

    Ok(())
}

#[laravel::test(app = app)]
async fn a_pending_login_for_a_user_who_is_gone_doesnt_stand(
    app: Application,
) -> laravel::Result<()> {
    let (id, _) = user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    db::query!("DELETE FROM users WHERE id = {id}")
        .update()
        .await?;

    assert_started_over(&mut browser).await;

    Ok(())
}

#[laravel::test(app = app)]
async fn a_pending_login_from_another_guard_doesnt_stand(app: Application) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    browser
        .post(
            "/rewrite-pending",
            json!({ "field": "guard", "value": "admin" }),
        )
        .await
        .assert_status(204);

    assert_started_over(&mut browser).await;

    Ok(())
}

/// The application's key as it was before a rotation.
const OLD_KEY: &str = "base64:YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=";

fn rotated() -> Application {
    let app = support::configure(|_| {})
        .with_config(|config, _| config.app.previous_keys = vec![OLD_KEY.to_owned()])
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = rotated)]
async fn recovery_codes_hashed_under_a_previous_key_still_work(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let cipher = laravel::config().app.cipher;
    let old = laravel::crypt::Encrypter::new(OLD_KEY, cipher)?;
    let set = laravel_keyring::RecoveryCodes::generate(&old)?;
    let hashes: Vec<String> = serde_json::from_str(&set.secret)?;
    recovery_set(id, &hashes).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    answer(&mut browser, "recovery", &set.codes[0])
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    // Spent, and the rest of the set stands.
    let mut again = Browser::new(&app, "Browser 2");
    password_step(&mut again, EMAIL).await;
    answer(&mut again, "recovery", &set.codes[0])
        .await
        .assert_unprocessable();
    answer(&mut again, "recovery", &set.codes[1])
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_fortify_recovery_code_works_once_and_its_case_counts(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let key = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let key = key.keys().next().unwrap();
    // Fortify's own form: 20 letters and digits.
    let fortify = "AbCdEfGhIj0123456789";
    recovery_set(id, &[recovery_hash(key, fortify)]).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    password_step(&mut browser, EMAIL).await;

    // A lowercased copy is a different code.
    answer(&mut browser, "recovery", &fortify.to_lowercase())
        .await
        .assert_unprocessable();
    // Typed with the spaces and dashes it may be copied with.
    answer(&mut browser, "recovery", "AbCdEfGhIj-0123456789")
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn sha256_and_sha512_authenticators_sign_in(app: Application) -> laravel::Result<()> {
    for (algorithm, key, secret) in [
        (
            "sha256",
            &b"12345678901234567890123456789012"[..],
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
        ),
        (
            "sha512",
            &b"1234567890123456789012345678901234567890123456789012345678901234"[..],
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=",
        ),
    ] {
        let email = format!("{algorithm}@example.test");
        let id = user(&email).await?;
        totp_with(id, algorithm, secret).await?;
        let mut browser = Browser::new(&app, "Browser 1");
        password_step(&mut browser, &email).await;

        // A SHA-1 code for the same secret is wrong.
        answer(&mut browser, "totp", &code_for("sha1", key, 0))
            .await
            .assert_unprocessable();
        answer(&mut browser, "totp", &code_for(algorithm, key, 0))
            .await
            .assert_ok();
        assert!(browser.signed_in().await, "{algorithm}");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_secret_too_short_to_be_one_matches_nothing(app: Application) -> laravel::Result<()> {
    // Empty and short keys, with the codes anyone could work out for them:
    // 15 base32 characters decode to 9 bytes, 80 bits being the least taken.
    for (secret, key) in [
        ("A", &b""[..]),
        ("=", &b""[..]),
        ("GEZDGNBVGY3TQOJ", &b"123456789"[..]),
    ] {
        let email = format!(
            "{}@example.test",
            secret.trim_end_matches('=').to_lowercase()
        );
        let id = user(&email).await?;
        totp_with(id, "sha1", secret).await?;
        let mut browser = Browser::new(&app, "Browser 1");
        password_step(&mut browser, &email).await;

        answer(&mut browser, "totp", &code_for("sha1", key, 0))
            .await
            .assert_unprocessable();
        assert!(!browser.signed_in().await, "[{secret}]");
    }

    Ok(())
}

#[tokio::test]
async fn a_window_wider_than_one_stops_the_application_booting() {
    let app =
        support::configure(|keyring| keyring.factors.totp.as_mut().unwrap().window = 2).create();

    let error = app.boot().await.expect_err("a window of 2 can't boot");

    assert!(error.to_string().contains("factors.totp.window"), "{error}");
}

/// Four failures in a row on an authenticator, of which browsers the
/// account hasn't signed in from may make two.
fn known_browsers() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(4);
        keyring.limits.consecutive_elsewhere = Some(2);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = known_browsers)]
async fn a_stranger_guessing_codes_cant_lock_the_owners_browser_out(
    app: Application,
) -> laravel::Result<()> {
    user_with_totp(EMAIL).await?;
    let mut owner = Browser::new(&app, "Browser 1");
    password_step(&mut owner, EMAIL).await;
    answer(&mut owner, "totp", &code(0)).await.assert_ok();
    owner.post("/logout", json!({})).await.assert_no_content();

    let mut stranger = Browser::new(&app, "Browser 2");
    password_step(&mut stranger, EMAIL).await;
    for _ in 0..2 {
        answer(&mut stranger, "totp", "000000")
            .await
            .assert_unprocessable();
    }

    // The stranger has made the failures strangers may make, the right
    // code included.
    answer(&mut stranger, "totp", &code(1))
        .await
        .assert_status(429);
    let mut later = Browser::new(&app, "Browser 3");
    password_step(&mut later, EMAIL).await;
    answer(&mut later, "totp", &code(1))
        .await
        .assert_status(429);

    // The owner's browser has the rest.
    password_step(&mut owner, EMAIL).await;
    answer(&mut owner, "totp", &code(1)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_in_whose_second_factor_went_meanwhile_has_to_start_again(
    app: Application,
) -> laravel::Result<()> {
    let (_, totp) = user_with_totp(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    // The app is removed from elsewhere while the sign in waits for it.
    db::query!("DELETE FROM keyring_authenticators WHERE id = {totp}")
        .delete()
        .await?;

    let answer = browser.get("/login/challenge").await;
    answer
        .assert_unprocessable()
        .assert_json_path(
            "errors.email.0",
            "Your account needs a sign-in method that isn't set up. Please contact support.",
        )
        .assert_json_path("reason", "unavailable");

    // Nothing is left of it: a code now finishes nothing.
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}
