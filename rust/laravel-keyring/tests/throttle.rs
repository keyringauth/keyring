//! The rate limits on signing in, as the PHP package's Throttle has them.

mod support;

use std::time::Duration;

use laravel::Application;
use laravel::db;

use self::support::{Browser, PASSWORD, user};

const WRONG: &str = "not the password";

/// The default limits, with the clock stopped so waits come out exact.
fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Three attempts a minute from one address, and a cap of four failures in
/// a row, with a minute's attempts for an account out of the way.
fn tight() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_ip = Some(3);
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(4);
    })
    .create();
    app.freeze_second();
    app
}

async fn failures() -> laravel::Result<Option<i64>> {
    db::query!("SELECT failures FROM keyring_failure_counts")
        .scalar::<i64>()
        .await
}

fn message(answer: &laravel::testing::TestResponse) -> String {
    answer.json()["errors"]["email"][0]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[laravel::test(app = app)]
async fn the_sixth_attempt_in_a_minute_is_refused_even_with_the_right_password(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }

    let answer = browser.sign_in("taylor@example.test", PASSWORD).await;

    answer.assert_status(429);
    assert_eq!(
        message(answer),
        "Too many login attempts. Please try again in 60 seconds."
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn each_lockout_lasts_twice_as_long_as_the_last(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for lock in [60, 120, 240] {
        for _ in 0..5 {
            browser
                .sign_in("taylor@example.test", WRONG)
                .await
                .assert_unprocessable();
        }

        let answer = browser.sign_in("taylor@example.test", WRONG).await;

        answer.assert_status(429);
        assert_eq!(
            message(answer),
            format!("Too many login attempts. Please try again in {lock} seconds.")
        );

        app.travel(Duration::from_secs(lock + 1));
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_name_nobody_has_is_refused_after_as_many_failures_as_one_with_an_account(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in("nobody@example.test", WRONG)
            .await
            .assert_unprocessable();
    }

    browser
        .sign_in("nobody@example.test", WRONG)
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = tight)]
async fn an_attempt_the_address_refuses_isnt_counted_against_the_account(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..3 {
        browser
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }

    browser
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_status(429);
    assert_eq!(failures().await?, Some(3));

    Ok(())
}

#[laravel::test(app = tight)]
async fn failures_in_a_row_up_to_the_cap_refuse_the_password_until_cleared(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // However slowly they come: a new minute for every attempt.
    for _ in 0..4 {
        browser
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
        app.travel(Duration::from_secs(61));
    }

    assert_eq!(failures().await?, Some(4));

    let answer = browser.sign_in("taylor@example.test", PASSWORD).await;

    answer.assert_status(429);
    assert_eq!(
        message(answer),
        "Too many failed attempts. Reset your password to sign in again."
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = tight)]
async fn signing_in_clears_the_accounts_failures_and_gives_back_the_address_attempt(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    user("other@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_unprocessable();
    assert_eq!(failures().await?, Some(1));

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    assert_eq!(failures().await?, None);

    // The address has had two attempts and gave one back, so two more fit
    // in its three a minute before it refuses.
    let mut other = Browser::new(&app, "Browser 2");
    for _ in 0..2 {
        other
            .sign_in("other@example.test", WRONG)
            .await
            .assert_unprocessable();
    }
    other
        .sign_in("other@example.test", WRONG)
        .await
        .assert_status(429);

    Ok(())
}
