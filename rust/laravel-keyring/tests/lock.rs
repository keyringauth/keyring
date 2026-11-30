//! The session lock on the routes that read and then write Keyring's
//! session state.

mod support;

use std::time::{Duration, Instant};

use laravel::Application;
use laravel::cache;
use laravel::testing::prelude::*;

use self::support::{PASSWORD, user};

/// A session's ID, and the lock its blocking routes take.
async fn held_lock(
    app: &Application,
) -> laravel::Result<(laravel::testing::TestResponse, cache::Lock)> {
    let first = app.get("/login").await;
    let id = first
        .cookie(&laravel::config().session.cookie)
        .expect("the first answer starts a session");

    let lock = cache::lock(&format!("session:{id}"), Duration::from_secs(10))?;
    assert!(lock.acquire().await?);

    Ok((first, lock))
}

#[laravel::test(app = support::app)]
async fn a_sign_in_waits_for_another_request_on_its_session(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let (first, lock) = held_lock(&app).await?;
    let started = Instant::now();

    let sign_in = async {
        let answer = app
            .post("/login")
            .with_cookies_from(&first)
            .json(json!({ "email": "taylor@example.test", "password": PASSWORD }))
            .await;

        (answer, started.elapsed())
    };
    let other_request = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        lock.release().await
    };

    let ((answer, answered_after), released) = tokio::join!(sign_in, other_request);

    assert!(released?);
    answer.assert_ok();
    assert!(answered_after >= Duration::from_millis(300));

    Ok(())
}

#[laravel::test(app = support::app)]
async fn routes_that_dont_write_the_session_state_dont_wait(
    app: Application,
) -> laravel::Result<()> {
    let (first, _lock) = held_lock(&app).await?;
    let started = Instant::now();

    app.get("/login")
        .with_cookies_from(&first)
        .await
        .assert_ok();

    assert!(started.elapsed() < Duration::from_secs(1));

    Ok(())
}
