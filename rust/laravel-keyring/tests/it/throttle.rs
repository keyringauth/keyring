//! The rate limits on signing in, as the PHP package's Throttle has them.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::{Browser, MORPH_CLASS, PASSWORD, Users, user};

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
        let wrong = browser.sign_in("taylor@example.test", WRONG).await;
        wrong.assert_unprocessable();
        assert_eq!(wrong.json()["reason"], "invalid_credentials");
    }

    let answer = browser.sign_in("taylor@example.test", PASSWORD).await;

    answer.assert_status(429);
    assert_eq!(
        message(answer),
        "Too many login attempts. Please try again in 60 seconds."
    );
    assert_eq!(answer.json()["reason"], "throttled");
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

/// [`tight`], with the visitor's address read from a header the host sets.
fn tight_behind_a_proxy() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_ip = Some(3);
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(4);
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

#[laravel::test(app = tight_behind_a_proxy)]
async fn the_limit_for_an_address_goes_by_the_client_ip_the_application_works_out(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let from = |ip: &str| {
        app.post("/login")
            .header("fly-client-ip", ip)
            .json(serde_json::json!({ "email": "taylor@example.test", "password": WRONG }))
    };

    for _ in 0..3 {
        browser
            .send(from("198.51.100.7"))
            .await
            .assert_unprocessable();
    }

    browser.send(from("198.51.100.7")).await.assert_status(429);
    browser
        .send(from("203.0.113.9"))
        .await
        .assert_unprocessable();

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
    assert_eq!(answer.json()["reason"], "account_locked");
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

/// What an application's own password reset or support tool calls.
async fn clear_account(id: i64) -> laravel::Result<()> {
    let user = Users.find(&id).await?.expect("the user");

    laravel_keyring::clear_account(&user).await
}

#[laravel::test(app = app)]
async fn clearing_the_account_starts_its_minute_over(app: Application) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(429);

    clear_account(id).await?;

    // The name typed keeps its count, and the right password still gets
    // past it.
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

/// Four failures in a row on the password, of which browsers the account
/// hasn't signed in from may make two, with the per-minute limits out of
/// the way.
fn known_browsers() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_ip = None;
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(4);
        keyring.limits.consecutive_elsewhere = Some(2);
    })
    .create();
    app.freeze_second();
    app
}

async fn counts() -> laravel::Result<(i64, i64)> {
    let row = db::query!("SELECT failures, known_failures FROM keyring_failure_counts")
        .select_one()
        .await?
        .expect("a failure count");

    Ok((row.try_get("failures")?, row.try_get("known_failures")?))
}

/// A browser that has signed in to the account, and signed out again: it
/// keeps its device cookie.
async fn known_browser(app: &Application) -> Browser<'_> {
    let mut browser = Browser::new(app, "Browser 1");
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    browser
        .post("/logout", serde_json::json!({}))
        .await
        .assert_no_content();
    browser
}

#[laravel::test(app = known_browsers)]
async fn a_stranger_guessing_cant_lock_the_owners_browser_out(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut owner = known_browser(&app).await;
    let mut stranger = Browser::new(&app, "Browser 2");

    for _ in 0..2 {
        stranger
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }

    // The stranger has made the failures strangers may make, the right
    // password included.
    stranger
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(429);
    assert_eq!(counts().await?, (2, 0));

    // The owner's browser has the rest.
    owner
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    // Signing in clears only what its own kind of browser failed, or it
    // would hand the stranger their guesses back.
    assert_eq!(counts().await?, (2, 0));
    stranger
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = known_browsers)]
async fn a_known_browsers_failures_count_apart_and_its_success_clears_them(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut owner = known_browser(&app).await;

    for _ in 0..3 {
        owner
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }
    assert_eq!(counts().await?, (0, 3));

    owner
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    assert_eq!(failures().await?, None);

    Ok(())
}

#[laravel::test(app = known_browsers)]
async fn each_kind_of_browsers_success_clears_only_its_own_failures_in_a_row(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut owner = known_browser(&app).await;
    let mut stranger = Browser::new(&app, "Browser 2");

    stranger
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_unprocessable();
    owner
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_unprocessable();
    assert_eq!(counts().await?, (1, 1));

    // A sign in from a new browser of the owner's clears what browsers the
    // account hasn't signed in from failed, and leaves the known one's.
    let mut laptop = Browser::new(&app, "Browser 3");
    laptop
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    assert_eq!(counts().await?, (0, 1));

    // The owner signing in clears their own failure, and leaves a
    // stranger's guess counted.
    stranger
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_unprocessable();
    owner
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    assert_eq!(counts().await?, (1, 0));

    Ok(())
}

/// Three failures in a row under a name from any browser, with the
/// per-minute limits out of the way.
fn names_in_a_row() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_ip = None;
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(3);
        keyring.limits.consecutive_elsewhere = None;
    })
    .create();
    app.freeze_second();
    app
}

// A known browser's failures under a name are counted apart from everyone
// else's, in a key a typed name can't spell.
#[laravel::test(app = names_in_a_row)]
async fn a_names_count_from_its_known_browsers_is_apart_from_a_name_typed_to_look_like_it(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut owner = known_browser(&app).await;
    let mut stranger = Browser::new(&app, "Browser 2");

    for _ in 0..3 {
        stranger
            .sign_in("taylor@example.test|known", WRONG)
            .await
            .assert_unprocessable();
    }

    let answer = owner.sign_in("taylor@example.test", WRONG).await;
    answer.assert_unprocessable();
    assert_eq!(
        message(answer),
        "These credentials do not match our records."
    );

    Ok(())
}

/// Five attempts a minute for an account, with the failures in a row out
/// of the way.
fn names_per_minute() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_ip = None;
        keyring.limits.per_account = 5;
        keyring.limits.consecutive = Some(100);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = names_per_minute)]
async fn a_names_per_minute_count_from_its_known_browsers_is_apart_from_a_name_typed_to_look_like_it(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut owner = known_browser(&app).await;
    let mut stranger = Browser::new(&app, "Browser 2");

    for _ in 0..5 {
        stranger.sign_in("taylor@example.test|known", WRONG).await;
    }

    let answer = owner.sign_in("taylor@example.test", WRONG).await;
    answer.assert_unprocessable();
    assert_eq!(
        message(answer),
        "These credentials do not match our records."
    );

    Ok(())
}

#[laravel::test(app = known_browsers)]
async fn signing_out_everywhere_else_forgets_the_accounts_browsers(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut owner = Browser::new(&app, "Browser 1");
    owner
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();
    owner.delete("/user/sessions").await.assert_ok();
    owner
        .post("/logout", serde_json::json!({}))
        .await
        .assert_no_content();

    // Whoever held the account may hold its device cookies too: until it
    // signs in again, the browser is a stranger's.
    app.travel(Duration::from_secs(1));
    for _ in 0..2 {
        owner
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }
    assert_eq!(counts().await?, (2, 0));
    owner
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = known_browsers)]
async fn the_lock_strangers_reach_lasts_until_the_account_is_cleared(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut stranger = Browser::new(&app, "Browser 1");

    for _ in 0..2 {
        stranger
            .sign_in("taylor@example.test", WRONG)
            .await
            .assert_unprocessable();
    }

    // However long anyone waits past the longest lock, a browser the
    // account hasn't signed in from can't sign in, the right password
    // included.
    app.travel(Duration::from_secs(2 * 24 * 60 * 60));
    let mut later = Browser::new(&app, "Browser 2");
    let refused = later.sign_in("taylor@example.test", PASSWORD).await;
    refused.assert_status(429);
    assert_eq!(
        message(refused),
        "Too many failed attempts. Reset your password to sign in again."
    );

    clear_account(id).await?;
    assert_eq!(failures().await?, None);

    Browser::new(&app, "Browser 3")
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = known_browsers)]
async fn clearing_the_account_leaves_a_second_factors_failures(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures,
                known_failures, locked_at, created_at, updated_at)
        VALUES ('a', {MORPH_CLASS}, {id}, 'totp', 'app', 2, 0, {now}, {now}, {now}),
            ('b', {MORPH_CLASS}, {id}, 'password', 'password', 2, 0, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    clear_account(id).await?;

    let left = db::query!("SELECT factor FROM keyring_failure_counts")
        .scalar::<String>()
        .await?;
    assert_eq!(left.as_deref(), Some("totp"));

    Ok(())
}

#[laravel::test(app = known_browsers)]
async fn clearing_the_account_clears_every_factor_that_starts_a_sign_in(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let now = laravel::now();

    // A single sign-on link's failures in a row are kept under the link.
    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures,
                known_failures, locked_at, created_at, updated_at)
        VALUES ('a', {MORPH_CLASS}, {id}, 'sso', 'link', 2, 0, {now}, {now}, {now}),
            ('b', {MORPH_CLASS}, {id}, 'passkey', 'key', 2, 0, {now}, {now}, {now}),
            ('c', {MORPH_CLASS}, {id}, 'password', 'password', 2, 0, {now}, {now}, {now}),
            ('d', {MORPH_CLASS}, {id}, 'totp', 'app', 2, 0, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    clear_account(id).await?;

    let left = db::query!("SELECT factor FROM keyring_failure_counts")
        .scalar::<String>()
        .await?;
    assert_eq!(left.as_deref(), Some("totp"));

    Ok(())
}

/// What a support tool calls once the owner has proved who they are.
async fn unlock_factor(id: i64, factor: &str) -> laravel::Result<()> {
    let user = Users.find(&id).await?.expect("the user");

    laravel_keyring::unlock_factor(&user, factor).await
}

#[laravel::test(app = known_browsers)]
async fn unlocking_a_second_factor_clears_its_failures_alone(
    _app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures,
                known_failures, locked_at, created_at, updated_at)
        VALUES ('a', {MORPH_CLASS}, {id}, 'totp', 'app', 2, 0, {now}, {now}, {now}),
            ('b', {MORPH_CLASS}, {id}, 'recovery', 'codes', 2, 0, {now}, {now}, {now}),
            ('c', {MORPH_CLASS}, {id}, 'password', 'password', 2, 0, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    unlock_factor(id, "totp").await?;

    let left: Vec<String> = db::query!("SELECT factor FROM keyring_failure_counts ORDER BY factor")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("factor"))
        .collect::<Result<_, _>>()?;
    assert_eq!(left, ["password", "recovery"]);

    // The password shares its limits with the factors that start a sign
    // in, so unlocking it clears the account's, as a reset does.
    unlock_factor(id, "password").await?;

    let left = db::query!("SELECT factor FROM keyring_failure_counts")
        .scalar::<String>()
        .await?;
    assert_eq!(left.as_deref(), Some("recovery"));

    // A factor the application doesn't have is an error.
    assert!(unlock_factor(id, "security-key").await.is_err());

    Ok(())
}

#[laravel::test(app = tight)]
async fn unlocking_the_password_lets_it_in_again_after_the_cap(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..4 {
        browser.sign_in("taylor@example.test", WRONG).await;
        app.travel(Duration::from_secs(61));
    }
    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_status(429);

    unlock_factor(id, "password").await?;

    browser
        .sign_in("taylor@example.test", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

/// An application that renders invalid input its own way, reading the
/// reason Keyring gave.
fn rendering_its_own_way() -> Application {
    let app = support::configure(|_| {})
        .with_errors(|errors, _| {
            // As the docs show it.
            errors.render(
                |error: &laravel::validation::InvalidInput, request, status| {
                    // A browser's form gets its errors back as Laravel for
                    // Rust gives them.
                    if !request.expects_json() {
                        return None;
                    }

                    let reason = laravel_keyring::http::refusal_reason(&error)
                        .map(laravel_keyring::http::RefusalReason::as_str);

                    Some((
                        status,
                        laravel::http::Json(serde_json::json!({ "why": reason })),
                    ))
                },
            );
        })
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = rendering_its_own_way)]
async fn a_renderer_of_the_applications_own_can_read_why(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in("taylor@example.test", WRONG)
        .await
        .assert_unprocessable()
        .assert_exact_json(serde_json::json!({ "why": "invalid_credentials" }));
    browser
        .post("/login", serde_json::json!({}))
        .await
        .assert_unprocessable()
        .assert_exact_json(serde_json::json!({ "why": null }));

    Ok(())
}

#[laravel::test(app = rendering_its_own_way)]
async fn a_renderer_of_the_applications_own_leaves_a_browsers_form_to_the_framework(
    app: Application,
) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .send_for_page(
            app.post("/login")
                .form(serde_json::json!({ "email": "taylor@example.test", "password": WRONG }))
                .header("accept", "text/html"),
        )
        .await
        .assert_redirect()
        .assert_dont_see("why");

    Ok(())
}
