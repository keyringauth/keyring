//! `RequireAssurance`, the PHP package's `keyring:aal2` middleware, on the
//! application's own routes: `/aal1`, `/aal2`, `/aal3`,
//! `/aal2-device-bound` and `/aal2-phishing-resistant` in the test app's
//! `web` group, and `/api/aal2-sessionless` outside it.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::testing::prelude::*;
use laravel_keyring::Requirement;

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Everyone signs in with one factor, so a session can be short of AAL2
/// for a user who has a second.
fn one_factor() -> Application {
    let app = support::configure_with(
        |_| {},
        |provider| provider.policy(|_, _| Requirement::aal1()),
    )
    .create();
    app.freeze_second();
    app
}

/// Signed in with a passkey alone, which can't leave its device.
async fn signed_in_with_passkey(app: &Application) -> laravel::Result<Browser<'_>> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    Ok(browser)
}

/// Signed in with the password and an authenticator app.
async fn signed_in_with_code(app: &Application) -> laravel::Result<Browser<'_>> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    Ok(browser)
}

#[laravel::test(app = app)]
async fn a_guest_is_turned_away(app: Application) -> laravel::Result<()> {
    Browser::new(&app, "Browser 1")
        .get("/aal2")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn two_factors_reach_aal2_but_not_a_key_they_never_used(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_with_code(&app).await?;

    browser.get("/aal2").await.assert_no_content();
    browser.get("/aal1").await.assert_no_content();

    // Nothing the user has could give these: off to enroll.
    for path in ["/aal2-device-bound", "/aal2-phishing-resistant", "/aal3"] {
        browser
            .get(path)
            .await
            .assert_status(403)
            .assert_json_path("status", "enroll-first");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_that_stays_on_its_device_meets_device_bound_and_phishing_resistant(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_with_passkey(&app).await?;

    browser.get("/aal2-device-bound").await.assert_no_content();
    browser
        .get("/aal2-phishing-resistant")
        .await
        .assert_no_content();

    // Added without attestation, it's never AAL3.
    browser
        .get("/aal3")
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_key_the_user_has_but_didnt_use_is_asked_for_on_the_confirm_page(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_with_code(&app).await?;
    let taylor = laravel::db::query!("SELECT id FROM users WHERE email = {EMAIL}")
        .scalar::<i64>()
        .await?
        .expect("Taylor");
    VirtualPasskey::new().add_to(taylor).await?;

    // Not the enrollment page: the key can give it on the confirm page.
    browser
        .get("/aal2-device-bound")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_password_reaches_aal1_and_nothing_more(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser.get("/aal1").await.assert_no_content();
    browser
        .get("/aal2")
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first");

    Ok(())
}

#[laravel::test(app = one_factor)]
async fn a_session_short_of_the_level_confirms_and_then_goes_through(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .get("/aal2")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    // The confirm builds on the password the session already proved, so the
    // second factor alone reaches AAL2, matching the PHP and Go ports.
    browser
        .post("/confirm/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    browser.get("/aal2").await.assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_level_that_lapsed_is_asked_for_again(app: Application) -> laravel::Result<()> {
    let mut browser = signed_in_with_code(&app).await?;
    browser.get("/aal2").await.assert_no_content();

    // AAL2 lapses after an hour without a request.
    app.travel(Duration::from_secs(61 * 60));

    browser
        .get("/aal2")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");
    browser.get("/aal1").await.assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn without_the_session_it_fails_closed(app: Application) -> laravel::Result<()> {
    app.get("/api/aal2-sessionless")
        .header("accept", "application/json")
        .await
        .assert_server_error();

    Ok(())
}

#[laravel::test(app = one_factor)]
async fn an_unregistered_sso_factor_fails_closed_at_sign_in_and_step_up(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Insert an SSO link while features.sso is off: sign-in and step-up must fail closed.
    let now = laravel::now();
    laravel::db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('unregistered-sso', {MORPH_CLASS}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    let mut fresh = Browser::new(&app, "Browser 2");
    fresh
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "unavailable");

    browser
        .get("/aal1")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    Ok(())
}
