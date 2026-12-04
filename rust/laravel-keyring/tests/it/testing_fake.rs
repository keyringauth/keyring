//! `testing::fake()`: factor checks a test decides, and the assertions on
//! what was checked, as the PHP package's `Keyring::fake()`.

use crate::support;

use std::panic::AssertUnwindSafe;

use laravel::Application;
use laravel::testing::prelude::*;
use laravel_keyring::testing::{self, KeyringFake};

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// What a panic said.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            panic
                .downcast_ref::<&str>()
                .map(|message| (*message).to_owned())
        })
        .unwrap_or_default()
}

fn production() -> Application {
    support::production(|_| {})
}

#[laravel::test(app = production)]
async fn it_refuses_to_fake_in_production(app: Application) -> laravel::Result<()> {
    app.command("migrate --force").await.assert_successful();
    user(EMAIL).await?;

    let faked = std::panic::catch_unwind(AssertUnwindSafe(|| testing::fake(&app)));
    let message = faked
        .err()
        .map(|panic| panic_message(&*panic))
        .unwrap_or_default();
    assert!(
        message.contains("cannot be used in production"),
        "{message}"
    );

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, "wrong").await.assert_status(422);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = production)]
async fn a_fake_swapped_in_by_hand_decides_nothing_in_production(
    app: Application,
) -> laravel::Result<()> {
    app.command("migrate --force").await.assert_successful();
    user(EMAIL).await?;
    let fake = app.swap(KeyringFake::default());
    fake.pass(["password"]);

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, "wrong").await.assert_status(422);
    browser
        .post("/login", json!({ "email": EMAIL }))
        .await
        .assert_invalid(&["password"]);
    assert!(!browser.signed_in().await);

    fake.fail(["password"]);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    assert!(browser.signed_in().await);
    fake.assert_nothing_checked();

    Ok(())
}

#[laravel::test(app = app)]
async fn it_passes_a_password_for_whoever_the_name_identifies(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    testing::fake(&app).pass(["password"]);

    let mut browser = Browser::new(&app, "Browser");
    browser
        .sign_in("nobody@example.test", "anything")
        .await
        .assert_status(422);
    assert!(!browser.signed_in().await);

    // Nothing posted at all: the password's rules are skipped.
    browser
        .post("/login", json!({ "email": EMAIL }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_passes_a_second_factor_without_its_proof(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser");
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_status(202)
        .assert_json_path("page", "challenge");

    testing::fake(&app).pass(["totp"]);

    browser
        .post("/login/challenge/totp", json!({}))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_fails_factors_on_demand(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    testing::fake(&app).fail(["totp"]);

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_invalid(&["code"]);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_asserts_which_factors_were_checked_and_how_they_went(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let fake = testing::fake(&app);
    fake.fail(["totp"]);

    fake.assert_nothing_checked();

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, "wrong").await;
    // An account nobody has is never checked.
    browser.sign_in("nobody@example.test", "wrong").await;
    browser.sign_in(EMAIL, PASSWORD).await;
    browser
        .post("/login/challenge/totp", json!({ "code": "123456" }))
        .await;

    fake.assert_failed_times("password", 1)
        .assert_verified("password")
        .assert_verified_times("password", 1)
        .assert_failed("totp")
        .assert_not_checked("recovery");
    assert_eq!(
        fake.checks(),
        [
            ("password".to_owned(), false),
            ("password".to_owned(), true),
            ("totp".to_owned(), false),
        ]
    );

    let never = std::panic::catch_unwind(AssertUnwindSafe(|| {
        fake.assert_verified("totp");
    }));
    let message = never
        .err()
        .map(|panic| panic_message(&*panic))
        .unwrap_or_default();
    assert_eq!(message, "The [totp] factor never verified.");
    assert!(
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            fake.assert_not_checked("totp");
        }))
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            fake.assert_nothing_checked();
        }))
        .is_err()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn it_notes_real_checks_too(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let fake = testing::fake(&app);

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": "000000" }))
        .await;
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    fake.assert_verified("password")
        .assert_failed_times("totp", 1)
        .assert_verified_times("totp", 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_passes_a_passkey_that_names_one_of_the_users_keys(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    key.corrupt_signature = true;

    let mut browser = Browser::new(&app, "Browser");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    let answer = key.assert(&options);

    let fake = testing::fake(&app);
    fake.pass(["passkey"]);

    browser
        .post("/login/passkey", json!({ "credential": answer }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);
    fake.assert_verified("passkey");

    // A key nobody has identifies nobody, passed or not.
    let mut other = Browser::new(&app, "Other");
    let stranger = VirtualPasskey::new().assert(&options);
    other
        .post("/login/passkey", json!({ "credential": stranger }))
        .await
        .assert_status(422);
    fake.assert_verified_times("passkey", 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_decides_a_confirm(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    app.travel(std::time::Duration::from_secs(60 * 60));

    testing::fake(&app).pass(["password"]);

    browser.delete("/danger").await.assert_status(423);
    browser.get("/confirm").await;
    browser
        .post("/confirm/password", json!({}))
        .await
        .assert_ok();
    browser.delete("/danger").await.assert_no_content();

    Ok(())
}
