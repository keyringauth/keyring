//! Passkeys: signing in with one alone, and as the second factor after a
//! password, as the PHP package's `WebAuthn` factor checks them.

mod support;

use laravel::Application;
use laravel::db;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::Value;

use self::support::passkey::{self, VirtualPasskey};
use self::support::{Browser, MORPH_CLASS, PASSWORD, totp, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Passkeys that don't have to verify the user, as the PHP package's
/// `WebAuthn::passkeys()->requireUserVerification(false)`.
fn verification_preferred() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.require_user_verification = false;
    })
    .create();
    app.freeze_second();
    app
}

/// The options for a sign in with a passkey alone.
async fn options(browser: &mut Browser<'_>) -> Value {
    let answer = browser.get("/login/passkey/options").await;
    answer.assert_ok();

    answer.json()["options"].clone()
}

async fn sign_in<'b>(browser: &'b mut Browser<'_>, credential: Value) -> &'b TestResponse {
    browser
        .post("/login/passkey", json!({ "credential": credential }))
        .await
}

/// Refused as a wrong password is: a 422 on `credential`.
fn refused(answer: &TestResponse) {
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["credential"][0],
        "These credentials do not match our records."
    );
}

async fn assurance() -> laravel::Result<Option<i64>> {
    db::query!("SELECT assurance FROM keyring_sessions")
        .scalar::<i64>()
        .await
}

async fn sign_count(row: &str) -> laravel::Result<(i64, Value)> {
    let found =
        db::query!("SELECT sign_count, public_key FROM keyring_authenticators WHERE id = {row}")
            .select_one()
            .await?
            .expect("the passkey's row");
    let record: String = found.try_get("public_key")?;

    Ok((found.try_get("sign_count")?, serde_json::from_str(&record)?))
}

/// The password step, which asks for more, then the challenge page's
/// options for a passkey.
async fn challenge_options(browser: &mut Browser<'_>) -> Value {
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    let page = browser.get("/login/challenge/passkey").await;
    page.assert_ok().assert_json_path("props.factor", "passkey");

    page.json()["props"]["challenge"]["options"].clone()
}

#[laravel::test(app = app)]
async fn a_passkey_alone_signs_in_at_aal2(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    assert_eq!(options["rpId"], "localhost");
    assert_eq!(options["allowCredentials"], json!([]));
    assert_eq!(options["userVerification"], "required");
    assert_eq!(options["timeout"], 60_000);
    assert!(options["challenge"].as_str().unwrap().len() >= 43);

    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated")
        .assert_json_path("alerts", json!([]));

    assert!(browser.signed_in().await);
    assert_eq!(assurance().await?, Some(2));

    // The count is kept as the PHP package keeps it: in the row, and in
    // the record webauthn-lib reads.
    let (count, record) = sign_count(&row).await?;
    assert_eq!(count, 1);
    assert_eq!(record["counter"], 1);
    assert_eq!(record["backupStatus"], false);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_that_verified_the_user_needs_no_second_factor(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_the_php_package_stored_signs_in(app: Application) -> laravel::Result<()> {
    // Made by web-auth/webauthn-lib's serializer, as the PHP contract app's
    // passkeys hook stores one, with the private key kept to sign with.
    const SECRET: &str = "8f274eb5285cca2871629116a535983f615dccdcad3f472e468036709027f487";
    const CREDENTIAL_ID: &str = "aleeKkJwjvgIclPgjDCS-G10c06tov20yksywCxzHZw";
    const RECORD: &str = r#"{"publicKeyCredentialId":"aleeKkJwjvgIclPgjDCS-G10c06tov20yksywCxzHZw","type":"public-key","transports":["internal"],"attestationType":"none","trustPath":[],"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"pQECAyYgASFYIM2mzEWBYTpl3bNijGHZUXKR6Pu39C5LvE8OheJDTTUoIlggt5opMxfGJsdFY9-xaR-V0L3z8iIWxpmzjX0UJwupTsE","userHandle":"ZDFmNjc3MmE0ZDE5ZTJjYWY4ZTQzNjVkYzA0YWJjODRiNjVhYTEwNGE2ZDQ4OTk4MmUxYzFjNmEzOTkyYjY5Mg","counter":0,"backupEligible":false,"backupStatus":false,"uvInitialized":true}"#;

    use base64::Engine;
    let decode = |value: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .unwrap()
    };
    let record: Value = serde_json::from_str(RECORD)?;
    let id = user(EMAIL).await?;
    let row = passkey::store(id, CREDENTIAL_ID, RECORD).await?;
    let mut key = VirtualPasskey::with_key(
        &hex::decode(SECRET).unwrap().try_into().unwrap(),
        &decode(CREDENTIAL_ID),
        &decode(record["userHandle"].as_str().unwrap()),
    );
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

    // Written back with only what webauthn-lib changes after an assertion.
    let (count, stored) = sign_count(&row).await?;
    let mut expected = record;
    expected["counter"] = json!(1);
    assert_eq!(count, 1);
    assert_eq!(stored, expected);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_answers_the_challenge_after_a_password(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // A passkey is offered first, ahead of the password it already has.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = browser.get("/login/challenge").await;
    page.assert_ok()
        .assert_json_path("props.factor", "passkey")
        .assert_json_path("props.authenticator.name", "Passkey");

    let options = page.json()["props"]["challenge"]["options"].clone();
    assert_eq!(
        options["allowCredentials"],
        json!([{
            "type": "public-key",
            "id": base64_url(&key.credential_id),
            "transports": ["internal"],
        }])
    );
    assert_eq!(options["userVerification"], "required");

    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    assert!(browser.signed_in().await);
    assert_eq!(assurance().await?, Some(2));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_failed_answer_spends_the_options(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Alone: an unknown key spends them, and the right one is refused after.
    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, VirtualPasskey::new().assert(&options)).await);
    refused(sign_in(&mut browser, key.assert(&options)).await);
    assert!(!browser.signed_in().await);

    // As a second factor: the same, and the page's next options work.
    let options = challenge_options(&mut browser).await;
    for answer in [VirtualPasskey::new().assert(&options), key.assert(&options)] {
        browser
            .post("/login/challenge/passkey", json!({ "credential": answer }))
            .await
            .assert_unprocessable()
            .assert_json_path(
                "errors.credential.0",
                "That didn't work. Check it and try again.",
            );
    }

    let page = browser.get("/login/challenge/passkey").await;
    let options = page.json()["props"]["challenge"]["options"].clone();
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_sent_again_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    let answer = key.assert(&options);
    sign_in(&mut browser, answer.clone()).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);

    refused(sign_in(&mut browser, answer).await);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_count_that_didnt_go_up_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);

    // The server has seen 1. This answer says 1 again, as a copy would.
    key.counter = 0;
    let options = self::options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);
    assert!(!browser.signed_in().await);
    assert_eq!(sign_count(&row).await?.0, 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn options_issued_to_another_browser_are_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let (mut other, mut browser) = (
        Browser::new(&app, "Browser 1"),
        Browser::new(&app, "Browser 2"),
    );
    let theirs = options(&mut other).await;

    // With none of its own.
    refused(sign_in(&mut browser, key.assert(&theirs)).await);

    // With its own.
    options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&theirs)).await);
    assert!(!browser.signed_in().await);

    // Still the other browser's to answer.
    sign_in(&mut other, key.assert(&theirs)).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_for_another_origin_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for origin in [
        "https://evil.example",
        "http://localhost:8080",
        "https://localhost",
    ] {
        key.origin = origin.to_owned();
        let options = options(&mut browser).await;

        refused(sign_in(&mut browser, key.assert(&options)).await);
    }

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_key_nobody_added_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, VirtualPasskey::new().assert(&options)).await);

    // Nor is an answer that isn't one at all.
    self::options(&mut browser).await;
    refused(sign_in(&mut browser, json!({ "id": "nothing" })).await);
    browser
        .post("/login/passkey", json!({}))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.credential.0", "The credential field is required.");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_handle_that_isnt_the_keys_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    key.user_handle = Some(b"someone else".to_vec());
    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    // Leaving it out is up to the browser.
    key.user_handle = None;
    let options = self::options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_that_didnt_verify_the_user_is_refused_where_it_must(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    key.user_verified = false;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    let options = challenge_options(&mut browser).await;
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = verification_preferred)]
async fn a_passkey_that_didnt_verify_the_user_is_one_factor(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    key.user_verified = false;
    let mut browser = Browser::new(&app, "Browser 1");

    // Alone it never signs in: those options always ask the key to verify
    // the user, as the PHP package's do, whatever the factor asks.
    let options = options(&mut browser).await;
    assert_eq!(options["userVerification"], "required");
    refused(sign_in(&mut browser, key.assert(&options)).await);

    // After a password it's what was missing: the two make AAL2.
    let options = challenge_options(&mut browser).await;
    assert_eq!(options["userVerification"], "preferred");
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
    assert_eq!(assurance().await?, Some(2));

    Ok(())
}

#[laravel::test(app = app)]
async fn options_from_a_sign_in_alone_dont_answer_the_challenge(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The login page's autofill made these, then the user typed a password.
    let usernameless = options(&mut browser).await;
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&usernameless) }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_of_another_kind_of_account_is_nobodys(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    db::query!("UPDATE keyring_authenticators SET authenticatable_type = 'App\\Models\\Admin' WHERE id = {row}")
        .update()
        .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_signed_in_browser_is_sent_home(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

    browser
        .get("/login/passkey/options")
        .await
        .assert_redirect_to("http://localhost/dashboard");

    Ok(())
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}
