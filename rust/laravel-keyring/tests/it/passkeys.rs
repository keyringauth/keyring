//! Passkeys: signing in with one alone, and as the second factor after a
//! password, as the PHP package's `WebAuthn` factor checks them.

use crate::support;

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
async fn an_answer_too_large_to_decode_is_refused_unread(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let options = options(&mut browser).await;

    // Far under Laravel for Rust's 2 MB, but no browser's answer is this large,
    // and decoding authenticator or attestation data costs many times its
    // size.
    let mut large = key.assert(&options);
    large["response"]["authenticatorData"] = json!(base64_url(&[0; 96 * 1024]));

    for route in [
        "/login/passkey",
        "/login/challenge/passkey",
        "/confirm/passkey",
        "/user/authenticators/passkey/confirm",
    ] {
        browser
            .post(route, json!({ "credential": large }))
            .await
            .assert_status(413);
    }

    // Unread, so the options weren't spent on it.
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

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

/// An answer refused, then the same key accepted with fresh options, so
/// the refusal was about what the test changed.
async fn refused_then_fine(
    browser: &mut Browser<'_>,
    key: &mut VirtualPasskey,
    change: impl FnOnce(&mut VirtualPasskey),
    undo: impl FnOnce(&mut VirtualPasskey),
) {
    let options = options(browser).await;
    change(key);
    refused(sign_in(browser, key.assert(&options)).await);
    assert!(!browser.signed_in().await);

    undo(key);
    let options = self::options(browser).await;
    sign_in(browser, key.assert(&options)).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_status(204);
}

#[laravel::test(app = app)]
async fn an_answer_from_inside_another_page_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // webauthn-rs never looks at these: webauthn-lib refuses a top origin.
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.cross_origin = true,
        |key| key.cross_origin = false,
    )
    .await;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.top_origin = Some("https://evil.example".to_owned()),
        |key| key.top_origin = None,
    )
    .await;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.top_origin = Some(key.origin.clone()),
        |key| key.top_origin = None,
    )
    .await;

    // On the challenge page too.
    let options = challenge_options(&mut browser).await;
    key.cross_origin = true;
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    let page = browser.get("/login/challenge/passkey").await;
    let options = page.json()["props"]["challenge"]["options"].clone();
    key.cross_origin = false;
    key.top_origin = Some(key.origin.clone());
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_that_isnt_a_public_key_credential_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.credential_type = "password".to_owned(),
        |key| key.credential_type = "public-key".to_owned(),
    )
    .await;
    // An `id` that isn't the `rawId`, even for another key's.
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.id = Some(base64_url(b"another key")),
        |key| key.id = None,
    )
    .await;
    // The same bytes in padded base64.
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.id = Some(format!("{}=", base64_url(&key.credential_id))),
        |key| key.id = None,
    )
    .await;

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_with_a_key_twice_in_its_extensions_or_bytes_after_them_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let fine = |key: &mut VirtualPasskey| {
        key.extensions = false;
        key.after_key = Vec::new();
    };
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| {
            key.extensions = true;
            key.after_key = b"\xa2\x61a\x01\x61a\x02".to_vec();
        },
        fine,
    )
    .await;
    refused_then_fine(&mut browser, &mut key, |key| key.after_key = vec![0], fine).await;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| {
            key.extensions = true;
            key.after_key = vec![0xa0, 0];
        },
        fine,
    )
    .await;

    Ok(())
}

#[laravel::test(app = app)]
async fn a_stored_key_with_a_label_in_it_twice_cant_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    // The ES256 key's five labels, then its algorithm again, as the PHP
    // and Go packages can't read it either.
    key.add_with(id, |record| {
        record.public_key = [
            vec![0xa6],
            record.public_key[1..].to_vec(),
            vec![0x03, 0x26],
        ]
        .concat();
    })
    .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_or_stored_key_nested_deeper_than_the_other_ports_read_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    // The ES256 key's five labels, then -5 holding arrays in arrays, 15
    // deep: the 0 in the innermost is 16 levels down, as deep as they read.
    key.add_with(id, |record| {
        record.public_key = [
            vec![0xa6],
            record.public_key[1..].to_vec(),
            vec![0x24],
            vec![0x81; 15],
            vec![0],
        ]
        .concat();
    })
    .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Extensions holding arrays as deep, then one deeper.
    key.extensions = true;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.after_key = [b"\xa1\x61a".to_vec(), vec![0x81; 16], vec![0]].concat(),
        |key| key.after_key = [b"\xa1\x61a".to_vec(), vec![0x81; 15], vec![0]].concat(),
    )
    .await;

    // A stored key one deeper.
    let mut deeper = VirtualPasskey::new();
    deeper
        .add_with(id, |record| {
            record.public_key = [
                vec![0xa6],
                record.public_key[1..].to_vec(),
                vec![0x24],
                vec![0x81; 16],
                vec![0],
            ]
            .concat();
        })
        .await?;

    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, deeper.assert(&options)).await);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_that_fails_a_check_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.rp_id = Some("example.com".to_owned()),
        |key| key.rp_id = None,
    )
    .await;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.user_present = false,
        |key| key.user_present = true,
    )
    .await;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.client_data_type = "webauthn.create".to_owned(),
        |key| key.client_data_type = "webauthn.get".to_owned(),
    )
    .await;
    refused_then_fine(
        &mut browser,
        &mut key,
        |key| key.corrupt_signature = true,
        |key| key.corrupt_signature = false,
    )
    .await;

    // Only the three right answers moved the count.
    assert_eq!(sign_count(&row).await?.0, 8);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_synced_passkey_signs_in_with_its_count_at_zero(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.backup_eligible = true;
    key.backed_up = true;
    key.counter_stays_zero = true;
    let row = key
        .add_with(id, |record| record.backup_eligible = true)
        .await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Twice: a count that stays 0 is no sign of a copy.
    for _ in 0..2 {
        let options = options(&mut browser).await;
        sign_in(&mut browser, key.assert(&options))
            .await
            .assert_ok();
        browser.post("/logout", json!({})).await.assert_status(204);
    }

    let (count, record) = sign_count(&row).await?;
    assert_eq!(count, 0);
    assert_eq!(record["counter"], 0);
    assert_eq!(record["backupEligible"], true);
    assert_eq!(record["backupStatus"], true);

    // It can lose its backup, and the record follows.
    key.backed_up = false;
    let options = self::options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();
    assert_eq!(sign_count(&row).await?.1["backupStatus"], false);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_that_never_noted_backup_eligibility_takes_the_answers(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.backup_eligible = true;
    let row = key.add_to(id).await?;
    passkey::edit_record(&row, |record| record["backupEligible"] = Value::Null).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

    assert_eq!(sign_count(&row).await?.1["backupEligible"], true);

    // And it's fixed from then on: it can't change back.
    browser.post("/logout", json!({})).await.assert_status(204);
    key.backup_eligible = false;
    let options = self::options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_change_in_backup_eligibility_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Added as not eligible, and now says it is.
    key.backup_eligible = true;
    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    // Added as eligible, and now says it isn't.
    passkey::edit_record(&row, |record| record["backupEligible"] = json!(true)).await?;
    key.backup_eligible = false;
    let options = self::options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    assert_eq!(sign_count(&row).await?.0, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_backup_without_eligibility_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    key.backed_up = true;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);

    Ok(())
}

#[laravel::test(app = verification_preferred)]
async fn a_key_that_verified_the_user_for_the_first_time_is_noted(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key
        .add_with(id, |record| record.user_verified = false)
        .await?;
    assert_eq!(sign_count(&row).await?.1["uvInitialized"], false);
    let mut browser = Browser::new(&app, "Browser 1");

    // Not yet verified, as the PHP package leaves it.
    key.user_verified = false;
    let options = challenge_options(&mut browser).await;
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
    assert_eq!(sign_count(&row).await?.1["uvInitialized"], false);
    browser.post("/logout", json!({})).await.assert_status(204);

    key.user_verified = true;
    let options = self::options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();
    assert_eq!(sign_count(&row).await?.1["uvInitialized"], true);

    Ok(())
}

#[laravel::test(app = app)]
async fn fields_of_a_record_that_arent_ours_are_written_back(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let extra = json!({
        "futureField": { "nested": [1, { "deeper": null }], "flag": false },
        "trustPath": [{ "type": "x5c", "certificate": "AAAA" }],
        "attestationObject": null,
        "otherCounter": 18_446_744_073_709_551_615_u64,
    });
    passkey::edit_record(&row, |record| {
        for (field, value) in extra.as_object().unwrap() {
            record[field] = value.clone();
        }
    })
    .await?;
    let before = sign_count(&row).await?.1;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

    let (_, after) = sign_count(&row).await?;
    let mut expected = before;
    expected["counter"] = json!(1);
    assert_eq!(after, expected);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_record_that_cant_be_read_is_refused(app: Application) -> laravel::Result<()> {
    // An Ed448 key (crv = 7), a small-order Ed25519 key (all zeros), and a
    // non-canonical Ed25519 key (y >= 2^255 - 19).
    let mut ed448 = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x07, 0x21, 0x58, 0x20];
    ed448.extend_from_slice(&[7; 32]);
    let mut small_order = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    small_order.extend_from_slice(&[0; 32]);
    let mut non_canonical = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    let mut bad_y = [0xff_u8; 32];
    bad_y[0] = 0xed;
    bad_y[31] = 0x7f;
    non_canonical.extend_from_slice(&bad_y);

    type Change = Box<dyn Fn(&mut Value)>;
    let broken: Vec<(&str, Change)> = vec![
        (
            "ed448",
            Box::new(move |record| record["credentialPublicKey"] = json!(base64_url(&ed448))),
        ),
        (
            "small-order ed25519",
            Box::new(move |record| record["credentialPublicKey"] = json!(base64_url(&small_order))),
        ),
        (
            "non-canonical ed25519",
            Box::new(move |record| {
                record["credentialPublicKey"] = json!(base64_url(&non_canonical));
            }),
        ),
        (
            "not a key",
            Box::new(|record| record["credentialPublicKey"] = json!("not a key")),
        ),
        (
            "no key",
            Box::new(|record| {
                record
                    .as_object_mut()
                    .unwrap()
                    .remove("credentialPublicKey");
            }),
        ),
        (
            "no counter",
            Box::new(|record| {
                record.as_object_mut().unwrap().remove("counter");
            }),
        ),
        (
            "a counter too big",
            Box::new(|record| record["counter"] = json!(u64::MAX)),
        ),
        (
            "no user handle",
            Box::new(|record| {
                record.as_object_mut().unwrap().remove("userHandle");
            }),
        ),
    ];

    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    for (what, change) in broken {
        let intact = sign_count(&row).await?.1;
        passkey::edit_record(&row, |record| change(record)).await?;

        let options = options(&mut browser).await;
        let answer = sign_in(&mut browser, key.assert(&options)).await;
        assert_eq!(answer.status(), 422, "{what}");
        assert!(!browser.signed_in().await, "{what}");

        passkey::edit_record(&row, |record| *record = intact).await?;
    }

    // A column that isn't JSON at all.
    db::query!("UPDATE keyring_authenticators SET public_key = 'not json' WHERE id = {row}")
        .update()
        .await?;
    let options = options(&mut browser).await;
    refused(sign_in(&mut browser, key.assert(&options)).await);
    assert_eq!(
        db::query!("SELECT sign_count FROM keyring_authenticators WHERE id = {row}")
            .scalar::<i64>()
            .await?,
        Some(0)
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn options_that_ran_out_are_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = options(&mut browser).await;
    app.travel(std::time::Duration::from_secs(5 * 60 + 1));
    refused(sign_in(&mut browser, key.assert(&options)).await);
    assert!(!browser.signed_in().await);

    // Just inside, they still work.
    let options = self::options(&mut browser).await;
    app.travel(std::time::Duration::from_secs(5 * 60));
    sign_in(&mut browser, key.assert(&options))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = limited_options)]
async fn asking_for_login_options_too_often_is_a_429(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    options(&mut browser).await;
    options(&mut browser).await;
    let refused = browser.get("/login/passkey/options").await;
    refused
        .assert_status(429)
        .assert_exact_json(serde_json::json!({
            "message": "Too Many Attempts.",
            "reason": "throttled",
        }));
    for header in [
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
    ] {
        assert!(refused.headers().contains_key(header), "no {header}");
    }

    // A page visit gets the framework's own page.
    let page = browser
        .send_for_page(
            app.get("/login/passkey/options")
                .header("accept", "text/html"),
        )
        .await;
    page.assert_status(429);
    assert!(!page.text().contains("throttled"));

    // A minute later it's allowed again.
    app.travel(std::time::Duration::from_secs(61));
    options(&mut browser).await;

    Ok(())
}

fn limited_options() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.login_options = Some(2);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = app)]
async fn another_users_passkey_cant_answer_the_challenge(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut mine = VirtualPasskey::new();
    mine.add_to(id).await?;
    let other = user("other@example.test").await?;
    let mut theirs = VirtualPasskey::new();
    let their_row = theirs.add_to(other).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = challenge_options(&mut browser).await;
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": theirs.assert(&options) }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);
    assert_eq!(sign_count(&their_row).await?.0, 0);

    // Not even with options of its own for them.
    let page = browser.get("/login/challenge/passkey").await;
    let options = page.json()["props"]["challenge"]["options"].clone();
    let mut again = VirtualPasskey::new();
    again.credential_id = theirs.credential_id.clone();
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": again.assert(&options) }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_challenge_pages_options_dont_sign_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let challenge = challenge_options(&mut browser).await;
    options(&mut browser).await;

    refused(sign_in(&mut browser, key.assert(&challenge)).await);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn options_that_name_other_keys_refuse_this_one(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The page's options, with the list of keys the browser may use
    // rewritten in the attempt, as nothing else can make a list that
    // leaves out a key the user has.
    for (allowed, accepted) in [
        (vec![base64_url(b"another key")], false),
        (
            vec![base64_url(b"another key"), base64_url(&key.credential_id)],
            true,
        ),
    ] {
        let mut options = challenge_options(&mut browser).await;
        options["allowCredentials"] = json!(
            allowed
                .iter()
                .map(|id| json!({ "type": "public-key", "id": id }))
                .collect::<Vec<_>>()
        );
        browser
            .post(
                "/rewrite-pending",
                json!({
                    "field": "state",
                    "value": { "passkey": { "options": options.to_string() } },
                }),
            )
            .await
            .assert_status(204);

        let answer = browser
            .post(
                "/login/challenge/passkey",
                json!({ "credential": key.assert(&options) }),
            )
            .await;

        if accepted {
            answer.assert_ok();
        } else {
            answer.assert_unprocessable();
            assert!(!browser.signed_in().await);
        }

        browser.post("/logout", json!({})).await;
    }

    Ok(())
}

#[tokio::test]
async fn origins_and_an_id_that_cant_match_stop_the_application_booting() {
    for (origins, id, says) in [
        (vec!["example.com"], None, "isn't a full URL"),
        (
            vec!["https://example.com", "nope"],
            Some("example.com"),
            "isn't a full URL",
        ),
        (vec!["https://example.com"], None, "relying party ID"),
        (
            vec!["https://example.com"],
            Some("example.org"),
            "relying party ID",
        ),
        (
            vec!["https://notexample.com"],
            Some("example.com"),
            "relying party ID",
        ),
        (vec!["https://example.com"], Some(""), "relying party ID"),
    ] {
        let app = support::configure(move |keyring| {
            keyring.webauthn.origins = origins.iter().map(ToString::to_string).collect();
            keyring.webauthn.relying_party_id = id.map(ToString::to_string);
        })
        .create();

        let error = app.boot().await.expect_err("these can't boot");

        assert!(error.to_string().contains(says), "{error}");
    }
}

#[tokio::test]
async fn origins_a_browser_could_answer_from_boot() {
    for (origins, id) in [
        (vec![], None),
        (vec!["http://localhost:8000"], None),
        (vec!["https://example.com"], Some("example.com")),
        (
            vec!["https://app.example.com", "https://www.example.com:8443"],
            Some("example.com"),
        ),
    ] {
        let app = support::configure(move |keyring| {
            keyring.webauthn.origins = origins.iter().map(ToString::to_string).collect();
            keyring.webauthn.relying_party_id = id.map(ToString::to_string);
        })
        .create();

        app.boot().await.expect("these boot");
    }
}

#[laravel::test(app = app)]
async fn a_php_stored_ed25519_passkey_signs_in(app: Application) -> laravel::Result<()> {
    use std::collections::BTreeMap;

    use ed25519_dalek::{Signer, SigningKey};
    use serde_cbor_2::Value as Cbor;
    use sha2::{Digest, Sha256};

    let id = user(EMAIL).await?;
    let secret = SigningKey::from_bytes(&[0x42; 32]);
    let public = secret.verifying_key().to_bytes();

    let numeric_cose = laravel_keyring::PasskeyRecord::eddsa_key(&public);
    let mut named_map = BTreeMap::new();
    named_map.insert(Cbor::Integer(1), Cbor::Text("OKP".into()));
    named_map.insert(Cbor::Integer(3), Cbor::Integer(-8));
    named_map.insert(Cbor::Integer(-1), Cbor::Text("Ed25519".into()));
    named_map.insert(Cbor::Integer(-2), Cbor::Bytes(public.to_vec()));
    let named_cose = serde_cbor_2::to_vec(&Cbor::Map(named_map)).unwrap();

    for (label, cred_id_bytes, cose_key) in [
        (
            "numeric COSE",
            b"php-ed25519-numeric".as_slice(),
            numeric_cose,
        ),
        ("named COSE", b"php-ed25519-named".as_slice(), named_cose),
    ] {
        let cred_id = base64_url(cred_id_bytes);
        let user_handle = b"php-stored-user-handle";
        let php_record = json!({
            "publicKeyCredentialId": cred_id,
            "type": "public-key",
            "transports": ["hybrid", "internal"],
            "attestationType": "none",
            "trustPath": [],
            "aaguid": "00000000-0000-0000-0000-000000000000",
            "credentialPublicKey": base64_url(&cose_key),
            "userHandle": base64_url(user_handle),
            "counter": 0,
            "backupEligible": true,
            "backupStatus": true,
            "uvInitialized": true,
        });

        let record = php_record.to_string();
        let row_id = laravel::str::ulid().to_string().to_lowercase();
        let transports = json!(["hybrid", "internal"]);
        let meta = json!({ "user_verified": true });
        let now = laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp());
        db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key, sign_count, aaguid, transports, meta, confirmed_at, created_at, updated_at)
             VALUES ({row_id}, {MORPH_CLASS}, {id}, 'passkey', {label}, {cred_id}, {record}, 0, '00000000-0000-0000-0000-000000000000', {transports}, {meta}, {now}, {now}, {now})"
        )
        .insert()
        .await?;

        let sign_assertion = |opts: &Value, counter: u32, tamper: bool| {
            let rp_id = opts["rpId"].as_str().unwrap();
            let client_data = json!({
                "type": "webauthn.get",
                "challenge": opts["challenge"],
                "origin": "http://localhost",
                "crossOrigin": false,
            })
            .to_string();
            let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
            auth_data.push(0x01 | 0x04 | 0x08 | 0x10); // UP | UV | BE | BS
            auth_data.extend_from_slice(&counter.to_be_bytes());

            let mut signed = auth_data.clone();
            signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
            let mut sig = secret.sign(&signed).to_bytes().to_vec();
            if tamper {
                sig[0] ^= 0x01;
            }

            json!({
                "id": cred_id,
                "rawId": cred_id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": base64_url(client_data.as_bytes()),
                    "authenticatorData": base64_url(&auth_data),
                    "signature": base64_url(&sig),
                    "userHandle": base64_url(user_handle),
                },
                "clientExtensionResults": {},
            })
        };

        let mut browser = Browser::new(&app, &format!("Browser ({label})"));
        // Tampered signature is refused and does not advance counter.
        let opts = options(&mut browser).await;
        refused(sign_in(&mut browser, sign_assertion(&opts, 1, true)).await);
        assert_eq!(sign_count(&row_id).await?.0, 0);

        // Valid PHP-stored Ed25519 passkey signs in and advances counter.
        let opts = options(&mut browser).await;
        sign_in(&mut browser, sign_assertion(&opts, 1, false))
            .await
            .assert_ok();
        assert!(browser.signed_in().await, "{label}");
        assert_eq!(sign_count(&row_id).await?.0, 1);
    }

    Ok(())
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}
