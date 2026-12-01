//! Which of Keyring's own factors the application has, as the PHP package's
//! `Keyring::factors([...])` chooses them (`KeyringConfig::factors`), and
//! the built-in factors' options: an authenticator app's window, issuer and
//! digest, and how many codes a recovery set has.

mod support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::config::{Totp, TotpAlgorithm};
use laravel_keyring::{KeyringConfig, has_factor, registered_factors};
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, code, code_for, totp, user};

const EMAIL: &str = "taylor@example.test";

const UNAVAILABLE: &str =
    "Your account needs a sign-in method that isn't set up. Please contact support.";

fn configured(change: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    let app = support::configure(change).create();
    app.freeze_second();
    app
}

fn without_totp() -> Application {
    configured(|keyring| keyring.factors.totp = None)
}

fn without_recovery_codes() -> Application {
    configured(|keyring| keyring.factors.recovery_codes = None)
}

fn without_passkeys() -> Application {
    configured(|keyring| keyring.factors.passkeys = false)
}

fn without_password() -> Application {
    configured(|keyring| keyring.factors.password = false)
}

/// Authenticator apps that make their codes with SHA-256, listed under
/// "Acme Staff", and sets of ten recovery codes.
fn with_options() -> Application {
    configured(|keyring| {
        keyring.factors.totp = Some(Totp {
            window: 1,
            issuer: Some("Acme Staff".to_owned()),
            algorithm: TotpAlgorithm::Sha256,
        });
        keyring.factors.recovery_codes = Some(laravel_keyring::config::RecoveryCodes { count: 10 });
    })
}

async fn signed_in(app: &Application) -> Browser<'_> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

/// The bytes a base32 secret stands for.
fn key_of(secret: &str) -> Vec<u8> {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bytes, mut buffer, mut bits) = (Vec::new(), 0_u32, 0_u32);

    for character in secret.chars() {
        buffer = (buffer << 5) | u32::try_from(alphabet.find(character).unwrap()).unwrap();
        bits += 5;

        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }

    bytes
}

async fn factors(id: i64) -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT factor FROM keyring_authenticators
        WHERE authenticatable_id = {id} ORDER BY factor"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("factor"))
    .collect()
}

#[laravel::test(app = support::app)]
async fn the_defaults_are_the_password_apps_recovery_codes_and_passkeys(
    _app: Application,
) -> laravel::Result<()> {
    assert_eq!(
        registered_factors(),
        ["password", "totp", "recovery", "passkey", "sso"]
    );

    Ok(())
}

#[laravel::test(app = without_totp)]
async fn without_authenticator_apps_theyre_not_offered_enrolled_or_answered(
    app: Application,
) -> laravel::Result<()> {
    assert!(!has_factor("totp"));
    assert_eq!(
        registered_factors(),
        ["password", "recovery", "passkey", "sso"]
    );

    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_not_found();
    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code(0) }),
        )
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = without_totp)]
async fn a_user_with_an_app_the_application_no_longer_has_cant_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;

    // Skipping it would let the password alone through.
    let mut browser = Browser::new(&app, "Browser 1");
    let refused = browser.sign_in(EMAIL, PASSWORD).await;
    refused
        .assert_unprocessable()
        .assert_json_path("errors.email.0", UNAVAILABLE);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = without_recovery_codes)]
async fn without_recovery_codes_a_first_factor_comes_without_a_set(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let begun = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await;
    begun.assert_ok();
    let secret = begun.json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let added = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_for("sha1", &key_of(&secret), 0) }),
        )
        .await;
    added
        .assert_ok()
        .assert_json_path("status", "authenticator-added");
    assert!(
        added.json().get("recoveryCodes").is_none(),
        "{}",
        added.json()
    );
    assert_eq!(factors(id).await?, ["totp"]);

    browser
        .post("/user/authenticators/recovery", json!({}))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = without_passkeys)]
async fn without_passkeys_their_sign_in_and_enrollment_answer_not_found(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/login/passkey/options")
        .await
        .assert_not_found();
    browser
        .post("/login/passkey", json!({ "credential": {} }))
        .await
        .assert_not_found();

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = without_password)]
async fn without_the_password_nobody_signs_in_with_one(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_not_found();
    assert!(!browser.signed_in().await);
    assert_eq!(registered_factors(), ["totp", "recovery", "passkey", "sso"]);

    Ok(())
}

#[laravel::test(app = with_options)]
async fn an_app_is_set_up_with_the_issuer_and_digest_given(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let begun = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await;
    begun
        .assert_ok()
        .assert_json_path("enrollment.algorithm", "SHA256");
    let enrollment = begun.json()["enrollment"].clone();
    let secret = enrollment["secret"].as_str().unwrap().to_owned();
    assert_eq!(
        enrollment["url"].as_str().unwrap(),
        format!(
            "otpauth://totp/Acme%20Staff:taylor%40example.test?secret={secret}&issuer=Acme%20Staff&algorithm=SHA256&digits=6&period=30"
        )
    );

    // A SHA-1 code for the same secret isn't one.
    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_for("sha1", &key_of(&secret), 0) }),
        )
        .await
        .assert_unprocessable();

    let added = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_for("sha256", &key_of(&secret), 0) }),
        )
        .await;
    added.assert_ok();
    assert_eq!(added.json()["recoveryCodes"].as_array().unwrap().len(), 10);

    let meta = db::query!(
        "SELECT meta FROM keyring_authenticators WHERE authenticatable_id = {id} AND factor = 'totp'"
    )
    .scalar::<Value>()
    .await?
    .unwrap();
    assert_eq!(meta["algorithm"], "sha256");

    // And a new set has ten too.
    let set = browser
        .post("/user/authenticators/recovery", json!({}))
        .await;
    set.assert_ok();
    assert_eq!(
        set.json()["enrollment"]["codes"].as_array().unwrap().len(),
        10
    );

    Ok(())
}

#[tokio::test]
async fn a_set_of_no_recovery_codes_stops_the_application_booting() {
    let app = support::configure(|keyring| {
        keyring.factors.recovery_codes = Some(laravel_keyring::config::RecoveryCodes { count: 0 });
    })
    .create();

    let error = app.boot().await.expect_err("a set of no codes can't boot");

    assert!(
        error.to_string().contains("recovery_codes.count"),
        "{error}"
    );
}
