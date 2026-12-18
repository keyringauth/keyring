//! Managing authenticators: adding them (an authenticator app, recovery
//! codes, a passkey), renaming them, choosing the default and removing
//! them, under the rules that keep an account usable and a stolen session
//! from taking it over.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::notification;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use serde_json::Value;

use self::support::passkey::{Maker, VirtualPasskey};
use self::support::{
    Browser, MORPH_CLASS, PASSWORD, code, code_for, recovery_codes, totp, user,
    user_without_password,
};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// With security keys, as `WebAuthn::securityKeys()` registers them.
fn with_security_keys() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.security_keys = Some(laravel_keyring::config::KeyProfile::security_keys());
    })
    .create();
    app.freeze_second();
    app
}

/// An authenticator app may prove a change to a frozen account.
fn skipping_with_totp() -> Application {
    let app = support::configure(|keyring| {
        keyring.authenticator_changes.skip_with_totp = true;
    })
    .create();
    app.freeze_second();
    app
}

async fn signed_in<'a>(app: &'a Application) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

/// Signed in with the password and the authenticator app the challenge
/// page shows.
async fn signed_in_with_totp<'a>(app: &'a Application) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser.get("/login/challenge").await.assert_ok();
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    browser
}

async fn patch<'a, 'b>(
    browser: &'b mut Browser<'a>,
    app: &Application,
    uri: &str,
    body: Value,
) -> &'b TestResponse {
    browser.send(app.patch(uri).json(body)).await
}

async fn delete<'a, 'b>(
    browser: &'b mut Browser<'a>,
    app: &Application,
    uri: &str,
    body: Value,
) -> &'b TestResponse {
    browser.send(app.delete(uri).json(body)).await
}

/// The security log's entry types, oldest first.
async fn logged() -> laravel::Result<Vec<String>> {
    db::query!("SELECT type FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("type"))
        .collect()
}

/// The user's authenticators, by factor, in order of the factor.
async fn factors(user: i64) -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT factor FROM keyring_authenticators WHERE authenticatable_id = {user} ORDER BY factor"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("factor"))
    .collect()
}

/// Make every authenticator the user has look added `days` ago.
async fn added_days_ago(user: i64, days: i64) -> laravel::Result<()> {
    let at = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - days * 24 * 60 * 60,
    )?);

    db::query!(
        "UPDATE keyring_authenticators SET created_at = {at} WHERE authenticatable_id = {user}"
    )
    .update()
    .await?;

    Ok(())
}

fn error(answer: &TestResponse, field: &str) -> String {
    answer.json()["errors"][field][0]
        .as_str()
        .unwrap_or_else(|| panic!("no error on {field}: {}", answer.json()))
        .to_owned()
}

/// A code for an app set up with this base32 secret.
fn code_of(secret: &str, offset: i64) -> String {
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

    code_for("sha1", &bytes, offset)
}

#[laravel::test(app = app)]
async fn adding_an_authenticator_app_takes_the_password_and_a_code(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // A password-only account: a session alone can't give it a factor.
    let missing = browser.post("/user/authenticators/totp", json!({})).await;
    missing.assert_unprocessable();
    assert_eq!(
        error(missing, "password"),
        "Enter your password to add this sign-in method."
    );

    let wrong = browser
        .post("/user/authenticators/totp", json!({ "password": "wrong" }))
        .await;
    wrong.assert_unprocessable();
    assert_eq!(error(wrong, "password"), "The password is incorrect.");

    let begun = browser
        .post(
            "/user/authenticators/totp",
            json!({ "password": PASSWORD, "name": "Phone" }),
        )
        .await;
    begun
        .assert_ok()
        .assert_json_path("status", "enrollment-started")
        .assert_json_path("factor", "totp")
        .assert_json_path("enrollment.algorithm", "SHA1");
    let enrollment = begun.json()["enrollment"].clone();
    let secret = enrollment["secret"].as_str().unwrap().to_owned();
    assert_eq!(secret.len(), 32);
    assert!(
        enrollment["url"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    assert!(enrollment["qr"].as_str().unwrap().starts_with("<svg"));

    let wrong = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": "000000" }),
        )
        .await;
    wrong.assert_unprocessable();
    assert_eq!(
        error(wrong, "code"),
        "That didn't work. Check it and try again."
    );

    let added = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0) }),
        )
        .await;
    added
        .assert_ok()
        .assert_json_path("status", "authenticator-added")
        .assert_json_path("authenticator.factor", "totp")
        .assert_json_path("authenticator.name", "Phone")
        .assert_json_path("authenticator.lastUsedAt", Value::Null);
    let codes = added.json()["recoveryCodes"].as_array().unwrap().clone();
    assert_eq!(codes.len(), 8);
    assert!(added.json()["authenticator"]["createdAt"].is_string());

    assert_eq!(factors(id).await?, ["recovery", "totp"]);
    // The two refusals for the password, the wrong one's failure, the
    // wrong code, and what was added. The clock stands still, so they're
    // compared in no order.
    let mut kinds = logged().await?;
    kinds.sort();
    assert_eq!(
        kinds,
        [
            "authenticator_added",
            "enrollment_refused",
            "enrollment_refused",
            "enrollment_refused",
            "factor_failed",
            "new_device",
            "recovery_codes_generated",
            "signed_in",
        ]
    );

    // An enrollment adds its authenticator once.
    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 1) }),
        )
        .await
        .assert_unprocessable();

    // The app is asked for at the next sign in.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    Ok(())
}

/// Without the forms' limit, so a test can send more than six a minute.
fn unlimited_forms() -> Application {
    let app = support::configure(|keyring| keyring.limits.forms = None).create();
    app.freeze_second();
    app
}

#[laravel::test(app = unlimited_forms)]
async fn a_confirm_with_malformed_fields_adds_nothing(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let begun = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_ok()
        .json();
    let secret = begun["enrollment"]["secret"].as_str().unwrap().to_owned();

    let cases = [
        (json!({}), "code", "The code field is required."),
        (
            json!({ "code": null }),
            "code",
            "The code field is required.",
        ),
        (json!({ "code": "" }), "code", "The code field is required."),
        (
            json!({ "code": "1".repeat(17) }),
            "code",
            "The code field must not be greater than 16 characters.",
        ),
        (
            json!({ "code": 123_456 }),
            "code",
            "The code field must be a string.",
        ),
        (
            json!({ "code": code_of(&secret, 0), "name": "x".repeat(65) }),
            "name",
            "The name field must not be greater than 64 characters.",
        ),
        (
            json!({ "code": code_of(&secret, 0), "name": "Pho\u{0}ne" }),
            "name",
            "The name has characters that aren't valid text.",
        ),
        (
            json!({ "code": code_of(&secret, 0), "name": ["Phone"] }),
            "name",
            "The name field must be a string.",
        ),
        (
            json!({ "code": code_of(&secret, 0), "sign_out_others": "yes" }),
            "sign_out_others",
            "The sign out others field must be true or false.",
        ),
    ];

    for (input, field, message) in cases {
        let refused = browser
            .post("/user/authenticators/totp/confirm", input.clone())
            .await;
        refused.assert_unprocessable();
        assert_eq!(error(refused, field), message, "{input}");
    }

    // Nothing was added, and the enrollment is still there to confirm.
    assert!(factors(id).await?.is_empty());
    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0), "sign_out_others": "0" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticator-added");

    Ok(())
}

#[laravel::test(app = app)]
async fn the_new_method_counts_as_verified_and_moves_the_session_on(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let stolen = browser.session_cookie();

    let secret = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0) }),
        )
        .await
        .assert_ok();

    assert_ne!(browser.session_cookie(), stolen);
    let level = db::query!("SELECT MAX(assurance) FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(level, Some(2));
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_account_with_an_established_second_factor_adds_another_without_the_password(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    added_days_ago(id, 8).await?;
    let mut browser = signed_in_with_totp(&app).await;

    let mut key = VirtualPasskey::new();
    let begun = browser
        .post("/user/authenticators/passkey", json!({}))
        .await;
    begun.assert_ok();
    let options = begun.json()["enrollment"]["options"].clone();
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(options["attestation"], "none");
    assert_eq!(
        options["pubKeyCredParams"],
        json!([
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -8 },
        ])
    );

    let added = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options), "name": "Laptop" }),
        )
        .await;
    added
        .assert_ok()
        .assert_json_path("authenticator.factor", "passkey")
        .assert_json_path("authenticator.name", "Laptop");
    // The account already has recovery codes.
    assert!(added.json().get("recoveryCodes").is_none());

    // It's stored as the PHP package stores one, and signs in.
    let record: Value = serde_json::from_str(
        &db::query!("SELECT public_key FROM keyring_authenticators WHERE factor = 'passkey'")
            .scalar::<String>()
            .await?
            .unwrap(),
    )?;
    assert_eq!(record["attestationType"], "none");
    assert_eq!(record["uvInitialized"], true);
    assert_eq!(record["transports"], json!(["internal", "hybrid"]));

    let mut other = Browser::new(&app, "Browser 2");
    let options = other.get("/login/passkey/options").await.json()["options"].clone();
    other
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    // The same key again is refused: it's registered already.
    let options = browser
        .post("/user/authenticators/passkey", json!({}))
        .await
        .json()["enrollment"]["options"]
        .clone();
    assert_eq!(
        options["excludeCredentials"][0]["id"],
        key.attest(&options)["id"]
    );
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_unprocessable();

    Ok(())
}

/// With single sign-on, as `SingleSignOn` registers it.
fn with_sso() -> Application {
    let app = support::configure(support::idp::configure).create();
    app.freeze_second();
    app
}

#[laravel::test(app = with_sso)]
async fn a_new_passkey_excludes_the_users_keys_but_not_a_linked_single_sign_on_account(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    support::idp::link(id, "taylor").await?;
    added_days_ago(id, 8).await?;
    let mut browser = signed_in_with_totp(&app).await;

    // Only the link has a credential ID so far.
    let mut key = VirtualPasskey::new();
    let options = browser
        .post("/user/authenticators/passkey", json!({}))
        .await
        .assert_ok()
        .json()["enrollment"]["options"]
        .clone();
    assert_eq!(options["excludeCredentials"], json!([]));
    let credential = key.attest(&options);
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": credential }),
        )
        .await
        .assert_ok();

    // An unconfirmed security key the PHP package began adding, though
    // security keys are off here, is a key all the same (matching Go's test,
    // since confirmed unregistered factors fail step-up closed).
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    let record = "{}";
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'security-key', 'Security key', 'c2VjdXJpdHkta2V5',
            {record}, NULL, {now}, {now})"
    )
    .insert()
    .await?;
    added_days_ago(id, 8).await?;

    let options = browser
        .post("/user/authenticators/passkey", json!({}))
        .await
        .assert_ok()
        .json()["enrollment"]["options"]
        .clone();
    let mut excluded: Vec<&str> = options["excludeCredentials"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|descriptor| descriptor["id"].as_str())
        .collect();
    excluded.sort_unstable();
    let mut expected = vec![credential["id"].as_str().unwrap(), "c2VjdXJpdHkta2V5"];
    expected.sort_unstable();
    assert_eq!(excluded, expected);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_answer_to_options_answered_before_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    added_days_ago(id, 8).await?;
    let mut browser = signed_in_with_totp(&app).await;

    let options = browser
        .post("/user/authenticators/passkey", json!({}))
        .await
        .json()["enrollment"]["options"]
        .clone();
    let mut wrong = VirtualPasskey::new();
    wrong.origin = "https://elsewhere.test".into();

    let refused = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": wrong.attest(&options) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "credential"),
        "That didn't work. Check it and try again."
    );

    // The options were spent by the answer, right or wrong.
    let again = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": VirtualPasskey::new().attest(&options) }),
        )
        .await;
    again.assert_unprocessable();
    assert_eq!(
        error(again, "credential"),
        "Setting this up took too long. Please start again."
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_with_an_empty_credential_id_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    added_days_ago(id, 8).await?;
    let mut browser = signed_in_with_totp(&app).await;

    let options = browser
        .post("/user/authenticators/passkey", json!({}))
        .await
        .json()["enrollment"]["options"]
        .clone();
    // A `none` attestation whose authenticator data names a credential ID
    // of no bytes. The answer's own `id` isn't what's stored, so it can
    // name one.
    let mut key = VirtualPasskey::new();
    key.credential_id = Vec::new();
    let mut credential = key.attest(&options);
    credential["id"] = json!("AQID");
    credential["rawId"] = json!("AQID");

    let refused = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": credential }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "credential"),
        "That didn't work. Check it and try again."
    );

    let added = db::query!("SELECT id FROM keyring_authenticators WHERE factor = 'passkey'")
        .scalar::<String>()
        .await?;
    assert!(added.is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn new_recovery_codes_replace_the_old_set(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let old = recovery_codes(id).await?;
    let mut browser = signed_in_with_totp(&app).await;

    let begun = browser
        .post("/user/authenticators/recovery", json!({}))
        .await;
    begun.assert_ok();
    let codes = begun.json()["enrollment"]["codes"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(codes.len(), 8);

    browser
        .post(
            "/user/authenticators/recovery/confirm",
            json!({ "sign_out_others": false }),
        )
        .await
        .assert_ok()
        .assert_json_path("authenticator.factor", "recovery")
        .assert_json_path("authenticator.remaining", 8);

    assert_eq!(factors(id).await?, ["recovery", "totp"]);
    assert!(
        logged()
            .await?
            .contains(&"recovery_codes_generated".to_owned())
    );

    // Only the new set works now.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    next.post("/login/challenge/recovery", json!({ "code": old[0] }))
        .await
        .assert_unprocessable();
    next.post("/login/challenge/recovery", json!({ "code": codes[0] }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn recovery_codes_need_a_factor_to_back_up(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    browser
        .post("/user/authenticators/recovery", json!({}))
        .await
        .assert_ok();
    let refused = browser
        .post("/user/authenticators/recovery/confirm", json!({}))
        .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "authenticator"),
        "Recovery codes back up another second factor. Add one first, like an authenticator app or a passkey."
    );
    assert!(logged().await?.contains(&"enrollment_refused".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_factor_that_isnt_registered_or_cant_be_added_is_a_404(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    for factor in ["password", "security-key", "sms"] {
        browser
            .post(
                &format!("/user/authenticators/{factor}"),
                json!({ "password": PASSWORD }),
            )
            .await
            .assert_not_found();
    }

    Ok(())
}

#[laravel::test(app = with_security_keys)]
async fn a_security_key_is_a_second_factor_of_its_own(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let begun = browser
        .post(
            "/user/authenticators/security-key",
            json!({ "password": PASSWORD }),
        )
        .await;
    begun.assert_ok();
    let options = begun.json()["enrollment"]["options"].clone();
    assert_eq!(
        options["authenticatorSelection"],
        json!({
            "authenticatorAttachment": "cross-platform",
            "userVerification": "preferred",
            "residentKey": "discouraged",
        })
    );

    let mut key = VirtualPasskey::new();
    key.user_verified = false;
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_ok()
        .assert_json_path("authenticator.name", "Security key");
    assert_eq!(factors(id).await?, ["recovery", "security-key"]);

    // It never signs in alone, and is asked for after the password.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = next.get("/login/challenge").await;
    page.assert_ok()
        .assert_json_path("props.factor", "security-key");
    let options = page.json()["props"]["challenge"]["options"].clone();
    assert_eq!(options["userVerification"], "preferred");
    next.post(
        "/login/challenge/security-key",
        json!({ "credential": key.assert(&options) }),
    )
    .await
    .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn renaming_and_choosing_the_default(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    let codes = db::query!("SELECT id FROM keyring_authenticators WHERE factor = 'recovery'")
        .scalar::<String>()
        .await?
        .unwrap();
    let mut browser = signed_in_with_totp(&app).await;

    let renamed = patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "name": "Work phone", "default": true }),
    )
    .await;
    renamed
        .assert_ok()
        .assert_json_path("status", "authenticator-updated")
        .assert_json_path("authenticator.name", "Work phone");
    let default = db::query!("SELECT is_default FROM keyring_authenticators WHERE id = {app_id}")
        .scalar::<bool>()
        .await?;
    assert_eq!(default, Some(true));

    let refused = patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{codes}"),
        json!({ "default": true }),
    )
    .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "default"),
        "The default field is prohibited."
    );

    for target in [&app_id, &codes] {
        let null_default = patch(
            &mut browser,
            &app,
            &format!("/user/authenticators/{target}"),
            json!({ "default": null }),
        )
        .await;
        null_default.assert_unprocessable();
        assert_eq!(
            error(null_default, "default"),
            "The default field must be true or false."
        );
    }

    let too_long = patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "name": "x".repeat(65) }),
    )
    .await;
    too_long.assert_unprocessable();
    assert!(too_long.json()["errors"]["name"].is_array());

    Ok(())
}

#[laravel::test(app = app)]
async fn keeps_the_default_the_default_when_it_is_picked_again(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let first = totp(id, MORPH_CLASS).await?;
    let second = totp(id, MORPH_CLASS).await?;
    let yes = true;
    db::query!("UPDATE keyring_authenticators SET is_default = {yes} WHERE id = {first}")
        .update()
        .await?;
    let mut browser = signed_in_with_totp(&app).await;

    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{first}"),
        json!({ "default": true }),
    )
    .await
    .assert_ok();

    let default = |row: String| async move {
        db::query!("SELECT is_default FROM keyring_authenticators WHERE id = {row}")
            .scalar::<bool>()
            .await
    };
    assert_eq!(default(first).await?, Some(true));
    assert_eq!(default(second).await?, Some(false));

    Ok(())
}

/// An authenticator whose enrollment was never confirmed, with a credential
/// ID when it's a key.
async fn unconfirmed(id: i64, factor: &str, credential: Option<&str>) -> laravel::Result<String> {
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    // A key's row has its public key as well as its credential ID.
    let record = credential.map(|_| "{}");
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {factor}, 'Unconfirmed', {credential}, {record}, {now},
            {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

#[laravel::test(app = app)]
async fn an_unconfirmed_one_is_the_users_to_rename(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let row = unconfirmed(id, "totp", None).await?;
    let mut browser = signed_in(&app).await;

    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{row}"),
        json!({ "name": "Renamed" }),
    )
    .await
    .assert_ok()
    .assert_json_path("authenticator.name", "Renamed");

    assert_eq!(
        db::query!("SELECT name FROM keyring_authenticators WHERE id = {row}")
            .scalar::<String>()
            .await?
            .as_deref(),
        Some("Renamed")
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_new_passkey_excludes_an_unconfirmed_key_too(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    unconfirmed(id, "passkey", Some("dW5jb25maXJtZWQta2V5")).await?;
    let mut browser = signed_in(&app).await;

    let options = browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["options"]
        .clone();

    assert_eq!(
        options["excludeCredentials"][0]["id"],
        "dW5jb25maXJtZWQta2V5"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_unconfirmed_one_is_the_users_to_remove_too(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let row = unconfirmed(id, "totp", None).await?;
    let mut browser = signed_in(&app).await;

    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{row}"),
        json!({}),
    )
    .await
    .assert_ok();

    assert!(factors(id).await?.is_empty());
    assert!(
        logged()
            .await?
            .contains(&"authenticator_removed".to_owned())
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn someone_elses_authenticator_is_a_404_on_record(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let other = user("other@example.test").await?;
    let theirs = totp(other, MORPH_CLASS).await?;
    let mut browser = signed_in(&app).await;

    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{theirs}"),
        json!({ "name": "Mine now" }),
    )
    .await
    .assert_not_found();
    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{theirs}"),
        json!({}),
    )
    .await
    .assert_not_found();

    assert_eq!(
        logged()
            .await?
            .iter()
            .filter(|kind| *kind == "access_refused")
            .count(),
        2
    );
    assert_eq!(factors(other).await?, ["totp"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn removing_the_last_second_factor_takes_the_password_and_its_recovery_codes(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    let notifications = notification::fake();
    let mut browser = signed_in_with_totp(&app).await;
    let uri = format!("/user/authenticators/{app_id}");

    let missing = delete(&mut browser, &app, &uri, json!({})).await;
    missing.assert_unprocessable();
    assert_eq!(
        error(missing, "password"),
        "Enter your password to remove your last second factor."
    );

    let wrong = delete(&mut browser, &app, &uri, json!({ "password": "wrong" })).await;
    wrong.assert_unprocessable();
    assert_eq!(
        error(wrong, "password"),
        "Enter your password to remove your last second factor."
    );

    delete(&mut browser, &app, &uri, json!({ "password": PASSWORD }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticator-removed");

    // The recovery codes had nothing left to back up.
    assert!(factors(id).await?.is_empty());
    assert!(
        logged()
            .await?
            .contains(&"authenticator_removed".to_owned())
    );
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::AuthenticatorRemoved
    });

    // The password alone signs in now.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_password_too_short_to_stand_alone_keeps_the_second_factor(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let short = laravel::hash::make("short pass").await?;
    let short = short.as_str();
    db::query!("UPDATE users SET password = {short} WHERE id = {id}")
        .update()
        .await?;
    let app_id = totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in(EMAIL, "short pass")
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let refused = delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "password": "short pass" }),
    )
    .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "password"),
        "Without a second factor your password needs at least 15 characters. Change it first, then remove this."
    );
    assert_eq!(factors(id).await?, ["totp"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_only_way_to_sign_in_cant_be_removed(app: Application) -> laravel::Result<()> {
    let id = user_without_password(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    let older = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - 8 * 24 * 60 * 60,
    )?);
    db::query!("UPDATE keyring_authenticators SET created_at = {older} WHERE id = {row}")
        .update()
        .await?;

    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    let refused = delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{row}"),
        json!({}),
    )
    .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "authenticator"),
        "You need to keep at least one way to sign in that meets your account's security requirements."
    );
    assert!(
        logged()
            .await?
            .contains(&"authenticator_removal_refused".to_owned())
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_established_method_cant_be_removed_while_a_new_one_is_settling_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    added_days_ago(id, 8).await?;
    let mut browser = signed_in_with_totp(&app).await;

    // A passkey added from this session, perhaps a stolen one.
    let options = browser
        .post("/user/authenticators/passkey", json!({}))
        .await
        .json()["enrollment"]["options"]
        .clone();
    let mut key = VirtualPasskey::new();
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_ok();

    let refused = delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "password": PASSWORD }),
    )
    .await;
    refused.assert_unprocessable();
    assert!(
        error(refused, "authenticator")
            .contains("can't be removed, replaced or renamed for another 1 week")
    );
    assert_eq!(refused.json()["frozen"]["reason"], "new-authenticator");
    assert!(refused.json()["frozen"]["until"].is_string());
    // The new key is too new to prove the change.
    assert_eq!(refused.json()["frozen"]["skip"], json!([]));

    // Renaming it is refused too, and new recovery codes before they're shown.
    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "name": "Not yours" }),
    )
    .await
    .assert_unprocessable();
    browser
        .post("/user/authenticators/recovery", json!({}))
        .await
        .assert_unprocessable();

    // The new one can always go.
    let passkey = db::query!("SELECT id FROM keyring_authenticators WHERE factor = 'passkey'")
        .scalar::<String>()
        .await?
        .unwrap();
    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{passkey}"),
        json!({}),
    )
    .await
    .assert_ok();
    assert_eq!(factors(id).await?, ["recovery", "totp"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_established_key_proves_one_change_to_a_frozen_account(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    added_days_ago(id, 8).await?;
    // A second app, added a moment ago: the account is frozen.
    let new_app = totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    let uri = format!("/user/authenticators/{app_id}");
    let refused = delete(&mut browser, &app, &uri, json!({})).await;
    refused.assert_unprocessable();
    assert_eq!(refused.json()["frozen"]["skip"], json!(["passkey"]));

    // Options for another change don't prove this one.
    let other = browser
        .post(
            "/user/authenticators/passkey/proof-options",
            json!({ "action": "remove", "target": new_app }),
        )
        .await
        .json()["options"]
        .clone();
    let wrong = delete(
        &mut browser,
        &app,
        &uri,
        json!({ "proof": { "factor": "passkey", "credential": key.assert(&other) } }),
    )
    .await;
    wrong.assert_unprocessable();
    assert_eq!(
        error(wrong, "proof"),
        "That didn't prove it's you. Try again."
    );

    let options = browser
        .post(
            "/user/authenticators/passkey/proof-options",
            json!({ "action": "remove", "target": app_id }),
        )
        .await;
    options.assert_ok();
    let options = options.json()["options"].clone();
    assert!(
        options["allowCredentials"]
            .as_array()
            .is_some_and(|keys| keys.len() == 1)
    );

    let proof = json!({ "factor": "passkey", "credential": key.assert(&options) });
    delete(&mut browser, &app, &uri, json!({ "proof": proof }))
        .await
        .assert_ok();

    // It's spent: the same answer again proves nothing.
    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{new_app}"),
        json!({ "proof": proof }),
    )
    .await
    .assert_unprocessable();

    // And the removal freezes the account in turn.
    let changed = db::query!("SELECT changed_at FROM keyring_sign_in_changes")
        .scalar::<laravel::time::Timestamp>()
        .await?;
    assert!(changed.is_some());

    Ok(())
}

#[laravel::test(app = skipping_with_totp)]
async fn an_established_app_can_prove_a_change_when_the_application_says_so(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    added_days_ago(id, 8).await?;
    let new_app = totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = browser.get("/login/challenge/totp").await;
    let shown = page.json()["props"]["authenticator"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": code(0), "authenticator": shown }),
        )
        .await
        .assert_ok();

    let refused = browser
        .post("/user/authenticators/recovery", json!({}))
        .await;
    refused.assert_unprocessable();
    assert_eq!(refused.json()["frozen"]["skip"], json!(["totp"]));

    let established = db::query!(
        "SELECT id FROM keyring_authenticators WHERE factor = 'totp' AND id != {new_app}"
    )
    .scalar::<String>()
    .await?
    .unwrap();
    browser
        .post(
            "/user/authenticators/recovery",
            json!({ "proof": { "factor": "totp", "authenticator": established, "code": code(1) } }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_stale_verification_has_to_confirm_first(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    app.travel(Duration::from_secs(16 * 60));

    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_status(423);

    Ok(())
}

#[laravel::test(app = app)]
async fn adding_can_sign_out_every_other_session(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut other = signed_in(&app).await;
    let mut browser = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let secret = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let invalid = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0), "sign_out_others": "maybe" }),
        )
        .await;
    invalid.assert_unprocessable();
    assert_eq!(
        error(invalid, "sign_out_others"),
        "The sign out others field must be true or false."
    );

    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0), "sign_out_others": true }),
        )
        .await
        .assert_ok();

    assert!(!other.signed_in().await);
    assert!(browser.signed_in().await);
    assert!(logged().await?.contains(&"sessions_revoked".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn an_account_without_a_password_adds_a_factor_on_a_fresh_verification(
    app: Application,
) -> laravel::Result<()> {
    let id = user_without_password(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    let secret = browser
        .post("/user/authenticators/totp", json!({}))
        .await
        .json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0) }),
        )
        .await
        .assert_ok();

    // Nothing vouches for who added it, so it's marked.
    // JSON, which some drivers hand back as text.
    let meta = db::query!("SELECT meta FROM keyring_authenticators WHERE factor = 'totp'")
        .scalar::<Value>()
        .await?
        .unwrap();
    let meta = match meta {
        Value::String(text) => serde_json::from_str(&text)?,
        meta => meta,
    };
    assert_eq!(meta["added_without_password"], true);

    Ok(())
}

/// Security keys that have to show their maker vouched for them, with the
/// made-up maker's root trusted, and `aaguids` the only models taken.
fn attesting(roots: Vec<&'static str>, aaguids: Option<Vec<String>>) -> Application {
    let app = support::configure(move |keyring| {
        keyring.webauthn.security_keys = Some(laravel_keyring::config::KeyProfile {
            require_attestation: true,
            aaguids,
            ..laravel_keyring::config::KeyProfile::security_keys()
        });
        keyring.webauthn.attestation_roots = roots.iter().map(|root| (*root).to_owned()).collect();
    })
    .create();
    app.freeze_second();
    app
}

fn trusting_the_maker() -> Application {
    attesting(vec![support::attestation::ROOT], None)
}

fn trusting_someone_else() -> Application {
    attesting(vec![support::attestation::OTHER_ROOT], None)
}

fn taking_another_model() -> Application {
    attesting(
        vec![support::attestation::ROOT],
        Some(vec!["00000000-0000-0000-0000-00000000000a".to_owned()]),
    )
}

/// Begin adding a security key, and return the options.
async fn security_key_options(browser: &mut Browser<'_>) -> Value {
    let begun = browser
        .post(
            "/user/authenticators/security-key",
            json!({ "password": PASSWORD }),
        )
        .await;
    begun.assert_ok();

    begun.json()["enrollment"]["options"].clone()
}

const NOT_ACCEPTED: &str = "This key couldn't be added. Only certain security keys are accepted here, and this doesn't appear to be one of them.";

#[laravel::test(app = trusting_the_maker)]
async fn a_key_its_maker_vouched_for_is_added_and_reaches_aal3(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = security_key_options(&mut browser).await;
    assert_eq!(options["attestation"], "direct");

    let mut key = VirtualPasskey::new();
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": key.attest_packed(&options, &Maker::test()) }),
        )
        .await
        .assert_ok();

    let row = db::query!(
        "SELECT attestation, aaguid, public_key FROM keyring_authenticators
        WHERE factor = 'security-key'"
    )
    .select_one()
    .await?
    .unwrap();
    assert_eq!(
        row.try_get::<Option<String>>("attestation")?.as_deref(),
        Some("basic")
    );
    assert_eq!(
        row.try_get::<String>("aaguid")?,
        support::attestation::AAGUID
    );
    let record: Value = serde_json::from_str(&row.try_get::<String>("public_key")?)?;
    assert_eq!(record["attestationType"], "basic");
    assert!(
        record["trustPath"]["x5c"][0]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );

    // The password and the key, which can't leave its device and whose
    // maker vouched for it: AAL3.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let options =
        next.get("/login/challenge/security-key").await.json()["props"]["challenge"]["options"]
            .clone();
    next.post(
        "/login/challenge/security-key",
        json!({ "credential": key.assert(&options) }),
    )
    .await
    .assert_ok();

    let level = db::query!("SELECT MAX(assurance) FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(level, Some(3));

    Ok(())
}

#[laravel::test(app = trusting_the_maker)]
async fn a_key_with_no_attestation_isnt_taken_where_one_is_asked_for(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = security_key_options(&mut browser).await;

    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest(&options) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(error(refused, "credential"), NOT_ACCEPTED);

    Ok(())
}

#[laravel::test(app = trusting_someone_else)]
async fn a_key_whose_maker_isnt_trusted_isnt_taken(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = security_key_options(&mut browser).await;

    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &Maker::test()) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(error(refused, "credential"), NOT_ACCEPTED);

    Ok(())
}

fn trusting_a_sha1_chain() -> Application {
    attesting(vec![support::attestation::SHA1_ROOT], None)
}

fn trusting_a_short_rsa_root() -> Application {
    attesting(vec![support::attestation::SHORT_RSA_ROOT], None)
}

/// Add a security key attested by `maker`, and return the refusal's message.
async fn refused_from(app: &Application, maker: &Maker) -> laravel::Result<String> {
    user(EMAIL).await?;
    let mut browser = signed_in(app).await;
    let options = security_key_options(&mut browser).await;

    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, maker) }),
        )
        .await;
    refused.assert_unprocessable();

    Ok(error(refused, "credential"))
}

#[laravel::test(app = trusting_a_sha1_chain)]
async fn a_chain_signed_over_sha1_isnt_taken(app: Application) -> laravel::Result<()> {
    let maker = Maker::with(
        support::attestation::SHA1_LEAF,
        support::attestation::SHA1_LEAF_KEY,
    );

    assert_eq!(refused_from(&app, &maker).await?, NOT_ACCEPTED);

    Ok(())
}

#[laravel::test(app = trusting_a_short_rsa_root)]
async fn a_chain_with_an_rsa_key_under_2048_bits_isnt_taken(
    app: Application,
) -> laravel::Result<()> {
    let maker = Maker::with(
        support::attestation::SHORT_RSA_LEAF,
        support::attestation::SHORT_RSA_LEAF_KEY,
    );

    assert_eq!(refused_from(&app, &maker).await?, NOT_ACCEPTED);

    Ok(())
}

/// The maker's attestation certificate itself listed as the root, as FIDO
/// metadata lists some models', without the root that signed it.
fn trusting_the_attestation_certificate() -> Application {
    let lines = support::attestation::LEAF
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let pem = format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n");

    attesting(vec![Box::leak(pem.into_boxed_str())], None)
}

#[laravel::test(app = trusting_the_attestation_certificate)]
async fn a_key_whose_own_certificate_is_listed_as_the_root_is_taken(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = security_key_options(&mut browser).await;

    // As the PHP package's `Attestation::chains()`: no path to check.
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &Maker::test()) }),
        )
        .await
        .assert_ok();

    // A key sending another certificate isn't taken for it.
    let options = security_key_options(&mut browser).await;
    let maker = Maker::with(
        support::attestation::SHA1_LEAF,
        support::attestation::SHA1_LEAF_KEY,
    );
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &maker) }),
        )
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = taking_another_model)]
async fn a_model_the_factor_doesnt_list_isnt_taken(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = security_key_options(&mut browser).await;

    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &Maker::test()) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(error(refused, "credential"), NOT_ACCEPTED);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_with_attestation_is_refused_where_none_is_asked_for(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["options"]
        .clone();

    // Only `none` is read without attestation, as webauthn-lib reads it.
    let refused = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &Maker::test()) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "credential"),
        "That didn't work. Check it and try again."
    );

    Ok(())
}

#[laravel::test(app = trusting_the_maker)]
async fn an_older_key_that_attests_as_fido_u2f_is_added(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = security_key_options(&mut browser).await;

    // A U2F key verifies nobody, and has no AAGUID.
    let mut key = VirtualPasskey::new();
    key.user_verified = false;
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": key.attest_packed(&options, &Maker::u2f()) }),
        )
        .await
        .assert_ok();

    let row = db::query!(
        "SELECT attestation, aaguid FROM keyring_authenticators WHERE factor = 'security-key'"
    )
    .select_one()
    .await?
    .unwrap();
    assert_eq!(
        row.try_get::<Option<String>>("attestation")?.as_deref(),
        Some("basic")
    );
    assert_eq!(
        row.try_get::<String>("aaguid")?,
        "00000000-0000-0000-0000-000000000000"
    );

    Ok(())
}

/// Roots trusted model by model, as a `TrustsAuthenticators` of the
/// application's own: the made-up maker's root for its model, as the bare
/// base64 a metadata statement lists, and someone else's for keys with no
/// AAGUID, which that maker's U2F keys are.
#[derive(Debug)]
struct ModelRoots;

/// The AAGUIDs `ModelRoots` was asked about.
static ASKED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

impl laravel_keyring::config::TrustsAuthenticators for ModelRoots {
    fn roots(&self, aaguid: &str) -> Vec<String> {
        ASKED.lock().unwrap().push(aaguid.to_owned());

        match aaguid {
            support::attestation::AAGUID => vec![
                support::attestation::ROOT
                    .lines()
                    .filter(|line| !line.starts_with("-----"))
                    .collect(),
            ],
            "00000000-0000-0000-0000-000000000000" => {
                vec![support::attestation::OTHER_ROOT.to_owned()]
            }
            _ => Vec::new(),
        }
    }
}

fn trusting_each_model() -> Application {
    let app = support::configure(move |keyring| {
        keyring.webauthn.security_keys = Some(laravel_keyring::config::KeyProfile {
            require_attestation: true,
            ..laravel_keyring::config::KeyProfile::security_keys()
        });
        // Every model's roots, which the application's own replace.
        keyring.webauthn.attestation_roots = vec![support::attestation::ROOT.to_owned()];
        keyring.webauthn.trusts = Some(std::sync::Arc::new(ModelRoots));
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = trusting_each_model)]
async fn each_models_attestation_chains_to_the_roots_trusted_for_it(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // Its model's root vouches for it.
    let options = security_key_options(&mut browser).await;
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &Maker::test()) }),
        )
        .await
        .assert_ok();
    assert!(
        ASKED
            .lock()
            .unwrap()
            .contains(&support::attestation::AAGUID.to_owned())
    );

    // The same maker's U2F key has no AAGUID, and the roots trusted for
    // that are someone else's, so the maker's root in attestation_roots
    // doesn't vouch for it.
    let options = security_key_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.user_verified = false;
    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": key.attest_packed(&options, &Maker::u2f()) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(error(refused, "credential"), NOT_ACCEPTED);
    assert!(
        ASKED
            .lock()
            .unwrap()
            .contains(&"00000000-0000-0000-0000-000000000000".to_owned())
    );

    Ok(())
}

/// The same roots for every model, whatever it is: what a test's
/// `TrustsAuthenticators` gives.
#[derive(Debug)]
struct SameRoots(Vec<String>);

impl laravel_keyring::config::TrustsAuthenticators for SameRoots {
    fn roots(&self, _aaguid: &str) -> Vec<String> {
        self.0.clone()
    }
}

fn trusting(roots: Vec<String>) -> Application {
    let app = support::configure(move |keyring| {
        keyring.webauthn.security_keys = Some(laravel_keyring::config::KeyProfile {
            require_attestation: true,
            ..laravel_keyring::config::KeyProfile::security_keys()
        });
        // Every model's roots, which the application's own replace.
        keyring.webauthn.attestation_roots = vec![support::attestation::ROOT.to_owned()];
        keyring.webauthn.trusts = Some(std::sync::Arc::new(SameRoots(roots)));
    })
    .create();
    app.freeze_second();
    app
}

/// The maker's root as a PEM certificate, with someone else's beside it.
fn trusting_pem_roots() -> Application {
    trusting(vec![format!(
        "{}\n{}",
        support::attestation::OTHER_ROOT,
        support::attestation::ROOT
    )])
}

/// No roots at all: no model is trusted.
fn trusting_nothing() -> Application {
    trusting(Vec::new())
}

/// Base64 that isn't a certificate.
fn trusting_a_root_that_isnt_one() -> Application {
    trusting(vec!["AQID".to_owned()])
}

async fn add_attested_key(app: &Application) -> u16 {
    let mut browser = signed_in(app).await;
    let options = security_key_options(&mut browser).await;

    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": VirtualPasskey::new().attest_packed(&options, &Maker::test()) }),
        )
        .await
        .status()
        .as_u16()
}

#[laravel::test(app = trusting_pem_roots)]
async fn a_pem_root_trusted_for_the_model_vouches_for_it(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;

    assert_eq!(add_attested_key(&app).await, 200);

    Ok(())
}

#[laravel::test(app = trusting_nothing)]
async fn a_model_with_no_roots_isnt_trusted_whatever_attestation_roots_says(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    assert_eq!(add_attested_key(&app).await, 422);

    Ok(())
}

#[laravel::test(app = trusting_a_root_that_isnt_one)]
async fn a_root_that_isnt_a_certificate_refuses_the_key(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;

    assert_eq!(add_attested_key(&app).await, 422);

    Ok(())
}

// A fido-u2f statement signs the credential, not the flags or the AAGUID
// beside it. A U2F key sets none of them, so a registration that has one
// says more than its maker vouched for, and would be trusted for it.
#[laravel::test(app = trusting_the_maker)]
async fn a_fido_u2f_key_claiming_what_its_statement_doesnt_sign_is_refused(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    for (user_verified, backup_eligible, backed_up) in [
        (true, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let options = security_key_options(&mut browser).await;
        let mut key = VirtualPasskey::new();
        key.user_verified = user_verified;
        key.backup_eligible = backup_eligible;
        key.backed_up = backed_up;

        let refused = browser
            .post(
                "/user/authenticators/security-key/confirm",
                json!({ "credential": key.attest_packed(&options, &Maker::u2f()) }),
            )
            .await;
        refused.assert_unprocessable();
        assert_eq!(error(refused, "credential"), NOT_ACCEPTED);
    }

    // An AAGUID it can't have, which would pass it off as a model a factor
    // lists. A minute on, as beginning and confirming share the user's six
    // form requests a minute.
    app.travel(std::time::Duration::from_secs(61));
    let options = security_key_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.user_verified = false;
    let claiming = Maker {
        aaguid: Maker::test().aaguid,
        ..Maker::u2f()
    };
    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": key.attest_packed(&options, &claiming) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(error(refused, "credential"), NOT_ACCEPTED);

    Ok(())
}

#[laravel::test(app = trusting_the_maker)]
async fn a_credential_that_cant_be_read_isnt_a_key_that_can_be_added(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    security_key_options(&mut browser).await;

    let refused = browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": { "id": "nonsense" } }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(error(refused, "credential"), NOT_ACCEPTED);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_keyring_limiter_holds_a_user_to_six_a_minute(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    for _ in 0..6 {
        browser
            .post(
                "/user/authenticators/totp/confirm",
                json!({ "code": "000000" }),
            )
            .await
            .assert_unprocessable();
    }

    browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": "000000" }),
        )
        .await
        .assert_status(429);
    assert!(logged().await?.contains(&"rate_limited".to_owned()));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_name_is_trimmed_and_one_of_spaces_is_none(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let mut browser = signed_in_with_totp(&app).await;
    let uri = format!("/user/authenticators/{app_id}");

    let blank = patch(&mut browser, &app, &uri, json!({ "name": "   " })).await;
    blank.assert_unprocessable();
    assert_eq!(error(blank, "name"), "The name field must be a string.");

    patch(
        &mut browser,
        &app,
        &uri,
        json!({ "name": "  Work phone  " }),
    )
    .await
    .assert_ok()
    .assert_json_path("authenticator.name", "Work phone");

    let blank = browser
        .post(
            "/user/authenticators/passkey/proof-options",
            json!({ "action": "rename", "target": app_id, "name": " " }),
        )
        .await;
    blank.assert_unprocessable();
    assert_eq!(
        error(blank, "name"),
        "The name field is required when action is rename."
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_established_key_proves_a_rename_to_one_name(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    added_days_ago(id, 8).await?;
    // Added a moment ago: the account is frozen.
    totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();
    let uri = format!("/user/authenticators/{app_id}");

    patch(&mut browser, &app, &uri, json!({ "name": "Old phone" }))
        .await
        .assert_unprocessable();

    // Asked for with spaces around it: the name is the trimmed one.
    let options = browser
        .post(
            "/user/authenticators/passkey/proof-options",
            json!({ "action": "rename", "target": app_id, "name": "  Old phone " }),
        )
        .await
        .json()["options"]
        .clone();

    // A proof for one name doesn't give the key another.
    let wrong = patch(
        &mut browser,
        &app,
        &uri,
        json!({ "name": "Something else", "proof": { "factor": "passkey", "credential": key.assert(&options) } }),
    )
    .await;
    wrong.assert_unprocessable();
    assert_eq!(
        error(wrong, "proof"),
        "That didn't prove it's you. Try again."
    );

    let options = browser
        .post(
            "/user/authenticators/passkey/proof-options",
            json!({ "action": "rename", "target": app_id, "name": "Old phone" }),
        )
        .await
        .json()["options"]
        .clone();
    patch(
        &mut browser,
        &app,
        &uri,
        json!({ "name": "Old phone", "proof": { "factor": "passkey", "credential": key.assert(&options) } }),
    )
    .await
    .assert_ok()
    .assert_json_path("authenticator.name", "Old phone");

    Ok(())
}

#[laravel::test(app = app)]
async fn removing_an_established_method_freezes_the_rest(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let first = totp(id, MORPH_CLASS).await?;
    let second = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    added_days_ago(id, 8).await?;
    // The first is the one the challenge page shows, and the sign in proves.
    let yes = true;
    db::query!("UPDATE keyring_authenticators SET is_default = {yes} WHERE id = {first}")
        .update()
        .await?;
    let mut browser = signed_in_with_totp(&app).await;

    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{second}"),
        json!({}),
    )
    .await
    .assert_ok();

    let refused = delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{first}"),
        json!({ "password": PASSWORD }),
    )
    .await;
    refused.assert_unprocessable();
    assert_eq!(refused.json()["frozen"]["reason"], "recent-change");
    assert!(error(refused, "authenticator").contains("were removed or replaced recently"));

    // New recovery codes are refused before any are shown.
    let replaced = browser
        .post("/user/authenticators/recovery", json!({}))
        .await;
    replaced.assert_unprocessable();
    assert_eq!(replaced.json()["frozen"]["reason"], "recent-change");
    assert!(replaced.json()["errors"].get("authenticator").is_some());

    Ok(())
}

#[laravel::test(app = app)]
async fn removing_can_sign_out_every_other_session(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let first = totp(id, MORPH_CLASS).await?;
    totp(id, MORPH_CLASS).await?;
    let mut other = signed_in_with_totp(&app).await;
    let mut browser = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser.get("/login/challenge").await.assert_ok();
    browser
        .post("/login/challenge/totp", json!({ "code": code(1) }))
        .await
        .assert_ok();

    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{first}"),
        json!({ "sign_out_others": true }),
    )
    .await
    .assert_ok();

    assert!(!other.signed_in().await);
    assert!(browser.signed_in().await);

    Ok(())
}

fn taking_rs256() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ES256".into(), "RS256".into()];
    })
    .create();
    app.freeze_second();
    app
}

/// Begin adding a passkey, and return the options.
async fn passkey_options(browser: &mut Browser<'_>) -> Value {
    browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["options"]
        .clone()
}

#[laravel::test(app = taking_rs256)]
async fn an_rsa_key_is_added_where_rs256_is_listed(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = passkey_options(&mut browser).await;
    assert_eq!(
        options["pubKeyCredParams"],
        json!([{ "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 }])
    );

    // Shorter than 2048 bits, it's refused.
    let mut short = VirtualPasskey::new();
    short.cose_key = Some(support::passkey::rs256_key(1024));
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": short.attest(&options) }),
        )
        .await
        .assert_unprocessable();

    let options = passkey_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.cose_key = Some(support::passkey::rs256_key(2048));
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn an_rsa_key_is_refused_where_rs256_isnt_listed(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = passkey_options(&mut browser).await;

    let mut key = VirtualPasskey::new();
    key.cose_key = Some(support::passkey::rs256_key(2048));
    let refused = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "credential"),
        "That didn't work. Check it and try again."
    );

    Ok(())
}

fn taking_ml_dsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec![
            "ES256".into(),
            "ML-DSA-44".into(),
            "ML-DSA-65".into(),
            "ML-DSA-87".into(),
        ];
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = taking_ml_dsa)]
async fn an_ml_dsa_key_whose_public_key_isnt_its_algorithms_length_is_refused(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let options = passkey_options(&mut browser).await;
    assert_eq!(
        options["pubKeyCredParams"],
        json!([
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -48 },
            { "type": "public-key", "alg": -49 },
            { "type": "public-key", "alg": -50 },
        ])
    );

    // Each set's key with another set's length, or a byte short or over.
    for (algorithm, length) in [
        (-48, 1952),
        (-49, 1312),
        (-49, 1951),
        (-49, 1953),
        (-50, 2591),
        (-50, 0),
    ] {
        // Beginning and confirming share the user's six form requests a
        // minute.
        app.travel(Duration::from_secs(61));
        let options = passkey_options(&mut browser).await;
        let mut key = VirtualPasskey::new();
        key.cose_key = Some(support::passkey::ml_dsa_key(algorithm, length));
        let refused = browser
            .post(
                "/user/authenticators/passkey/confirm",
                json!({ "credential": key.attest(&options) }),
            )
            .await;
        refused.assert_unprocessable();
        assert_eq!(
            error(refused, "credential"),
            "That didn't work. Check it and try again.",
            "{algorithm} with {length} bytes"
        );
    }

    // The right length is taken: nothing is signed with `none` attestation.
    app.travel(Duration::from_secs(61));
    let options = passkey_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.cose_key = Some(support::passkey::ml_dsa_key(-49, 1952));
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = taking_ml_dsa)]
async fn an_ml_dsa_key_is_refused_with_a_none_statement_that_says_something_or_bytes_after_it(
    app: Application,
) -> laravel::Result<()> {
    use serde_cbor_2::Value as Cbor;

    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    type Change = (&'static str, fn(&mut VirtualPasskey));
    let changes: [Change; 4] = [
        ("a statement in `none`", |key| {
            key.none_statement
                .insert(Cbor::Text("sig".into()), Cbor::Bytes(vec![1; 64]));
        }),
        ("a byte after the key", |key| key.after_key = vec![0]),
        ("extensions without their flag", |key| {
            key.after_key = vec![0xa0];
        }),
        ("a byte after the extensions", |key| {
            key.extensions = true;
            key.after_key = vec![0xa0, 0];
        }),
    ];

    for (what, change) in changes {
        // Beginning and confirming share the user's six form requests a
        // minute.
        app.travel(Duration::from_secs(61));
        let options = passkey_options(&mut browser).await;
        let mut key = VirtualPasskey::new();
        key.cose_key = Some(support::passkey::ml_dsa_key(-49, 1952));
        change(&mut key);
        let refused = browser
            .post(
                "/user/authenticators/passkey/confirm",
                json!({ "credential": key.attest(&options) }),
            )
            .await;
        refused.assert_unprocessable();
        assert_eq!(
            error(refused, "credential"),
            "That didn't work. Check it and try again.",
            "{what}"
        );
    }

    // Extensions are taken when the flag says they're there.
    app.travel(Duration::from_secs(61));
    let options = passkey_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.cose_key = Some(support::passkey::ml_dsa_key(-49, 1952));
    key.extensions = true;
    key.after_key = vec![0xa0];
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_ok();

    Ok(())
}

async fn failing_listener(
    _: laravel::event::Event<laravel_keyring::events::AuthenticatorAdded<support::User>>,
) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

fn with_a_failing_listener() -> Application {
    let app = support::configure(|_| {})
        .with_events(|events, _| {
            events.listen(failing_listener);
        })
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = with_a_failing_listener)]
async fn a_listener_that_fails_after_the_save_still_moves_the_session_on(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut other = signed_in(&app).await;
    let mut browser = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let before = browser.session_cookie();

    let secret = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let failed = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0), "sign_out_others": true }),
        )
        .await;
    failed.assert_status(500);
    assert_ne!(browser.session_cookie(), before);

    // Saved all the same, and the other sessions went, as asked.
    assert_eq!(factors(id).await?, ["recovery", "totp"]);
    assert!(!other.signed_in().await);
    assert!(browser.signed_in().await);

    Ok(())
}

fn not_managing() -> Application {
    let app = support::configure(|keyring| {
        keyring.features.manage_authenticators = false;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = not_managing)]
async fn the_routes_are_only_there_once_they_are_turned_on(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let mut browser = signed_in_with_totp(&app).await;

    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_not_found();
    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "name": "Phone" }),
    )
    .await
    .assert_not_found();
    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({}),
    )
    .await
    .assert_not_found();

    Ok(())
}

/// With every factor a settings page could offer: security keys and
/// emailed codes beside the built-in ones.
fn with_every_factor() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.security_keys = Some(laravel_keyring::config::KeyProfile::security_keys());
        keyring.email_codes = Some(laravel_keyring::config::EmailCodes::as_extra_step());
    })
    .create();
    app.freeze_second();
    app
}

/// The settings page's view of the user, loaded afresh.
async fn sign_in_methods(id: i64) -> laravel::Result<Value> {
    use laravel::auth::UserProvider;

    let found = support::Users.find(&id).await?.expect("the user");

    Ok(serde_json::to_value(
        laravel_keyring::sign_in_methods(&found).await?,
    )?)
}

#[laravel::test(app = with_every_factor)]
async fn a_settings_page_gets_the_sign_in_methods_what_can_be_added_and_the_freeze(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;

    // A password alone: nothing to list, nothing frozen, and a first
    // second factor takes the password. Recovery codes aren't offered:
    // there's no factor for them to stand in for.
    let methods = sign_in_methods(id).await?;
    assert_eq!(methods["authenticators"], json!([]));
    assert_eq!(
        methods["enrollable"],
        json!(["passkey", "security-key", "totp", "email-code"])
    );
    assert_eq!(
        methods["passwordToAdd"],
        json!(["passkey", "security-key", "totp"])
    );
    assert_eq!(methods["frozen"], Value::Null);
    assert_eq!(methods["hasSecondFactor"], json!(false));

    // An emailed code isn't a factor: still nothing to recover. Its hint
    // masks the address.
    let email_code = laravel::str::ulid().to_string().to_lowercase();
    let now = laravel::now();
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at,
                created_at, updated_at)
        VALUES ({email_code}, {MORPH_CLASS}, {id}, 'email-code', 'Email', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    let methods = sign_in_methods(id).await?;
    let hint = methods["authenticators"][0]["hint"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(methods["authenticators"][0]["factor"], json!("email-code"));
    assert_eq!(hint, "t•••@example.test");
    assert!(
        !methods["enrollable"]
            .as_array()
            .is_some_and(|factors| factors.contains(&json!("recovery")))
    );
    assert_eq!(methods["hasSecondFactor"], json!(false));

    // An authenticator app the account has had a while: recovery codes
    // are offered, a new factor no longer takes the password, and nothing
    // is frozen.
    let established = totp(id, MORPH_CLASS).await?;
    added_days_ago(id, 30).await?;

    let methods = sign_in_methods(id).await?;
    assert_eq!(
        methods["enrollable"],
        json!(["passkey", "security-key", "totp", "email-code", "recovery"])
    );
    assert_eq!(methods["passwordToAdd"], json!([]));
    assert_eq!(methods["frozen"], Value::Null);
    assert_eq!(methods["hasSecondFactor"], json!(true));

    // A new one freezes the account: the established app is held, the new
    // one and the emailed code (not a factor) aren't.
    let added = totp(id, MORPH_CLASS).await?;
    let methods = sign_in_methods(id).await?;
    let find = |row: &str| {
        methods["authenticators"]
            .as_array()
            .and_then(|all| all.iter().find(|one| one["id"] == json!(row)))
            .cloned()
            .expect("listed")
    };

    assert_eq!(methods["authenticators"].as_array().map(Vec::len), Some(3));
    assert_eq!(find(&established)["frozen"], json!(true));
    assert_eq!(find(&added)["frozen"], json!(false));
    assert_eq!(find(&added)["isDefault"], json!(false));
    assert!(find(&added)["createdAt"].is_string());
    assert_eq!(find(&email_code)["frozen"], json!(false));
    assert_eq!(methods["frozen"]["reason"], json!("new-authenticator"));
    assert!(methods["frozen"]["until"].is_string());
    assert!(methods["frozen"]["message"].is_string());

    Ok(())
}

/// With a page for sign-in methods given as a path, as the starter kit's.
fn with_an_authenticators_page() -> Application {
    let app = support::configure(|keyring| {
        keyring.authenticators_url = Some("/settings/security".to_owned());
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = with_an_authenticators_page)]
async fn the_emailed_sign_in_methods_link_starts_from_the_link_root_not_the_host(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = notification::fake();
    let mut browser = signed_in(&app).await;

    let begun = browser
        .send(
            app.post("/user/authenticators/totp")
                .header("host", "evil.example.test")
                .json(json!({ "password": PASSWORD })),
        )
        .await;
    begun.assert_ok();
    let secret = begun.json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    browser
        .send(
            app.post("/user/authenticators/totp/confirm")
                .header("host", "evil.example.test")
                .json(json!({ "code": code_of(&secret, 0) })),
        )
        .await
        .assert_ok();

    // A forged Host header can't point the owner anywhere else.
    let expected = format!("{}/settings/security", laravel_keyring::link_root());
    for kind in [
        NoticeKind::AuthenticatorAdded,
        NoticeKind::RecoveryCodesGenerated,
    ] {
        let url = notifications
            .sent::<SecurityNotice>()
            .iter()
            .find(|sent| sent.notification().kind == kind)
            .and_then(|sent| sent.notification().url.clone())
            .unwrap_or_else(|| panic!("no {kind:?} notice with a link"));
        assert_eq!(url, expected);
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_with_a_key_twice_or_bytes_after_its_key_is_refused(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    type Change = (&'static str, fn(&mut VirtualPasskey));
    let changes: [Change; 5] = [
        // The ES256 key's five labels, then its algorithm again.
        ("a label twice in the COSE key", |key| {
            key.change_key = |cose| [vec![0xa6], cose[1..].to_vec(), vec![0x03, 0x26]].concat();
        }),
        // `fmt` again at the end of the attestation object.
        ("a key twice in the attestation object", |key| {
            key.change_object = |object| {
                [
                    vec![0xa4],
                    object[1..].to_vec(),
                    b"\x63fmt\x64none".to_vec(),
                ]
                .concat()
            };
        }),
        ("a key twice in the extensions", |key| {
            key.extensions = true;
            key.after_key = b"\xa2\x61a\x01\x61a\x02".to_vec();
        }),
        ("a byte after the key", |key| key.after_key = vec![0]),
        ("extensions without their flag", |key| {
            key.after_key = vec![0xa0]
        }),
    ];

    for (what, change) in changes {
        // Beginning and confirming share the user's six form requests a
        // minute.
        app.travel(Duration::from_secs(61));
        let options = passkey_options(&mut browser).await;
        let mut key = VirtualPasskey::new();
        change(&mut key);
        let refused = browser
            .post(
                "/user/authenticators/passkey/confirm",
                json!({ "credential": key.attest(&options) }),
            )
            .await;
        refused.assert_unprocessable();
        assert_eq!(
            error(refused, "credential"),
            "That didn't work. Check it and try again.",
            "{what}"
        );
    }

    app.travel(Duration::from_secs(61));
    let options = passkey_options(&mut browser).await;
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": VirtualPasskey::new().attest(&options) }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_nested_deeper_than_the_other_ports_read_is_refused(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // The ES256 key's five labels, then -5 holding arrays in arrays: 16
    // deep, so the 0 in the innermost is 17 levels below the key's map.
    let options = passkey_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.change_key = |cose| {
        [
            vec![0xa6],
            cose[1..].to_vec(),
            vec![0x24],
            vec![0x81; 16],
            vec![0],
        ]
        .concat()
    };
    let refused = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await;
    refused.assert_unprocessable();
    assert_eq!(
        error(refused, "credential"),
        "That didn't work. Check it and try again."
    );

    // One fewer, 16 levels down, is as deep as they read.
    app.travel(Duration::from_secs(61));
    let options = passkey_options(&mut browser).await;
    let mut key = VirtualPasskey::new();
    key.change_key = |cose| {
        [
            vec![0xa6],
            cose[1..].to_vec(),
            vec![0x24],
            vec![0x81; 15],
            vec![0],
        ]
        .concat()
    };
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options) }),
        )
        .await
        .assert_ok();

    Ok(())
}

fn without_changes_fresh() -> Application {
    let app = support::configure(|keyring| {
        keyring.changes_fresh_for = None;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = without_changes_fresh)]
async fn unregistered_factor_freezes_account_returns_404_and_keeps_recovery_codes(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    added_days_ago(id, 8).await?;

    let mut browser = signed_in_with_totp(&app).await;

    // A newly added unregistered factor freezes the account and is hidden from
    // sign-in management.
    let (unknown_id, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id,
                is_default, confirmed_at, created_at, updated_at)
        VALUES ({unknown_id}, {MORPH_CLASS}, {id}, 'made-up', 'Unknown', 'unknown-cred',
                false, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    let methods = sign_in_methods(id).await?;
    assert_eq!(methods["frozen"]["reason"], json!("new-authenticator"));
    let listed: Vec<&str> = methods["authenticators"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["factor"].as_str())
        .collect();
    assert!(!listed.contains(&"made-up"));

    // Managing the unregistered row directly returns 404.
    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{unknown_id}"),
        json!({ "name": "Renamed" }),
    )
    .await
    .assert_status(404);
    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{unknown_id}"),
        json!({}),
    )
    .await
    .assert_status(404);

    // Renaming the established TOTP is refused while frozen by the new unregistered factor.
    patch(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "name": "Hijacked" }),
    )
    .await
    .assert_unprocessable();

    // Once established, removing the TOTP succeeds and keeps recovery codes
    // because the unregistered factor remains; recovery stays enrollable.
    added_days_ago(id, 8).await?;
    delete(
        &mut browser,
        &app,
        &format!("/user/authenticators/{app_id}"),
        json!({ "password": PASSWORD }),
    )
    .await
    .assert_ok();

    assert_eq!(factors(id).await?, ["made-up", "recovery"]);
    let after = sign_in_methods(id).await?;
    let enrollable: Vec<&str> = after["enrollable"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(enrollable.contains(&"recovery"));

    Ok(())
}
