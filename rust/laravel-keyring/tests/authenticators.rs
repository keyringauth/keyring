//! Managing authenticators: adding them (an authenticator app, recovery
//! codes, a passkey), renaming them, choosing the default and removing
//! them, under the rules that keep an account usable and a stolen session
//! from taking it over.

mod support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::notification;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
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

/// Signed in with the password and the authenticator app.
async fn signed_in_with_totp<'a>(app: &'a Application) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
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
        json!([{ "type": "public-key", "alg": -7 }])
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
        .scalar::<String>()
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
    let meta: Value = serde_json::from_str(
        &db::query!("SELECT meta FROM keyring_authenticators WHERE factor = 'totp'")
            .scalar::<String>()
            .await?
            .unwrap(),
    )?;
    assert_eq!(meta["added_without_password"], true);

    Ok(())
}
