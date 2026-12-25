//! Which of Keyring's own factors the application has, as the PHP package's
//! `Keyring::factors([...])` chooses them (`KeyringConfig::factors`), and
//! the built-in factors' options: an authenticator app's window, issuer and
//! digest, and how many codes a recovery set has.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::config::{KeyFactor, KeyProfile, Totp, TotpAlgorithm};
use laravel_keyring::{KeyringConfig, has_factor, registered_factors};
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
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
pub(crate) fn key_of(secret: &str) -> Vec<u8> {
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
        ["password", "totp", "recovery", "passkey"]
    );

    Ok(())
}

#[laravel::test(app = without_totp)]
async fn without_authenticator_apps_theyre_not_offered_enrolled_or_answered(
    app: Application,
) -> laravel::Result<()> {
    assert!(!has_factor("totp"));
    assert_eq!(registered_factors(), ["password", "recovery", "passkey"]);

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
        .assert_json_path("errors.email.0", UNAVAILABLE)
        .assert_json_path("reason", "unavailable");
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
    assert_eq!(registered_factors(), ["totp", "recovery", "passkey"]);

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

/// Security keys, and a second kind under `backup-key` that has to verify
/// the user, as `WebAuthn::securityKeys()->as('backup-key')
/// ->requireUserVerification()`.
fn with_backup_keys() -> Application {
    configured(|keyring| {
        keyring.webauthn.security_keys = Some(KeyProfile::security_keys());
        keyring.webauthn.keys.push(KeyFactor::new(
            "backup-key",
            KeyProfile {
                require_user_verification: true,
                ..KeyProfile::security_keys()
            },
        ));
    })
}

#[laravel::test(app = with_backup_keys)]
async fn another_kind_of_key_is_a_factor_under_its_own_key(
    app: Application,
) -> laravel::Result<()> {
    assert!(has_factor("backup-key"));
    assert_eq!(
        registered_factors(),
        [
            "password",
            "totp",
            "recovery",
            "passkey",
            "security-key",
            "backup-key"
        ]
    );

    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let begun = browser
        .post(
            "/user/authenticators/backup-key",
            json!({ "password": PASSWORD }),
        )
        .await;
    begun.assert_ok().assert_json_path("factor", "backup-key");
    let options = begun.json()["enrollment"]["options"].clone();
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );

    let mut key = VirtualPasskey::new();
    browser
        .post(
            "/user/authenticators/backup-key/confirm",
            json!({ "credential": key.attest(&options), "name": "Spare key" }),
        )
        .await
        .assert_ok()
        .assert_json_path("authenticator.factor", "backup-key")
        .assert_json_path("authenticator.name", "Spare key");
    assert_eq!(factors(id).await?, ["backup-key", "recovery"]);

    // Asked for after the password, as security keys are, and counted as
    // something the user has and is, since it verified them.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let page = next.get("/login/challenge").await;
    page.assert_ok()
        .assert_json_path("props.factor", "backup-key");
    let options = page.json()["props"]["challenge"]["options"].clone();
    assert_eq!(options["userVerification"], "required");
    next.post(
        "/login/challenge/backup-key",
        json!({ "credential": key.assert(&options) }),
    )
    .await
    .assert_ok();
    next.get("/aal2").await.assert_no_content();

    Ok(())
}

#[tokio::test]
async fn a_key_factor_with_another_factors_key_stops_the_application_booting() {
    let app = support::configure(|keyring| {
        keyring
            .webauthn
            .keys
            .push(KeyFactor::new("totp", KeyProfile::security_keys()));
    })
    .create();

    let error = app.boot().await.expect_err("a second totp can't boot");

    assert!(error.to_string().contains("[totp]"), "{error}");
}

/// Default passkeys, a standalone passkey factor under `staff-passkey`, and a
/// second-factor-only security key under `backup-key`.
fn with_staff_passkeys() -> Application {
    configured(|keyring| {
        keyring
            .webauthn
            .passkeys
            .push(KeyFactor::new("staff-passkey", KeyProfile::passkeys()));
        keyring
            .webauthn
            .keys
            .push(KeyFactor::new("backup-key", KeyProfile::security_keys()));
        keyring.features.update_passwords = true;
    })
}

#[laravel::test(app = with_staff_passkeys)]
async fn a_standalone_passkey_factor_enrolls_and_signs_in_alone(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::testing::VirtualAuthenticator;

    assert!(has_factor("staff-passkey"));
    assert!(registered_factors().contains(&"staff-passkey".to_owned()));

    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // Security keys in webauthn.keys still cannot start sign-in.
    let mut guest = Browser::new(&app, "Guest");
    guest
        .get("/login/backup-key/options")
        .await
        .assert_not_found();
    guest
        .post("/login/backup-key", json!({ "credential": {} }))
        .await
        .assert_not_found();

    // Enroll a standalone staff-passkey (Ed25519) without a name -> defaults to "Passkey".
    let begun = browser
        .post(
            "/user/authenticators/staff-passkey",
            json!({ "password": PASSWORD }),
        )
        .await;
    begun
        .assert_ok()
        .assert_json_path("factor", "staff-passkey");
    let opts = begun.json()["enrollment"]["options"].clone();
    assert_eq!(opts["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(opts["authenticatorSelection"]["requireResidentKey"], true);
    assert_eq!(
        opts["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert!(
        opts["authenticatorSelection"]
            .get("authenticatorAttachment")
            .is_none()
    );

    let mut staff_key = VirtualAuthenticator::eddsa();
    let confirmed = browser
        .post(
            "/user/authenticators/staff-passkey/confirm",
            json!({ "credential": staff_key.register(&opts) }),
        )
        .await;
    confirmed
        .assert_ok()
        .assert_json_path("authenticator.factor", "staff-passkey")
        .assert_json_path("authenticator.name", "Passkey");
    let staff_id = confirmed.json()["authenticator"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Sign in alone (usernameless) via GET /login/staff-passkey/options + POST /login/staff-passkey.
    let mut staff_browser = Browser::new(&app, "Staff browser");
    let login_opts = staff_browser
        .get("/login/staff-passkey/options")
        .await
        .assert_ok()
        .json()["options"]
        .clone();
    staff_browser
        .post(
            "/login/staff-passkey",
            json!({ "credential": staff_key.assert(&login_opts) }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(staff_browser.signed_in().await);
    staff_browser.get("/aal2").await.assert_no_content();

    // Also enroll a regular passkey to verify factor isolation and separate session option keys.
    let regular_opts = browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["options"]
        .clone();
    let mut regular_key = VirtualAuthenticator::new();
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": regular_key.register(&regular_opts), "name": "Personal" }),
        )
        .await
        .assert_ok();
    let regular_id = db::query!(
        "SELECT id FROM keyring_authenticators WHERE authenticatable_id = {id} AND factor = 'passkey'"
    )
    .scalar::<String>()
    .await?
    .unwrap();

    // Requesting /login/passkey/options does not overwrite pending /login/staff-passkey/options,
    // and credentials cannot cross between factors.
    let mut isolated = Browser::new(&app, "Isolated");
    let staff_opts = isolated
        .get("/login/staff-passkey/options")
        .await
        .assert_ok()
        .json()["options"]
        .clone();
    let passkey_opts = isolated
        .get("/login/passkey/options")
        .await
        .assert_ok()
        .json()["options"]
        .clone();

    // Wrong factor: staff key against /login/passkey is refused.
    isolated
        .post(
            "/login/passkey",
            json!({ "credential": staff_key.assert(&passkey_opts) }),
        )
        .await
        .assert_unprocessable();
    assert!(!isolated.signed_in().await);

    // Wrong factor: regular passkey against /login/staff-passkey is refused.
    let staff_opts_2 = isolated
        .get("/login/staff-passkey/options")
        .await
        .assert_ok()
        .json()["options"]
        .clone();
    isolated
        .post(
            "/login/staff-passkey",
            json!({ "credential": regular_key.assert(&staff_opts_2) }),
        )
        .await
        .assert_unprocessable();
    assert!(!isolated.signed_in().await);

    // Original staff_opts issued before /login/passkey/options is still valid!
    isolated
        .post(
            "/login/staff-passkey",
            json!({ "credential": staff_key.assert(&staff_opts) }),
        )
        .await
        .assert_ok();
    assert!(isolated.signed_in().await);

    // Remove the regular passkey, travel past the 7-day new-authenticator freeze,
    // sign in with staff-passkey, and verify the user can remove their password
    // because staff-passkey is a standalone sign-in method, and then cannot
    // remove their last staff-passkey.
    staff_browser
        .delete(&format!("/user/authenticators/{regular_id}"))
        .await
        .assert_ok();
    app.travel(std::time::Duration::from_secs(8 * 86_400));
    let mut after_freeze = Browser::new(&app, "After freeze");
    let opts = after_freeze
        .get("/login/staff-passkey/options")
        .await
        .assert_ok()
        .json()["options"]
        .clone();
    after_freeze
        .post(
            "/login/staff-passkey",
            json!({ "credential": staff_key.assert(&opts) }),
        )
        .await
        .assert_ok();
    after_freeze
        .delete_with("/user/password", json!({ "current_password": PASSWORD }))
        .await
        .assert_ok();
    after_freeze
        .delete(&format!("/user/authenticators/{staff_id}"))
        .await
        .assert_unprocessable();

    Ok(())
}

static HW_MAKER: std::sync::LazyLock<laravel_keyring::testing::VirtualManufacturer> =
    std::sync::LazyLock::new(laravel_keyring::testing::VirtualManufacturer::new);

fn with_attested_hardware_passkeys() -> Application {
    let root = HW_MAKER.root.clone();

    configured(move |keyring| {
        keyring.webauthn.passkeys.push(KeyFactor::new(
            "hardware-passkey",
            KeyProfile {
                require_attestation: true,
                ..KeyProfile::passkeys()
            },
        ));
        keyring.webauthn.attestation_roots = vec![root];
    })
}

#[laravel::test(app = with_attested_hardware_passkeys)]
async fn an_attested_standalone_passkey_factor_signs_in_at_aal3(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::testing::{AttestationFormat, VirtualAuthenticator};

    let _ = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let opts = browser
        .post(
            "/user/authenticators/hardware-passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["options"]
        .clone();

    // Unattested key is refused.
    let mut plain = VirtualAuthenticator::eddsa();
    browser
        .post(
            "/user/authenticators/hardware-passkey/confirm",
            json!({ "credential": plain.register(&opts) }),
        )
        .await
        .assert_unprocessable();

    // Attested Ed25519 key is accepted and signs in alone at AAL3.
    let opts = browser
        .post(
            "/user/authenticators/hardware-passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["options"]
        .clone();
    let model = *uuid::Uuid::parse_str("2fc0579f-8113-47ea-b116-bb5a8db9202a")
        .unwrap()
        .as_bytes();
    let mut attested = VirtualAuthenticator::eddsa()
        .aaguid(model)
        .attested_by(&HW_MAKER, AttestationFormat::Packed);
    browser
        .post(
            "/user/authenticators/hardware-passkey/confirm",
            json!({ "credential": attested.register(&opts), "name": "YubiKey" }),
        )
        .await
        .assert_ok();

    let mut login = Browser::new(&app, "AAL3 browser");
    let login_opts = login
        .get("/login/hardware-passkey/options")
        .await
        .assert_ok()
        .json()["options"]
        .clone();
    login
        .post(
            "/login/hardware-passkey",
            json!({ "credential": attested.assert(&login_opts) }),
        )
        .await
        .assert_ok();
    login.get("/aal3").await.assert_no_content();

    Ok(())
}

#[tokio::test]
async fn invalid_passkey_factor_configurations_stop_the_application_booting() {
    // Colliding with a built-in factor.
    let app = support::configure(|keyring| {
        keyring
            .webauthn
            .passkeys
            .push(KeyFactor::new("passkey", KeyProfile::passkeys()));
    })
    .create();
    let error = app.boot().await.expect_err("duplicate passkey can't boot");
    assert!(error.to_string().contains("[passkey]"), "{error}");

    // Duplicate across webauthn.keys and webauthn.passkeys.
    let app = support::configure(|keyring| {
        keyring
            .webauthn
            .keys
            .push(KeyFactor::new("shared-key", KeyProfile::security_keys()));
        keyring
            .webauthn
            .passkeys
            .push(KeyFactor::new("shared-key", KeyProfile::passkeys()));
    })
    .create();
    let error = app
        .boot()
        .await
        .expect_err("duplicate across keys and passkeys can't boot");
    assert!(error.to_string().contains("[shared-key]"), "{error}");

    // Limiting AAGUIDs without requiring attestation.
    let app = support::configure(|keyring| {
        keyring.webauthn.passkeys.push(KeyFactor::new(
            "aaguid-passkey",
            KeyProfile {
                aaguids: Some(vec!["2fc0579f-8113-47ea-b116-bb5a8db9202a".into()]),
                ..KeyProfile::passkeys()
            },
        ));
    })
    .create();
    let error = app
        .boot()
        .await
        .expect_err("passkey limiting AAGUIDs without attestation can't boot");
    assert!(error.to_string().contains("require_attestation"), "{error}");
}

#[laravel::test(app = with_attested_hardware_passkeys)]
async fn custom_passkey_login_rejects_bodies_over_64_kib_with_413(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Large body");
    let oversized = "a".repeat(65 * 1024);

    browser
        .post(
            "/login/hardware-passkey",
            json!({ "credential": oversized }),
        )
        .await
        .assert_status(413);

    Ok(())
}

fn with_tight_passkey_ip_limit() -> Application {
    configured(|keyring| {
        keyring
            .webauthn
            .passkeys
            .push(KeyFactor::new("work-passkey", KeyProfile::passkeys()));
        keyring.limits.per_ip = Some(2);
    })
}

#[laravel::test(app = with_tight_passkey_ip_limit)]
async fn standalone_passkey_factors_share_one_per_ip_throttle_bucket(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Shared IP bucket");

    // One failed attempt on /login/passkey and one on /login/work-passkey
    // exhaust the shared per-IP limit of 2.
    browser
        .post("/login/passkey", json!({ "credential": "{}" }))
        .await
        .assert_unprocessable();
    browser
        .post("/login/work-passkey", json!({ "credential": "{}" }))
        .await
        .assert_unprocessable();

    // A third attempt on either standalone passkey factor is throttled with 429.
    browser
        .post("/login/work-passkey", json!({ "credential": "{}" }))
        .await
        .assert_status(429)
        .assert_json_path("reason", "throttled");
    browser
        .post("/login/passkey", json!({ "credential": "{}" }))
        .await
        .assert_status(429)
        .assert_json_path("reason", "throttled");

    Ok(())
}
