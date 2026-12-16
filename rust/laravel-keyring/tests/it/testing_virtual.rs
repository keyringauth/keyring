//! `VirtualAuthenticator` and `VirtualManufacturer`: software keys that
//! answer Keyring's options with real signed responses, as the PHP
//! package's.

use crate::support;

use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::config::KeyProfile;
use laravel_keyring::testing::{AttestationFormat, VirtualAuthenticator, VirtualManufacturer};
use serde_cbor_2::Value as Cbor;
use serde_json::Value;

use self::support::{Browser, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";
const MODEL: &str = "2fc0579f-8113-47ea-b116-bb5a8db9202a";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

async fn signed_in(app: &Application) -> Browser<'_> {
    let mut browser = Browser::new(app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

/// Begin adding a key of the factor, with the password, and return the
/// options.
async fn options(browser: &mut Browser<'_>, factor: &str) -> Value {
    let begun = browser
        .post(
            &format!("/user/authenticators/{factor}"),
            json!({ "password": PASSWORD }),
        )
        .await;
    begun.assert_ok();

    begun.json()["enrollment"]["options"].clone()
}

async fn register(browser: &mut Browser<'_>, factor: &str, key: &mut VirtualAuthenticator) -> u16 {
    let options = options(browser, factor).await;

    browser
        .post(
            &format!("/user/authenticators/{factor}/confirm"),
            json!({ "credential": key.register(&options) }),
        )
        .await
        .status()
        .as_u16()
}

/// Sign in with the key alone, from a new browser.
async fn sign_in_with<'a>(
    app: &'a Application,
    answer: impl FnOnce(&Value) -> Value,
) -> Browser<'a> {
    let mut browser = Browser::new(app, "Passkey browser");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post("/login/passkey", json!({ "credential": answer(&options) }))
        .await;
    browser
}

#[laravel::test(app = app)]
async fn a_virtual_passkey_registers_and_signs_in(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::new();

    let mut browser = signed_in(&app).await;
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    let mut passkey = sign_in_with(&app, |options| key.assert(options)).await;
    passkey.last().assert_ok();
    assert!(passkey.signed_in().await);

    Ok(())
}

fn taking_only_es256() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ES256".into()];
    })
    .create();
    app.freeze_second();
    app
}

fn taking_only_eddsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["EdDSA".into()];
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = app)]
async fn an_eddsa_key_registers_and_signs_in_by_default(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::eddsa();

    let mut browser = signed_in(&app).await;
    let opts = options(&mut browser, "passkey").await;
    assert_eq!(offered(&opts), [-7, -8]);

    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.register(&opts) }),
        )
        .await
        .assert_ok();

    // Twice, the count going up each time.
    for _ in 0..2 {
        let mut passkey = sign_in_with(&app, |options| key.assert(options)).await;
        passkey.last().assert_ok();
        assert!(passkey.signed_in().await);
    }

    Ok(())
}

#[laravel::test(app = taking_only_es256)]
async fn an_eddsa_key_is_refused_unless_eddsa_is_listed(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualAuthenticator::eddsa();

    let mut browser = signed_in(&app).await;
    let opts = options(&mut browser, "passkey").await;
    assert_eq!(offered(&opts), [-7]);
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.register(&opts) }),
        )
        .await
        .assert_status(422);

    // An already-stored Ed25519 key is also refused once EdDSA is removed.
    let mut stored = VirtualAuthenticator::eddsa();
    stored.add_to(id).await?;
    let mut passkey = sign_in_with(&app, |options| stored.assert(options)).await;
    passkey.last().assert_status(422);
    assert!(!passkey.signed_in().await);

    Ok(())
}

#[laravel::test(app = taking_only_eddsa)]
async fn an_eddsa_answer_is_checked_as_any_other(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::eddsa();
    let mut browser = signed_in(&app).await;
    assert_eq!(offered(&options(&mut browser, "passkey").await), [-8]);
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    // From another origin.
    let mut elsewhere = sign_in_with(&app, |options| {
        key.assert_from(options, "https://evil.test")
    })
    .await;
    elsewhere.last().assert_status(422);
    assert!(!elsewhere.signed_in().await);

    // Tampered signature.
    let mut tampered_sig = sign_in_with(&app, |options| {
        let mut answer = key.assert(options);
        let mut sig = URL_SAFE_NO_PAD
            .decode(answer["response"]["signature"].as_str().unwrap())
            .unwrap();
        sig[0] ^= 0xff;
        answer["response"]["signature"] = json!(URL_SAFE_NO_PAD.encode(sig));
        answer
    })
    .await;
    tampered_sig.last().assert_status(422);
    assert!(!tampered_sig.signed_in().await);

    // Tampered authenticator data.
    let mut forged = sign_in_with(&app, |options| {
        let mut answer = key.assert(options);
        let mut data = URL_SAFE_NO_PAD
            .decode(answer["response"]["authenticatorData"].as_str().unwrap())
            .unwrap();
        data[36] ^= 1;
        answer["response"]["authenticatorData"] = json!(URL_SAFE_NO_PAD.encode(data));
        answer
    })
    .await;
    forged.last().assert_status(422);
    assert!(!forged.signed_in().await);

    assert!(
        sign_in_with(&app, |options| key.assert(options))
            .await
            .signed_in()
            .await
    );

    // A count that didn't go up.
    key.rewind_counter();
    let mut cloned = sign_in_with(&app, |options| key.assert(options)).await;
    cloned.last().assert_status(422);
    assert!(!cloned.signed_in().await);

    // A key that claims another origin from the start fails to register.
    let mut wrong = VirtualAuthenticator::eddsa().origin("https://evil.test");
    assert_eq!(register(&mut browser, "passkey", &mut wrong).await, 422);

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

#[laravel::test(app = app)]
async fn an_rsa_key_is_refused_unless_rs256_is_listed(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_eq!(
        register(
            &mut browser,
            "passkey",
            &mut VirtualAuthenticator::rsa(2048)
        )
        .await,
        422
    );

    Ok(())
}

#[laravel::test(app = taking_rs256)]
async fn an_rsa_key_registers_and_signs_in_where_rs256_is_listed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // Too short to be taken.
    assert_eq!(
        register(
            &mut browser,
            "passkey",
            &mut VirtualAuthenticator::rsa(1024)
        )
        .await,
        422
    );

    let mut key = VirtualAuthenticator::rsa(2048);
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    let mut passkey = sign_in_with(&app, |options| key.assert(options)).await;
    assert!(passkey.signed_in().await);

    Ok(())
}

/// The three ML-DSA sets listed ahead of ES256, preferred in that order.
fn taking_ml_dsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec![
            "ML-DSA-65".into(),
            "ML-DSA-44".into(),
            "ML-DSA-87".into(),
            "ES256".into(),
        ];
    })
    .create();
    app.freeze_second();
    app
}

/// ML-DSA-65 alone.
fn taking_ml_dsa_65() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ML-DSA-65".into()];
    })
    .create();
    app.freeze_second();
    app
}

/// The COSE numbers the options offer, in order.
fn offered(options: &Value) -> Vec<i64> {
    options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| param["alg"].as_i64().unwrap())
        .collect()
}

// Off by default: ML-DSA is offered only once the application lists it.
#[laravel::test(app = app)]
async fn an_ml_dsa_key_is_refused_unless_its_algorithm_is_listed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_eq!(offered(&options(&mut browser, "passkey").await), [-7, -8]);

    for mut key in [
        VirtualAuthenticator::ml_dsa(44),
        VirtualAuthenticator::ml_dsa(65),
        VirtualAuthenticator::ml_dsa(87),
    ] {
        // Beginning and confirming share the user's six form requests a
        // minute.
        app.travel(Duration::from_secs(61));
        assert_eq!(register(&mut browser, "passkey", &mut key).await, 422);
    }

    Ok(())
}

#[laravel::test(app = taking_ml_dsa)]
async fn ml_dsa_keys_are_offered_in_the_order_listed(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_eq!(
        offered(&options(&mut browser, "passkey").await),
        [-49, -48, -50, -7]
    );

    Ok(())
}

#[laravel::test(app = taking_ml_dsa)]
async fn an_ml_dsa_key_of_each_set_registers_and_signs_in(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    for mut key in [
        VirtualAuthenticator::ml_dsa(44),
        VirtualAuthenticator::ml_dsa(65),
        VirtualAuthenticator::ml_dsa(87),
    ] {
        app.travel(Duration::from_secs(61));
        assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

        // Twice, the count going up each time.
        for _ in 0..2 {
            let mut passkey = sign_in_with(&app, |options| key.assert(options)).await;
            passkey.last().assert_ok();
            assert!(passkey.signed_in().await);
        }
    }

    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'passkey'")
            .scalar::<i64>()
            .await?,
        Some(3)
    );

    Ok(())
}

#[laravel::test(app = taking_ml_dsa_65)]
async fn an_ml_dsa_key_of_a_set_not_listed_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_eq!(offered(&options(&mut browser, "passkey").await), [-49]);

    for mut key in [
        VirtualAuthenticator::ml_dsa(44),
        VirtualAuthenticator::ml_dsa(87),
        VirtualAuthenticator::new(),
    ] {
        app.travel(Duration::from_secs(61));
        assert_eq!(register(&mut browser, "passkey", &mut key).await, 422);
    }

    let mut key = VirtualAuthenticator::ml_dsa(65);
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    Ok(())
}

#[laravel::test(app = taking_ml_dsa_65)]
async fn an_ml_dsa_answer_is_checked_as_any_other(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::ml_dsa(65);
    let mut browser = signed_in(&app).await;
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    // From another origin.
    let mut elsewhere = sign_in_with(&app, |options| {
        key.assert_from(options, "https://evil.test")
    })
    .await;
    elsewhere.last().assert_status(422);
    assert!(!elsewhere.signed_in().await);

    // Signed over something else.
    let mut forged = sign_in_with(&app, |options| {
        let mut answer = key.assert(options);
        let mut data = URL_SAFE_NO_PAD
            .decode(answer["response"]["authenticatorData"].as_str().unwrap())
            .unwrap();
        data[36] ^= 1;
        answer["response"]["authenticatorData"] = json!(URL_SAFE_NO_PAD.encode(data));
        answer
    })
    .await;
    forged.last().assert_status(422);
    assert!(!forged.signed_in().await);

    assert!(
        sign_in_with(&app, |options| key.assert(options))
            .await
            .signed_in()
            .await
    );

    // A count that didn't go up.
    key.rewind_counter();
    let mut cloned = sign_in_with(&app, |options| key.assert(options)).await;
    cloned.last().assert_status(422);
    assert!(!cloned.signed_in().await);

    // A key that claims another origin from the start fails to register.
    let mut wrong = VirtualAuthenticator::ml_dsa(65).origin("https://evil.test");
    assert_eq!(register(&mut browser, "passkey", &mut wrong).await, 422);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_from_another_origin_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::new();
    let mut browser = signed_in(&app).await;
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    let mut elsewhere = sign_in_with(&app, |options| {
        key.assert_from(options, "https://evil.test")
    })
    .await;
    elsewhere.last().assert_status(422);
    assert!(!elsewhere.signed_in().await);

    // A key that claims another origin from the start fails to register.
    let mut wrong = VirtualAuthenticator::new().origin("https://evil.test");
    assert_eq!(register(&mut browser, "passkey", &mut wrong).await, 422);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_rewound_counter_looks_like_a_cloned_key(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::new();
    let mut browser = signed_in(&app).await;
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    assert!(
        sign_in_with(&app, |options| key.assert(options))
            .await
            .signed_in()
            .await
    );

    key.rewind_counter();
    let mut cloned = sign_in_with(&app, |options| key.assert(options)).await;
    cloned.last().assert_status(422);
    assert!(!cloned.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_synced_passkey_that_doesnt_count_signs_in_again(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::new().synced(true).counts(false);
    let mut browser = signed_in(&app).await;
    assert_eq!(register(&mut browser, "passkey", &mut key).await, 200);

    let meta = db::query!("SELECT meta FROM keyring_authenticators WHERE factor = 'passkey'")
        .scalar::<Value>()
        .await?
        .unwrap();
    assert_eq!(meta["backup_eligible"], true);
    assert_eq!(meta["backed_up"], true);

    for _ in 0..2 {
        assert!(
            sign_in_with(&app, |options| key.assert(options))
                .await
                .signed_in()
                .await
        );
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_key_added_directly_signs_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualAuthenticator::new();
    let added = key.add_to(id).await?;
    assert_eq!(added.factor, "passkey");
    assert_eq!(added.user, id);

    assert!(
        sign_in_with(&app, |options| key.assert(options))
            .await
            .signed_in()
            .await
    );
    let mut eddsa = VirtualAuthenticator::eddsa();
    let added = eddsa.add_to(id).await?;
    assert_eq!(added.factor, "passkey");
    assert!(
        sign_in_with(&app, |options| eddsa.assert(options))
            .await
            .signed_in()
            .await
    );

    Ok(())
}

/// The maker the application trusts, and one whose keys' certificates
/// an intermediate signs.
static MAKER: LazyLock<VirtualManufacturer> = LazyLock::new(VirtualManufacturer::new);
static LAYERED: LazyLock<VirtualManufacturer> =
    LazyLock::new(|| VirtualManufacturer::with(true, 30));

/// Security keys that have to show their maker vouched for them, with
/// this maker's root trusted.
fn attesting(maker: &VirtualManufacturer) -> Application {
    let root = maker.root.clone();
    let app = support::configure(move |keyring| {
        keyring.webauthn.security_keys = Some(KeyProfile {
            require_attestation: true,
            ..KeyProfile::security_keys()
        });
        keyring.webauthn.attestation_roots = vec![root];
    })
    .create();
    app.freeze_second();
    app
}

fn trusting_the_maker() -> Application {
    attesting(&MAKER)
}

fn trusting_the_layered_maker() -> Application {
    attesting(&LAYERED)
}

#[laravel::test(app = trusting_the_maker)]
async fn a_trusted_makers_keys_attest(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let mut key = MAKER.key(MODEL, AttestationFormat::Packed, None);
    assert_eq!(register(&mut browser, "security-key", &mut key).await, 200);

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
        row.try_get::<Option<String>>("aaguid")?.as_deref(),
        Some(MODEL)
    );

    // An older key, with no model.
    let mut u2f = MAKER.key(MODEL, AttestationFormat::FidoU2f, None);
    assert_eq!(register(&mut browser, "security-key", &mut u2f).await, 200);

    Ok(())
}

#[laravel::test(app = trusting_the_layered_maker)]
async fn a_makers_keys_attest_through_an_intermediate(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let mut key = LAYERED.key(MODEL, AttestationFormat::Packed, Some(false));
    assert_eq!(register(&mut browser, "security-key", &mut key).await, 200);

    Ok(())
}

#[laravel::test(app = trusting_the_maker)]
async fn keys_nobody_trusted_are_turned_away(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let stranger = VirtualManufacturer::new();
    let mut key = stranger.key(MODEL, AttestationFormat::Packed, None);
    assert_eq!(register(&mut browser, "security-key", &mut key).await, 422);

    let mut own = VirtualAuthenticator::new().self_attested();
    assert_eq!(register(&mut browser, "security-key", &mut own).await, 422);

    let mut plain = VirtualAuthenticator::new();
    assert_eq!(
        register(&mut browser, "security-key", &mut plain).await,
        422
    );

    Ok(())
}

/// Attested security keys, with every ML-DSA set listed too.
fn attesting_with_ml_dsa() -> Application {
    let root = MAKER.root.clone();
    let app = support::configure(move |keyring| {
        keyring.webauthn.security_keys = Some(KeyProfile {
            require_attestation: true,
            ..KeyProfile::security_keys()
        });
        keyring.webauthn.attestation_roots = vec![root];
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

// This crate checks an ML-DSA key's registration itself, with `none`
// attestation only (see the README's differences): where a factor has to
// see attestation, ML-DSA isn't offered, and a trusted maker's ML-DSA key
// that ignores the options is still turned away.
#[laravel::test(app = attesting_with_ml_dsa)]
async fn an_ml_dsa_key_isnt_taken_where_attestation_is_required(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let model = *uuid::Uuid::parse_str(MODEL).unwrap().as_bytes();

    assert_eq!(offered(&options(&mut browser, "security-key").await), [-7]);
    assert_eq!(
        offered(&options(&mut browser, "passkey").await),
        [-7, -48, -49, -50]
    );
    app.travel(Duration::from_secs(61));

    let mut key = VirtualAuthenticator::ml_dsa(65)
        .aaguid(model)
        .attested_by(&MAKER, AttestationFormat::Packed);
    assert_eq!(register(&mut browser, "security-key", &mut key).await, 422);

    let mut es256 = MAKER.key(MODEL, AttestationFormat::Packed, None);
    assert_eq!(
        register(&mut browser, "security-key", &mut es256).await,
        200
    );

    Ok(())
}

#[laravel::test(app = taking_ml_dsa_65)]
async fn an_ml_dsa_registration_without_an_attestation_statement_is_refused(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let mut key = VirtualAuthenticator::ml_dsa(65);
    let options = options(&mut browser, "passkey").await;

    let mut answer = key.register(&options);
    let object = URL_SAFE_NO_PAD
        .decode(answer["response"]["attestationObject"].as_str().unwrap())
        .unwrap();
    let Cbor::Map(mut object) = serde_cbor_2::from_slice::<Cbor>(&object).unwrap() else {
        panic!("an attestation object is a map");
    };
    assert!(object.remove(&Cbor::Text("attStmt".into())).is_some());
    answer["response"]["attestationObject"] =
        json!(URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&Cbor::Map(object)).unwrap()));

    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": answer }),
        )
        .await
        .assert_status(422);

    Ok(())
}

/// An ML-DSA-65 key stored as the user's passkey, as though it was added
/// while the application listed ML-DSA-65, whatever it lists now.
async fn stored_ml_dsa_65(app: &Application, user: i64) -> laravel::Result<VirtualAuthenticator> {
    let mut key = VirtualAuthenticator::ml_dsa(65);
    let mut stored = support::passkey::VirtualPasskey::new();
    let handle = stored.record_for(user).await?.user_handle;
    let rp_id = Browser::new(app, "Options")
        .get("/login/passkey/options")
        .await
        .json()["options"]["rpId"]
        .as_str()
        .unwrap()
        .to_owned();

    // What the key sends as it registers: its credential ID and public key.
    let answer = key.register(&json!({
        "rp": { "id": rp_id },
        "user": { "id": URL_SAFE_NO_PAD.encode(&handle) },
        "challenge": URL_SAFE_NO_PAD.encode([0; 32]),
    }));
    let object = URL_SAFE_NO_PAD
        .decode(answer["response"]["attestationObject"].as_str().unwrap())
        .unwrap();
    let Cbor::Map(object) = serde_cbor_2::from_slice::<Cbor>(&object).unwrap() else {
        panic!("an attestation object is a map");
    };
    let Some(Cbor::Bytes(data)) = object.get(&Cbor::Text("authData".into())) else {
        panic!("an attestation object has authenticator data");
    };
    let length = usize::from(u16::from_be_bytes([data[53], data[54]]));
    stored.credential_id = data[55..55 + length].to_vec();
    let public_key = data[55 + length..].to_vec();

    stored
        .add_with(user, |record| record.public_key = public_key)
        .await?;

    Ok(key)
}

#[laravel::test(app = taking_ml_dsa_65)]
async fn a_stored_ml_dsa_key_signs_in_while_its_algorithm_is_listed(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = stored_ml_dsa_65(&app, id).await?;

    let mut passkey = sign_in_with(&app, |options| key.assert(options)).await;
    passkey.last().assert_ok();
    assert!(passkey.signed_in().await);

    Ok(())
}

// As the PHP and Go packages: taking an algorithm out of
// `webauthn.algorithms` turns away the keys already added with it.
#[laravel::test(app = app)]
async fn a_stored_ml_dsa_key_cant_sign_in_once_its_algorithm_is_removed(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = stored_ml_dsa_65(&app, id).await?;

    let mut passkey = sign_in_with(&app, |options| key.assert(options)).await;
    passkey.last().assert_status(422);
    assert!(!passkey.signed_in().await);

    Ok(())
}

#[test]
#[should_panic(expected = "ML-DSA comes at level 44, 65 or 87, not 128")]
fn ml_dsa_comes_at_three_levels() {
    VirtualAuthenticator::ml_dsa(128);
}

fn replace_registered_cose_key(answer: &mut Value, cose_key: &[u8]) {
    let object = URL_SAFE_NO_PAD
        .decode(answer["response"]["attestationObject"].as_str().unwrap())
        .unwrap();
    let Cbor::Map(mut object) = serde_cbor_2::from_slice::<Cbor>(&object).unwrap() else {
        panic!("an attestation object is a map");
    };
    let Some(Cbor::Bytes(auth_data)) = object.get(&Cbor::Text("authData".into())) else {
        panic!("an attestation object has authenticator data");
    };
    let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    let mut replaced = auth_data[..55 + cred_len].to_vec();
    replaced.extend_from_slice(cose_key);
    object.insert(Cbor::Text("authData".into()), Cbor::Bytes(replaced));
    answer["response"]["attestationObject"] =
        json!(URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&Cbor::Map(object)).unwrap()));
}

#[laravel::test(app = app)]
async fn malformed_eddsa_cose_keys_are_refused_at_registration(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // Ed448 (crv = 7), wrong x length (31 bytes), non-canonical y (p = 2^255 - 19),
    // small-order point (all zeros), and duplicate CBOR map key in COSE key.
    let mut non_canonical = [0xff_u8; 32];
    non_canonical[0] = 0xed;
    non_canonical[31] = 0x7f;

    let mut ed448 = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x07, 0x21, 0x58, 0x20];
    ed448.extend_from_slice(&[7; 32]);

    let mut short_x = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x1f];
    short_x.extend_from_slice(&[7; 31]);

    let mut non_canonical_key = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    non_canonical_key.extend_from_slice(&non_canonical);

    let mut small_order = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    small_order.extend_from_slice(&[0; 32]);

    let mut duplicate_map_key = vec![
        0xa5, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x20, 0x06, 0x21, 0x58, 0x20,
    ];
    duplicate_map_key.extend_from_slice(&[7; 32]);

    for (label, bad_cose) in [
        ("ed448", ed448),
        ("short x", short_x),
        ("non-canonical", non_canonical_key),
        ("small order", small_order),
        ("duplicate map key", duplicate_map_key),
    ] {
        app.travel(Duration::from_secs(61));
        let opts = options(&mut browser, "passkey").await;
        let mut key = VirtualAuthenticator::eddsa();
        let mut answer = key.register(&opts);
        replace_registered_cose_key(&mut answer, &bad_cose);

        let response = browser
            .post(
                "/user/authenticators/passkey/confirm",
                json!({ "credential": answer }),
            )
            .await;
        assert_eq!(response.status(), 422, "expected 422 for {label}");
    }

    Ok(())
}

#[laravel::test(app = trusting_the_maker)]
async fn an_eddsa_key_attests_with_packed_attestation(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let model = *uuid::Uuid::parse_str(MODEL).unwrap().as_bytes();

    // EdDSA is offered even when attestation is required.
    assert_eq!(
        offered(&options(&mut browser, "security-key").await),
        [-7, -8]
    );

    let mut key = VirtualAuthenticator::eddsa()
        .aaguid(model)
        .attested_by(&MAKER, AttestationFormat::Packed);
    assert_eq!(register(&mut browser, "security-key", &mut key).await, 200);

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
        row.try_get::<Option<String>>("aaguid")?.as_deref(),
        Some(MODEL)
    );

    // Signs in on the challenge page as a hardware-attested second factor.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let challenge = next.get("/login/challenge").await;
    challenge.assert_ok();
    let opts = challenge.json()["props"]["challenge"]["options"].clone();
    next.post(
        "/login/challenge/security-key",
        json!({ "credential": key.assert(&opts) }),
    )
    .await
    .assert_ok();
    assert!(next.signed_in().await);

    // Untrusted root, self-attested, unattested, and tampered packed sig are refused.
    app.travel(Duration::from_secs(61));
    let stranger = VirtualManufacturer::new();
    let mut untrusted = VirtualAuthenticator::eddsa()
        .aaguid(model)
        .attested_by(&stranger, AttestationFormat::Packed);
    assert_eq!(
        register(&mut browser, "security-key", &mut untrusted).await,
        422
    );

    let mut self_attested = VirtualAuthenticator::eddsa().self_attested();
    assert_eq!(
        register(&mut browser, "security-key", &mut self_attested).await,
        422
    );

    let mut plain = VirtualAuthenticator::eddsa();
    assert_eq!(
        register(&mut browser, "security-key", &mut plain).await,
        422
    );

    app.travel(Duration::from_secs(61));
    let opts = options(&mut browser, "security-key").await;
    let mut tampered = VirtualAuthenticator::eddsa()
        .aaguid(model)
        .attested_by(&MAKER, AttestationFormat::Packed);
    let mut answer = tampered.register(&opts);
    let raw_obj = URL_SAFE_NO_PAD
        .decode(answer["response"]["attestationObject"].as_str().unwrap())
        .unwrap();
    let Cbor::Map(mut obj) = serde_cbor_2::from_slice::<Cbor>(&raw_obj).unwrap() else {
        panic!("attestation object is a map");
    };
    if let Some(Cbor::Map(stmt)) = obj.get_mut(&Cbor::Text("attStmt".into()))
        && let Some(Cbor::Bytes(sig)) = stmt.get_mut(&Cbor::Text("sig".into()))
    {
        sig[0] ^= 0xff;
    }
    answer["response"]["attestationObject"] =
        json!(URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&Cbor::Map(obj)).unwrap()));
    browser
        .post(
            "/user/authenticators/security-key/confirm",
            json!({ "credential": answer }),
        )
        .await
        .assert_status(422);

    Ok(())
}

#[laravel::test(app = trusting_the_layered_maker)]
async fn an_eddsa_key_attests_through_an_intermediate(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    let model = *uuid::Uuid::parse_str(MODEL).unwrap().as_bytes();

    let mut key = VirtualAuthenticator::eddsa()
        .aaguid(model)
        .attested_by(&LAYERED, AttestationFormat::Packed);
    assert_eq!(register(&mut browser, "security-key", &mut key).await, 200);

    Ok(())
}
