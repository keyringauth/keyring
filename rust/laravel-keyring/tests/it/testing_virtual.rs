//! `VirtualAuthenticator` and `VirtualManufacturer`: software keys that
//! answer Keyring's options with real signed responses, as the PHP
//! package's.

use crate::support;

use std::sync::LazyLock;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::config::KeyProfile;
use laravel_keyring::testing::{AttestationFormat, VirtualAuthenticator, VirtualManufacturer};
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

// This crate can't check Ed25519 signatures (see the README's differences),
// so an EdDSA key is never offered, and never added.
#[laravel::test(app = app)]
async fn an_eddsa_key_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut key = VirtualAuthenticator::eddsa();

    let mut browser = signed_in(&app).await;
    let options = options(&mut browser, "passkey").await;
    assert!(
        !options["pubKeyCredParams"]
            .as_array()
            .unwrap()
            .contains(&json!({ "type": "public-key", "alg": -8 }))
    );
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.register(&options) }),
        )
        .await
        .assert_status(422);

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
    assert!(VirtualAuthenticator::eddsa().add_to(id).await.is_err());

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
