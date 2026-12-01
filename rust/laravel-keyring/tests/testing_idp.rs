//! `FakeIdentityProvider`: Google, Microsoft, GitHub and any OpenID Connect
//! provider, answering through laravel-rust's HTTP client fake with really
//! signed ID tokens, as the PHP package's.

mod support;

use std::panic::AssertUnwindSafe;
use std::sync::{Mutex, PoisonError};

use laravel::Application;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use laravel_keyring::testing::{
    self, AuthenticatorFactory, FakeIdentityProvider, SigningAlgorithm,
};

use self::support::{Browser, user};

const EMAIL: &str = "taylor@example.test";

/// The subjects each accepted identity was for: the tests run side by
/// side, each with subjects of its own.
static ACCEPTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

async fn accepted(
    event: laravel::event::Event<laravel_keyring::events::ProviderIdentityAccepted<support::User>>,
) -> laravel::Result<()> {
    ACCEPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(event.identity.subject.clone());

    Ok(())
}

fn accepted_for(subject: &str) -> bool {
    ACCEPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|accepted| accepted == subject)
}

fn with(provider: &FakeIdentityProvider, name: &str) -> Application {
    let provider = provider.provider(name);
    let app = support::configure(move |keyring: &mut KeyringConfig| {
        keyring.features.sso = true;
        keyring.sso.providers.push(provider);
    })
    .with_events(|events, _| {
        events.listen(accepted);
    })
    .create();
    app.freeze_second();
    app
}

fn oidc() -> Application {
    with(&FakeIdentityProvider::default(), "fake")
}

fn google() -> Application {
    with(&FakeIdentityProvider::google(), "google")
}

fn microsoft() -> Application {
    with(
        &FakeIdentityProvider::microsoft("common", None),
        "microsoft",
    )
}

fn github() -> Application {
    with(&FakeIdentityProvider::github(), "github")
}

/// Where Keyring sends the browser to sign in at the provider.
async fn redirect(browser: &mut Browser<'_>, provider: &str) -> String {
    browser
        .get(&format!("/auth/{provider}/redirect"))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A browser that went to the provider and came back approved.
async fn signed_in_through<'a>(
    app: &'a Application,
    idp: &FakeIdentityProvider,
    provider: &str,
) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser");
    let url = redirect(&mut browser, provider).await;
    browser.get(&idp.approve(&url)).await;

    browser
}

#[laravel::test(app = oidc)]
async fn an_oidc_provider_signs_in_its_default_user(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso_default().create_for(id).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();

    let mut browser = signed_in_through(&app, &idp, "fake").await;
    assert!(browser.signed_in().await);
    assert!(accepted_for("248289761001"));
    assert_eq!(idp.discovery_fetches(), 1);
    assert_eq!(idp.key_fetches(), 1);
    assert_eq!(
        idp.authenticated_at(),
        Some(laravel::now().timestamp().as_second())
    );

    Ok(())
}

#[laravel::test(app = oidc)]
async fn an_account_nobody_linked_signs_nobody_in(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();

    let mut browser = signed_in_through(&app, &idp, "fake").await;
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = google)]
async fn google_signs_in_whoever_it_says(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso("google", "google-42", "https://accounts.google.com", None)
        .create_for(id)
        .await?;
    let google = FakeIdentityProvider::google();
    google.serve().sign_in(json!({ "sub": "google-42" }));

    let mut browser = signed_in_through(&app, &google, "google").await;
    assert!(browser.signed_in().await);
    assert!(accepted_for("google-42"));

    Ok(())
}

#[laravel::test(app = microsoft)]
async fn microsoft_signs_in_from_its_tenant(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let microsoft = FakeIdentityProvider::microsoft("common", None);
    AuthenticatorFactory::sso("microsoft", "ms-42", &microsoft.token_issuer(), None)
        .create_for(id)
        .await?;
    microsoft.serve().sign_in(json!({ "sub": "ms-42" }));

    let mut browser = signed_in_through(&app, &microsoft, "microsoft").await;
    assert!(browser.signed_in().await);
    assert!(accepted_for("ms-42"));

    Ok(())
}

#[laravel::test(app = github)]
async fn github_says_who_signed_in_through_its_api(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso("github", "7001", "https://github.com", None)
        .create_for(id)
        .await?;
    let github = FakeIdentityProvider::github();
    github
        .serve()
        .sign_in(json!({ "id": 7001, "login": "otwell" }));

    let mut browser = signed_in_through(&app, &github, "github").await;
    assert!(browser.signed_in().await);
    assert!(accepted_for("7001"));
    assert!(
        github
            .sent()
            .iter()
            .any(|request| request.url() == "https://api.github.com/user")
    );

    Ok(())
}

#[laravel::test(app = oidc)]
async fn tokens_keyring_refuses_sign_nobody_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso_default().create_for(id).await?;

    let refusals: [fn(&FakeIdentityProvider); 5] = [
        |idp| {
            idp.expired();
        },
        |idp| {
            idp.unsigned();
        },
        |idp| {
            idp.signed_with_public_key_as_secret();
        },
        |idp| {
            idp.signed_with_unpublished_key();
        },
        |idp| {
            idp.with_claims(json!({ "aud": "someone-else" }));
        },
    ];

    for refuse in refusals {
        let idp = FakeIdentityProvider::default();
        idp.serve();
        refuse(&idp);

        let mut browser = signed_in_through(&app, &idp, "fake").await;
        assert!(!browser.signed_in().await);
    }

    Ok(())
}

#[laravel::test(app = oidc)]
async fn a_failed_exchange_or_a_refusal_signs_nobody_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso_default().create_for(id).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();

    let mut browser = Browser::new(&app, "Browser");
    let url = redirect(&mut browser, "fake").await;
    browser.get(&idp.deny(&url, "access_denied")).await;
    assert!(!browser.signed_in().await);

    idp.fail_exchange(400, "invalid_grant");
    let mut browser = signed_in_through(&app, &idp, "fake").await;
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = oidc)]
async fn a_rotated_key_is_read_again(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso_default().create_for(id).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();

    assert!(
        signed_in_through(&app, &idp, "fake")
            .await
            .signed_in()
            .await
    );
    assert_eq!(idp.key_fetches(), 1);

    idp.rotate_keys(true);
    assert_eq!(idp.jwks().len(), 1);
    assert!(
        signed_in_through(&app, &idp, "fake")
            .await
            .signed_in()
            .await
    );
    assert_eq!(idp.key_fetches(), 2);

    Ok(())
}

fn rs256() -> Application {
    with(
        &FakeIdentityProvider::oidc("https://rsa.idp.test", SigningAlgorithm::Ps256),
        "fake",
    )
}

#[laravel::test(app = rs256)]
async fn it_signs_with_pss_too(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso("fake", "248289761001", "https://rsa.idp.test", None)
        .create_for(id)
        .await?;
    let idp = FakeIdentityProvider::oidc("https://rsa.idp.test", SigningAlgorithm::Ps256);
    idp.serve();

    assert!(
        signed_in_through(&app, &idp, "fake")
            .await
            .signed_in()
            .await
    );
    assert_eq!(idp.jwks()[0]["kty"], "RSA");

    Ok(())
}

#[laravel::test(app = oidc)]
async fn it_refuses_an_authorization_request_that_isnt_its_own(
    app: Application,
) -> laravel::Result<()> {
    let _ = &app;
    let idp = FakeIdentityProvider::default();

    let refused = std::panic::catch_unwind(AssertUnwindSafe(|| {
        idp.approve("https://elsewhere.test/authorize?state=x");
    }));
    assert!(refused.is_err());

    let refused = std::panic::catch_unwind(AssertUnwindSafe(|| {
        idp.approve("https://idp.test/authorize?response_type=token");
    }));
    assert!(refused.is_err());

    Ok(())
}

#[laravel::test(app = oidc)]
async fn a_faked_sso_skips_the_provider(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso("fake", "faked-sso", "https://idp.test", None)
        .create_for(id)
        .await?;
    let idp = FakeIdentityProvider::default();
    idp.serve().sign_in(json!({ "sub": "faked-sso" }));
    let fake = testing::fake(&app);
    fake.pass(["sso"]);

    let mut browser = signed_in_through(&app, &idp, "fake").await;
    assert!(browser.signed_in().await);
    assert!(!accepted_for("faked-sso"));
    fake.assert_verified("sso");

    // Failed, the provider's word counts for nothing.
    fake.fail(["sso"]);
    let mut browser = signed_in_through(&app, &idp, "fake").await;
    assert!(!browser.signed_in().await);
    fake.assert_failed("sso");

    Ok(())
}
