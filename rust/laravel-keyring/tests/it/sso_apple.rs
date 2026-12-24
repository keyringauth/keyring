//! Sign in with Apple: its form post, tied to the browser that started the
//! sign in by a cookie of its own, and what Apple does its own way, against
//! the fake Apple, as the PHP package's `AppleTest`.

use crate::support;

use std::cell::RefCell;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use laravel::Application;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::{Apple, Identity, SsoFreshness, SsoProvider, bindings};
use laravel_keyring::testing::{AuthenticatorFactory, FakeIdentityProvider};
use serde_json::{Map, Value, json};

use self::support::{Browser, PASSWORD, user};

pub(crate) const EMAIL: &str = "taylor@example.test";

thread_local! {
    /// The fake Apple whose key the test's application signs with: each
    /// test runs on a thread of its own.
    static APPLE: RefCell<Option<FakeIdentityProvider>> = const { RefCell::new(None) };
}

/// Every identity accepted, for the tests to find theirs by subject: they
/// run side by side, each with subjects of its own.
static ACCEPTED: Mutex<Vec<Identity>> = Mutex::new(Vec::new());

async fn accepted(
    event: laravel::event::Event<laravel_keyring::events::ProviderIdentityAccepted<support::User>>,
) -> laravel::Result<()> {
    ACCEPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(event.identity.clone());

    Ok(())
}

pub(crate) fn accepted_as(subject: &str) -> Vec<Identity> {
    ACCEPTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|identity| identity.subject == subject)
        .cloned()
        .collect()
}

fn with_apple(change: impl FnOnce(&mut SsoProvider) + 'static) -> Application {
    built(change, |_| {}, |builder| builder)
}

/// The application with the fake Apple as `apple`, changed, with Keyring's
/// config changed, and built further.
pub(crate) fn built(
    change: impl FnOnce(&mut SsoProvider) + 'static,
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    build: impl FnOnce(
        laravel::foundation::ApplicationBuilder,
    ) -> laravel::foundation::ApplicationBuilder,
) -> Application {
    let apple = FakeIdentityProvider::apple();
    let mut provider = apple.provider("apple");
    change(&mut provider);
    APPLE.with(|held| *held.borrow_mut() = Some(apple));

    let app = build(
        support::configure(move |config: &mut KeyringConfig| {
            config.features.sso = true;
            config.sso.providers.push(provider);
            keyring(config);
        })
        .with_events(|events, _| {
            events.listen(accepted);
        }),
    )
    .create();
    app.freeze_second();
    app
}

pub(crate) fn apple_app() -> Application {
    with_apple(|_| {})
}

/// The application, with a key the fake Apple didn't make.
fn another_key() -> Application {
    let other = FakeIdentityProvider::apple().private_key();

    with_apple(move |provider| {
        provider
            .options
            .insert("private_key".to_owned(), Value::String(other));
    })
}

fn only_email() -> Application {
    with_apple(|provider| provider.scopes = Some(vec!["email".to_owned()]))
}

/// The fake Apple, serving.
pub(crate) fn apple() -> FakeIdentityProvider {
    let apple = APPLE.with(|held| held.borrow().clone().expect("the app was made with Apple"));
    apple.serve();

    apple
}

/// The binding cookie the browser was given last: its name, which ends in
/// part of the sign in's state, and value.
pub(crate) fn binding(browser: &Browser<'_>) -> Option<(String, String)> {
    browser
        .cookies()
        .into_iter()
        .rfind(|(name, _)| name.contains(&format!("{}_", bindings::COOKIE)))
}

/// A subject of the test's own, linked to a user of its own.
pub(crate) async fn linked(apple: &FakeIdentityProvider, subject: &str) -> laravel::Result<()> {
    let id = user(&format!("{subject}@example.test")).await?;
    AuthenticatorFactory::sso("apple", subject, Apple::ISSUER, None)
        .create_for(id)
        .await?;
    apple.sign_in(json!({ "sub": subject }));

    Ok(())
}

/// Click "Sign in with Apple": where the browser is sent. It holds the
/// binding cookie after.
pub(crate) async fn start(browser: &mut Browser<'_>) -> String {
    browser.get("/auth/apple/redirect").await.assert_ok().json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Apple posting back what `approve()` or `deny()` gave, from a browser
/// that holds this binding cookie, and nothing else: the session cookie
/// isn't sent with a cross-site `POST`.
pub(crate) async fn post(
    app: &Application,
    callback: &str,
    cookie: Option<&(String, String)>,
) -> TestResponse {
    let url = url::Url::parse(callback).expect("a URL");
    let fields: Map<String, Value> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
        .collect();
    // As a browser sends it from Apple's page: cross-site, with no CSRF
    // token, which the route doesn't ask for.
    let mut request = app
        .post(url.path())
        .header("origin", "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .form(fields);

    if let Some((name, value)) = cookie {
        request = request.cookie(name, value);
    }

    request.await
}

/// Where the `POST` sends the browser on to, as a path.
pub(crate) fn location(response: &TestResponse) -> String {
    response.assert_status(303);
    let location = response.header("location").expect("a Location");
    let url = url::Url::parse(location).expect("a URL");

    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

/// Sign in at Apple and come back through the `POST`, as the browser that
/// started it: what the callback answers.
pub(crate) async fn signed_in_at_apple<'b>(
    browser: &'b mut Browser<'_>,
    app: &Application,
    apple: &FakeIdentityProvider,
) -> &'b TestResponse {
    let url = start(browser).await;
    let cookie = binding(browser);
    let posted = post(app, &apple.approve(&url), cookie.as_ref()).await;
    let to = location(&posted);

    browser.get(&to).await
}

#[laravel::test(app = apple_app)]
async fn the_user_is_sent_with_a_form_post_a_state_and_a_nonce_and_no_pkce(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();
    let mut browser = Browser::new(&app, "Browser");

    let url = start(&mut browser).await;
    let query: Map<String, Value> = url::Url::parse(&url)
        .expect("a URL")
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
        .collect();

    assert!(url.starts_with("https://appleid.apple.com/auth/authorize?"));
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["response_mode"], "form_post");
    assert_eq!(query["client_id"], FakeIdentityProvider::CLIENT_ID);
    assert_eq!(query["scope"], "name email");
    assert_eq!(
        query["redirect_uri"]
            .as_str()
            .map(|uri| uri.ends_with("/auth/apple/callback")),
        Some(true)
    );
    assert_eq!(query["state"].as_str().map(str::len), Some(43));
    assert_eq!(query["nonce"].as_str().map(str::len), Some(43));
    for absent in [
        "code_challenge",
        "code_challenge_method",
        "login_hint",
        "claims",
        "max_age",
        "prompt",
    ] {
        assert!(!query.contains_key(absent), "{absent}");
    }

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_browser_gets_a_cookie_only_the_callback_is_sent_from_any_site(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();
    let mut browser = Browser::new(&app, "Browser");
    browser.get("/auth/apple/redirect").await.assert_ok();

    let (name, value) = binding(&browser).expect("the binding cookie");
    let header = browser
        .last()
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&format!("{name}=")))
        .expect("the binding cookie")
        .to_owned();
    let cookie = cookie::Cookie::parse(header).expect("a cookie");

    assert!(name.starts_with("sso_binding_") && name.len() == "sso_binding_".len() + 16);
    assert_eq!(value.len(), 43);
    assert_eq!(cookie.same_site(), Some(cookie::SameSite::None));
    assert_eq!(cookie.secure(), Some(true));
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.path(), Some("/auth/apple/callback"));
    assert_eq!(cookie.domain(), None);
    assert!(
        cookie
            .max_age()
            .is_some_and(|age| age.whole_seconds() > 0 && age.whole_seconds() <= 600)
    );

    Ok(())
}

fn https() -> Application {
    let apple = FakeIdentityProvider::apple();
    let provider = apple.provider("apple");
    APPLE.with(|held| *held.borrow_mut() = Some(apple));

    support::configure(move |keyring: &mut KeyringConfig| {
        keyring.features.sso = true;
        keyring.sso.providers.push(provider);
    })
    .with_envs([("APP_URL", "https://app.example.test")])
    .create()
}

#[laravel::test(app = https)]
async fn the_cookie_has_the_prefix_a_page_over_plain_http_cant_set_on_https(
    _app: Application,
) -> laravel::Result<()> {
    let hash = {
        use sha2::Digest;

        hex::encode(sha2::Sha256::digest(b"state"))
    };

    assert_eq!(
        bindings::cookie_name("state"),
        format!("__Secure-sso_binding_{}", &hash[..16])
    );

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_linked_user_signs_in_through_the_post_and_back(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.round-trip").await?;
    let mut browser = Browser::new(&app, "Browser");

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_post_sends_the_browser_on_with_a_one_time_key_and_nothing_it_posted(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let callback = apple.approve(&url);
    let cookie = binding(&browser);

    let posted = post(&app, &callback, cookie.as_ref()).await;
    let to = location(&posted);
    let code = url::Url::parse(&callback)
        .expect("a URL")
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, code)| code.into_owned())
        .unwrap_or_default();

    let key = to
        .strip_prefix("/auth/apple/callback?resume=")
        .expect("the key");
    assert_eq!(key.len(), 43);
    assert!(!to.contains(&code));
    // The session isn't started for it, so the browser keeps its own.
    assert_eq!(posted.headers().get_all("set-cookie").iter().count(), 0);
    // Where the CSRF check runs, the same cross-site POST is refused.
    app.post("/logout")
        .header("origin", "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .form(json!({}))
        .await
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_cookie_is_taken_back_once_the_browser_comes_back(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.taken-back").await?;
    let mut browser = Browser::new(&app, "Browser");

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();

    assert_eq!(binding(&browser), None);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_post_without_the_cookie_the_sign_in_was_started_with_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.no-cookie").await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;

    let posted = post(&app, &apple.approve(&url), None).await;
    let to = location(&posted);

    assert_eq!(to, "/auth/apple/callback");
    browser
        .get(&to)
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.email.0",
            "We couldn't sign you in with Apple. Please try again.",
        );
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_post_with_another_browsers_cookie_is_refused(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.their-cookie").await?;
    let mut browser = Browser::new(&app, "Browser");
    let mut theirs = Browser::new(&app, "Theirs");
    let url = start(&mut browser).await;
    start(&mut theirs).await;
    let their_cookie = binding(&theirs);

    let posted = post(&app, &apple.approve(&url), their_cookie.as_ref()).await;
    let to = location(&posted);

    assert_eq!(to, "/auth/apple/callback");
    browser.get(&to).await.assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_key_brought_back_with_another_browsers_cookie_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.key-their-cookie").await?;
    let mut browser = Browser::new(&app, "Browser");
    let mut theirs = Browser::new(&app, "Theirs");
    let url = start(&mut browser).await;
    start(&mut theirs).await;
    let cookie = binding(&browser);
    let their_cookie = binding(&theirs).unwrap_or_default();

    let posted = post(&app, &apple.approve(&url), cookie.as_ref()).await;
    let to = location(&posted);
    browser.drop_cookie(&cookie.unwrap_or_default().0);
    browser.hold(&their_cookie.0, &their_cookie.1);

    browser.get(&to).await.assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_key_works_once(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.once").await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let cookie = binding(&browser).unwrap_or_default();
    let posted = post(&app, &apple.approve(&url), Some(&cookie)).await;
    let to = location(&posted);

    // Another browser with the same session and cookie, as a replay.
    let mut replay = Browser::new(&app, "Browser");
    for (name, value) in browser.cookies() {
        replay.hold(&name, &value);
    }

    browser.get(&to).await.assert_ok();
    replay.get(&to).await.assert_unprocessable();

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_states_post_is_held_once(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let cookie = binding(&browser);
    let callback = apple.approve(&url);

    let first = post(&app, &callback, cookie.as_ref()).await;
    assert!(location(&first).contains("resume="));

    let again = post(&app, &callback, cookie.as_ref()).await;
    assert_eq!(location(&again), "/auth/apple/callback");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_key_that_has_expired_is_refused(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.expired-key").await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let cookie = binding(&browser);
    let posted = post(&app, &apple.approve(&url), cookie.as_ref()).await;
    let to = location(&posted);

    app.travel(bindings::HOLD_FOR + Duration::from_secs(1));

    browser.get(&to).await.assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_key_it_never_gave_or_too_long_to_be_one_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.unknown-key").await?;

    for key in ["a".repeat(43), "a".repeat(65)] {
        let mut browser = Browser::new(&app, "Browser");
        start(&mut browser).await;

        browser
            .get(&format!("/auth/apple/callback?resume={key}"))
            .await
            .assert_unprocessable();
        assert!(!browser.signed_in().await);
    }

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_code_and_state_sent_straight_to_the_callback_are_refused(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.straight").await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let callback = url::Url::parse(&apple.approve(&url)).expect("a URL");

    browser
        .get(&format!(
            "{}?{}",
            callback.path(),
            callback.query().unwrap_or_default()
        ))
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn an_attackers_own_sign_in_cant_finish_in_another_browser_with_their_cookie_planted(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.attacker").await?;
    let mut attacker = Browser::new(&app, "Attacker");
    let url = start(&mut attacker).await;
    let theirs = binding(&attacker).unwrap_or_default();
    let callback = apple.approve(&url);

    // The victim's browser posts it, holding the attacker's cookie, and
    // comes back with its own session, which has no such state.
    let mut victim = Browser::new(&app, "Victim");
    victim.get("/login").await;
    victim.hold(&theirs.0, &theirs.1);
    let posted = post(&app, &callback, Some(&theirs)).await;
    let to = location(&posted);

    victim.get(&to).await.assert_unprocessable();
    assert!(!victim.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_code_from_another_sign_in_cant_finish_one_even_with_its_state_and_cookie(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.swapped").await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let cookie = binding(&browser);
    let mut other = Browser::new(&app, "Other");
    let other_url = start(&mut other).await;
    let field = |callback: &str, name: &str| {
        url::Url::parse(callback)
            .expect("a URL")
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    };
    let other_code = field(&apple.approve(&other_url), "code");
    let callback = apple.approve(&url);
    let swapped = callback.replace(&field(&callback, "code"), &other_code);

    let posted = post(&app, &swapped, cookie.as_ref()).await;
    let to = location(&posted);

    browser.get(&to).await.assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_user_who_cancelled_at_apple_goes_back_quietly(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let cookie = binding(&browser);

    let posted = post(
        &app,
        &apple.deny(&url, "user_cancelled_authorize"),
        cookie.as_ref(),
    )
    .await;
    let to = location(&posted);

    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "sso-cancelled");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_post_isnt_there_for_a_provider_that_isnt_configured(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();

    // Only the GET callback matches the path, as the PHP package's route
    // pattern only takes the configured names.
    app.post("/auth/nobody/callback")
        .form(json!({}))
        .await
        .assert_status(405);
    app.post("/auth/nobody/notifications")
        .json(json!({}))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn an_account_at_apple_links_through_the_post_and_back(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    apple.sign_in(json!({ "sub": "apple.link" }));
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": "apple", "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let cookie = binding(&browser);
    let posted = post(&app, &apple.approve(&url), cookie.as_ref()).await;
    let to = location(&posted);

    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticator-added")
        .assert_json_path("authenticator.provider", "apple");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_subject_address_and_only_the_first_time_the_name_come_back(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.first-time").await?;
    let mut first = Browser::new(&app, "First");
    signed_in_at_apple(&mut first, &app, &apple)
        .await
        .assert_ok();
    let mut second = Browser::new(&app, "Second");
    signed_in_at_apple(&mut second, &app, &apple)
        .await
        .assert_ok();

    let identities = accepted_as("apple.first-time");
    let (first, second) = (&identities[0], &identities[1]);

    assert_eq!(first.issuer, "https://appleid.apple.com");
    assert_eq!(first.email.as_deref(), Some("taylor@example.com"));
    assert!(first.email_verified);
    assert_eq!(first.name.as_deref(), Some("Taylor Otwell"));
    assert_eq!(
        first.claims["user"],
        json!({ "name": { "firstName": "Taylor", "lastName": "Otwell" }, "email": "taylor@example.com" })
    );
    assert_eq!(first.claims["email_verified"], json!(true));
    assert_eq!(first.claims["is_private_email"], json!(false));
    assert_eq!(first.auth_time, None);
    assert_eq!(second.name, None);
    assert!(!second.claims.contains_key("user"));

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_sign_in_without_an_address_links_and_signs_in_by_the_subject_alone(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.no-address").await?;
    apple.sign_in(json!({ "email": null }));
    let mut browser = Browser::new(&app, "Browser");

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    let identity = &accepted_as("apple.no-address")[0];
    assert_eq!(identity.email, None);
    assert!(!identity.email_verified);
    assert_eq!(identity.claims["is_private_email"], json!(false));

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_name_is_handed_to_the_sign_in_it_came_with(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.named").await?;
    apple.named("Tay", "O");
    let mut browser = Browser::new(&app, "Browser");

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();

    assert_eq!(accepted_as("apple.named")[0].name.as_deref(), Some("Tay O"));

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_private_relay_address_is_verified_and_private(app: Application) -> laravel::Result<()> {
    let apple = apple();

    for (subject, private) in [
        ("apple.relay-string", json!("true")),
        ("apple.relay-bool", json!(true)),
        ("apple.relay-unsaid", Value::Null),
    ] {
        linked(&apple, subject).await?;
        apple.sign_in(json!({
            "email": "x7kq2m9p4d@privaterelay.appleid.com",
            "is_private_email": private,
        }));
        let mut browser = Browser::new(&app, "Browser");
        signed_in_at_apple(&mut browser, &app, &apple)
            .await
            .assert_ok();

        let identity = &accepted_as(subject)[0];
        assert!(identity.email_verified, "{subject}");
        assert_eq!(
            identity.claims["is_private_email"],
            json!(true),
            "{subject}"
        );
    }

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn email_verified_is_read_as_a_boolean_or_a_string_of_one(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();

    for (subject, verified, expected) in [
        ("apple.verified-true", json!(true), true),
        ("apple.verified-string", json!("true"), true),
        ("apple.verified-false", json!(false), false),
        ("apple.verified-false-string", json!("false"), false),
        ("apple.verified-unsaid", Value::Null, false),
    ] {
        linked(&apple, subject).await?;
        apple.sign_in(json!({ "email_verified": verified }));
        let mut browser = Browser::new(&app, "Browser");
        signed_in_at_apple(&mut browser, &app, &apple)
            .await
            .assert_ok();

        assert_eq!(
            accepted_as(subject)[0].email_verified,
            expected,
            "{subject}"
        );
    }

    Ok(())
}

/// A sign in at Apple whose ID token `change` makes fail a check: refused.
async fn refused_with(
    app: &Application,
    subject: &str,
    change: impl FnOnce(&FakeIdentityProvider),
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, subject).await?;
    change(&apple);
    let mut browser = Browser::new(app, "Browser");

    signed_in_at_apple(&mut browser, app, &apple)
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);
    assert!(accepted_as(subject).is_empty());

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn an_id_token_with_another_nonce_is_refused(app: Application) -> laravel::Result<()> {
    refused_with(&app, "apple.nonce", |apple| {
        apple.with_claims(json!({ "nonce": "a".repeat(43) }));
    })
    .await
}

#[laravel::test(app = apple_app)]
async fn an_id_token_for_another_app_is_refused(app: Application) -> laravel::Result<()> {
    refused_with(&app, "apple.audience", |apple| {
        apple.with_claims(json!({ "aud": "com.example.other" }));
    })
    .await
}

#[laravel::test(app = apple_app)]
async fn an_id_token_from_another_issuer_is_refused(app: Application) -> laravel::Result<()> {
    refused_with(&app, "apple.issuer", |apple| {
        apple.with_claims(json!({ "iss": "https://idp.test" }));
    })
    .await
}

#[laravel::test(app = apple_app)]
async fn an_expired_id_token_is_refused(app: Application) -> laravel::Result<()> {
    refused_with(&app, "apple.expired", |apple| {
        apple.expired();
    })
    .await
}

#[laravel::test(app = apple_app)]
async fn an_id_token_apples_keys_didnt_sign_is_refused(app: Application) -> laravel::Result<()> {
    refused_with(&app, "apple.unpublished", |apple| {
        apple.signed_with_unpublished_key();
    })
    .await
}

#[laravel::test(app = another_key)]
async fn a_code_isnt_exchanged_for_a_secret_signed_with_another_key(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.another-key").await?;
    let mut browser = Browser::new(&app, "Browser");

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn the_secret_is_signed_afresh_for_apple_with_the_teams_key_and_no_verifier(
    app: Application,
) -> laravel::Result<()> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let apple = apple();
    linked(&apple, "apple.secret").await?;
    let mut browser = Browser::new(&app, "Browser");
    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();

    let exchange = apple
        .sent()
        .into_iter()
        .find(|request| request.url().ends_with("/auth/token"))
        .expect("the code was exchanged");
    let form = exchange.data();
    let secret = form["client_secret"].as_str().unwrap_or_default();
    let part = |index: usize| -> Value {
        serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(secret.split('.').nth(index).unwrap_or_default())
                .unwrap_or_default(),
        )
        .unwrap_or_default()
    };
    let (header, claims) = (part(0), part(1));

    assert_eq!(
        header,
        json!({ "alg": "ES256", "kid": FakeIdentityProvider::KEY_ID })
    );
    assert_eq!(claims["iss"], FakeIdentityProvider::TEAM_ID);
    assert_eq!(claims["sub"], FakeIdentityProvider::CLIENT_ID);
    assert_eq!(claims["aud"], "https://appleid.apple.com");
    assert_eq!(
        claims["exp"].as_i64().unwrap_or_default() - claims["iat"].as_i64().unwrap_or_default(),
        Apple::SECRET_FOR
    );
    assert_eq!(form["client_id"], FakeIdentityProvider::CLIENT_ID);
    assert!(form.get("code_verifier").is_none());
    assert!(exchange.header("authorization").is_none());

    Ok(())
}

#[laravel::test(app = only_email)]
async fn scopes_of_its_own_are_sent_without_openid(app: Application) -> laravel::Result<()> {
    let _apple = apple();
    let mut browser = Browser::new(&app, "Browser");

    let url = start(&mut browser).await;

    assert!(url.contains("scope=email&") || url.ends_with("scope=email"));

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn it_is_never_fresh(_app: Application) -> laravel::Result<()> {
    let provider = laravel_keyring::sso::provider("apple")?;

    assert_eq!(provider.freshness, SsoFreshness::Never);
    assert!(!provider.supports_reauthentication);
    assert_eq!(provider.label, "Apple");
    assert!(laravel_keyring::sso::posts_back("apple")?);

    Ok(())
}

/// The fake Apple's entry, changed.
fn entry(change: impl FnOnce(&mut SsoProvider)) -> SsoProvider {
    let mut provider = FakeIdentityProvider::apple().provider("apple");
    change(&mut provider);
    provider
}

fn refusal(provider: &SsoProvider) -> String {
    Apple::new(provider)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default()
}

const STAND_IN: &str = "https://apple.stand-in.test";

fn with_issuer(issuer: &str) -> SsoProvider {
    entry(|provider| provider.issuer = Some(issuer.to_owned()))
}

#[laravel::test(app = apple_app)]
async fn an_issuer_of_a_stand_in_for_apple_is_taken_in_tests(
    _app: Application,
) -> laravel::Result<()> {
    assert!(Apple::new(&with_issuer(STAND_IN)).is_ok());

    Ok(())
}

fn production() -> Application {
    support::production(|_| {})
}

#[laravel::test(app = production)]
async fn an_issuer_of_a_stand_in_for_apple_is_refused_in_production(
    _app: Application,
) -> laravel::Result<()> {
    assert!(
        refusal(&with_issuer(STAND_IN)).contains("names an issuer other than Apple's"),
        "{}",
        refusal(&with_issuer(STAND_IN))
    );
    assert!(Apple::new(&with_issuer(Apple::ISSUER)).is_ok());

    Ok(())
}

#[test]
fn an_issuer_of_a_stand_in_for_apple_is_refused_outside_the_application() {
    assert!(refusal(&with_issuer(STAND_IN)).contains("names an issuer other than Apple's"));
}

fn reauthenticating() -> Application {
    with_apple(|provider| provider.freshness = Some(SsoFreshness::Reauthenticate))
}

#[laravel::test(app = reauthenticating)]
async fn it_cant_be_made_to_reauthenticate(_app: Application) -> laravel::Result<()> {
    let refused = laravel_keyring::sso::provider("apple").expect_err("refused");

    assert!(
        refused
            .to_string()
            .contains("can't be asked for a new sign in")
    );

    Ok(())
}

#[test]
fn it_needs_the_team_the_key_and_its_id() {
    for key in ["team_id", "key_id", "private_key"] {
        let provider = entry(|provider| {
            provider.options.remove(key);
        });

        assert!(
            refusal(&provider).contains(&format!("needs a {key}")),
            "{key}"
        );
    }
}

#[test]
fn a_key_that_isnt_a_sign_in_with_apple_key_is_refused() {
    // An Ed25519 key, in the PKCS #8 PEM a .p8 file has.
    let ed25519 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n-----END PRIVATE KEY-----".to_owned();

    for key in [
        "-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----".to_owned(),
        "/nowhere/AuthKey_ABC123.p8".to_owned(),
        ed25519,
    ] {
        let provider = entry(|provider| {
            provider
                .options
                .insert("private_key".to_owned(), Value::String(key.clone()));
        });

        assert!(
            refusal(&provider).contains("isn't a Sign in with Apple key"),
            "{key}"
        );
    }
}

#[test]
fn the_key_is_taken_from_the_p8_file_or_with_its_line_breaks_escaped() {
    let pem = FakeIdentityProvider::apple().private_key();
    let path = std::env::temp_dir().join(format!("AuthKey_{}.p8", laravel::str::random(12)));
    std::fs::write(&path, &pem).expect("the key file");

    for key in [path.display().to_string(), pem.replace('\n', "\\n")] {
        let provider = entry(|provider| {
            provider
                .options
                .insert("private_key".to_owned(), Value::String(key.clone()));
        });

        assert!(Apple::new(&provider).is_ok(), "{key}");
    }

    let _ = std::fs::remove_file(path);
}
