//! Single sign-on's flows past what the contract suite reaches: the redirect
//! URI whatever the request's host, the routes while it's off, the cap on
//! sign ins a browser has going, endpoints on private addresses, callbacks
//! that come back late or to nothing, each freshness on a confirm, links
//! that race or fail after they're saved, and redirects from a provider.

use crate::support;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
use laravel_keyring::sso::{SsoFreshness, SsoProvider};
use serde_json::{Value, json};

use self::support::idp::{self, Idp, Key};
use self::support::{Browser, MORPH_CLASS, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";
const SUBJECT: &str = "taylor";

fn with(configure: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    let app = support::configure(move |keyring| {
        idp::configure(keyring);
        configure(keyring);
    })
    .create();
    app.freeze_second();
    app
}

fn sso() -> Application {
    with(|_| {})
}

fn es256() -> Value {
    json!({ "alg": "ES256", "kid": "k" })
}

/// Where the redirect sends the browser.
async fn away(browser: &mut Browser<'_>, path: &str) -> String {
    browser.get(path).await.json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Back from the provider to the URL it was sent with, signed in there as
/// `subject`, with the claims changed as `change` says.
async fn back(
    browser: &mut Browser<'_>,
    provider: &Idp,
    key: &Key,
    url: &str,
    subject: &str,
    change: impl FnOnce(&mut serde_json::Map<String, Value>),
) {
    let (state, nonce) = idp::sent_to(url);
    let mut claims = idp::claims(&nonce, subject);
    change(&mut claims);
    provider.give(idp::token(key, &es256(), &Value::Object(claims)));
    browser.get(&idp::callback(&state)).await;
}

/// A user who linked an account at the provider, signed in through it.
async fn signed_in_through_link<'a>(
    app: &'a Application,
    provider: &Idp,
    key: &Key,
) -> Browser<'a> {
    let id = user(EMAIL).await.expect("the user");
    idp::link(id, SUBJECT).await.expect("the link");
    let mut browser = Browser::new(app, "Browser 1");
    let url = away(&mut browser, &format!("/auth/{}/redirect", idp::NAME)).await;
    back(&mut browser, provider, key, &url, SUBJECT, |_| {}).await;
    browser.last().assert_ok();

    browser
}

/// A pipeline step of the application's own that refuses every sign in
/// through an identity provider.
#[derive(Debug)]
struct RefuseLinks;

impl Step for RefuseLinks {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            Ok(if context.factor == "sso" {
                Flow::Fail
            } else {
                Flow::Next
            })
        })
    }
}

fn refusing_links() -> Application {
    let app = support::configure_with(idp::configure, |provider| {
        provider.pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseLinks))
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = refusing_links)]
async fn a_step_of_the_applications_own_runs_for_a_sign_in_through_a_link(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let url = away(&mut browser, &format!("/auth/{}/redirect", idp::NAME)).await;
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;

    browser.last().assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

fn at_app_url() -> Application {
    let app = support::configure(idp::configure)
        .with_envs([("APP_URL", "https://app.example.test")])
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = at_app_url)]
async fn the_redirect_uri_is_app_urls_whatever_host_the_request_names(
    app: Application,
) -> laravel::Result<()> {
    let _provider = Idp::serve(Vec::new());
    let mut browser = Browser::new(&app, "Browser 1");

    let url = browser
        .send(
            app.get(format!("/auth/{}/redirect", idp::NAME))
                .header("host", "evil.example"),
        )
        .await
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let redirect_uri = url::Url::parse(&url)
        .expect("a URL")
        .query_pairs()
        .find(|(key, _)| key == "redirect_uri")
        .map(|(_, value)| value.into_owned());

    assert_eq!(
        redirect_uri.as_deref(),
        Some("https://app.example.test/auth/idp/callback")
    );

    Ok(())
}

fn off() -> Application {
    with(|keyring| keyring.features.sso = false)
}

fn without_providers() -> Application {
    let app = support::configure(|keyring| keyring.features.sso = true).create();
    app.freeze_second();
    app
}

async fn assert_routes_missing(app: &Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, "Browser 1");

    browser.get("/auth/idp/redirect").await.assert_not_found();
    browser
        .get("/auth/idp/callback?state=x")
        .await
        .assert_not_found();
    browser
        .get("/login")
        .await
        .assert_json_path("props.providers", json!([]));

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .get("/confirm/sso/redirect")
        .await
        .assert_not_found();
    browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": idp::NAME, "password": PASSWORD }),
        )
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = off)]
async fn the_routes_arent_there_while_single_sign_on_is_off(
    app: Application,
) -> laravel::Result<()> {
    assert_routes_missing(&app).await
}

#[laravel::test(app = without_providers)]
async fn the_routes_arent_there_without_a_provider(app: Application) -> laravel::Result<()> {
    assert_routes_missing(&app).await
}

#[laravel::test(app = sso)]
async fn a_browser_keeps_five_sign_ins_going_at_most(app: Application) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let mut urls = Vec::new();
    for _ in 0..6 {
        urls.push(away(&mut browser, &format!("/auth/{}/redirect", idp::NAME)).await);
    }

    // The oldest made way for the sixth.
    back(&mut browser, &provider, &key, &urls[0], SUBJECT, |_| {}).await;
    browser.last().assert_unprocessable();

    back(&mut browser, &provider, &key, &urls[1], SUBJECT, |_| {}).await;
    browser.last().assert_ok();

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_token_endpoint_on_a_private_address_is_refused(app: Application) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve_with_token_at(vec![key.jwk("k")], "https://10.0.0.5/token");
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let url = away(&mut browser, &format!("/auth/{}/redirect", idp::NAME)).await;
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;

    browser.last().assert_unprocessable();
    provider
        .http
        .assert_not_sent(|request| request.url().contains("10.0.0.5"));

    Ok(())
}

fn private_endpoints() -> Application {
    with(|keyring| keyring.sso.providers[0].private_endpoints = true)
}

#[laravel::test(app = private_endpoints)]
async fn private_endpoints_lets_a_provider_name_one(app: Application) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve_with_token_at(vec![key.jwk("k")], "https://10.0.0.5/token");
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let url = away(&mut browser, &format!("/auth/{}/redirect", idp::NAME)).await;
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;

    browser.last().assert_ok();

    Ok(())
}

/// Send a signed-in browser's step-up back to the link's provider: the URL
/// the provider is sent.
async fn confirm_at_provider(browser: &mut Browser<'_>) -> String {
    let page = browser.get("/confirm/sso").await.json();
    let away_to = url::Url::parse(
        page["props"]["challenge"]["url"]
            .as_str()
            .unwrap_or_default(),
    )
    .expect("the link's redirect");
    let path = format!("{}?{}", away_to.path(), away_to.query().unwrap_or_default());

    away(browser, &path).await
}

#[laravel::test(app = sso)]
async fn a_late_callback_goes_back_to_what_it_was_for(app: Application) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    let mut browser = signed_in_through_link(&app, &provider, &key).await;

    let url = confirm_at_provider(&mut browser).await;

    // A state nobody knows, while a confirm is in progress: most likely
    // that, so the confirm page again.
    let (state, _) = idp::sent_to(&url);
    browser
        .get(&idp::callback(&format!("{state}-other")))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.email.0",
            "Your sign in timed out. Please start again.",
        );

    // The confirm's own callback, after its ten minutes: the confirm page.
    app.travel(Duration::from_secs(11 * 60));
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;
    browser.last().assert_unprocessable().assert_json_path(
        "errors.email.0",
        "Your sign in timed out. Please start again.",
    );

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_late_link_or_an_unknown_state_says_so_on_the_provider(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Nothing in progress: the provider failed.
    browser
        .get(&idp::callback("nobody-knows-this"))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.provider.0",
            "We couldn't sign you in with Idp. Please try again.",
        );

    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": idp::NAME, "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    app.travel(Duration::from_secs(11 * 60));
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;

    browser.last().assert_unprocessable().assert_json_path(
        "errors.provider.0",
        "Setting this up took too long. Please start again.",
    );

    Ok(())
}

fn round_trip() -> Application {
    with(|keyring| keyring.sso.providers[0].freshness = Some(SsoFreshness::RoundTrip))
}

#[laravel::test(app = round_trip)]
async fn a_round_trip_confirms_however_old_the_sign_in_there_is(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    let mut browser = signed_in_through_link(&app, &provider, &key).await;
    app.travel(Duration::from_secs(16 * 60));
    browser.delete("/user/sessions").await.assert_status(423);

    let url = confirm_at_provider(&mut browser).await;
    // Nothing asks for a new sign in there.
    assert!(!url.contains("max_age") && !url.contains("prompt=login"));

    let now = laravel::now().timestamp().as_second();
    back(&mut browser, &provider, &key, &url, SUBJECT, |claims| {
        claims.insert("auth_time".into(), json!(now - 60 * 60));
    })
    .await;
    browser
        .last()
        .assert_ok()
        .assert_json_path("status", "authenticated");
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

fn never() -> Application {
    with(|keyring| keyring.sso.providers[0].freshness = Some(SsoFreshness::Never))
}

#[laravel::test(app = never)]
async fn a_provider_that_is_never_fresh_is_never_a_recent_verification(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    let mut browser = signed_in_through_link(&app, &provider, &key).await;

    // Signed in a moment ago, and still not a recent verification.
    browser.delete("/user/sessions").await.assert_status(423);

    // So the confirm page asks for the password, and never offers the link.
    let page = browser.get("/confirm").await.json();
    assert_eq!(page["props"]["factor"], "password");
    assert!(
        page["props"]["alternatives"]
            .as_array()
            .is_none_or(|alternatives| alternatives.iter().all(|option| option["factor"] != "sso"))
    );

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_link_that_loses_a_race_for_the_account_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    user(EMAIL).await?;
    let other = user("someone@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": idp::NAME, "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    // Someone else's link of the account, saved while this one was at the
    // provider and not confirmed yet: only the unique index turns this away.
    let (row, credential, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        idp::credential_id(SUBJECT),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {other}, 'sso', 'Idp', {credential}, {now}, {now})"
    )
    .insert()
    .await?;

    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;

    browser.last().assert_unprocessable().assert_json_path(
        "errors.provider.0",
        "That Idp account couldn't be linked. Please try again, or use another account.",
    );

    Ok(())
}

async fn failing_listener(
    _: laravel::event::Event<laravel_keyring::events::AuthenticatorAdded<support::User>>,
) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

fn with_a_failing_listener() -> Application {
    let app = support::configure(idp::configure)
        .with_events(|events, _| {
            events.listen(failing_listener);
        })
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = with_a_failing_listener)]
async fn a_link_whose_listener_fails_still_moves_the_session_on(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": idp::NAME, "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let before = browser.session_cookie();

    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;

    browser.last().assert_status(500);
    assert_ne!(browser.session_cookie(), before);
    assert!(browser.signed_in().await);
    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(1));

    Ok(())
}

/// A provider on this machine, over plain HTTP, whose token endpoint and
/// key set answer with a redirect to where the real ones are: how many
/// requests reached those.
struct Redirecting {
    issuer: String,
    reached: Arc<Mutex<Vec<String>>>,
}

fn redirecting(
    token_redirects: bool,
    keys_redirect: bool,
    key: &Key,
    id_token: Arc<Mutex<Option<String>>>,
) -> Redirecting {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let issuer = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("its address").port()
    );
    let reached: Arc<Mutex<Vec<String>>> = Arc::default();
    let (served, seen) = (issuer.clone(), reached.clone());
    let jwk = key.jwk("k");

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("the stream"));
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            // Past the headers; the body isn't read.
            let mut header = String::new();
            while reader.read_line(&mut header).is_ok_and(|read| read > 2) {
                header.clear();
            }
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.clone());

            let redirect = |to: &str| {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: {served}{to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            };
            let body = |json: Value| {
                let json = json.to_string();
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                )
            };

            let answer = match path.as_str() {
                "/.well-known/openid-configuration" => body(json!({
                    "issuer": served,
                    "authorization_endpoint": format!("{served}/authorize"),
                    "token_endpoint": format!("{served}/token"),
                    "jwks_uri": format!("{served}/jwks"),
                })),
                "/token" if token_redirects => redirect("/real-token"),
                "/jwks" if keys_redirect => redirect("/real-jwks"),
                "/token" | "/real-token" => body(json!({
                    "access_token": "a",
                    "id_token": id_token.lock().unwrap_or_else(PoisonError::into_inner).clone(),
                })),
                _ => body(json!({ "keys": [jwk] })),
            };
            let _ = (&stream).write_all(answer.as_bytes());
        }
    });

    Redirecting { issuer, reached }
}

/// A sign in through the redirecting provider, as `idp` is configured.
async fn through_redirects(token_redirects: bool, keys_redirect: bool) -> laravel::Result<()> {
    let key = Key::es256(3);
    let id_token: Arc<Mutex<Option<String>>> = Arc::default();
    let server = redirecting(token_redirects, keys_redirect, &key, id_token.clone());
    let app = support::configure({
        let issuer = server.issuer.clone();
        move |keyring| {
            keyring.features.sso = true;
            keyring
                .sso
                .providers
                .push(SsoProvider::oidc("local", issuer, idp::CLIENT_ID, None));
        }
    })
    .create();

    app.scope(async || {
        let id = user(EMAIL).await?;
        let (row, now) = (laravel::str::ulid().to_string().to_lowercase(), laravel::now());
        let credential = format!(
            "sso:{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(format!("{}\0{SUBJECT}", server.issuer).as_bytes()))
        );
        db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, credential_id, meta,
                    confirmed_at, created_at, updated_at)
            VALUES ({row}, {MORPH_CLASS}, {id}, 'sso', 'Local', {credential}, '{{\"provider\":\"local\"}}', {now}, {now}, {now})"
        )
        .insert()
        .await?;

        let mut browser = Browser::new(&app, "Browser 1");
        let url = away(&mut browser, "/auth/local/redirect").await;
        let (state, nonce) = idp::sent_to(&url);
        let mut claims = idp::claims(&nonce, SUBJECT);
        claims.insert("iss".into(), json!(server.issuer));
        *id_token.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(idp::token(&key, &es256(), &Value::Object(claims)));
        browser.get(&format!("/auth/local/callback?code=c&state={state}")).await;

        browser.last().assert_unprocessable();
        assert!(!browser.signed_in().await);

        let reached = server.reached.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert!(
            !reached.iter().any(|path| path.starts_with("/real-")),
            "a redirect was followed: {reached:?}"
        );

        laravel::Result::Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_endpoint_that_redirects_is_never_followed() -> laravel::Result<()> {
    through_redirects(true, false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_set_that_redirects_is_never_followed() -> laravel::Result<()> {
    through_redirects(false, true).await
}

#[laravel::test(app = sso)]
async fn remember_on_the_redirect_remembers_the_sign_in(app: Application) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    idp::link(user(EMAIL).await?, SUBJECT).await?;

    // Read as Laravel's `boolean()` reads it, whatever its case.
    let mut remembered = Browser::new(&app, "Browser 1");
    let url = away(
        &mut remembered,
        &format!("/auth/{}/redirect?remember=On", idp::NAME),
    )
    .await;
    back(&mut remembered, &provider, &key, &url, SUBJECT, |_| {}).await;
    remembered.last().assert_ok();
    assert!(remembered.cookie("remember_web").is_some());
    let record = remembered
        .cookie("remembered_session")
        .expect("Keyring's remember cookie")
        .to_owned();
    let marked = db::query!("SELECT remembered FROM keyring_sessions WHERE id = {record}")
        .scalar::<bool>()
        .await?;
    assert_eq!(marked, Some(true));

    let mut forgotten = Browser::new(&app, "Browser 2");
    let url = away(&mut forgotten, &format!("/auth/{}/redirect", idp::NAME)).await;
    back(&mut forgotten, &provider, &key, &url, SUBJECT, |_| {}).await;
    forgotten.last().assert_ok();
    assert!(forgotten.cookie("remember_web").is_none());

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_sign_in_through_a_provider_trusts_the_device_after_its_second_factor(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    let id = user(EMAIL).await?;
    idp::link(id, SUBJECT).await?;
    support::totp(id, MORPH_CLASS).await?;

    // The provider alone proves one factor: the second comes on the
    // challenge page, where "don't ask again" is ticked.
    let mut browser = Browser::new(&app, "Browser 1");
    let url = away(
        &mut browser,
        &format!("/auth/{}/redirect?remember=1", idp::NAME),
    )
    .await;
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;
    browser.last().assert_status(202);
    let page = browser.get("/login/challenge").await.json();
    assert_eq!(page["props"]["canTrustDevice"], true);

    browser
        .post(
            "/login/challenge/totp",
            json!({ "code": support::code(0), "trust": true }),
        )
        .await
        .assert_ok();

    let listed = browser.get("/user/devices").await.json();
    assert_eq!(listed["devices"][0]["trusted"], true);
    // And the remember me the redirect asked for carried through.
    assert!(browser.cookie("remember_web").is_some());

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_link_is_never_the_default(app: Application) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": idp::NAME, "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;
    let id = browser.last().assert_ok().json()["authenticator"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    browser
        .send(
            app.patch(format!("/user/authenticators/{id}"))
                .json(json!({ "default": true })),
        )
        .await
        .assert_unprocessable()
        .assert_json_path("errors.default.0", "The default field is prohibited.");
    let default = db::query!("SELECT is_default FROM keyring_authenticators WHERE id = {id}")
        .scalar::<bool>()
        .await?;
    assert_eq!(default, Some(false));

    Ok(())
}

/// Signed in through a provider that reauthenticates, saying `auth_time`
/// was as `change` makes it: the session can't make a change that needs a
/// recent verification.
async fn not_recent(app: &Application, change: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    idp::link(user(EMAIL).await.expect("the user"), SUBJECT)
        .await
        .expect("the link");
    let mut browser = Browser::new(app, "Browser 1");
    let url = away(&mut browser, &format!("/auth/{}/redirect", idp::NAME)).await;
    back(&mut browser, &provider, &key, &url, SUBJECT, change).await;
    browser.last().assert_ok();

    browser.delete("/user/sessions").await.assert_status(423);
    browser.get("/danger").await.assert_status(423);
}

#[laravel::test(app = sso)]
async fn a_sign_in_at_a_provider_long_ago_isnt_recent(app: Application) -> laravel::Result<()> {
    let now = laravel::now().timestamp().as_second();

    not_recent(&app, |claims| {
        claims.insert("auth_time".into(), json!(now - 60 * 60));
    })
    .await;

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_sign_in_whose_provider_didnt_say_when_isnt_recent(
    app: Application,
) -> laravel::Result<()> {
    not_recent(&app, |claims| {
        claims.remove("auth_time");
    })
    .await;

    Ok(())
}

/// Five attempts a minute from one address.
fn sso_per_ip() -> Application {
    with(|keyring| keyring.limits.per_ip = Some(5))
}

#[laravel::test(app = sso_per_ip)]
async fn posting_to_sign_in_with_sso_names_nobody_and_counts_against_the_address(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let _provider = Idp::serve(vec![key.jwk("k")]);
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Whatever it's sent, only the provider's callback says who signed in.
    let forged = json!({ "email": EMAIL, "subject": SUBJECT, "issuer": idp::ISSUER });
    for _ in 0..5 {
        browser
            .post("/login/sso", forged.clone())
            .await
            .assert_unprocessable()
            .assert_json_path(
                "errors.email.0",
                "These credentials do not match our records.",
            );
    }
    assert!(!browser.signed_in().await);

    // Each was an attempt from the address.
    browser.post("/login/sso", forged).await.assert_status(429);

    Ok(())
}

fn carried_never_fresh_app() -> Application {
    async fn confirmed_at(session: laravel::session::Session) -> impl laravel::http::IntoResponse {
        laravel::http::Json(json!({
            "confirmed_at": session.get::<i64>("auth.password_confirmed_at"),
        }))
    }

    let app = support::configure(|keyring| {
        idp::configure(keyring);
        keyring.sso.providers[0].freshness = Some(SsoFreshness::Never);
        keyring.email_codes = Some(laravel_keyring::config::EmailCodes::as_sign_in());
        keyring.policy = laravel_keyring::Requirement::steps(2);
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/confirmed-at", confirmed_at);
        });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = carried_never_fresh_app)]
async fn carried_proof_does_not_move_password_confirmed_at_when_finished_by_never_fresh_sso(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    let mail = laravel::mail::fake();
    let id = support::user_without_password(EMAIL).await?;
    support::totp(id, MORPH_CLASS).await?;
    idp::link(id, SUBJECT).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/login/email-code/send", json!({ "email": EMAIL }))
        .await
        .assert_ok();
    let code = crate::email_sign_in::codes_to(&mail, EMAIL, 1)
        .await
        .pop()
        .expect("a code");
    browser
        .post("/login/email-code", json!({ "code": code }))
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": support::code(0) }))
        .await
        .assert_ok();

    // Signing in with an emailed code + TOTP gives AAL1 (only TOTP counts as a
    // factor: possession) and does not set auth.password_confirmed_at.
    browser
        .get("/confirmed-at")
        .await
        .assert_ok()
        .assert_json_path("confirmed_at", Value::Null);

    // Asking for AAL2 carries the TOTP proof from sign-in and finishes with the
    // never-fresh SSO link (knowledge). The carried TOTP proof must not advance
    // auth.password_confirmed_at.
    browser.get("/aal2").await.assert_status(423);
    let url = confirm_at_provider(&mut browser).await;
    back(&mut browser, &provider, &key, &url, SUBJECT, |_| {}).await;
    browser
        .last()
        .assert_ok()
        .assert_json_path("status", "authenticated");

    browser.get("/aal2").await.assert_no_content();
    browser
        .get("/confirmed-at")
        .await
        .assert_ok()
        .assert_json_path("confirmed_at", Value::Null);

    Ok(())
}
