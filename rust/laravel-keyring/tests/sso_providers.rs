//! Google, Microsoft and GitHub, the PHP package's other built-in drivers,
//! against laravel-rust's HTTP fake: each one's issuers, and where GitHub
//! says who its user is.

mod support;

use std::sync::{Arc, Mutex, PoisonError};

use laravel::Application;
use laravel::http::client::{self, HttpFake, Request};
use laravel_keyring::sso::SsoProvider;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use self::support::idp::{Key, token};
use self::support::{Browser, MORPH_CLASS, user};

const EMAIL: &str = "taylor@example.test";
const CONSUMERS: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

fn with(provider: SsoProvider) -> Application {
    let app = support::configure(move |keyring| {
        keyring.features.sso = true;
        keyring.sso.providers.push(provider);
    })
    .create();
    app.freeze_second();
    app
}

fn google() -> Application {
    with(SsoProvider::google(
        "google",
        "client",
        Some("secret".into()),
    ))
}

fn microsoft() -> Application {
    with(SsoProvider::microsoft(
        "microsoft",
        None,
        "client",
        Some("secret".into()),
    ))
}

fn organizations() -> Application {
    with(SsoProvider::microsoft(
        "microsoft",
        Some("organizations".into()),
        "client",
        Some("secret".into()),
    ))
}

fn github() -> Application {
    with(SsoProvider::github(
        "github",
        "client",
        Some("secret".into()),
    ))
}

/// An OpenID Connect provider at `issuer` whose discovery names `named` as
/// its issuer, publishing the keys given, its token endpoint handing over
/// the ID token in `next`.
fn oidc(
    issuer: &str,
    named: &str,
    keys: Vec<Value>,
    next: &Arc<Mutex<Option<String>>>,
) -> HttpFake {
    let given = next.clone();

    client::fake()
        .prevent_stray_requests()
        .with(
            &format!("{issuer}/.well-known/openid-configuration"),
            json!({
                "issuer": named,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/keys"),
            }),
        )
        .with(&format!("{issuer}/keys"), json!({ "keys": keys }))
        .with(&format!("{issuer}/token"), move |_: &Request| {
            match given.lock().unwrap_or_else(PoisonError::into_inner).take() {
                Some(id_token) => {
                    client::response().json(json!({ "access_token": "a", "id_token": id_token }))
                }
                None => client::response()
                    .status(400)
                    .json(json!({ "error": "invalid_grant" })),
            }
        })
}

fn credential_id(issuer: &str, subject: &str) -> String {
    format!(
        "sso:{}",
        hex::encode(Sha256::digest(format!("{issuer}\0{subject}").as_bytes()))
    )
}

async fn link(provider: &str, issuer: &str, subject: &str) -> laravel::Result<()> {
    let id = laravel::str::ulid().to_string().to_lowercase();
    let owner = user(EMAIL).await?;
    let credential = credential_id(issuer, subject);
    let meta = json!({ "provider": provider, "issuer": issuer, "subject": subject, "email": null });

    laravel::db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, meta,
                confirmed_at, created_at, updated_at)
        VALUES ({id}, {MORPH_CLASS}, {owner}, 'sso', 'Link', {credential}, {meta},
            '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
    )
    .insert()
    .await?;

    Ok(())
}

/// Where the redirect sends the browser, as its query.
async fn redirect(browser: &mut Browser<'_>, provider: &str) -> Map<String, Value> {
    let url = browser
        .get(&format!("/auth/{provider}/redirect"))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    url::Url::parse(&url)
        .expect("a URL")
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
        .collect()
}

/// Sign in at the provider with an ID token of these claims, signed by the
/// key under `kid`.
async fn sign_in<'a>(
    app: &'a Application,
    provider: &str,
    next: &Arc<Mutex<Option<String>>>,
    key: &Key,
    claims: impl FnOnce(&str) -> Value,
) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser");
    let query = redirect(&mut browser, provider).await;
    let (state, nonce) = (
        query["state"].as_str().unwrap_or_default(),
        query["nonce"].as_str().unwrap_or_default(),
    );

    *next.lock().unwrap_or_else(PoisonError::into_inner) = Some(token(
        key,
        &json!({ "alg": "ES256", "kid": "k" }),
        &claims(nonce),
    ));
    browser
        .get(&format!("/auth/{provider}/callback?code=c&state={state}"))
        .await;

    browser
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

#[laravel::test(app = google)]
async fn google_names_its_issuer_with_or_without_the_scheme(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(3);
    let next = Arc::default();
    let _http = oidc(
        "https://accounts.google.com",
        "https://accounts.google.com",
        vec![key.jwk("k")],
        &next,
    );
    link("google", "https://accounts.google.com", "1234").await?;

    // Its sign ins are never fresh by default, so nothing asks for auth_time.
    let query = redirect(&mut Browser::new(&app, "Browser"), "google").await;
    assert!(!query.contains_key("claims"));
    assert!(!query.contains_key("max_age"));

    for issuer in ["accounts.google.com", "https://accounts.google.com"] {
        let mut browser = sign_in(&app, "google", &next, &key, |nonce| {
            json!({ "iss": issuer, "sub": "1234", "aud": "client", "iat": now(), "exp": now() + 300, "nonce": nonce })
        })
        .await;

        browser.last().assert_ok();
        assert!(browser.signed_in().await, "{issuer}");
    }

    let browser = sign_in(&app, "google", &next, &key, |nonce| {
        json!({ "iss": "https://google.com", "sub": "1234", "aud": "client", "iat": now(), "exp": now() + 300, "nonce": nonce })
    })
    .await;
    browser.last().assert_unprocessable();

    Ok(())
}

#[laravel::test(app = microsoft)]
async fn microsofts_common_endpoint_takes_each_tenants_own_issuer(
    app: Application,
) -> laravel::Result<()> {
    let key = Key::es256(4);
    let next = Arc::default();
    let tenant_issuer = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
    let mut tenant_key = key.jwk("k");
    tenant_key["issuer"] = json!("https://login.microsoftonline.com/{tenantid}/v2.0");
    let _http = oidc(
        "https://login.microsoftonline.com/common/v2.0",
        "https://login.microsoftonline.com/{tenantid}/v2.0",
        vec![tenant_key],
        &next,
    );
    link("microsoft", &tenant_issuer, "abc").await?;

    let claims = |iss: String, tid: &str| {
        let tid = tid.to_owned();
        move |nonce: &str| json!({ "iss": iss, "tid": tid, "sub": "abc", "aud": "client", "iat": now(), "exp": now() + 300, "nonce": nonce, "auth_time": now() - 10 })
    };

    let mut browser = sign_in(
        &app,
        "microsoft",
        &next,
        &key,
        claims(tenant_issuer.clone(), TENANT),
    )
    .await;
    browser.last().assert_ok();
    assert!(browser.signed_in().await);

    // A token whose iss and tid disagree is no tenant's.
    let other = "00000000-0000-0000-0000-000000000001";
    let browser = sign_in(&app, "microsoft", &next, &key, claims(tenant_issuer, other)).await;
    browser.last().assert_unprocessable();

    Ok(())
}

#[laravel::test(app = organizations)]
async fn organizations_refuse_personal_accounts(app: Application) -> laravel::Result<()> {
    let key = Key::es256(4);
    let next = Arc::default();
    let consumer_issuer = format!("https://login.microsoftonline.com/{CONSUMERS}/v2.0");
    let _http = oidc(
        "https://login.microsoftonline.com/organizations/v2.0",
        "https://login.microsoftonline.com/{tenantid}/v2.0",
        vec![key.jwk("k")],
        &next,
    );
    link("microsoft", &consumer_issuer, "abc").await?;

    let browser = sign_in(&app, "microsoft", &next, &key, |nonce| {
        json!({ "iss": consumer_issuer, "tid": CONSUMERS, "sub": "abc", "aud": "client", "iat": now(), "exp": now() + 300, "nonce": nonce })
    })
    .await;

    browser.last().assert_unprocessable();

    Ok(())
}

#[laravel::test(app = github)]
async fn github_says_who_its_user_is_through_its_api(app: Application) -> laravel::Result<()> {
    let http = client::fake()
        .prevent_stray_requests()
        .with(
            "https://github.com/login/oauth/access_token",
            |request: &Request| {
                let form: Vec<(String, String)> = url::form_urlencoded::parse(request.body())
                    .into_owned()
                    .collect();

                // GitHub takes the client's secret in the form.
                if form
                    .iter()
                    .any(|(key, value)| key == "client_secret" && value == "secret")
                {
                    client::response()
                        .json(json!({ "access_token": "gho", "scope": "read:user,user:email" }))
                } else {
                    client::response().json(json!({ "error": "incorrect_client_credentials" }))
                }
            },
        )
        .with(
            "https://api.github.com/user/emails",
            json!([
                { "email": "old@example.test", "primary": false, "verified": true },
                { "email": "octo@example.test", "primary": true, "verified": true },
            ]),
        )
        .with(
            "https://api.github.com/user",
            json!({ "id": 42, "login": "octocat", "name": null, "email": null }),
        );
    link("github", "https://github.com", "42").await?;

    let mut browser = Browser::new(&app, "Browser");
    let query = redirect(&mut browser, "github").await;
    assert_eq!(query["scope"], "read:user user:email");
    // Plain OAuth 2.0: no nonce, and nothing about when the user signed in.
    assert!(!query.contains_key("nonce"));
    assert!(!query.contains_key("claims"));

    let state = query["state"].as_str().unwrap_or_default().to_owned();
    browser
        .get(&format!("/auth/github/callback?code=c&state={state}"))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    http.assert_sent(|request| {
        request.url() == "https://api.github.com/user"
            && request.has_header("authorization", "Bearer gho")
    });

    // The primary address is kept on the link.
    let meta: Option<Value> =
        laravel::db::query!("SELECT meta FROM keyring_authenticators WHERE factor = 'sso'")
            .select()
            .await?[0]
            .try_get("meta")?;
    assert_eq!(meta.unwrap()["email"], "octo@example.test");

    Ok(())
}
