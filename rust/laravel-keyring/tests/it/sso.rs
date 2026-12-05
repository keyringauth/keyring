//! Signing in with an identity provider, against a fake one (see
//! `support/idp.rs`): every check the ID token has to pass, the key set
//! read again for a key the provider has only just started signing with,
//! and the link brought up to date. The contract suite covers the flows
//! over HTTP against both implementations; this is what it can't reach.

use crate::support;

use laravel::Application;
use laravel::db;
use serde_json::{Map, Value, json};

use self::support::idp::{self, Idp, Key};
use self::support::{Browser, user};

const EMAIL: &str = "taylor@example.test";
const SUBJECT: &str = "taylor";

fn sso() -> Application {
    let app = support::configure(idp::configure).create();
    app.freeze_second();
    app
}

/// Send a new browser to the provider, and back with the ID token the test
/// makes for the request. Returns the browser, to look at what it got.
async fn sign_in<'a>(
    app: &'a Application,
    provider: &Idp,
    make: impl FnOnce(Map<String, Value>) -> String,
) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser");
    let url = browser
        .get(&format!("/auth/{}/redirect", idp::NAME))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .expect("the URL to send the browser to")
        .to_owned();
    let (state, nonce) = idp::sent_to(&url);

    provider.give(make(idp::claims(&nonce, SUBJECT)));
    browser.get(&idp::callback(&state)).await;

    browser
}

fn es256_header(kid: &str) -> Value {
    json!({ "alg": "ES256", "typ": "JWT", "kid": kid })
}

/// A provider signing with one ES256 key, `old`, and a user who linked an
/// account there.
async fn linked() -> laravel::Result<(Idp, Key)> {
    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("old")]);
    let id = user(EMAIL).await?;
    idp::link(id, SUBJECT).await?;

    Ok((provider, key))
}

#[laravel::test(app = sso)]
async fn a_token_that_passes_every_check_signs_the_user_in(
    app: Application,
) -> laravel::Result<()> {
    let (provider, key) = linked().await?;

    let mut browser = sign_in(&app, &provider, |claims| {
        idp::token(&key, &es256_header("old"), &Value::Object(claims))
    })
    .await;

    browser
        .last()
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    // The address the provider has now is kept, and the link marked used.
    let row =
        db::query!("SELECT meta, last_used_at FROM keyring_authenticators WHERE factor = 'sso'")
            .select()
            .await?;
    let meta: Option<Value> = row[0].try_get("meta")?;
    assert_eq!(meta.unwrap()["email"], "taylor@idp.test");
    assert!(
        row[0]
            .try_get::<Option<laravel::time::Timestamp>>("last_used_at")?
            .is_some()
    );

    Ok(())
}

#[laravel::test(app = sso)]
async fn tokens_that_fail_a_check_sign_nobody_in(app: Application) -> laravel::Result<()> {
    let (provider, key) = linked().await?;
    let other = Key::es256(9);
    let now = laravel::now().timestamp().as_second();

    type Change = Box<dyn Fn(&mut Map<String, Value>, &mut Value) -> Option<String>>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "another sign in's nonce",
            Box::new(|claims, _| {
                claims.insert("nonce".into(), json!("another"));
                None
            }),
        ),
        (
            "no nonce",
            Box::new(|claims, _| {
                claims.remove("nonce");
                None
            }),
        ),
        (
            "another app's audience",
            Box::new(|claims, _| {
                claims.insert("aud".into(), json!("someone-else"));
                None
            }),
        ),
        (
            "several audiences and no azp",
            Box::new(|claims, _| {
                claims.insert("aud".into(), json!([idp::CLIENT_ID, "someone-else"]));
                None
            }),
        ),
        (
            "another authorised party",
            Box::new(|claims, _| {
                claims.insert("azp".into(), json!("someone-else"));
                None
            }),
        ),
        (
            "another issuer",
            Box::new(|claims, _| {
                claims.insert("iss".into(), json!("https://evil.test"));
                None
            }),
        ),
        (
            "an expiry past the leeway",
            Box::new(move |claims, _| {
                claims.insert("exp".into(), json!(now - 61));
                None
            }),
        ),
        (
            "no expiry",
            Box::new(|claims, _| {
                claims.remove("exp");
                None
            }),
        ),
        (
            "an expiry as text",
            Box::new(move |claims, _| {
                claims.insert("exp".into(), json!((now + 300).to_string()));
                None
            }),
        ),
        (
            "issued in the future",
            Box::new(move |claims, _| {
                claims.insert("iat".into(), json!(now + 120));
                None
            }),
        ),
        (
            "not valid yet",
            Box::new(move |claims, _| {
                claims.insert("nbf".into(), json!(now + 120));
                None
            }),
        ),
        (
            "no subject",
            Box::new(|claims, _| {
                claims.remove("sub");
                None
            }),
        ),
        (
            "an empty subject",
            Box::new(|claims, _| {
                claims.insert("sub".into(), json!(""));
                None
            }),
        ),
        (
            "a subject that isn't text",
            Box::new(|claims, _| {
                claims.insert("sub".into(), json!(42));
                None
            }),
        ),
        (
            "a critical header",
            Box::new(|_, header| {
                header["crit"] = json!(["exp"]);
                None
            }),
        ),
        (
            "an algorithm the key isn't for",
            Box::new(|_, header| {
                header["alg"] = json!("EdDSA");
                None
            }),
        ),
        (
            "a symmetric algorithm",
            Box::new(|_, header| {
                header["alg"] = json!("HS256");
                None
            }),
        ),
        (
            "no signature",
            Box::new(|claims, header| {
                header["alg"] = json!("none");
                Some(format!(
                    "{}.{}.",
                    base64_url(&header.to_string()),
                    base64_url(&Value::Object(claims.clone()).to_string())
                ))
            }),
        ),
        ("not a JWT", Box::new(|_, _| Some("not.a-jwt".to_owned()))),
    ];

    for (case, change) in cases {
        let mut browser = sign_in(&app, &provider, |mut claims| {
            let mut header = es256_header("old");

            change(&mut claims, &mut header)
                .unwrap_or_else(|| idp::token(&key, &header, &Value::Object(claims)))
        })
        .await;

        browser.last().assert_unprocessable();
        assert_eq!(
            browser.last().json()["errors"]["email"][0],
            "We couldn't sign you in with Idp. Please try again.",
            "{case}"
        );
        assert!(!browser.signed_in().await, "{case} signed someone in");
    }

    // Signed by a key the provider doesn't publish, under its key's ID.
    let mut browser = sign_in(&app, &provider, |claims| {
        idp::token(&other, &es256_header("old"), &Value::Object(claims))
    })
    .await;
    browser.last().assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = sso)]
async fn the_clocks_may_disagree_by_a_minute(app: Application) -> laravel::Result<()> {
    let (provider, key) = linked().await?;
    let now = laravel::now().timestamp().as_second();

    let browser = sign_in(&app, &provider, |mut claims| {
        claims.insert("exp".into(), json!(now - 30));
        claims.insert("iat".into(), json!(now + 30));
        claims.insert("nbf".into(), json!(now + 30));
        // Several audiences, with this app as the one it was issued to.
        claims.insert("aud".into(), json!([idp::CLIENT_ID, "someone-else"]));
        claims.insert("azp".into(), json!(idp::CLIENT_ID));
        idp::token(&key, &es256_header("old"), &Value::Object(claims))
    })
    .await;

    browser.last().assert_ok();

    Ok(())
}

#[laravel::test(app = sso)]
async fn eddsa_tokens_sign_in(app: Application) -> laravel::Result<()> {
    let key = Key::ed25519(5);
    let provider = Idp::serve(vec![key.jwk("ed")]);
    idp::link(user(EMAIL).await?, SUBJECT).await?;

    for algorithm in ["EdDSA", "Ed25519"] {
        let browser = sign_in(&app, &provider, |claims| {
            idp::token(
                &key,
                &json!({ "alg": algorithm, "kid": "ed" }),
                &Value::Object(claims),
            )
        })
        .await;

        browser.last().assert_ok();
    }

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_new_key_is_read_again_but_only_once_a_minute(app: Application) -> laravel::Result<()> {
    let (provider, _) = linked().await?;
    let new = Key::es256(11);

    // The first sign in reads the keys, and finds them cached after.
    let browser = sign_in(&app, &provider, |claims| {
        idp::token(&new, &es256_header("new"), &Value::Object(claims))
    })
    .await;
    browser.last().assert_unprocessable();
    // Read, then read again for the unknown key.
    assert_eq!(provider.key_reads(), 2);

    // The provider starts publishing it: within the minute it isn't asked.
    provider.publish(vec![Key::es256(7).jwk("old"), new.jwk("new")]);
    let browser = sign_in(&app, &provider, |claims| {
        idp::token(&new, &es256_header("new"), &Value::Object(claims))
    })
    .await;
    browser.last().assert_unprocessable();
    assert_eq!(provider.key_reads(), 2);

    // A minute on, it is, and the new key signs in.
    app.travel(std::time::Duration::from_secs(61));
    let browser = sign_in(&app, &provider, |claims| {
        idp::token(&new, &es256_header("new"), &Value::Object(claims))
    })
    .await;
    browser.last().assert_ok();
    assert_eq!(provider.key_reads(), 3);

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_callback_from_another_issuer_is_refused(app: Application) -> laravel::Result<()> {
    let (provider, key) = linked().await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = browser
        .get(&format!("/auth/{}/redirect", idp::NAME))
        .await
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let (state, nonce) = idp::sent_to(&url);
    provider.give(idp::token(
        &key,
        &es256_header("old"),
        &Value::Object(idp::claims(&nonce, SUBJECT)),
    ));

    browser
        .get(&format!(
            "/auth/{}/callback?code=c&state={state}&iss=https%3A%2F%2Fevil.test",
            idp::NAME
        ))
        .await
        .assert_unprocessable();

    assert!(!browser.signed_in().await);
    // Refused before the code was sent anywhere.
    provider
        .http
        .assert_not_sent(|request| request.url().ends_with("/token"));

    Ok(())
}

#[laravel::test(app = sso)]
async fn the_provider_is_asked_for_auth_time_and_told_the_redirect_uri(
    app: Application,
) -> laravel::Result<()> {
    let _provider = Idp::serve(Vec::new());
    let mut browser = Browser::new(&app, "Browser");

    let url = browser
        .get(&format!("/auth/{}/redirect", idp::NAME))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let url = url::Url::parse(&url).expect("a URL");
    let query: Map<String, Value> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
        .collect();

    assert_eq!(
        url.as_str().split('?').next(),
        Some("https://idp.test/authorize")
    );
    assert_eq!(query["client_id"], idp::CLIENT_ID);
    assert_eq!(
        query["redirect_uri"],
        laravel::url::to(&format!("/auth/{}/callback", idp::NAME))
    );
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        serde_json::from_str::<Value>(query["claims"].as_str().unwrap_or_default())?,
        json!({ "id_token": { "auth_time": { "essential": true } } })
    );

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_user_held_for_a_new_password_can_still_confirm_at_their_provider(
    app: Application,
) -> laravel::Result<()> {
    use laravel::auth::UserProvider;

    let (provider, key) = linked().await?;
    let mut browser = sign_in(&app, &provider, |claims| {
        idp::token(&key, &es256_header("old"), &Value::Object(claims))
    })
    .await;
    browser.last().assert_ok();

    let held = support::Users
        .find_for_login(EMAIL)
        .await?
        .expect("the user");
    laravel_keyring::require_password_change(&held, None).await?;
    browser.get("/user/sessions").await.assert_status(403);

    // The confirm page offers the link, and its redirect and callback are
    // let through.
    let page = browser.get("/confirm/sso").await.assert_ok().json();
    let away = url::Url::parse(
        page["props"]["challenge"]["url"]
            .as_str()
            .unwrap_or_default(),
    )
    .expect("the link's redirect");
    let path = format!("{}?{}", away.path(), away.query().unwrap_or_default());
    let url = browser.get(&path).await.assert_ok().json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let (state, nonce) = idp::sent_to(&url);
    assert!(url.contains("max_age=0") && url.contains("prompt=login"));

    provider.give(idp::token(
        &key,
        &es256_header("old"),
        &Value::Object(idp::claims(&nonce, SUBJECT)),
    ));
    browser
        .get(&idp::callback(&state))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

/// The provider at [`idp::ISSUER`] with its discovery document changed as
/// `discovery` says, its token endpoint answering every code with `tokens`.
fn discovering(discovery: Value, tokens: Value) -> laravel::http::client::HttpFake {
    use laravel::http::client;

    let mut document = json!({
        "issuer": idp::ISSUER,
        "authorization_endpoint": format!("{}/authorize", idp::ISSUER),
        "token_endpoint": format!("{}/token", idp::ISSUER),
        "jwks_uri": format!("{}/jwks", idp::ISSUER),
    });
    for (key, value) in discovery.as_object().cloned().unwrap_or_default() {
        document[key] = value;
    }

    client::fake()
        .prevent_stray_requests()
        .with(
            &format!("{}/.well-known/openid-configuration", idp::ISSUER),
            document,
        )
        .with(
            &format!("{}/jwks", idp::ISSUER),
            json!({ "keys": [Key::es256(7).jwk("old")] }),
        )
        .with(&format!("{}/token", idp::ISSUER), tokens)
}

/// Where the redirect sent a new browser: its state and nonce.
async fn redirected(browser: &mut Browser<'_>) -> (String, String) {
    let url = browser
        .get(&format!("/auth/{}/redirect", idp::NAME))
        .await
        .assert_ok()
        .json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    idp::sent_to(&url)
}

#[laravel::test(app = sso)]
async fn a_callback_without_the_iss_its_provider_promises_is_refused(
    app: Application,
) -> laravel::Result<()> {
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let provider = discovering(
        json!({ "authorization_response_iss_parameter_supported": true }),
        json!({ "access_token": "access", "token_type": "Bearer" }),
    );
    let mut browser = Browser::new(&app, "Browser");
    let (state, _) = redirected(&mut browser).await;

    // The callback came back with a code but no iss, as one sent to another
    // issuer and replayed here would.
    browser
        .get(&format!(
            "/auth/{}/callback?code=the-code&state={state}",
            idp::NAME
        ))
        .await
        .assert_unprocessable();

    assert!(!browser.signed_in().await);
    // Refused before the code went anywhere.
    provider.assert_not_sent(|request| request.url().ends_with("/token"));

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_token_endpoint_that_sends_no_id_token_signs_nobody_in(
    app: Application,
) -> laravel::Result<()> {
    idp::link(user(EMAIL).await?, SUBJECT).await?;
    let _provider = discovering(
        json!({}),
        json!({ "access_token": "access", "token_type": "Bearer" }),
    );
    let mut browser = Browser::new(&app, "Browser");
    let (state, _) = redirected(&mut browser).await;

    browser
        .get(&idp::callback(&state))
        .await
        .assert_unprocessable();
    assert_eq!(
        browser.last().json()["errors"]["email"][0],
        "We couldn't sign you in with Idp. Please try again."
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_discovery_document_for_another_issuer_sends_nobody_there(
    app: Application,
) -> laravel::Result<()> {
    let provider = discovering(
        json!({ "issuer": "https://evil.test" }),
        json!({ "access_token": "access" }),
    );
    let mut browser = Browser::new(&app, "Browser");

    let answer = browser.get(&format!("/auth/{}/redirect", idp::NAME)).await;

    assert!(answer.status() != 200, "answered {}", answer.status());
    assert_eq!(answer.json()["url"], Value::Null);
    provider.assert_not_sent(|request| request.url().ends_with("/token"));

    Ok(())
}

fn base64_url(value: &str) -> String {
    use base64::Engine;

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value)
}
