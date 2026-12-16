//! Bearer session tokens, `features.bearer_tokens`: the session cookie,
//! carried in `Authorization: Bearer` and given back in
//! `Keyring-Session-Token`.

use crate::support;

use std::time::{Duration, Instant};

use laravel::Application;
use laravel::cache;
use laravel::db;
use laravel::http::middleware::PreventRequestForgery;
use laravel::testing::{TestRequest, TestResponse, prelude::*};
use laravel_keyring::AuthorizesImpersonation;
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, totp, user};

const TAYLOR: &str = "taylor@example.test";
const ADMIN: &str = "admin@example.test";

/// Anyone at `admin@` may impersonate anyone else.
struct Admins;

impl AuthorizesImpersonation<User> for Admins {
    async fn allows(&self, impersonator: &User, _: &User) -> laravel::Result<bool> {
        Ok(impersonator.email.starts_with("admin@"))
    }
}

fn app() -> Application {
    support::configure_with(
        |config| {
            config.features.bearer_tokens = true;
            config.features.devices = true;
            config.features.impersonation = true;
            config.impersonation.requires_aal2 = false;
            config.impersonation.fresh_for = None;
        },
        |provider| provider.allow_impersonation_when(Admins),
    )
    .create()
}

/// The same, with starting an impersonation asking what it asks by
/// default: two factors, proved in the last 15 minutes.
fn stepping_up() -> Application {
    let app = support::configure_with(
        |config| {
            config.features.bearer_tokens = true;
            config.features.impersonation = true;
        },
        |provider| provider.allow_impersonation_when(Admins),
    )
    .create();
    app.freeze_second();
    app
}

fn feature_off() -> Application {
    support::app()
}

fn cookie_sessions() -> Application {
    support::configure(|config| config.features.bearer_tokens = true)
        .with_envs([("SESSION_DRIVER", "cookie")])
        .create()
}

/// A client that keeps no cookies: it asks for a token, sends the one it
/// holds, and keeps every new one it's given.
struct Client<'a> {
    app: &'a Application,
    token: Option<String>,
}

impl<'a> Client<'a> {
    fn new(app: &'a Application) -> Self {
        Self { app, token: None }
    }

    async fn get(&mut self, uri: &str) -> TestResponse {
        self.send(self.app.get(uri)).await
    }

    async fn post(&mut self, uri: &str, body: Value) -> TestResponse {
        self.send(self.app.post(uri).json(body)).await
    }

    async fn delete(&mut self, uri: &str) -> TestResponse {
        self.send(self.app.delete(uri)).await
    }

    async fn sign_in(&mut self, email: &str) -> TestResponse {
        self.post("/login", json!({ "email": email, "password": PASSWORD }))
            .await
    }

    async fn send(&mut self, request: TestRequest) -> TestResponse {
        let response = with_token(request, self.token.as_deref()).await;

        if let Some(token) = issued(&response) {
            self.token = Some(token);
        }

        response
    }

    fn token(&self) -> String {
        self.token.clone().expect("the client was given a token")
    }
}

/// The request as a bearer client sends it, from a site of its own.
fn with_token(request: TestRequest, token: Option<&str>) -> TestRequest {
    let request = request
        .header("accept", "application/json")
        .header("sec-fetch-site", "cross-site");

    match token {
        Some(token) => request.header("authorization", format!("Bearer {token}")),
        None => request.header("keyring-session", "bearer"),
    }
}

fn issued(response: &TestResponse) -> Option<String> {
    response.header("keyring-session-token").map(str::to_owned)
}

/// The names of the cookies an answer sets.
fn cookies_set(response: &TestResponse) -> Vec<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split_once('=').map(|(name, _)| name.to_owned()))
        .collect()
}

/// The session ID a token names, as only the app's key can read it.
fn session_of(token: &str) -> String {
    laravel::crypt::decrypt_string(token)
        .expect("a token of the app's")
        .split_once('|')
        .expect("a bearer token")
        .1
        .to_owned()
}

/// The keyed hash the PHP package's `KeyedHash` makes for `purpose`, worked
/// out here rather than with the crate's own code.
fn keyed(key: &[u8], purpose: &str, value: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, key)
        .expand(format!("keyring:{purpose}").as_bytes(), &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(value.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// The application's key as it was before a rotation.
const OLD_KEY: &str = "base64:YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=";

/// The app with origin-only CSRF checks, `PreventRequestForgery::new().origin_only()`.
fn origin_only() -> Application {
    support::configure(|config| config.features.bearer_tokens = true)
        .with_middleware(|middleware, _| {
            middleware.replace(PreventRequestForgery::new().origin_only());
        })
        .create()
}

/// `Authorization` headers that hold no token of the app's: another
/// package's, a gateway's, or one made to look like the app's.
fn foreign_tokens() -> laravel::Result<Vec<String>> {
    let id = "a".repeat(40);

    Ok(vec![
        "not-a-token".to_owned(),
        format!("1|{id}"),
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl".to_owned(),
        laravel::crypt::encrypt_string(&id)?,
        laravel::crypt::encrypt_string(&format!("{}|{id}", "0".repeat(64)))?,
    ])
}

/// The request with a foreign `Authorization` header and nothing else of a
/// bearer client's.
fn with_foreign(request: TestRequest, token: &str) -> TestRequest {
    request.header("authorization", format!("Bearer {token}"))
}

fn rotated() -> Application {
    support::configure(|config| config.features.bearer_tokens = true)
        .with_config(|config, _| config.app.previous_keys = vec![OLD_KEY.to_owned()])
        .create()
}

#[laravel::test(app = app)]
async fn the_first_request_is_given_a_token(app: Application) -> laravel::Result<()> {
    let mut client = Client::new(&app);

    let answer = client.get("/login").await;

    answer
        .assert_ok()
        .assert_header("cache-control", "no-store, private");
    assert_eq!(session_of(&client.token()).len(), 40);
    assert!(
        cookies_set(&answer).is_empty(),
        "{:?}",
        cookies_set(&answer)
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_request_that_keeps_the_session_id_is_given_no_token(
    app: Application,
) -> laravel::Result<()> {
    let mut client = Client::new(&app);
    client.get("/login").await;

    let answer = client.get("/login").await;

    answer.assert_ok();
    assert_eq!(issued(&answer), None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_in_signs_the_token_in_and_gives_a_new_one(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.get("/login").await;
    let before = client.token();

    let answer = client.sign_in(TAYLOR).await;

    answer.assert_ok();
    let after = issued(&answer).expect("a sign in moves the session to a new ID");
    assert_ne!(session_of(&before), session_of(&after));
    client.get("/user/sessions").await.assert_ok();

    // The token from before the sign in names a session that's gone.
    with_token(app.get("/user/sessions"), Some(&before))
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_in_without_a_token_yet_is_given_one(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);

    client.sign_in(TAYLOR).await.assert_ok();

    client.get("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn bearer_answers_set_no_session_cookies(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);

    let answer = client
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await;

    answer.assert_ok();
    // The device cookie is still given, so a client that keeps cookies keeps
    // device trust; nothing that carries a session is.
    assert_eq!(cookies_set(&answer), ["known_device"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_bearer_request_needs_no_csrf_token(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.get("/login").await;

    // From another site, with no CSRF token: the token proved the session.
    client.sign_in(TAYLOR).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn cookie_requests_still_need_a_csrf_token(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let first = app.get("/login").await;

    app.post("/login")
        .header("accept", "application/json")
        .header("sec-fetch-site", "cross-site")
        .with_cookies_from(&first)
        .json(json!({ "email": TAYLOR, "password": PASSWORD }))
        .await
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_token_in_the_query_string_is_ignored(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let token = client.token();

    app.get(format!("/user/sessions?token={token}&access_token={token}"))
        .header("accept", "application/json")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_token_that_isnt_the_apps_starts_a_new_session(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let id = session_of(&client.token());

    // Garbage, the session ID itself, its ID encrypted unsigned, as a
    // value the app encrypts for anyone who asks would be, and signed with
    // a keyed hash made for something else: none names the signed-in
    // session.
    let config = laravel::config();
    let current = laravel::crypt::Encrypter::new(
        config.app.key.as_deref().expect("the app's key"),
        config.app.cipher,
    )?;
    for token in [
        "not-a-token".to_owned(),
        id.clone(),
        laravel::crypt::encrypt_string(&id)?,
        laravel::crypt::encrypt_string(&format!("keyring-bearer|{id}"))?,
        laravel::crypt::encrypt_string(&format!(
            "{}|{id}",
            keyed(current.key(), "session-handles", &id)
        ))?,
    ] {
        // Asking for a token: a new session, with one of its own.
        let answer = with_token(app.get("/user/sessions"), Some(&token))
            .header("keyring-session", "bearer")
            .await;

        answer.assert_status(401);
        let fresh = issued(&answer).expect("a new session, with a token of its own");
        assert_ne!(session_of(&fresh), id);

        // Not asking: a cookie request with no cookie, given no token.
        let answer = with_token(app.get("/user/sessions"), Some(&token)).await;

        answer.assert_status(401);
        assert_eq!(issued(&answer), None);
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_foreign_authorization_header_leaves_the_request_to_its_cookies(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    let session = laravel::config().session.cookie.clone();

    for token in foreign_tokens()? {
        let answer = browser
            .send(with_foreign(app.get("/user/sessions"), &token))
            .await;

        answer.assert_ok();
        assert_eq!(issued(answer), None, "{token}");
        assert!(cookies_set(answer).contains(&session), "{token}");

        // The CSRF check is a cookie request's.
        browser
            .send(
                with_foreign(app.post("/logout"), &token)
                    .header("sec-fetch-site", "cross-site")
                    .json(json!({})),
            )
            .await
            .assert_status(403)
            .assert_header("x-csrf-error", "token-mismatch");
        assert!(browser.signed_in().await, "{token}");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_foreign_token_that_asks_for_one_gets_a_new_session_not_the_cookies(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    for token in foreign_tokens()? {
        let answer = browser
            .send(
                with_foreign(app.get("/user/sessions"), &token).header("keyring-session", "bearer"),
            )
            .await;

        answer.assert_status(401);
        assert!(issued(answer).is_some(), "{token}");
        assert!(
            !cookies_set(answer).contains(&laravel::config().session.cookie),
            "{token}"
        );
    }

    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_ended_token_is_signed_out_whatever_cookie_comes_with_it(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    user(ADMIN).await?;
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let ended = client.token();
    let mut elsewhere = Browser::new(&app, "Elsewhere");
    elsewhere.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    elsewhere.delete("/user/sessions").await.assert_ok();
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(ADMIN, PASSWORD).await.assert_ok();

    // Only the ended token, and someone else's signed-in cookie.
    let answer = browser
        .send(with_foreign(app.get("/user/sessions"), &ended))
        .await;

    answer
        .assert_status(401)
        .assert_json_path("status", "signed-out");
    assert!(issued(answer).is_some());
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = origin_only)]
async fn origin_only_csrf_checks_let_bearer_requests_through(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);

    // From another site: asking for a token, then with it.
    client.sign_in(TAYLOR).await.assert_ok();
    client.get("/user/sessions").await.assert_ok();
    client.post("/logout", json!({})).await.assert_successful();

    Ok(())
}

#[laravel::test(app = origin_only)]
async fn origin_only_csrf_checks_still_refuse_cookie_requests(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    browser
        .send(
            app.post("/logout")
                .header("sec-fetch-site", "cross-site")
                .json(json!({})),
        )
        .await
        .assert_status(403);

    // Nor with a forged or foreign token alongside the cookie.
    for token in foreign_tokens()? {
        browser
            .send(
                with_foreign(app.post("/logout"), &token)
                    .header("sec-fetch-site", "cross-site")
                    .json(json!({})),
            )
            .await
            .assert_status(403);
    }

    assert!(browser.signed_in().await);
    browser.post("/logout", json!({})).await.assert_successful();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_bearer_request_ignores_the_cookies_it_came_with(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    // Signed in by its cookies, but asking for a token: the cookies count
    // for nothing.
    let mut request = app.get("/user/sessions");
    for (name, value) in browser.cookies() {
        request = request.cookie(&name, value);
    }
    let answer = with_token(request, None).await;

    answer.assert_status(401);
    assert!(issued(&answer).is_some());

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_gives_a_new_token_and_ends_the_old_one(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let signed_in = client.token();

    let answer = client.post("/logout", json!({})).await;

    answer.assert_successful();
    let guest = issued(&answer).expect("a sign-out moves to a new guest session");
    assert_ne!(session_of(&guest), session_of(&signed_in));
    with_token(app.get("/user/sessions"), Some(&signed_in))
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_everywhere_else_ends_a_bearer_session(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    browser.delete("/user/sessions").await.assert_ok();

    client
        .get("/user/sessions")
        .await
        .assert_status(401)
        .assert_json_path("status", "signed-out");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_bearer_session_can_sign_out_everywhere_else(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let before = client.token();

    let answer = client.delete("/user/sessions").await;

    answer.assert_ok();
    // Signing out the others moves this session to a new ID too.
    assert_ne!(session_of(&client.token()), session_of(&before));
    client.get("/user/sessions").await.assert_ok();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_session_lock_is_keyed_on_the_tokens_session(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.get("/login").await;
    let token = client.token();

    let lock = cache::lock(
        &format!("session:{}", session_of(&token)),
        Duration::from_secs(10),
    )?;
    assert!(lock.acquire().await?);
    let started = Instant::now();

    let sign_in = async {
        let answer = with_token(app.post("/login"), Some(&token))
            .json(json!({ "email": TAYLOR, "password": PASSWORD }))
            .await;

        (answer, started.elapsed())
    };
    let other_request = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        lock.release().await
    };

    let ((answer, answered_after), released) = tokio::join!(sign_in, other_request);

    assert!(released?);
    answer.assert_ok();
    assert!(answered_after >= Duration::from_millis(300));

    Ok(())
}

#[laravel::test(app = app)]
async fn impersonating_over_a_bearer_token_is_refused(app: Application) -> laravel::Result<()> {
    let admin = user(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(ADMIN).await.assert_ok();

    client
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonation-refused");

    assert_eq!(refused_as(admin).await?, ["bearer"]);

    Ok(())
}

#[laravel::test(app = stepping_up)]
async fn impersonating_over_a_bearer_token_is_refused_before_any_step_up(
    app: Application,
) -> laravel::Result<()> {
    let admin = user(ADMIN).await?;
    let other_admin = user("admin@cookies.test").await?;
    let taylor = user(TAYLOR).await?;
    totp(admin, MORPH_CLASS).await?;
    totp(other_admin, MORPH_CLASS).await?;

    let mut client = Client::new(&app);
    client.sign_in(ADMIN).await.assert_status(202);
    client
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    let mut browser = Browser::new(&app, "Admin's browser");
    browser
        .post(
            "/login",
            json!({ "email": "admin@cookies.test", "password": PASSWORD }),
        )
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    // Neither proved anything in the last 15 minutes: a cookie session is
    // asked to confirm, and a bearer one refused straight away.
    app.travel(Duration::from_secs(16 * 60));

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");
    client
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonation-refused");
    assert_eq!(refused_as(admin).await?, ["bearer"]);

    Ok(())
}

#[laravel::test(app = stepping_up)]
async fn impersonating_over_a_bearer_token_is_refused_before_a_second_factor_is_asked_for(
    app: Application,
) -> laravel::Result<()> {
    let admin = user(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(ADMIN).await.assert_ok();

    client
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonation-refused");
    assert_eq!(refused_as(admin).await?, ["bearer"]);

    Ok(())
}

/// The reasons the account's `impersonation_refused` entries give.
async fn refused_as(id: i64) -> laravel::Result<Vec<Value>> {
    let rows = db::query!(
        "SELECT meta FROM keyring_events
        WHERE authenticatable_id = {id} AND type = 'impersonation_refused'"
    )
    .select()
    .await?;

    rows.iter()
        .map(|row| {
            // PostgreSQL hands `meta` back as JSON, and the others as text.
            let meta = match row.try_get::<Option<Value>>("meta").ok().flatten() {
                Some(Value::String(meta)) => serde_json::from_str(&meta)?,
                meta => meta.unwrap_or(Value::Null),
            };

            Ok(meta["reason"].clone())
        })
        .collect()
}

#[laravel::test(app = cookie_sessions)]
async fn the_cookie_session_driver_refuses_bearer_requests(
    app: Application,
) -> laravel::Result<()> {
    let answer = with_token(app.get("/login"), None).await;

    answer.assert_status(500);
    let error = answer.error().expect("the error is rendered").to_string();
    assert!(error.contains("keeps sessions on the server"), "{error}");

    // Cookie requests carry on as ever.
    app.get("/login")
        .header("accept", "application/json")
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = cookie_sessions)]
async fn the_cookie_session_driver_refuses_a_token_of_the_apps(
    app: Application,
) -> laravel::Result<()> {
    let config = laravel::config();
    let current = laravel::crypt::Encrypter::new(
        config.app.key.as_deref().expect("the app's key"),
        config.app.cipher,
    )?;
    let id = "a".repeat(40);
    let token = current.encrypt_string(&format!(
        "{}|{id}",
        keyed(current.key(), "bearer-tokens", &id)
    ))?;

    let answer = with_token(app.get("/login"), Some(&token)).await;

    answer.assert_status(500);
    let error = answer.error().expect("the error is rendered").to_string();
    assert!(error.contains("keeps sessions on the server"), "{error}");

    Ok(())
}

#[laravel::test(app = cookie_sessions)]
async fn the_cookie_session_driver_leaves_a_foreign_token_to_the_cookies(
    app: Application,
) -> laravel::Result<()> {
    for token in foreign_tokens()? {
        let answer = with_token(app.get("/login"), Some(&token)).await;

        answer.assert_ok();
        assert_eq!(issued(&answer), None, "{token}");
        assert!(
            cookies_set(&answer).contains(&laravel::config().session.cookie),
            "{token}"
        );
    }

    Ok(())
}

#[laravel::test(app = feature_off)]
async fn with_the_feature_off_the_headers_are_ignored(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;

    let answer = with_token(app.get("/login"), None).await;

    answer.assert_ok();
    assert_eq!(issued(&answer), None);
    assert!(cookies_set(&answer).contains(&laravel::config().session.cookie));

    Ok(())
}

#[laravel::test(app = rotated)]
async fn a_token_from_before_the_key_rotated_still_works(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut client = Client::new(&app);
    client.sign_in(TAYLOR).await.assert_ok();
    let id = session_of(&client.token());

    // The same session's token, as the old key encrypted and signed it.
    let old = laravel::crypt::Encrypter::new(OLD_KEY, laravel::config().app.cipher)?;
    let token = old.encrypt_string(&format!("{}|{id}", keyed(old.key(), "bearer-tokens", &id)))?;

    let answer = with_token(app.get("/user/sessions"), Some(&token)).await;

    answer.assert_ok();
    assert_eq!(issued(&answer), None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_token_whose_session_is_gone_from_the_store_is_given_a_new_one(
    app: Application,
) -> laravel::Result<()> {
    let config = laravel::config();
    let current = laravel::crypt::Encrypter::new(
        config.app.key.as_deref().expect("the app's key"),
        config.app.cipher,
    )?;
    // A token of the app's for a session the store doesn't have, as one
    // that expired or was flushed.
    let id = "a".repeat(40);
    let token = current.encrypt_string(&format!(
        "{}|{id}",
        keyed(current.key(), "bearer-tokens", &id)
    ))?;

    let answer = with_token(app.get("/login"), Some(&token)).await;

    // Laravel for Rust starts a new session under a new ID, so the client
    // is given its token.
    answer.assert_ok();
    let fresh = issued(&answer).expect("a new session, with a token of its own");
    assert_ne!(session_of(&fresh), id);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_bearer_request_isnt_signed_in_by_remember_me_cookies(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    browser
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let remembered = |browser: &Browser<'_>| {
        browser
            .cookies()
            .into_iter()
            .filter(|(name, _)| name == "remember_web" || name == "remembered_session")
            .collect::<Vec<_>>()
    };
    let pair = remembered(&browser);
    assert_eq!(pair.len(), 2, "{pair:?}");

    let mut request = app.get("/user/sessions");
    for (name, value) in &pair {
        request = request.cookie(name, value);
    }
    let answer = with_token(request, None).await;

    answer.assert_status(401);

    // The pair still brings the browser back with cookies, so it was one
    // that would have.
    let mut request = app
        .get("/user/sessions")
        .header("accept", "application/json");
    for (name, value) in &pair {
        request = request.cookie(name, value);
    }
    request.await.assert_ok();

    Ok(())
}

/// The cookies an answer sets, as they go back to the app: encrypted.
fn sent_back(response: &TestResponse, names: &[&str]) -> Vec<(String, String)> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| cookie::Cookie::parse_encoded(value.to_str().ok()?).ok())
        .filter(|cookie| names.contains(&cookie.name()) && !cookie.value().is_empty())
        .map(|cookie| (cookie.name().to_owned(), cookie.value().to_owned()))
        .collect()
}

/// A `Cookie` header with these cookies under names spelled another way,
/// `_` percent-encoded, which Laravel for Rust reads as the names
/// themselves.
fn spelled_another_way(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| {
            cookie::Cookie::new(name.as_str(), value.as_str())
                .encoded()
                .to_string()
                .replacen(name.as_str(), &name.replace('_', "%5F"), 1)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[laravel::test(app = app)]
async fn a_bearer_request_ignores_a_session_cookie_under_another_spelling(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    user(ADMIN).await?;
    let session = laravel::config().session.cookie.clone();
    let mut browser = Browser::new(&app, "Browser");
    let signed_in = browser.sign_in(TAYLOR, PASSWORD).await;
    signed_in.assert_ok();
    let id = signed_in.cookie(&session).expect("the session's ID");
    let sent = sent_back(signed_in, &[session.as_str()]);
    assert_eq!(sent.len(), 1, "{sent:?}");

    // The cookie on its own, in the header a client may write by hand.
    let smuggled = spelled_another_way(&sent);
    let answer = with_token(
        app.get("/user/sessions")
            .header("cookie", smuggled.as_str()),
        None,
    )
    .await;

    answer.assert_status(401);
    let token = issued(&answer).expect("a new session's token");
    assert_ne!(session_of(&token), id);

    // Alongside a token for another session, the token's session it is.
    let mut admin = Client::new(&app);
    admin.sign_in(ADMIN).await.assert_ok();
    let answer = with_token(
        app.get("/user/sessions")
            .header("cookie", smuggled.as_str()),
        Some(&admin.token()),
    )
    .await;

    // A session other than the token's would have been given a token.
    answer.assert_ok();
    assert_eq!(issued(&answer), None);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_bearer_request_isnt_signed_in_by_remember_me_cookies_under_another_spelling(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser");
    let signed_in = browser
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await;
    signed_in.assert_ok();
    let pair = sent_back(signed_in, &["remember_web", "remembered_session"]);
    assert_eq!(pair.len(), 2, "{pair:?}");

    let smuggled = spelled_another_way(&pair);
    let answer = with_token(
        app.get("/user/sessions")
            .header("cookie", smuggled.as_str()),
        None,
    )
    .await;

    answer.assert_status(401);

    // The same header brings the browser back with cookies, so it's one
    // that would have.
    app.get("/user/sessions")
        .header("accept", "application/json")
        .header("cookie", smuggled.as_str())
        .await
        .assert_ok();

    Ok(())
}
