//! The last login method: the cookie a completed sign in sets, what's
//! asked of the application first, and the login page's `lastLoginMethod`
//! prop, as the PHP package's `LastLoginMethodTest`. The contract suite
//! covers the HTTP side once more; this covers what it can't reach, such as
//! the application's callback and its own code.

use crate::support;

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use laravel::Application;
use laravel::auth::{Auth, UserProvider};
use laravel::container::Inject;
use laravel::cookie::EncryptCookies;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request, StatusCode};
use laravel::session::Session;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::testing::{AuthenticatorFactory, FakeIdentityProvider};
use laravel_keyring::{AuthorizesImpersonation, KeyringConfig, KeyringServiceProvider};
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

const EMAIL: &str = "taylor@example.test";
const COOKIE: &str = "last_login_method";

/// The application with the feature on and its cookie left out of
/// `EncryptCookies`, as the docs have an application do, with Keyring's
/// config and provider changed as the test needs.
fn builder(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> ApplicationBuilder {
    support::configure_with(
        move |config| {
            config.features.last_login_method = true;
            keyring(config);
        },
        provider,
    )
    .with_middleware(|middleware, config| {
        middleware.replace(EncryptCookies::except(
            laravel_keyring::last_login_method::unencrypted_cookies(
                config.section::<KeyringConfig>(),
            ),
        ));
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/last-method", last_method);
            route.delete("/last-method", forget_last_method);
            route.get("/signed-in", signed_in_with_nothing);
        });
    })
}

fn with(keyring: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    let app = builder(keyring, |provider| provider).create();
    app.freeze_second();
    app
}

fn app() -> Application {
    with(|_| {})
}

/// The method as the application's own code reads it.
async fn last_method(request: Request) -> Json<Value> {
    Json(json!({ "method": laravel_keyring::last_login_method::of(&request) }))
}

/// The cookie taken back from the application's own code.
async fn forget_last_method(request: Request) -> laravel::Result<StatusCode> {
    laravel_keyring::last_login_method::forget(&request)?;

    Ok(StatusCode::NO_CONTENT)
}

/// A sign in of the application's own that proved nothing.
async fn signed_in_with_nothing(
    auth: Auth<User>,
    users: Inject<Users>,
    session: Session,
    request: Request,
) -> laravel::Result<StatusCode> {
    let user = users
        .find_for_login(EMAIL)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

    laravel_keyring::sign_in::as_user(&auth, &session, &request, &user, &[], false).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The cookie the response set, as the browser gets it: its value exactly
/// as it was sent, not decrypted.
fn set_cookie(response: &TestResponse, name: &str) -> Option<cookie::Cookie<'static>> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|header| header.to_str().ok())
        .filter_map(|header| cookie::Cookie::parse(header.to_owned()).ok())
        .find(|cookie| cookie.name() == name)
}

/// The cookie's value as the page's scripts decode it: `sso:fake` goes as
/// `sso%3Afake`, as the PHP package sends it, and a method's name has no
/// other character that's encoded.
fn value_of(response: &TestResponse, name: &str) -> Option<String> {
    set_cookie(response, name).map(|cookie| cookie.value().replace("%3A", ":"))
}

async fn sign_in_with_password<'b>(browser: &'b mut Browser<'_>) -> &'b TestResponse {
    browser.sign_in(EMAIL, PASSWORD).await
}

/// The login page's props for a browser holding `cookies`, as its scripts
/// left them, and no others.
async fn login_props(app: &Application, cookies: &[(&str, &str)]) -> Value {
    let mut request = app.get("/login").header("accept", "application/json");
    for (name, value) in cookies {
        request = request.cookie(name, value);
    }
    let response = request.await;
    response.assert_ok();

    response.json()["props"].clone()
}

// Remembering the method.

#[laravel::test(app = app)]
async fn a_password_sign_in_is_remembered_in_a_cookie_the_page_can_read(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;
    answer.assert_ok();

    let cookie = set_cookie(answer, COOKIE).expect("the cookie");
    assert_eq!(cookie.value(), "password");
    assert_ne!(cookie.http_only(), Some(true));
    assert_eq!(cookie.same_site(), Some(cookie::SameSite::Lax));
    assert_eq!(cookie.max_age(), Some(cookie::time::Duration::days(30)));

    Ok(())
}

fn http_only() -> Application {
    with(|keyring| keyring.last_login_method.http_only = true)
}

#[laravel::test(app = http_only)]
async fn http_only_keeps_it_from_scripts(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;

    assert_eq!(
        set_cookie(answer, COOKIE).expect("the cookie").http_only(),
        Some(true)
    );

    Ok(())
}

fn kept_a_week() -> Application {
    with(|keyring| {
        keyring.last_login_method.cookie_lifetime = Duration::from_secs(7 * 24 * 60 * 60)
    })
}

#[laravel::test(app = kept_a_week)]
async fn it_is_kept_for_cookie_lifetime(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;

    assert_eq!(
        set_cookie(answer, COOKIE).expect("the cookie").max_age(),
        Some(cookie::time::Duration::days(7))
    );

    Ok(())
}

/// Served over HTTPS, where the cookie is `__Host-last_login_method`.
fn served_over_https() -> Application {
    let app = builder(|_| {}, |provider| provider)
        .with_config(|config, _| config.session.secure = Some(true))
        .create();
    app.freeze_second();
    app
}

#[laravel::test(app = served_over_https)]
async fn over_https_it_is_named_with_the_host_prefix(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;

    let cookie = set_cookie(answer, "__Host-last_login_method").expect("the prefixed cookie");
    assert_eq!(cookie.value(), "password");
    assert_eq!(cookie.secure(), Some(true));
    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

fn named_by_the_app() -> Application {
    with(|keyring| keyring.last_login_method.cookie = Some("signed_in_with".to_owned()))
}

#[laravel::test(app = named_by_the_app)]
async fn a_cookie_the_app_named_itself_is_left_unencrypted_too(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;

    assert_eq!(
        value_of(answer, "signed_in_with").as_deref(),
        Some("password")
    );
    assert_eq!(
        login_props(&app, &[("signed_in_with", "password")]).await["lastLoginMethod"],
        "password"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_sign_in_is_remembered_by_its_factor_key(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    let answer = browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await;
    answer.assert_ok();

    assert_eq!(value_of(answer, COOKIE).as_deref(), Some("passkey"));

    Ok(())
}

/// Single sign-on through the fake provider, `fake`.
fn sso() -> Application {
    let provider = FakeIdentityProvider::default().provider("fake");
    with(move |keyring| {
        keyring.features.sso = true;
        keyring.sso.providers.push(provider);
    })
}

/// Off to the provider and back, approved.
async fn through_the_provider<'b>(
    browser: &'b mut Browser<'_>,
    idp: &FakeIdentityProvider,
) -> &'b TestResponse {
    let url = browser.get("/auth/fake/redirect").await.json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    browser.get(&idp.approve(&url)).await
}

#[laravel::test(app = sso)]
async fn a_single_sign_on_is_remembered_by_its_provider(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso_default().create_for(id).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = through_the_provider(&mut browser, &idp).await;
    answer.assert_ok();

    assert_eq!(value_of(answer, COOKIE).as_deref(), Some("sso:fake"));

    Ok(())
}

#[laravel::test(app = sso)]
async fn a_single_sign_on_is_remembered_once_the_second_factor_is_proved_a_request_later(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    AuthenticatorFactory::sso_default().create_for(id).await?;
    totp(id, MORPH_CLASS).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();
    let mut browser = Browser::new(&app, "Browser 1");

    let first = through_the_provider(&mut browser, &idp).await;
    first.assert_status(202);
    assert!(set_cookie(first, COOKIE).is_none());

    let second = browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    second.assert_ok();

    assert_eq!(value_of(second, COOKIE).as_deref(), Some("sso:fake"));

    Ok(())
}

#[laravel::test(app = app)]
async fn the_first_factor_is_remembered_once_the_second_is_proved_too(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let first = sign_in_with_password(&mut browser).await;
    first.assert_status(202);
    assert!(set_cookie(first, COOKIE).is_none());

    let second = browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    second.assert_ok();

    assert_eq!(value_of(second, COOKIE).as_deref(), Some("password"));

    Ok(())
}

#[laravel::test(app = app)]
async fn nothing_is_remembered_for_a_wrong_password(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, "not the password").await;
    answer.assert_unprocessable();

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn nothing_is_remembered_for_a_step_up(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    sign_in_with_password(&mut browser).await.assert_ok();
    browser.get("/confirm").await.assert_ok();

    let answer = browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    answer.assert_ok();

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

#[laravel::test(app = sso)]
async fn nothing_is_remembered_for_linking_an_account_at_a_provider(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let idp = FakeIdentityProvider::default();
    idp.serve();
    let mut browser = Browser::new(&app, "Browser 1");
    sign_in_with_password(&mut browser).await.assert_ok();

    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": "fake", "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let answer = browser.get(&idp.approve(&url)).await;
    answer
        .assert_ok()
        .assert_json_path("status", "authenticator-added");

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

/// Anyone at `admin@` may impersonate anyone else.
struct Admins;

impl AuthorizesImpersonation<User> for Admins {
    async fn allows(&self, impersonator: &User, _: &User) -> laravel::Result<bool> {
        Ok(impersonator.email.starts_with("admin@"))
    }
}

fn impersonation() -> Application {
    let app = builder(
        |keyring| keyring.features.impersonation = true,
        |provider| provider.allow_impersonation_when(Admins),
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = impersonation)]
async fn nothing_is_remembered_for_impersonating_someone(app: Application) -> laravel::Result<()> {
    let admin = user("admin@example.test").await?;
    totp(admin, MORPH_CLASS).await?;
    let taylor = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Admin's browser");
    browser
        .sign_in("admin@example.test", PASSWORD)
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let answer = browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await;
    answer.assert_json_path("status", "impersonation-started");

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

#[laravel::test(app = app)]
async fn nothing_is_remembered_when_remember_me_signs_someone_back_in(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    browser.drop_cookie(&laravel::config().session.cookie);

    let answer = browser.get("/user/sessions").await;
    answer.assert_ok();

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

fn registration() -> Application {
    with(|keyring| {
        keyring.features.registration = true;
        keyring.registration.reveal_taken = true;
    })
}

#[laravel::test(app = registration)]
async fn the_password_a_new_user_chose_is_remembered_when_registration_signs_them_in(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser
        .post(
            "/register",
            json!({ "email": EMAIL, "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await;
    answer.assert_json_path("status", "authenticated");

    assert_eq!(value_of(answer, COOKIE).as_deref(), Some("password"));

    Ok(())
}

/// What was reported, by its message: the tests run side by side, each
/// with messages of its own.
static REPORTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn reported(message: &str) -> bool {
    REPORTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|reported| reported.contains(message))
}

fn reporting(builder: ApplicationBuilder) -> Application {
    let app = builder
        .with_errors(|errors, _| {
            errors.report_all(|error| {
                REPORTED
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(error.to_string());
            });
        })
        .create();
    app.freeze_second();
    app
}

fn unnamed() -> Application {
    reporting(builder(
        |keyring| keyring.last_login_method.cookie = Some(String::new()),
        |provider| provider,
    ))
}

#[laravel::test(app = unnamed)]
async fn it_still_signs_in_when_the_cookie_cant_be_set_and_reports_why(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    sign_in_with_password(&mut browser).await.assert_ok();

    assert!(browser.signed_in().await);
    assert!(reported("last_login_method.cookie is empty"));

    Ok(())
}

#[laravel::test(app = app)]
async fn nothing_is_remembered_for_a_sign_in_that_proved_nothing(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.get("/signed-in").await;
    answer.assert_no_content();

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

fn off() -> Application {
    with(|keyring| keyring.features.last_login_method = false)
}

#[laravel::test(app = off)]
async fn nothing_is_remembered_with_the_feature_off(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;
    answer.assert_ok();

    assert!(set_cookie(answer, COOKIE).is_none());

    Ok(())
}

// Asking the application first.

/// What the callback was asked: the request's path, the user's address
/// and the method.
static ASKED: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

fn asking() -> Application {
    let app = builder(
        |_| {},
        |provider| {
            provider.remember_last_login_method_when(
                |request: &Request, user: &User, method: &str| {
                    ASKED.lock().unwrap_or_else(PoisonError::into_inner).push((
                        request.path().to_owned(),
                        user.email.clone(),
                        method.to_owned(),
                    ));
                    true
                },
            )
        },
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = asking)]
async fn the_app_is_asked_with_the_request_the_user_and_the_method(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;

    assert_eq!(value_of(answer, COOKIE).as_deref(), Some("password"));
    assert!(
        ASKED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&("/login".to_owned(), EMAIL.to_owned(), "password".to_owned()))
    );

    Ok(())
}

fn refusing() -> Application {
    let app = builder(
        |_| {},
        |provider| provider.remember_last_login_method_when(|_: &Request, _: &User, _: &str| false),
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = refusing)]
async fn nothing_is_set_when_the_app_says_no_and_the_browsers_cookie_is_taken_back(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.hold(COOKIE, "passkey");

    let answer = sign_in_with_password(&mut browser).await;
    answer.assert_ok();

    let cookie = set_cookie(answer, COOKIE).expect("the cookie's removal");
    assert_eq!(cookie.value(), "");
    answer.assert_cookie_expired(COOKIE);

    Ok(())
}

/// An application whose consent records are out of reach.
#[derive(Debug)]
struct NoConsentStore;

impl std::fmt::Display for NoConsentStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("No consent store.")
    }
}

impl std::error::Error for NoConsentStore {}

struct Consent;

impl laravel_keyring::RemembersLastLoginMethod<User> for Consent {
    async fn remembers(&self, _: &Request, _: &User, _: &str) -> laravel::Result<bool> {
        Err(NoConsentStore.into())
    }
}

fn failing() -> Application {
    reporting(builder(
        |_| {},
        |provider| provider.remember_last_login_method_when(Consent),
    ))
}

#[laravel::test(app = failing)]
async fn a_callback_that_fails_counts_as_a_no_is_reported_and_still_signs_in(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;
    answer.assert_ok();

    assert!(set_cookie(answer, COOKIE).is_none());
    assert!(browser.signed_in().await);
    assert!(reported("No consent store."));

    Ok(())
}

fn panicking() -> Application {
    reporting(builder(
        |_| {},
        |provider| {
            provider.remember_last_login_method_when(|_: &Request, _: &User, _: &str| -> bool {
                panic!("no consent store")
            })
        },
    ))
}

#[laravel::test(app = panicking)]
async fn a_callback_that_panics_counts_as_a_no_is_reported_and_still_signs_in(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = sign_in_with_password(&mut browser).await;
    answer.assert_ok();

    assert!(set_cookie(answer, COOKIE).is_none());
    assert!(browser.signed_in().await);
    assert!(reported("remember_last_login_method_when() panicked"));

    Ok(())
}

// Reading it back.

#[laravel::test(app = app)]
async fn the_login_page_gets_the_method_the_browser_last_used(
    app: Application,
) -> laravel::Result<()> {
    assert_eq!(
        login_props(&app, &[(COOKIE, "passkey")]).await["lastLoginMethod"],
        "passkey"
    );

    Ok(())
}

#[laravel::test(app = served_over_https)]
async fn over_https_only_the_prefixed_cookie_is_read(app: Application) -> laravel::Result<()> {
    assert_eq!(
        login_props(&app, &[(COOKIE, "passkey")]).await["lastLoginMethod"],
        Value::Null
    );
    assert_eq!(
        login_props(&app, &[("__Host-last_login_method", "passkey")]).await["lastLoginMethod"],
        "passkey"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_login_page_gets_null_when_the_browser_has_none(
    app: Application,
) -> laravel::Result<()> {
    let props = login_props(&app, &[]).await;

    assert_eq!(props.get("lastLoginMethod"), Some(&Value::Null));

    Ok(())
}

#[laravel::test(app = app)]
async fn the_login_page_gets_null_for_a_method_it_does_not_offer(
    app: Application,
) -> laravel::Result<()> {
    for value in [
        "nope",
        "totp",
        "sso:gone",
        "sso:",
        "sso",
        "<script>alert(1)</script>",
    ] {
        assert_eq!(
            login_props(&app, &[(COOKIE, value)]).await["lastLoginMethod"],
            Value::Null,
            "{value}"
        );
    }

    Ok(())
}

/// The fake provider, and one whose driver nobody registered, which the
/// page leaves off.
fn with_a_broken_provider() -> Application {
    let provider = FakeIdentityProvider::default().provider("fake");
    with(move |keyring| {
        keyring.features.sso = true;
        keyring.sso.providers.push(provider);
        keyring
            .sso
            .providers
            .push(laravel_keyring::sso::SsoProvider::custom(
                "broken", "nope", "client", None,
            ));
    })
}

#[laravel::test(app = with_a_broken_provider)]
async fn the_login_page_gets_null_for_a_provider_it_leaves_off_because_it_cant_be_built(
    app: Application,
) -> laravel::Result<()> {
    let props = login_props(&app, &[(COOKIE, "sso:broken")]).await;

    assert_eq!(props["providers"].as_array().map(Vec::len), Some(1));
    assert_eq!(props["providers"][0]["name"], "fake");
    assert_eq!(props["lastLoginMethod"], Value::Null);

    Ok(())
}

#[laravel::test(app = sso)]
async fn the_login_page_gets_a_provider_that_is_still_configured(
    app: Application,
) -> laravel::Result<()> {
    assert_eq!(
        login_props(&app, &[(COOKIE, "sso:fake")]).await["lastLoginMethod"],
        "sso:fake"
    );
    // As a browser sends it back, encoded as it was set.
    let response = app
        .get("/login")
        .header("accept", "application/json")
        .header("cookie", "last_login_method=sso%3Afake")
        .await;
    assert_eq!(response.json()["props"]["lastLoginMethod"], "sso:fake");

    Ok(())
}

#[laravel::test(app = off)]
async fn the_prop_is_left_out_with_the_feature_off(app: Application) -> laravel::Result<()> {
    let props = login_props(&app, &[(COOKIE, "passkey")]).await;

    assert!(props.get("lastLoginMethod").is_none());

    Ok(())
}

#[laravel::test(app = off)]
async fn the_apps_own_code_reads_nothing_with_the_feature_off(
    app: Application,
) -> laravel::Result<()> {
    app.get("/last-method")
        .cookie(COOKIE, "password")
        .await
        .assert_exact_json(json!({ "method": null }));

    Ok(())
}

#[laravel::test(app = app)]
async fn the_apps_own_code_reads_and_forgets_it(app: Application) -> laravel::Result<()> {
    app.get("/last-method")
        .cookie(COOKIE, "password")
        .await
        .assert_exact_json(json!({ "method": "password" }));

    let answer = app.delete("/last-method").cookie(COOKIE, "password").await;
    answer.assert_no_content();

    answer.assert_cookie_expired(COOKIE);

    Ok(())
}

// Booting.

#[tokio::test]
async fn a_cookie_lifetime_under_a_minute_stops_the_application_booting() {
    for lifetime in [Duration::ZERO, Duration::from_secs(30)] {
        let app = builder(
            move |keyring| keyring.last_login_method.cookie_lifetime = lifetime,
            |provider| provider,
        )
        .create();

        let error = app
            .boot()
            .await
            .expect_err("a lifetime under a minute can't boot");

        assert!(
            error
                .to_string()
                .contains("last_login_method.cookie_lifetime"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn a_cookie_name_another_cookie_has_stops_the_application_booting() {
    for name in ["known_device", "__Host-remembered_session", "known_browser"] {
        let app = builder(
            move |keyring| keyring.last_login_method.cookie = Some(name.to_owned()),
            |provider| provider,
        )
        .create();

        let error = app
            .boot()
            .await
            .expect_err("a cookie another has can't boot");

        assert!(
            error.to_string().contains("which another cookie has"),
            "{error}"
        );
    }

    let session = builder(|_| {}, |provider| provider)
        .with_config(|config, _| {
            let name = config.session.cookie.clone();
            config
                .section_mut::<KeyringConfig>()
                .last_login_method
                .cookie = Some(name);
        })
        .create();
    let error = session
        .boot()
        .await
        .expect_err("the session cookie's name can't boot");
    assert!(
        error.to_string().contains("which another cookie has"),
        "{error}"
    );
}

#[tokio::test]
async fn a_cookie_lifetime_of_a_minute_or_more_boots_and_is_not_looked_at_with_the_feature_off() {
    let minute = builder(
        |keyring| keyring.last_login_method.cookie_lifetime = Duration::from_secs(60),
        |provider| provider,
    )
    .create();
    minute.boot().await.expect("a minute boots");

    let off = builder(
        |keyring| {
            keyring.features.last_login_method = false;
            keyring.last_login_method.cookie_lifetime = Duration::ZERO;
        },
        |provider| provider,
    )
    .create();
    off.boot().await.expect("the feature off boots");
}
