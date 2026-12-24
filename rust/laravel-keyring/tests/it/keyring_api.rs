//! The small counterparts of the PHP package's `Keyring` facade, from
//! routes of the application's own: `describe_device()`, `has_factor()`
//! and `registered_factors()`, `policy::requirement_for()`, and rendering
//! one of Keyring's pages with `http::render()`.

use crate::support;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request, Response};
use laravel::testing::prelude::*;
use laravel_keyring::events::Purpose;
use laravel_keyring::policy::{self, Attempt};
use laravel_keyring::{KeyringConfig, Requirement, Verification};
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, Users, totp, user};

const EMAIL: &str = "taylor@example.test";
const FIREFOX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";

fn routed(builder: ApplicationBuilder) -> Application {
    builder
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/describe", describe);
                route.get("/factors", factors);
                route.get("/requirement", requirement);
                route.get("/my-login", my_login);
            });
        })
        .create()
}

fn app() -> Application {
    routed(support::configure(|_| {}))
}

/// Devices named by the application, and emailed codes on.
fn configured() -> Application {
    routed(support::configure(|keyring: &mut KeyringConfig| {
        keyring
            .devices
            .describe_using(|agent| agent.contains("Firefox").then(|| "A fox".to_owned()));
        keyring.email_codes = Some(laravel_keyring::config::EmailCodes::as_extra_step());
    }))
}

/// A policy of AAL2 that isn't `if_enrolled()`.
fn strict() -> Application {
    routed(support::configure_with(
        |_| {},
        |provider| provider.policy(|_, _| Requirement::aal2()),
    ))
}

async fn describe(request: Request) -> Json<Value> {
    let agent = request
        .headers()
        .get("user-agent")
        .and_then(|agent| agent.to_str().ok());

    Json(json!({
        "agent": laravel_keyring::describe_device(agent),
        "none": laravel_keyring::describe_device(None),
    }))
}

async fn factors() -> Json<Value> {
    Json(json!({
        "registered": laravel_keyring::registered_factors(),
        "totp": laravel_keyring::has_factor("totp"),
        "email-code": laravel_keyring::has_factor("email-code"),
        "security-key": laravel_keyring::has_factor("security-key"),
        "nonsense": laravel_keyring::has_factor("nonsense"),
        "sso": laravel_keyring::has_factor("sso"),
    }))
}

fn password() -> Verification {
    Verification {
        factor: "password".to_owned(),
        authenticator: None,
        user_verified: false,
        at: 1,
        categories: vec!["knowledge"],
        authenticated_at: None,
        provider_amr: Vec::new(),
        provider_acr: None,
        phishing_resistant: false,
        device_bound: false,
        attested: false,
        signs_in: false,
    }
}

/// Whether the password alone meets what Taylor must prove.
async fn requirement() -> laravel::Result<Json<Value>> {
    let user = Users.find_for_login(EMAIL).await?.expect("Taylor");
    let attempt = Attempt::unknown(Purpose::Login);
    let asked = policy::requirement_for(&user, &attempt, false).await?;
    let reachable = policy::requirement_for(&user, &attempt, true).await?;

    Ok(Json(json!({
        "asked": asked.is_met_by(&[password()]),
        "reachable": reachable.is_met_by(&[password()]),
    })))
}

async fn my_login(request: Request) -> laravel::Result<Response> {
    laravel_keyring::http::render(&request, "login", json!({ "from": "mine" }))
}

#[laravel::test(app = app)]
async fn devices_are_described_as_keyring_describes_them(app: Application) -> laravel::Result<()> {
    Browser::new(&app, FIREFOX)
        .get("/describe")
        .await
        .assert_exact_json(json!({ "agent": "Firefox on Windows", "none": null }));

    Ok(())
}

#[laravel::test(app = configured)]
async fn the_applications_describer_names_them_when_it_gave_one(
    app: Application,
) -> laravel::Result<()> {
    Browser::new(&app, FIREFOX)
        .get("/describe")
        .await
        .assert_exact_json(json!({ "agent": "A fox", "none": null }));
    Browser::new(&app, "curl/8.0")
        .get("/describe")
        .await
        .assert_exact_json(json!({ "agent": null, "none": null }));

    Ok(())
}

#[laravel::test(app = app)]
async fn only_the_factors_the_application_has_are_registered(
    app: Application,
) -> laravel::Result<()> {
    Browser::new(&app, FIREFOX)
        .get("/factors")
        .await
        .assert_exact_json(json!({
            "registered": ["password", "totp", "recovery", "passkey"],
            "totp": true,
            // Single sign-on only once it's on with a provider.
            "sso": false,
            "email-code": false,
            "security-key": false,
            "nonsense": false,
        }));

    Ok(())
}

#[laravel::test(app = configured)]
async fn emailed_codes_are_registered_once_configured(app: Application) -> laravel::Result<()> {
    Browser::new(&app, FIREFOX)
        .get("/factors")
        .await
        .assert_json_path("email-code", true)
        .assert_json_path(
            "registered",
            json!(["password", "totp", "recovery", "passkey", "email-code"]),
        );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_default_policy_asks_what_the_users_authenticators_can_give(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, FIREFOX);

    // Nothing beyond a password: that's all AAL2 `if_enrolled()` asks.
    browser
        .get("/requirement")
        .await
        .assert_exact_json(json!({ "asked": true, "reachable": true }));

    // With an authenticator app, it asks for it too.
    totp(id, MORPH_CLASS).await?;
    browser
        .get("/requirement")
        .await
        .assert_exact_json(json!({ "asked": false, "reachable": false }));

    Ok(())
}

#[laravel::test(app = strict)]
async fn reachable_limits_a_policy_to_what_the_user_can_give(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    Browser::new(&app, FIREFOX)
        .get("/requirement")
        .await
        .assert_exact_json(json!({ "asked": false, "reachable": true }));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_route_of_the_applications_own_renders_one_of_keyrings_pages(
    app: Application,
) -> laravel::Result<()> {
    Browser::new(&app, FIREFOX)
        .get("/my-login")
        .await
        .assert_ok()
        .assert_exact_json(json!({ "page": "login", "props": { "from": "mine" } }));

    Ok(())
}
