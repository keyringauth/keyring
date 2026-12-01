//! Requiring users to set up a sign-in method before going further
//! (`RequireEnrollment`, the PHP package's `keyring.enrolled`), carrying
//! them on to where they were going once they have (`continue`), and who
//! may enroll at all (`allow_enrollment_when()`).

mod support;

use laravel::Application;
use laravel::http::Json;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::Requirement;
use laravel_keyring::http::RequireEnrollment;
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, code, code_for, recovery_codes, totp, user};

const EMAIL: &str = "taylor@example.test";

const ENROLL_FIRST: &str =
    "Set up another way to sign in, like an authenticator app or a passkey, before going on.";

async fn page() -> Json<Value> {
    Json(json!({ "page": "app" }))
}

/// `/dashboard` and `/settings/security` behind `keyring.enrolled`, and
/// `/keys` behind `keyring.enrolled:aal2,phishing-resistant`, with
/// `/settings/security` the enrollment page.
fn configured(keyring: impl FnOnce(&mut laravel_keyring::KeyringConfig) + 'static) -> Application {
    let app = support::configure(move |config| {
        config.enrollment_url = Some("/settings/security".to_owned());
        keyring(config);
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .middleware(RequireEnrollment::<support::Users>::new())
                .group(|route| {
                    route.get("/dashboard", page);
                    route.get("/settings/security", page);
                });
            route
                .middleware(RequireEnrollment::<support::Users>::requiring(
                    Requirement::aal2().phishing_resistant(),
                ))
                .group(|route| {
                    route.get("/keys", page);
                });
        });
    })
    .create();
    app.freeze_second();
    app
}

fn app() -> Application {
    configured(|_| {})
}

/// With the middleware on the whole `web` group, as the installer adds it.
fn everywhere() -> Application {
    let app = support::configure(|config| {
        config.enrollment_url = Some("/settings/security".to_owned());
        config.enrollment_except = vec!["/api/settings/*".to_owned()];
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/dashboard", page);
            route.get("/settings/security", page);
            route.get("/api/settings/profile", page);
        });
    })
    .with_middleware(|middleware, _| {
        middleware.web(|web| {
            web.append(RequireEnrollment::<support::Users>::new());
        });
    })
    .create();
    app.freeze_second();
    app
}

async fn signed_in(app: &Application) -> Browser<'_> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

/// A page the browser navigated to, as a browser without JavaScript asks
/// for one.
async fn navigate<'a>(
    browser: &'a mut Browser<'_>,
    app: &Application,
    uri: &str,
) -> &'a TestResponse {
    browser
        .send_for_page(
            app.get(uri)
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", "document"),
        )
        .await
}

fn assert_enroll_first(answer: &TestResponse) {
    answer.assert_status(403).assert_exact_json(json!({
        "status": "enroll-first",
        "message": ENROLL_FIRST,
        "redirect": "/settings/security",
    }));
}

/// A code for an app set up with this base32 secret.
fn code_of(secret: &str, offset: i64) -> String {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bytes, mut buffer, mut bits) = (Vec::new(), 0_u32, 0_u32);

    for character in secret.chars() {
        buffer = (buffer << 5) | u32::try_from(alphabet.find(character).unwrap()).unwrap();
        bits += 5;

        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }

    code_for("sha1", &bytes, offset)
}

/// Add an authenticator app, and answer what confirming it said.
async fn add_totp(browser: &mut Browser<'_>) -> Value {
    let secret = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let added = browser
        .post(
            "/user/authenticators/totp/confirm",
            json!({ "code": code_of(&secret, 0) }),
        )
        .await;
    added
        .assert_ok()
        .assert_json_path("status", "authenticator-added");

    added.json()
}

#[laravel::test(app = app)]
async fn users_without_a_second_factor_are_sent_to_the_enrollment_page(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_enroll_first(browser.get("/dashboard").await);

    navigate(&mut browser, &app, "/dashboard")
        .await
        .assert_redirect_to("/settings/security")
        .assert_session_has("status", "enroll-first");

    // The page itself is always let through, so it can't loop.
    browser.get("/settings/security").await.assert_ok();

    Ok(())
}

fn without_a_page() -> Application {
    configured(|config| config.enrollment_url = None)
}

#[laravel::test(app = without_a_page)]
async fn without_an_enrollment_page_it_answers_403(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    browser
        .get("/dashboard")
        .await
        .assert_status(403)
        .assert_exact_json(json!({
            "status": "enroll-first",
            "message": ENROLL_FIRST,
            "redirect": null,
        }));
    navigate(&mut browser, &app, "/dashboard")
        .await
        .assert_status(403);

    Ok(())
}

#[laravel::test(app = app)]
async fn recovery_codes_dont_count(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    recovery_codes(id).await?;
    let mut browser = signed_in(&app).await;

    assert_enroll_first(browser.get("/dashboard").await);

    Ok(())
}

#[laravel::test(app = app)]
async fn users_with_a_second_factor_and_guests_go_through(app: Application) -> laravel::Result<()> {
    // A guest is left to the route's own `auth`.
    Browser::new(&app, "Guest")
        .get("/dashboard")
        .await
        .assert_ok();

    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    // Mid sign in, they're still a guest, and can go on with it.
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    browser.get("/dashboard").await.assert_ok();

    // A route can ask for more: an authenticator app isn't phishing
    // resistant.
    assert_enroll_first(browser.get("/keys").await);

    Ok(())
}

#[laravel::test(app = everywhere)]
async fn the_routes_needed_to_enroll_and_sign_out_are_let_through(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_enroll_first(browser.get("/dashboard").await);
    browser.get("/settings/security").await.assert_ok();
    browser.get("/api/settings/profile").await.assert_ok();
    browser.get("/user/sessions").await.assert_ok();
    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn the_page_they_were_going_to_comes_back_as_continue(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    navigate(&mut browser, &app, "/dashboard?tab=billing")
        .await
        .assert_redirect_to("/settings/security");

    let added = add_totp(&mut browser).await;
    let carry_on = added["continue"].as_str().unwrap();
    assert!(carry_on.ends_with("/dashboard?tab=billing"), "{carry_on}");

    browser.get("/dashboard").await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn only_a_navigation_is_remembered(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // A fetch() and a prefetch, neither of them a page to come back to.
    assert_enroll_first(browser.get("/dashboard").await);
    browser
        .send_for_page(
            app.get("/dashboard")
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate")
                .header("sec-purpose", "prefetch;prerender"),
        )
        .await
        .assert_redirect_to("/settings/security");

    let added = add_totp(&mut browser).await;
    assert!(added.get("continue").is_none(), "{added}");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_page_that_asks_for_more_waits_for_a_method_that_meets_it(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    navigate(&mut browser, &app, "/keys")
        .await
        .assert_redirect_to("/settings/security");

    // An authenticator app can't confirm a phishing-resistant requirement,
    // so the page stays saved for a method that can.
    let added = add_totp(&mut browser).await;
    assert!(added.get("continue").is_none(), "{added}");

    let mut key = VirtualPasskey::new();
    let options = browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["options"]
        .clone();
    let added = browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options), "name": "Laptop" }),
        )
        .await;
    added.assert_ok();
    assert!(
        added.json()["continue"]
            .as_str()
            .is_some_and(|url| url.ends_with("/keys")),
        "{}",
        added.json()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_page_saved_for_one_account_isnt_handed_to_another(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    user("abigail@example.test").await?;
    let mut browser = signed_in(&app).await;

    navigate(&mut browser, &app, "/dashboard")
        .await
        .assert_redirect_to("/settings/security");
    browser.post("/logout", json!({})).await.assert_no_content();
    browser
        .sign_in("abigail@example.test", PASSWORD)
        .await
        .assert_ok();

    let added = add_totp(&mut browser).await;
    assert!(added.get("continue").is_none(), "{added}");

    Ok(())
}

// Who may enroll.

fn approving() -> Application {
    let app = support::configure_with(
        |_| {},
        |provider| provider.allow_enrollment_when(|user: &support::User| user.email == EMAIL),
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = approving)]
async fn the_application_can_say_who_may_enroll(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    user("abigail@example.test").await?;

    let mut browser = signed_in(&app).await;
    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    let mut other = Browser::new(&app, "Browser 2");
    other
        .sign_in("abigail@example.test", PASSWORD)
        .await
        .assert_ok();
    other
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_status(403);

    Ok(())
}

fn registering() -> Application {
    let app = support::configure(|config| {
        config.features.registration = true;
        // Telling visitors an address is taken needs no verification to
        // boot, so only enrolling is left to refuse.
        config.registration.reveal_taken = true;
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = registering)]
async fn with_registration_on_a_user_type_that_cant_verify_its_address_cant_enroll(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // Anyone could have registered the address, so it's an error that says
    // what to change rather than a sign-in method that outlives the owner's
    // password reset.
    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_status(500);

    Ok(())
}

fn registering_approved() -> Application {
    let app = support::configure_with(
        |config| {
            config.features.registration = true;
            config.registration.reveal_taken = true;
        },
        |provider| provider.allow_enrollment_when(|_: &support::User| true),
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = registering_approved)]
async fn an_application_that_proves_addresses_its_own_way_lets_them_enroll(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    Ok(())
}
