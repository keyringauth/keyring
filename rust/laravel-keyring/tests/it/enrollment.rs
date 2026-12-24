//! Requiring users to set up a sign-in method before going further
//! (`RequireEnrollment`, the PHP package's `keyring.enrolled`), carrying
//! them on to where they were going once they have (`continue`), and who
//! may enroll at all (`allow_enrollment_when()`).

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::cache;
use laravel::db;
use laravel::http::{Json, Request, StatusCode};
use laravel::session::Session;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::Requirement;
use laravel_keyring::http::RequireEnrollment;
use serde_json::Value;
use sha1::{Digest, Sha1};
use tokio::sync::Notify;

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
            route
                .middleware(RequireEnrollment::<support::Users>::requiring(
                    Requirement::aal3(),
                ))
                .group(|route| {
                    route.get("/vault", page);
                });
            route
                .middleware(RequireEnrollment::<support::Users>::requiring(
                    Requirement::aal2().device_bound(),
                ))
                .group(|route| {
                    route.get("/bound", page);
                });
            route.post("/_test/session", put_in_session);
        });
    })
    .create();
    app.freeze_second();
    app
}

/// `POST /_test/session` `{ "key", "value" }`: put a value in the session,
/// as a session written by an older version, or tampered with, would have
/// it.
async fn put_in_session(session: Session, request: Request) -> laravel::Result<StatusCode> {
    let input: Value = request.parse()?;
    session.put(input["key"].as_str().unwrap(), input["value"].clone());

    Ok(StatusCode::NO_CONTENT)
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

    // Asked from the application's own code, as `Keyring::allowsEnrollment()`.
    use laravel::auth::UserProvider;
    let taylor = support::Users
        .find_for_login(EMAIL)
        .await?
        .expect("the user");
    let abigail = support::Users
        .find_for_login("abigail@example.test")
        .await?
        .expect("the user");
    assert!(laravel_keyring::allows_enrollment(&taylor).await?);
    assert!(!laravel_keyring::allows_enrollment(&abigail).await?);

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

// Only Keyring's own routes are let through.

/// App routes shaped like Keyring's, behind the middleware, with
/// impersonation off and devices `on` or off.
fn lookalikes(devices: bool) -> Application {
    let app = support::configure(move |config| {
        config.enrollment_url = Some("/settings/security".to_owned());
        config.features.devices = devices;
        config.features.impersonation = false;
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .middleware(RequireEnrollment::<support::Users>::new())
                .group(|route| {
                    route.post("/impersonate/{user}", page);
                    route.get("/devices/{device}/usage/report", page);
                    route.get("/login/history", page);
                    route.get("/user/sessions/export", page);
                });
        });
    })
    .create();
    app.freeze_second();
    app
}

fn lookalikes_without_devices() -> Application {
    lookalikes(false)
}

fn lookalikes_with_devices() -> Application {
    lookalikes(true)
}

#[laravel::test(app = lookalikes_without_devices)]
async fn an_apps_route_shaped_like_keyrings_isnt_let_through(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_enroll_first(browser.post("/impersonate/7", json!({})).await);
    assert_enroll_first(browser.get("/devices/1/usage/report").await);
    assert_enroll_first(browser.get("/login/history").await);
    assert_enroll_first(browser.get("/user/sessions/export").await);

    Ok(())
}

#[laravel::test(app = lookalikes_with_devices)]
async fn an_apps_route_beside_keyrings_device_routes_isnt_let_through(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    assert_enroll_first(browser.get("/devices/1/usage/report").await);

    Ok(())
}

// Trailing slashes.

fn with_a_trailing_slash() -> Application {
    configured(|config| config.enrollment_url = Some("/settings/security/".to_owned()))
}

#[laravel::test(app = with_a_trailing_slash)]
async fn an_enrollment_url_with_a_trailing_slash_is_still_the_page(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    // The redirect is made a URL as Laravel's `url()` makes one, without
    // the slash.
    navigate(&mut browser, &app, "/dashboard")
        .await
        .assert_redirect_to("/settings/security");
    // The page itself, with or without the slash, isn't sent round in a
    // loop.
    navigate(&mut browser, &app, "/settings/security")
        .await
        .assert_ok();
    navigate(&mut browser, &app, "/settings/security/")
        .await
        .assert_ok();

    // And the page saved before is still the one handed back.
    let added = add_totp(&mut browser).await;
    assert!(
        added["continue"]
            .as_str()
            .is_some_and(|url| url.ends_with("/dashboard")),
        "{added}"
    );

    Ok(())
}

// What each level asks for.

#[laravel::test(app = app)]
async fn an_app_isnt_enough_for_aal3_or_a_device_bound_key(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    browser.get("/dashboard").await.assert_ok();
    assert_enroll_first(browser.get("/vault").await);
    assert_enroll_first(browser.get("/bound").await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_that_isnt_attested_isnt_enough_for_aal3(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    let mut key = VirtualPasskey::new();
    let options = browser
        .post(
            "/user/authenticators/passkey",
            json!({ "password": PASSWORD }),
        )
        .await
        .json()["enrollment"]["options"]
        .clone();
    browser
        .post(
            "/user/authenticators/passkey/confirm",
            json!({ "credential": key.attest(&options), "name": "Laptop" }),
        )
        .await
        .assert_ok();

    browser.get("/keys").await.assert_ok();
    assert_enroll_first(browser.get("/vault").await);

    Ok(())
}

// What's saved, and what's handed back.

/// Put a page in the session as saved for enrolling.
async fn save(browser: &mut Browser<'_>, value: Value) {
    browser
        .post(
            "/_test/session",
            json!({ "key": "keyring.continue_after_enrollment", "value": value }),
        )
        .await
        .assert_no_content();
}

/// A page saved for this user, now, with no requirement.
fn saved_for(id: i64, url: &str) -> Value {
    json!({
        "url": url,
        "user": { "type": support::session_user_type(), "id": id.to_string() },
        "at": laravel::now().timestamp().as_second(),
    })
}

#[laravel::test(app = app)]
async fn a_page_saved_without_a_requirement_comes_back_for_any_method(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;

    save(&mut browser, saved_for(id, &laravel::url::to("/billing"))).await;

    let added = add_totp(&mut browser).await;
    assert_eq!(added["continue"], laravel::url::to("/billing").as_str());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_saved_page_that_isnt_one_to_go_to_is_refused(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let other = user("abigail@example.test").await?;
    let page = laravel::url::to("/billing");

    // Each a change to a page that would otherwise come back, given when
    // it's saved.
    let changes: Vec<Box<dyn Fn(i64) -> Value>> = vec![
        // Over an hour old.
        Box::new(|now| json!({ "at": now - 3601 })),
        // Saved in the future.
        Box::new(|now| json!({ "at": now + 60 })),
        // On another site.
        Box::new(|_| json!({ "url": "https://evil.test/billing" })),
        Box::new(|_| json!({ "url": "//evil.test/billing" })),
        // For another account.
        Box::new(
            move |_| json!({ "user": { "type": support::session_user_type(), "id": other.to_string() } }),
        ),
        // With a requirement that's null, or that can't be read.
        Box::new(|_| json!({ "requirement": null })),
        Box::new(|_| json!({ "requirement": "aal2" })),
    ];
    let mut refused: Vec<Box<dyn Fn() -> Value>> = changes
        .into_iter()
        .map(|change| {
            let page = page.clone();
            Box::new(move || {
                let now = laravel::now().timestamp().as_second();
                let mut saved = saved_for(id, &page);
                for (field, value) in change(now).as_object().unwrap() {
                    saved[field] = value.clone();
                }
                saved
            }) as Box<dyn Fn() -> Value>
        })
        .collect();
    // Something that isn't a saved page at all.
    refused.push(Box::new(|| json!("not a saved page")));
    let bare = page.clone();
    refused.push(Box::new(move || json!({ "url": bare })));

    for saved in refused {
        let saved = saved();
        let mut browser = signed_in(&app).await;
        save(&mut browser, saved.clone()).await;

        let added = add_totp(&mut browser).await;
        assert!(added.get("continue").is_none(), "{saved} gave {added}");

        db::query!("DELETE FROM keyring_authenticators WHERE authenticatable_id = {id}")
            .delete()
            .await?;
        // A minute on, for the six form requests a minute.
        app.travel(std::time::Duration::from_secs(61));
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn new_recovery_codes_never_hand_back_the_page(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    save(&mut browser, saved_for(id, &laravel::url::to("/billing"))).await;

    browser
        .post("/user/authenticators/recovery", json!({}))
        .await
        .assert_ok();
    let codes = browser
        .post("/user/authenticators/recovery/confirm", json!({}))
        .await;
    codes.assert_ok();
    assert!(codes.json().get("continue").is_none(), "{}", codes.json());

    // It's still saved, for a method that isn't recovery codes.
    let added = add_totp(&mut browser).await;
    assert_eq!(added["continue"], laravel::url::to("/billing").as_str());

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_in_forgets_a_saved_page(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    // Saved for this very account, so only the sign in forgets it.
    save(&mut browser, saved_for(id, &laravel::url::to("/billing"))).await;

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let added = add_totp(&mut browser).await;
    assert!(added.get("continue").is_none(), "{added}");

    Ok(())
}

// Step-ups that send the user to enroll.

/// Without `changes_fresh_for` on Keyring's routes: a user with nothing to
/// prove couldn't add anything otherwise.
fn without_fresh_changes() -> Application {
    configured(|config| config.changes_fresh_for = None)
}

#[laravel::test(app = without_fresh_changes)]
async fn a_step_up_that_cant_be_confirmed_saves_the_page(app: Application) -> laravel::Result<()> {
    support::user_without_password(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();

    // `/aal1` needs a sign-in proof, which an account with nothing to prove
    // can't give, so it's sent to enroll first.
    navigate(&mut browser, &app, "/aal1?step=1")
        .await
        .assert_redirect_to("/settings/security");

    let added = add_totp(&mut browser).await;
    assert_eq!(added["continue"], laravel::url::to("/aal1?step=1").as_str());

    Ok(())
}

#[laravel::test(app = without_fresh_changes)]
async fn a_confirm_that_cant_go_on_saves_the_page_it_was_for(
    app: Application,
) -> laravel::Result<()> {
    let id = support::user_without_password(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();

    // Sent to confirm for `/aal1`, with the app.
    navigate(&mut browser, &app, "/aal1")
        .await
        .assert_redirect_to(laravel::url::to("/confirm"));

    // The app goes before the confirm is answered, so nothing can finish
    // it.
    db::query!("DELETE FROM keyring_authenticators WHERE authenticatable_id = {id}")
        .delete()
        .await?;
    navigate(&mut browser, &app, "/confirm")
        .await
        .assert_redirect_to("/settings/security");

    let added = add_totp(&mut browser).await;
    assert_eq!(added["continue"], laravel::url::to("/aal1").as_str());

    Ok(())
}

#[laravel::test(app = without_fresh_changes)]
async fn a_confirm_page_visited_on_its_own_saves_nothing(app: Application) -> laravel::Result<()> {
    support::user_without_password(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();
    // Whatever someone last left there isn't what the confirm was for.
    browser
        .post(
            "/_test/session",
            json!({ "key": "url.intended", "value": laravel::url::to("/billing") }),
        )
        .await
        .assert_no_content();

    navigate(&mut browser, &app, "/confirm")
        .await
        .assert_forbidden();

    let added = add_totp(&mut browser).await;
    assert!(added.get("continue").is_none(), "{added}");

    Ok(())
}

// A browser impersonating someone.

fn impersonating() -> Application {
    let app = support::configure_with(
        |config| {
            config.enrollment_url = Some("/settings/security".to_owned());
            config.features.impersonation = true;
        },
        |provider| provider.allow_impersonation_when(|_: &support::User, _: &support::User| true),
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .middleware(RequireEnrollment::<support::Users>::new())
                .group(|route| {
                    route.get("/dashboard", page);
                });
        });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = impersonating)]
async fn a_browser_impersonating_someone_goes_through(app: Application) -> laravel::Result<()> {
    let admin = user("admin@example.test").await?;
    totp(admin, MORPH_CLASS).await?;
    let taylor = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("admin@example.test", PASSWORD)
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_ok();

    // Taylor has no second factor, and whoever is in their session can't
    // add one for them.
    browser.get("/dashboard").await.assert_ok();

    Ok(())
}

// A link at an identity provider.

fn linking() -> Application {
    configured(support::idp::configure)
}

#[laravel::test(app = linking)]
async fn a_new_link_hands_back_the_page(app: Application) -> laravel::Result<()> {
    use self::support::idp::{self, Idp, Key};

    let key = Key::es256(7);
    let provider = Idp::serve(vec![key.jwk("k")]);
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app).await;
    save(&mut browser, saved_for(id, &laravel::url::to("/billing"))).await;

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
    let (state, nonce) = idp::sent_to(&url);
    provider.give(idp::token(
        &key,
        &json!({ "alg": "ES256", "kid": "k" }),
        &Value::Object(idp::claims(&nonce, "taylor")),
    ));

    let linked = browser.get(&idp::callback(&state)).await;
    linked
        .assert_ok()
        .assert_json_path("status", "authenticator-added");
    assert_eq!(
        linked.json()["continue"],
        laravel::url::to("/billing").as_str()
    );

    Ok(())
}

// The password hold's own page to carry on to, under the same rules.

const NEW_PASSWORD: &str = "saffron kettle orbit meadow";

fn holding() -> Application {
    let app = support::configure(|config| {
        config.features.update_passwords = true;
        config.password_change_url = Some("/settings/password".to_owned());
        // The tests' own way to put something in the session.
        config.password_change_except = vec!["/_test/*".to_owned()];
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/home", page);
            route.get("/settings/password", page);
            route.post("/_test/session", put_in_session);
        });
    })
    .create();
    app.freeze_second();
    app
}

/// A user held to a new password, signed in.
async fn held(app: &Application) -> laravel::Result<(i64, Browser<'_>)> {
    use laravel::auth::UserProvider;

    let id = user(EMAIL).await?;
    let found = support::Users
        .find_for_login(EMAIL)
        .await?
        .expect("the user");
    assert!(laravel_keyring::require_password_change(&found, None).await?);

    Ok((id, signed_in(app).await))
}

async fn change_password<'a>(browser: &'a mut Browser<'_>) -> &'a TestResponse {
    browser
        .put(
            "/user/password",
            json!({
                "current_password": PASSWORD,
                "password": NEW_PASSWORD,
                "password_confirmation": NEW_PASSWORD,
            }),
        )
        .await
}

#[laravel::test(app = holding)]
async fn a_held_change_carries_on_to_the_page_the_hold_stopped(
    app: Application,
) -> laravel::Result<()> {
    let (_, mut browser) = held(&app).await?;

    navigate(&mut browser, &app, "/home?tab=1")
        .await
        .assert_redirect_to("/settings/password");
    // Neither the page they're sent to, nor one of Keyring's own, replaces
    // it.
    navigate(&mut browser, &app, "/settings/password")
        .await
        .assert_ok();
    navigate(&mut browser, &app, "/settings/password/")
        .await
        .assert_ok();
    navigate(&mut browser, &app, "/user/sessions").await;

    change_password(&mut browser)
        .await
        .assert_ok()
        .assert_json_path("redirect", laravel::url::to("/home?tab=1"));

    Ok(())
}

#[laravel::test(app = holding)]
async fn a_held_change_with_nothing_saved_goes_nowhere_new(
    app: Application,
) -> laravel::Result<()> {
    let (_, mut browser) = held(&app).await?;

    let changed = change_password(&mut browser).await;
    changed.assert_ok();
    assert!(
        changed.json().get("redirect").is_none(),
        "{}",
        changed.json()
    );

    Ok(())
}

#[laravel::test(app = holding)]
async fn a_held_change_refuses_a_saved_page_that_isnt_one_to_go_to(
    app: Application,
) -> laravel::Result<()> {
    use laravel::auth::UserProvider;

    let other = user("abigail@example.test").await?;
    let page = laravel::url::to("/home");

    let refused = [
        json!({ "url": "https://evil.test/home" }),
        json!({ "user": { "type": support::session_user_type(), "id": other.to_string() } }),
        json!({ "at": laravel::now().timestamp().as_second() - 3601 }),
    ];

    // A held user of their own for each.
    for (at, change) in refused.iter().enumerate() {
        let email = format!("held-{at}@example.test");
        let id = user(&email).await?;
        let found = support::Users
            .find_for_login(&email)
            .await?
            .expect("the user");
        assert!(laravel_keyring::require_password_change(&found, None).await?);

        let mut saved = saved_for(id, &page);
        for (field, value) in change.as_object().unwrap() {
            saved[field] = value.clone();
        }

        let mut browser = Browser::new(&app, &format!("Browser {at}"));
        browser.sign_in(&email, PASSWORD).await.assert_ok();
        browser
            .post(
                "/_test/session",
                json!({ "key": "keyring.continue_after_password_change", "value": saved }),
            )
            .await
            .assert_no_content();

        let changed = change_password(&mut browser).await;
        changed.assert_ok();
        assert!(
            changed.json().get("redirect").is_none(),
            "{saved} gave {}",
            changed.json()
        );
    }

    Ok(())
}

#[laravel::test(app = holding)]
async fn a_held_change_leaves_enrollings_page_alone(app: Application) -> laravel::Result<()> {
    let (id, mut browser) = held(&app).await?;
    save(&mut browser, saved_for(id, &laravel::url::to("/home"))).await;

    let changed = change_password(&mut browser).await;
    changed.assert_ok();
    assert!(
        changed.json().get("redirect").is_none(),
        "{}",
        changed.json()
    );

    Ok(())
}

/// A held user's change-password page, enrollment page and one more page
/// the hold lets through, all behind `keyring.enrolled`.
fn holding_behind_enrollment() -> Application {
    let app = support::configure(|config| {
        config.features.update_passwords = true;
        config.password_change_url = Some("/account/password".to_owned());
        config.password_change_except = vec!["/account/billing".to_owned()];
        config.enrollment_url = Some("/account/security".to_owned());
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .middleware(RequireEnrollment::<support::Users>::new())
                .group(|route| {
                    route.get("/account/password", page);
                    route.get("/account/security", page);
                    route.get("/account/billing", page);
                });
        });
    })
    .create();
    app.freeze_second();
    app
}

// Otherwise each page sends them to the other: the enrollment page is held,
// and the change-password page asks for a second factor first.
#[laravel::test(app = holding_behind_enrollment)]
async fn a_held_user_with_no_second_factor_reaches_the_change_password_page(
    app: Application,
) -> laravel::Result<()> {
    let (_, mut browser) = held(&app).await?;

    navigate(&mut browser, &app, "/account/security")
        .await
        .assert_redirect_to("/account/password");
    navigate(&mut browser, &app, "/account/password")
        .await
        .assert_ok();

    // Only the change-password page: a route the hold lets through still
    // asks for a second factor.
    navigate(&mut browser, &app, "/account/billing")
        .await
        .assert_redirect_to("/account/security");

    // Once they've chosen one, the page asks for a second factor again.
    change_password(&mut browser).await.assert_ok();

    navigate(&mut browser, &app, "/account/password")
        .await
        .assert_redirect_to("/account/security");

    Ok(())
}

/// When a slow page has started, and when it may finish: a pair for each
/// test that uses one, since they run at once.
static SLOW: [(Notify, Notify); 2] = [const { (Notify::const_new(), Notify::const_new()) }; 2];

/// A page that takes until it's told to finish, and saves the session as it
/// was when it started.
async fn slow<const PAGE: usize>(_session: Session) -> Json<Value> {
    SLOW[PAGE].0.notify_one();
    SLOW[PAGE].1.notified().await;

    Json(json!({ "page": "slow" }))
}

fn with_slow_page() -> Application {
    support::configure(|_| {})
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/slow/0", slow::<0>);
                route.get("/slow/1", slow::<1>);
            });
        })
        .create()
}

async fn begin_app(browser: &mut Browser<'_>) -> String {
    let begun = browser
        .post("/user/authenticators/totp", json!({ "password": PASSWORD }))
        .await;
    begun.assert_ok();

    begun.json()["enrollment"]["secret"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn app_code(secret: &str) -> Value {
    json!({ "code": code_for("sha1", &crate::factors::key_of(secret), 0) })
}

/// Begin adding an app while a slower request runs. Sent first, it saves the
/// session as it was before the enrollment, once the enrollment has been
/// kept in it.
async fn begin_during_slow_request(
    app: &Application,
    browser: &mut Browser<'_>,
    page: usize,
) -> String {
    let mut alongside = Browser::new(app, "Browser 1");
    for (name, value) in browser.cookies() {
        alongside.hold(&name, &value);
    }

    let (secret, ()) = tokio::join!(
        async {
            SLOW[page].0.notified().await;
            let secret = begin_app(browser).await;
            SLOW[page].1.notify_one();

            secret
        },
        async {
            alongside.get(&format!("/slow/{page}")).await.assert_ok();
        },
    );

    secret
}

#[laravel::test(app = with_slow_page)]
async fn an_enrollment_begun_while_a_slower_request_runs_can_still_be_confirmed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;

    // The second time round, the slower request puts an older enrollment
    // back.
    for older in [false, true] {
        let mut browser = Browser::new(&app, "Browser 1");
        browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

        if older {
            begin_app(&mut browser).await;
        }

        let secret = begin_during_slow_request(&app, &mut browser, 0).await;

        let confirm = app_code(&secret);
        browser
            .post("/user/authenticators/totp/confirm", confirm.clone())
            .await
            .assert_ok();
        browser
            .post("/user/authenticators/totp/confirm", confirm)
            .await
            .assert_unprocessable();

        db::query!("DELETE FROM keyring_authenticators")
            .delete()
            .await?;
    }

    Ok(())
}

#[laravel::test(app = with_slow_page)]
async fn a_replaced_enrollment_a_slower_request_puts_back_cant_be_confirmed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let first = begin_app(&mut browser).await;
    begin_during_slow_request(&app, &mut browser, 1).await;

    // The step-up gives the session a new ID, and with it only what the
    // session itself holds: the first one.
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    browser
        .post("/user/authenticators/totp/confirm", app_code(&first))
        .await
        .assert_unprocessable()
        .assert_json_path("reason", "expired");

    Ok(())
}

#[laravel::test(app = with_slow_page)]
async fn the_newest_enrollment_counts_when_the_cache_has_an_older_one(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let owner = format!("{}|totp", browser.session_cookie());
    let key = format!(
        "keyring:enrollment:{}",
        hex::encode(Sha1::digest(owner.as_bytes()))
    );

    begin_app(&mut browser).await;
    let older: String = cache::get(&key).await?.expect("an enrollment is kept");
    app.travel(Duration::from_secs(1));
    let secret = begin_app(&mut browser).await;

    // As a store that failed over to another one meanwhile has it.
    cache::put(&key, older, Duration::from_secs(60)).await?;

    browser
        .post("/user/authenticators/totp/confirm", app_code(&secret))
        .await
        .assert_ok();

    Ok(())
}
