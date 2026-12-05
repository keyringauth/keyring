//! Sign in with Apple's posted callback coming back after a detour (a
//! confirm, signing in, a `429`), several sign ins at once, its cookie kept
//! to this host, and an application's own routes, as the PHP package's
//! `AppleTest`.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::sso::{self, SsoFreshness, StartOptions};
use serde_json::{Value, json};

use crate::sso_apple::{
    EMAIL, apple, apple_app, binding, built, linked, location, post, signed_in_at_apple, start,
};

use self::support::{Browser, PASSWORD, user};

fn round_trip() -> Application {
    built(
        |provider| provider.freshness = Some(SsoFreshness::RoundTrip),
        |_| {},
        |builder| builder,
    )
}

/// Begin linking Apple from the settings page, as the signed-in browser:
/// Apple's URL. The browser holds the binding cookie after.
async fn begin_link(browser: &mut Browser<'_>) -> String {
    browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": "apple", "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Signed in, then linking Apple once the verification has nearly lapsed,
/// and past it by the time Apple posts back: the key's path.
async fn link_gone_stale(app: &Application, browser: &mut Browser<'_>) -> String {
    let apple = apple();
    apple.sign_in(json!({ "sub": "apple.stale-link" }));
    user(EMAIL).await.expect("the user");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    app.travel(Duration::from_secs(14 * 60));
    let url = begin_link(browser).await;
    app.travel(Duration::from_secs(2 * 60));

    let cookie = binding(browser);
    let posted = post(app, &apple.approve(&url), cookie.as_ref()).await;

    location(&posted)
}

#[laravel::test(app = apple_app)]
async fn a_link_finishes_at_the_same_url_once_the_user_confirms_its_them(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser");
    let to = link_gone_stale(&app, &mut browser).await;

    let page = browser.send_for_page(app.get(&to)).await;
    page.assert_status(302);
    assert!(
        page.header("location")
            .is_some_and(|location| location.ends_with("/confirm"))
    );

    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticator-added");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_frontend_gets_a_423_and_the_same_key_finishes_the_link_after(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser");
    let to = link_gone_stale(&app, &mut browser).await;

    browser.get(&to).await.assert_status(423);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticator-added");

    // Done with, it's gone from the session too.
    browser.get(&to).await.assert_unprocessable();

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_redeemed_key_is_kept_in_the_session_only_until_request_for_runs_out(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser");
    let to = link_gone_stale(&app, &mut browser).await;

    // Redeemed into the session, and sent to confirm.
    browser.get(&to).await.assert_status(423);

    app.travel(Duration::from_secs(10 * 60 + 1));
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    let answer = browser.get(&to).await;
    answer.assert_unprocessable();
    let message = answer.json()["errors"]["provider"][0]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    // Gone from the session, the key names no sign in. Still there, it
    // would name the link, which has expired too, and say it took too long.
    assert!(!message.is_empty());
    assert!(!message.contains("too long"), "{message}");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_redeemed_key_is_forgotten_when_the_user_signs_in_again_before_coming_back(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser");
    let to = link_gone_stale(&app, &mut browser).await;
    browser.get(&to).await.assert_status(423);

    browser.post("/logout", json!({})).await;
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser.get(&to).await.assert_unprocessable();

    Ok(())
}

#[laravel::test(app = round_trip)]
async fn a_step_up_is_confirmed_at_apple(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.step-up").await?;
    let mut browser = Browser::new(&app, "Browser");
    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();
    app.travel(Duration::from_secs(16 * 60));
    browser.delete("/user/sessions").await.assert_status(423);

    let url = confirm_at_apple(&mut browser).await;
    let cookie = binding(&browser);
    let to = location(&post(&app, &apple.approve(&url), cookie.as_ref()).await);

    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

/// Open the confirm page's link to Apple: where it sends the browser.
async fn confirm_at_apple(browser: &mut Browser<'_>) -> String {
    let page = browser.get("/confirm/sso").await.assert_ok().json();
    let away = url::Url::parse(
        page["props"]["challenge"]["url"]
            .as_str()
            .unwrap_or_default(),
    )
    .expect("the link's redirect");
    let path = format!("{}?{}", away.path(), away.query().unwrap_or_default());

    browser.get(&path).await.assert_ok().json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[laravel::test(app = round_trip)]
async fn a_user_held_for_a_new_password_confirms_at_apple(app: Application) -> laravel::Result<()> {
    use laravel::auth::UserProvider;

    let apple = apple();
    linked(&apple, "apple.held").await?;
    let mut browser = Browser::new(&app, "Browser");
    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();
    let held = support::Users
        .find_for_login("apple.held@example.test")
        .await?
        .expect("the user");
    laravel_keyring::require_password_change(&held, None).await?;
    browser.get("/user/sessions").await.assert_status(403);

    let url = confirm_at_apple(&mut browser).await;
    let cookie = binding(&browser);
    let to = location(&post(&app, &apple.approve(&url), cookie.as_ref()).await);

    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

fn few_login_options() -> Application {
    built(
        |_| {},
        |keyring| keyring.limits.login_options = Some(2),
        |builder| builder,
    )
}

#[laravel::test(app = few_login_options)]
async fn a_sign_in_refused_with_a_429_finishes_at_the_same_url_after(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.limited").await?;
    let mut browser = Browser::new(&app, "Browser");
    let url = start(&mut browser).await;
    let cookie = binding(&browser);
    let to = location(&post(&app, &apple.approve(&url), cookie.as_ref()).await);

    // The redirect and the POST used up the address's two.
    browser.get(&to).await.assert_status(429);

    app.travel(Duration::from_secs(61));
    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_browser_can_have_several_sign_ins_at_apple_going(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.several").await?;
    let mut browser = Browser::new(&app, "Browser");
    let first = start(&mut browser).await;
    let first_cookie = binding(&browser);
    start(&mut browser).await;

    // The second didn't take the first one's cookie's place.
    assert_ne!(binding(&browser), first_cookie);

    let to = location(&post(&app, &apple.approve(&first), first_cookie.as_ref()).await);
    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn a_callback_without_a_key_leaves_the_cookie_and_a_key_that_holds_nothing_writes_nothing(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();
    let mut browser = Browser::new(&app, "Browser");
    start(&mut browser).await;
    let (name, _) = binding(&browser).expect("the binding cookie");

    browser.get("/auth/apple/callback").await;
    assert!(
        browser
            .last()
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .all(|value| !value.starts_with(&format!("{name}=")))
    );

    let key = "b".repeat(43);
    browser
        .get(&format!("/auth/apple/callback?resume={key}"))
        .await;
    let claimed = {
        use sha2::Digest;

        format!(
            "keyring:sso:held:{}:claimed",
            hex::encode(sha2::Sha256::digest(key.as_bytes()))
        )
    };
    assert!(!laravel::cache::has(&claimed).await?);

    Ok(())
}

fn shared_session_domain() -> Application {
    built(
        |_| {},
        |_| {},
        |builder| builder.with_envs([("SESSION_DOMAIN", ".example.test")]),
    )
}

#[laravel::test(app = shared_session_domain)]
async fn the_cookie_stays_on_this_host_when_the_session_cookie_goes_to_subdomains(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();
    let mut browser = Browser::new(&app, "Browser");
    start(&mut browser).await;
    let (name, _) = binding(&browser).expect("the binding cookie");

    let header = browser
        .last()
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&format!("{name}=")))
        .expect("the binding cookie")
        .to_ascii_lowercase();

    assert!(!header.contains("domain="));
    // The session cookie does go to subdomains, so the setting took.
    assert!(
        browser
            .last()
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.to_ascii_lowercase().contains("domain=example.test"))
    );

    Ok(())
}

// An application's own routes, as docs/rust/sso.md's sign-up with Apple
// has them.

/// `GET /sign-up/apple`: off to Apple, with the binding cookie.
async fn sign_up(session: Session) -> laravel::Result<Response> {
    let (url, cookie) = sso::start_with_cookie(
        &session,
        "apple",
        "sign-up",
        &sso::redirect_uri("/sign-up/apple/callback"),
        StartOptions::default(),
    )
    .await?;
    let response = Json(json!({ "url": url })).into_response();

    Ok(match cookie {
        Some(cookie) => cookie.attach(response),
        None => response,
    })
}

/// `GET /sign-up/apple/plain`: `sso::start()`, which refuses Apple.
async fn sign_up_plain(session: Session) -> laravel::Result<Response> {
    match sso::start(
        &session,
        "apple",
        "sign-up",
        &sso::redirect_uri("/sign-up/apple/callback"),
        StartOptions::default(),
    )
    .await
    {
        Ok(url) => Ok(Json(json!({ "url": url })).into_response()),
        Err(error) => Ok(Json(json!({ "refused": error.to_string() })).into_response()),
    }
}

/// `POST /sign-up/apple/callback`: Apple's post, held.
async fn held(request: Request) -> laravel::Result<Response> {
    let to = sso::hold(&request, "apple").await?;

    Ok(Redirect::to(to).status(303).into_response())
}

/// `GET /sign-up/apple/callback`: who signed up.
async fn signed_up(session: Session, request: Request) -> laravel::Result<Response> {
    let identity = sso::complete(&session, &request, "apple").await?;

    Ok(Json(json!({ "purpose": identity.request.purpose, "name": identity.name })).into_response())
}

/// `POST /auth/acme/callback`: the application's own, under a name Keyring
/// doesn't configure.
async fn own_callback() -> laravel::Result<Response> {
    Ok(Json(json!({ "own": true })).into_response())
}

fn own_routes() -> Application {
    built(
        |_| {},
        |_| {},
        |builder| {
            builder.with_routing(|routing, _| {
                routing.web(|route| {
                    route.get("/sign-up/apple", sign_up);
                    route.get("/sign-up/apple/plain", sign_up_plain);
                    route.get("/sign-up/apple/callback", signed_up);
                    route
                        .post("/sign-up/apple/callback", held)
                        .without_middleware::<laravel::session::StartSession>()
                        .without_middleware::<laravel::http::middleware::PreventRequestForgery>()
                        .without_middleware::<laravel_keyring::http::BlockSession>()
                        .without_middleware::<laravel_keyring::http::EndUnsavedSignIns>()
                        .without_middleware::<laravel_keyring::http::AuthenticateSession<support::Users>>();
                    route
                        .post("/auth/acme/callback", own_callback)
                        .without_middleware::<laravel::http::middleware::PreventRequestForgery>();
                });
            })
        },
    )
}

#[laravel::test(app = own_routes)]
async fn an_applications_own_routes_sign_up_with_apple(app: Application) -> laravel::Result<()> {
    let apple = apple();
    apple.sign_in(json!({ "sub": "apple.sign-up" }));
    let mut browser = Browser::new(&app, "Browser");

    let url = browser.get("/sign-up/apple").await.assert_ok().json()["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let cookie = binding(&browser);
    assert!(cookie.is_some());

    let posted = post(&app, &apple.approve(&url), cookie.as_ref()).await;
    let to = location(&posted);
    assert!(to.starts_with("/sign-up/apple/callback?resume="));
    assert_eq!(posted.headers().get_all("set-cookie").iter().count(), 0);

    browser
        .get(&to)
        .await
        .assert_ok()
        .assert_json_path("purpose", "sign-up")
        .assert_json_path("name", "Taylor Otwell");

    Ok(())
}

#[laravel::test(app = own_routes)]
async fn plain_start_refuses_a_provider_that_posts_back(app: Application) -> laravel::Result<()> {
    let _apple = apple();
    let mut browser = Browser::new(&app, "Browser");

    let refused = browser.get("/sign-up/apple/plain").await.assert_ok().json();

    assert!(
        refused["refused"]
            .as_str()
            .is_some_and(|message| message.contains("sso::start_with_cookie()"))
    );
    assert_eq!(binding(&browser), None);

    Ok(())
}

#[laravel::test(app = own_routes)]
async fn an_applications_own_post_under_auth_is_left_to_it_for_a_name_keyring_doesnt_configure(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();

    app.post("/auth/acme/callback")
        .json(json!({}))
        .await
        .assert_ok()
        .assert_json_path("own", Value::Bool(true));

    Ok(())
}

fn one_post() -> Application {
    built(
        |_| {},
        |keyring| keyring.limits.login_options = Some(1),
        |builder| builder,
    )
}

#[laravel::test(app = one_post)]
async fn the_post_counts_against_the_addresss_limit(app: Application) -> laravel::Result<()> {
    let _apple = apple();

    post(&app, "https://app.test/auth/apple/callback?state=x", None)
        .await
        .assert_status(303);
    let refused = post(&app, "https://app.test/auth/apple/callback?state=x", None).await;

    refused.assert_status(429);
    assert_eq!(refused.headers().get_all("set-cookie").iter().count(), 0);

    Ok(())
}

#[laravel::test(app = apple_app)]
async fn an_empty_user_is_none(app: Application) -> laravel::Result<()> {
    let apple = apple();
    linked(&apple, "apple.empty-user").await?;
    apple.posts_user("{}");
    let mut browser = Browser::new(&app, "Browser");

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();

    let accepted = crate::sso_apple::accepted_as("apple.empty-user");
    assert!(
        accepted
            .iter()
            .all(|identity| identity.name.is_none() && !identity.claims.contains_key("user"))
    );
    assert!(!accepted.is_empty());

    Ok(())
}
