//! Where Keyring's routes are, as the PHP package's `routes`, `prefix`,
//! `domain` and `sessions.middleware` settings place them, and
//! `Keyring::routes()` for an application that places them itself.

use crate::support;

use laravel::Application;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use serde_json::json;

use self::support::{Browser, PASSWORD, Users, user};

const TAYLOR: &str = "taylor@example.test";

/// Keyring's routes left to the application, which doesn't place them.
fn unrouted() -> Application {
    support::configure(|config| config.routes = false).create()
}

/// Keyring's routes left to the application, which places them itself, in
/// a group with middleware of its own.
fn routed_by_the_app() -> Application {
    support::configure(|config| config.routes = false)
        .with_routing(|routing, config| {
            let keyring = config.section::<KeyringConfig>().clone();

            routing.web(move |route| {
                route.middleware(Marked).group(|route| {
                    laravel_keyring::http::routes::<Users>(route, &keyring);
                });
            });
        })
        .create()
}

/// Keyring's routes placed by the application in a group with a prefix of
/// its own, which the docs say not to do: Keyring's URLs don't follow it.
fn nested_by_the_app() -> Application {
    support::configure(|config| {
        config.routes = false;
        config.features.reset_passwords = true;
    })
    .with_routing(|routing, config| {
        let keyring = config.section::<KeyringConfig>().clone();

        routing.web(move |route| {
            route.prefix("/nested").group(|route| {
                laravel_keyring::http::routes::<Users>(route, &keyring);
            });
        });
    })
    .create()
}

#[laravel::test(app = nested_by_the_app)]
async fn nested_in_a_group_the_lock_and_the_emailed_links_headers_still_hold(
    app: Application,
) -> laravel::Result<()> {
    use std::time::{Duration, Instant};

    user(TAYLOR).await?;

    // An emailed link's page still sends no Referer.
    Browser::new(&app, "Browser 1")
        .get("/nested/reset-password/a-token?email=taylor%40example.test")
        .await
        .assert_ok()
        .assert_header("referrer-policy", "no-referrer");

    // And a sign in still waits for the session lock.
    let first = app.get("/nested/login").await;
    let id = first
        .cookie(&laravel::config().session.cookie)
        .expect("the first answer starts a session");
    let lock = laravel::cache::lock(&format!("session:{id}"), Duration::from_secs(10))?;
    assert!(lock.acquire().await?);
    let started = Instant::now();

    let sign_in = async {
        let answer = app
            .post("/nested/login")
            .with_cookies_from(&first)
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

/// Middleware of the application's own, which marks each answer.
#[derive(Clone, Copy)]
struct Marked;

impl Middleware for Marked {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        Ok(next.run(request).await.with_header("x-marked", "yes"))
    }
}

#[laravel::test(app = unrouted)]
async fn without_routes_keyring_registers_none(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/login").await.assert_not_found();
    browser.sign_in(TAYLOR, PASSWORD).await.assert_not_found();
    browser.get("/user/sessions").await.assert_not_found();

    Ok(())
}

#[laravel::test(app = routed_by_the_app)]
async fn the_application_places_the_routes_itself(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/login")
        .await
        .assert_ok()
        .assert_header("x-marked", "yes")
        // Keyring's own headers come along wherever the routes are.
        .assert_header("x-frame-options", "DENY");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    assert!(browser.signed_in().await);
    browser
        .post("/logout", json!({}))
        .await
        .assert_status(204)
        .assert_header("x-marked", "yes");

    Ok(())
}

// Under a prefix.

/// Keyring's routes under `/account`.
fn prefixed() -> Application {
    support::configure(|config| config.prefix = "/account".to_owned()).create()
}

#[laravel::test(app = prefixed)]
async fn the_routes_answer_under_the_prefix(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/login").await.assert_not_found();
    browser.get("/account/login").await.assert_ok();
    browser
        .post(
            "/account/login",
            json!({ "email": TAYLOR, "password": PASSWORD }),
        )
        .await
        .assert_ok();
    browser.get("/account/user/sessions").await.assert_ok();
    browser.get("/user/sessions").await.assert_not_found();

    Ok(())
}

#[laravel::test(app = prefixed)]
async fn redirects_and_json_urls_carry_the_prefix(app: Application) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    support::totp(id, support::MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // To the challenge, and back to the login page from a challenge with
    // no sign in to finish.
    browser
        .post(
            "/account/login",
            json!({ "email": TAYLOR, "password": PASSWORD }),
        )
        .await
        .assert_status(202)
        .assert_json_path("redirect", laravel::url::to("/account/login/challenge"));
    let mut stranger = Browser::new(&app, "Browser 2");
    stranger
        .post("/account/login/challenge/totp", json!({ "code": "000000" }))
        .await
        .assert_status(422)
        .assert_json_path("redirect", laravel::url::to("/account/login"));

    // To the confirm page, from a route of the application's own.
    user("dayle@example.test").await?;
    let mut own = Browser::new(&app, "Browser 3");
    own.post("/own-login", json!({ "email": "dayle@example.test" }))
        .await
        .assert_no_content();
    own.get("/danger")
        .await
        .assert_status(423)
        .assert_json_path("redirect", laravel::url::to("/account/confirm"));
    own.send_for_page(app.get("/danger"))
        .await
        .assert_redirect_to("/account/confirm");

    Ok(())
}

#[laravel::test(app = prefixed)]
async fn emailed_links_carry_the_prefix_and_open_under_it(app: Application) -> laravel::Result<()> {
    let notifications = laravel::notification::fake();
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/account/login",
            json!({ "email": TAYLOR, "password": PASSWORD }),
        )
        .await
        .assert_ok();

    let link = report_link(&notifications);
    assert!(link.starts_with("/account/devices/"), "{link}");

    // Its signature covers the path under the prefix, and its page is
    // sent with no Referer, as every emailed link's is.
    let mut scanner = Browser::new(&app, "Mail scanner");
    let page = scanner.get(&link).await;
    page.assert_ok()
        .assert_header("referrer-policy", "no-referrer")
        .assert_json_path("page", "device-report");
    assert_eq!(page.json()["props"]["url"], link.split_once('?').unwrap().0);

    Ok(())
}

#[laravel::test(app = prefixed)]
async fn a_sign_in_under_the_prefix_still_takes_the_session_lock(
    app: Application,
) -> laravel::Result<()> {
    use std::time::{Duration, Instant};

    user(TAYLOR).await?;
    let first = app.get("/account/login").await;
    let id = first
        .cookie(&laravel::config().session.cookie)
        .expect("the first answer starts a session");
    let lock = laravel::cache::lock(&format!("session:{id}"), Duration::from_secs(10))?;
    assert!(lock.acquire().await?);
    let started = Instant::now();

    let sign_in = async {
        let answer = app
            .post("/account/login")
            .with_cookies_from(&first)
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

/// The path and query of the "this wasn't me" link the new device email
/// carried, which starts from `APP_URL`.
fn report_link(notifications: &laravel::notification::NotificationFake) -> String {
    let url = notifications
        .sent::<laravel_keyring::notifications::SecurityNotice>()
        .iter()
        .find_map(|sent| sent.notification().url.clone())
        .expect("the new device email's link");
    let root = laravel::config().app.url.trim_end_matches('/').to_owned();

    url.strip_prefix(&root)
        .unwrap_or_else(|| panic!("{url} doesn't start from APP_URL"))
        .to_owned()
}

// On a host of their own.

const AUTH_HOST: &str = "auth.example.test";

/// Keyring's routes on `auth.example.test`, with a route of the
/// application's own on every host that answers with where `url.intended`
/// comes back to, after putting a URL there.
fn on_a_domain() -> Application {
    support::configure(|config| config.domain = Some(AUTH_HOST.to_owned()))
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/_test/intended", intended);
            });
        })
        .create()
}

#[laravel::input]
struct Intended {
    url: String,
}

async fn intended(
    session: laravel::session::Session,
    request: Request,
) -> laravel::Result<laravel::http::Json<serde_json::Value>> {
    let input: Intended = request.parse()?;
    session.put("url.intended", input.url);

    Ok(laravel::http::Json(json!({
        "intended": laravel_keyring::http::pull_intended(&session),
    })))
}

/// The same request, sent to the host Keyring's routes are on.
fn on_auth_host(request: laravel::testing::TestRequest) -> laravel::testing::TestRequest {
    request.header("host", AUTH_HOST)
}

#[laravel::test(app = on_a_domain)]
async fn the_routes_answer_on_their_host_alone(app: Application) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/login").await.assert_not_found();
    browser
        .send(on_auth_host(app.get("/login")))
        .await
        .assert_ok();
    browser
        .send(on_auth_host(
            app.post("/login")
                .json(json!({ "email": TAYLOR, "password": PASSWORD })),
        ))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = on_a_domain)]
async fn redirects_and_json_urls_go_to_the_routes_host(app: Application) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    support::totp(id, support::MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .send(on_auth_host(
            app.post("/login")
                .json(json!({ "email": TAYLOR, "password": PASSWORD })),
        ))
        .await
        .assert_status(202)
        .assert_json_path("redirect", "http://auth.example.test/login/challenge");

    // From a route of the application's own on another host, to the
    // confirm page on Keyring's.
    user("dayle@example.test").await?;
    let mut own = Browser::new(&app, "Browser 2");
    own.post("/own-login", json!({ "email": "dayle@example.test" }))
        .await
        .assert_no_content();
    own.get("/danger")
        .await
        .assert_status(423)
        .assert_json_path("redirect", "http://auth.example.test/confirm");
    own.send_for_page(app.get("/danger"))
        .await
        .assert_redirect_to("http://auth.example.test/confirm");

    Ok(())
}

#[laravel::test(app = on_a_domain)]
async fn emailed_links_still_start_from_app_url(app: Application) -> laravel::Result<()> {
    let notifications = laravel::notification::fake();
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .send(on_auth_host(
            app.post("/login")
                .json(json!({ "email": TAYLOR, "password": PASSWORD })),
        ))
        .await
        .assert_ok();

    let link = report_link(&notifications);
    assert!(link.starts_with("/devices/"), "{link}");

    Ok(())
}

#[laravel::test(app = on_a_domain)]
async fn a_page_on_the_routes_host_is_one_of_the_applications_own(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/_test/intended",
            json!({ "url": "http://auth.example.test/settings" }),
        )
        .await
        .assert_json_path("intended", "http://auth.example.test/settings");
    browser
        .post(
            "/_test/intended",
            json!({ "url": "http://elsewhere.example.test/settings" }),
        )
        .await
        .assert_json_path("intended", serde_json::Value::Null);

    Ok(())
}

#[tokio::test]
async fn a_domain_that_names_no_single_host_stops_the_application_booting() {
    let app = support::configure(|config| {
        config.domain = Some("{account}.example.test".to_owned());
    })
    .create();

    let error = app.boot().await.expect_err("it can't boot");

    assert!(error.to_string().contains("isn't a plain host"), "{error}");
}

// Without Keyring's session middleware.

/// `sessions.middleware` off, with a route of the application's own that
/// says whether the browser is signed in. With `everywhere`, the
/// application adds the middleware back to the whole `web` group; without
/// it, only to Keyring's routes, which it places itself: Keyring's own
/// routes refuse to run without `AuthenticateSession`.
fn without_session_middleware(everywhere: bool) -> Application {
    support::configure(move |config| {
        config.sessions.middleware = false;
        config.routes = everywhere;
    })
    .with_routing(move |routing, config| {
        let keyring = config.section::<KeyringConfig>().clone();

        routing.web(move |route| {
            route.get("/_test/who", who);

            if !everywhere {
                route
                    .middleware(laravel_keyring::http::AuthenticateSession::<Users>::new())
                    .middleware(laravel_keyring::http::RequirePasswordChange::<Users>::new())
                    .group(|route| laravel_keyring::http::routes::<Users>(route, &keyring));
            }
        });
    })
    .with_middleware(move |middleware, _| {
        if everywhere {
            middleware.web(|web| {
                web.append(laravel_keyring::http::AuthenticateSession::<Users>::new());
                web.append(laravel_keyring::http::RequirePasswordChange::<Users>::new());
            });
        }
    })
    .create()
}

fn session_middleware_off() -> Application {
    without_session_middleware(false)
}

fn session_middleware_added_back() -> Application {
    without_session_middleware(true)
}

async fn who(auth: laravel::auth::Auth<support::User>) -> laravel::Result<String> {
    Ok(if auth.check().await? {
        "signed in"
    } else {
        "guest"
    }
    .to_owned())
}

/// Sign two browsers in, and sign the first out from the second: only
/// Keyring's session middleware signs the first out on its next request.
async fn signed_out_elsewhere(app: &Application) -> String {
    user(TAYLOR).await.unwrap();
    let mut first = Browser::new(app, "Browser 1");
    let mut second = Browser::new(app, "Browser 2");
    first.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    second.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    second.delete("/user/sessions").await.assert_ok();

    first.get("/_test/who").await.text()
}

#[laravel::test(app = session_middleware_off)]
async fn without_the_session_middleware_keyring_adds_none(app: Application) -> laravel::Result<()> {
    // Only Keyring's routes run it, so a route of the application's own
    // still finds the session signed out elsewhere signed in.
    assert_eq!(signed_out_elsewhere(&app).await, "signed in");

    Ok(())
}

#[laravel::test(app = session_middleware_added_back)]
async fn the_application_adds_the_session_middleware_itself(
    app: Application,
) -> laravel::Result<()> {
    assert_ne!(signed_out_elsewhere(&app).await, "signed in");

    Ok(())
}
