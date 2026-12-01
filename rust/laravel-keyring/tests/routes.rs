//! Where Keyring's routes are, as the PHP package's `routes`, `prefix`,
//! `domain` and `sessions.middleware` settings place them, and
//! `Keyring::routes()` for an application that places them itself.

mod support;

use laravel::Application;
use laravel::http::{Middleware, Next, Request, Response};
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
