//! Keyring's pages and answers for a browser that doesn't ask for JSON:
//! pages turned off, pages and answers of the application's own, a page
//! nothing renders, and what a status or a refusal flashes.

use crate::support;

use laravel::Application;
use laravel::http::{IntoResponse, Json, Redirect};
use laravel::testing::prelude::*;
use laravel_keyring::http::{KeyringResponse, MissingPage};
use serde_json::{Value, json};

use self::support::{Browser, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";

fn pages_off() -> Application {
    support::configure(|keyring| keyring.pages.enabled = false).create()
}

#[laravel::test(app = pages_off)]
async fn with_pages_off_a_browser_gets_a_404_and_a_json_client_still_gets_the_page(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let request = app.get("/login");
    browser.send_for_page(request).await.assert_not_found();

    browser
        .get("/login")
        .await
        .assert_ok()
        .assert_json_path("page", "login");

    Ok(())
}

#[laravel::test(app = support::app)]
async fn a_page_with_nothing_to_render_it_is_a_missing_page(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let request = app.get("/login");
    browser
        .send_for_page(request)
        .await
        .assert_server_error()
        .assert_error_where(|missing: &MissingPage| {
            missing.page == "login"
                && missing.view == "auth.login"
                && missing.props.contains(&"canRegister".to_owned())
        });

    Ok(())
}

fn own_component() -> Application {
    support::configure(|keyring| {
        keyring.pages.page("login", "Auth/SignIn");
    })
    .create()
}

#[laravel::test(app = own_component)]
async fn another_component_for_a_page_is_its_view_with_dots(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    let request = app.get("/login");
    browser
        .send_for_page(request)
        .await
        .assert_error_where(|missing: &MissingPage| missing.view == "Auth.SignIn");

    // A JSON client still gets the page by Keyring's name for it.
    browser
        .get("/login")
        .await
        .assert_json_path("page", "login");

    Ok(())
}

fn own_page() -> Application {
    support::configure(|keyring| {
        keyring.pages.enabled = false;
        keyring
            .pages
            .render_using("login", |_request, props: Value| {
                Ok(Json(json!({ "mine": props["canResetPassword"] })).into_response())
            });
    })
    .create()
}

#[laravel::test(app = own_page)]
async fn a_page_the_application_renders_answers_every_request_for_it(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/login")
        .await
        .assert_ok()
        .assert_exact_json(json!({ "mine": false }));

    let request = app.get("/login");
    browser
        .send_for_page(request)
        .await
        .assert_ok()
        .assert_exact_json(json!({ "mine": false }));

    Ok(())
}

fn own_responses() -> Application {
    support::configure(|keyring| {
        keyring
            .responses
            .respond_with(|_request, response| match response {
                KeyringResponse::Logout => Some(Redirect::to("/goodbye").into_response()),
                _ => None,
            })
            // Added later, so asked first: it passes on this one.
            .respond_with(|_request, _response| None);
    })
    .create()
}

#[laravel::test(app = own_responses)]
async fn the_application_answers_the_responses_it_gives_its_own_for(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Keyring's own, for the rest.
    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    browser
        .post("/logout", json!({}))
        .await
        .assert_redirect_to("/goodbye");

    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = support::app)]
async fn a_browser_signing_in_goes_on_to_home_or_where_it_was_sent_from(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let request = app
        .post("/login")
        .form(json!({ "email": EMAIL, "password": PASSWORD }));
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(laravel::url::to(
            &laravel_keyring::KeyringConfig::default().home,
        ));

    Ok(())
}

#[laravel::test(app = support::app)]
async fn a_lockout_sends_a_browser_back_with_the_error_and_what_it_typed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let login = laravel::url::to("/login");

    for _ in 0..5 {
        let request = app
            .post("/login")
            .header("referer", &login)
            .form(json!({ "email": EMAIL, "password": "not the password" }));
        browser
            .send_for_page(request)
            .await
            .assert_redirect_to(&login);
    }

    // A JSON client is told 429; a browser goes back, as for any refusal.
    let request = app
        .post("/login")
        .header("referer", &login)
        .form(json!({ "email": EMAIL, "password": PASSWORD }));
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(&login)
        .assert_session_has_input("email", EMAIL)
        .assert_session_missing_input("password")
        .assert_session_where("errors", |errors: Value| {
            errors["default"]["email"][0]
                .as_str()
                .is_some_and(|message| message.starts_with("Too many"))
        });

    Ok(())
}

#[laravel::test(app = support::app)]
async fn a_status_flashes_its_data_encrypted_for_the_page(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let back = laravel::url::to("/settings/security");

    let request = app
        .post("/user/authenticators/totp")
        .header("referer", &back)
        .form(json!({ "password": PASSWORD }));
    let answer = browser.send_for_page(request).await;

    answer
        .assert_redirect_to(&back)
        .assert_session_has("status", "enrollment-started");

    // Only the page reads it: the session keeps it encrypted.
    let stored = answer
        .session("keyring.result")
        .and_then(Value::as_str)
        .expect("the data was flashed")
        .to_owned();
    assert!(!stored.contains("otpauth"));

    let result: Value = serde_json::from_str(&laravel::crypt::decrypt_string(&stored)?)?;
    assert_eq!(result["factor"], "totp");
    assert!(result["enrollment"]["secret"].is_string());

    Ok(())
}

fn resets() -> Application {
    support::configure(|keyring| keyring.features.reset_passwords = true).create()
}

#[laravel::test(app = resets)]
async fn a_page_an_emailed_link_opens_sends_no_referer(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/reset-password/a-token?email=taylor%40example.test")
        .await
        .assert_ok()
        .assert_header("referrer-policy", "no-referrer");

    browser
        .get("/forgot-password")
        .await
        .assert_header("referrer-policy", "same-origin");

    Ok(())
}

#[cfg(feature = "inertia")]
mod inertia {
    use laravel::Application;
    use laravel::testing::prelude::*;
    use serde_json::json;

    use super::support::{self, Browser};

    struct HandleInertiaRequests;

    impl laravel::inertia::Middleware for HandleInertiaRequests {}

    fn app() -> Application {
        support::configure(|keyring| keyring.features.reset_passwords = true)
            .with_middleware(|middleware, _| {
                middleware.web(|web| {
                    web.append(laravel::inertia::middleware(HandleInertiaRequests));
                });
            })
            .create()
    }

    #[laravel::test(app = app)]
    async fn an_inertia_visit_gets_the_page_as_its_component(
        app: Application,
    ) -> laravel::Result<()> {
        let mut browser = Browser::new(&app, "Browser 1");

        let request = app.get("/forgot-password").header("x-inertia", "true");
        browser
            .send_for_page(request)
            .await
            .assert_inertia()
            .component("auth/forgot-password")
            .has("status");

        Ok(())
    }

    /// A reset token, and its hash as the PHP package's broker stores it.
    const TOKEN: &str = "2f1b9a6c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd";
    const TOKEN_HASH: &str = "$2y$04$iGWzEZKt50aDYRUVMHZ5VeveUAAirOLfAs6nsTMcV3Bk7T4irbc92";

    #[laravel::test(app = app)]
    async fn an_inertia_form_on_an_emailed_link_page_loads_the_next_page_in_full(
        app: Application,
    ) -> laravel::Result<()> {
        support::user(super::EMAIL).await?;
        let mut browser = Browser::new(&app, "Browser 1");
        let link = laravel::url::to(&format!("/reset-password/{TOKEN}"));
        let form = |password: &str| {
            json!({
                "token": TOKEN,
                "email": super::EMAIL,
                "password": password,
                "password_confirmation": password,
            })
        };

        // Refused, it goes back to the page it's on, as an Inertia visit.
        let request = app
            .post("/reset-password")
            .header("x-inertia", "true")
            .header("referer", &link)
            .json(form("saffron kettle orbit meadow"))
            // As Inertia's client asks.
            .header("accept", "text/html, application/xhtml+xml");
        browser
            .send_for_page(request)
            .await
            .assert_redirect_to(&link);

        let (email, made) = (super::EMAIL, laravel::now());
        laravel::db::query!(
            "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({email}, {TOKEN_HASH}, {made})"
        )
        .insert()
        .await?;

        // Done, it goes on to log in with a page load of its own, the
        // status flashed for it.
        let request = app
            .post("/reset-password")
            .header("x-inertia", "true")
            .header("referer", &link)
            .json(form("saffron kettle orbit meadow"))
            // As Inertia's client asks.
            .header("accept", "text/html, application/xhtml+xml");
        browser
            .send_for_page(request)
            .await
            .assert_status(409)
            .assert_header("x-inertia-location", &laravel::url::to("/login"))
            .assert_session_has("status", "password-reset");

        Ok(())
    }
}
