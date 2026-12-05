//! The starter kit's own routes: who reaches the dashboard and the settings
//! pages, and what registering checks. Keyring's routes have the crate's
//! own tests and the contract suite.

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;

use keyring_starter_kit::users::{User, Users};

fn configured(require_second_factor: bool) -> ApplicationBuilder {
    keyring_starter_kit::configure(
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs([
                ("DB_CONNECTION", "sqlite"),
                ("DATABASE_URL", "sqlite::memory:"),
                (
                    "REQUIRE_SECOND_FACTOR",
                    if require_second_factor {
                        "true"
                    } else {
                        "false"
                    },
                ),
            ]),
    )
    .refresh_database()
}

/// As it starts: a second factor for everyone.
fn app() -> Application {
    configured(true).create()
}

/// With `REQUIRE_SECOND_FACTOR=false`.
fn optional_second_factor() -> Application {
    configured(false).create()
}

/// Registration that signs new users in straight away, before they've
/// verified their address: then the app's own pages send them to verify
/// it.
fn signing_in_unverified_users() -> Application {
    configured(false)
        .with_config(|config, _| {
            let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
            keyring.registration.reveal_taken = true;
            keyring.registration.verified_before_sign_in = false;
        })
        .create()
}

/// A user, with their address verified or not.
async fn user(email: &str, verified: bool) -> laravel::Result<User> {
    let hash = laravel::hash::make("correct horse battery staple").await?;
    let (hash, now) = (hash.as_str(), keyring_starter_kit::users::now());
    let verified_at = verified.then_some(now.clone());

    db::query!(
        "INSERT INTO users (name, email, email_verified_at, password, created_at, updated_at)
        VALUES ('Taylor', {email}, {verified_at}, {hash}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Users
        .find_for_login(email)
        .await?
        .expect("the user was just added"))
}

/// Give the user an authenticator app, as adding one leaves it: their
/// second factor.
async fn enrolled(user: &User) -> laravel::Result<()> {
    let (row, id) = (laravel::str::ulid().to_string().to_lowercase(), user.id);
    let kind = "App\\Models\\User";
    let secret = laravel::crypt::encrypt_string("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")?;
    let meta = json!({ "algorithm": "sha1" });
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'totp', 'Authenticator app', {secret}, {meta}, true,
            {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

/// An Inertia visit, with the asset version the app has, so it isn't sent
/// for a full page load instead.
async fn visit(app: &Application, path: &str, user: &User) -> TestResponse {
    let first = app
        .get(path)
        .acting_as(user)
        .header("x-inertia", "true")
        .await;
    let Some(version) = first.header("x-inertia-version").map(str::to_owned) else {
        return first;
    };

    app.get(path)
        .acting_as(user)
        .header("x-inertia", "true")
        .header("x-inertia-version", version)
        .await
}

#[laravel::test(app = app)]
async fn a_guest_is_sent_to_the_login_page(app: Application) -> laravel::Result<()> {
    for path in [
        "/dashboard",
        "/settings/profile",
        "/settings/password",
        "/settings/security",
        "/settings/sessions",
        "/settings/appearance",
    ] {
        app.get(path).await.assert_redirect_to("/login");
    }

    // A JSON request gets a 401 instead.
    app.get("/dashboard")
        .header("accept", "application/json")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_who_hasnt_verified_their_address_is_signed_out(
    app: Application,
) -> laravel::Result<()> {
    // As registration hides who has an account, Keyring signs them out:
    // they sign in from the browser that opened the link, which verifies.
    let user = user("unverified@example.com", false).await?;

    app.get("/dashboard")
        .acting_as(&user)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = signing_in_unverified_users)]
async fn a_user_who_hasnt_verified_their_address_is_sent_to_verify_it(
    app: Application,
) -> laravel::Result<()> {
    let user = user("unverified@example.com", false).await?;

    for path in ["/dashboard", "/settings/profile", "/settings/security"] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_redirect_to("/email/verify");
    }

    app.get("/dashboard")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(403);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_verified_user_reaches_the_dashboard_profile_and_appearance(
    app: Application,
) -> laravel::Result<()> {
    let user = user("verified@example.com", true).await?;
    enrolled(&user).await?;

    for (path, component) in [
        ("/dashboard", "dashboard"),
        ("/settings/profile", "settings/profile"),
        ("/settings/appearance", "settings/appearance"),
    ] {
        visit(&app, path, &user)
            .await
            .assert_ok()
            .assert_json_path("component", component)
            .assert_json_path("props.auth.user.email", "verified@example.com");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn the_page_is_dark_from_its_first_paint_when_the_user_chose_dark(
    app: Application,
) -> laravel::Result<()> {
    // The appearance settings page keeps the choice in a cookie the
    // browser writes, which the root view reads. It's sent as the browser
    // does, a plain header, so it only gets through while `EncryptCookies`
    // leaves it out.
    app.get("/")
        .header("cookie", "appearance=dark")
        .await
        .assert_ok()
        .assert_see(r#"<html lang="en" class="dark">"#);

    // Light, the system's, or anything else: the inline script follows the
    // system's preference for "system".
    for appearance in ["light", "system", "'</script>"] {
        app.get("/")
            .header("cookie", format!("appearance={appearance}"))
            .await
            .assert_ok()
            .assert_see(r#"<html lang="en">"#)
            .assert_dont_see("</script>'");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn the_sidebar_stays_as_the_user_left_it(app: Application) -> laravel::Result<()> {
    let user = user("verified@example.com", true).await?;
    enrolled(&user).await?;

    for (state, open) in [(None, true), (Some("true"), true), (Some("false"), false)] {
        let mut request = app.get("/dashboard").acting_as(&user);
        if let Some(state) = state {
            // As the browser sends the sidebar's cookie, a plain header
            // value, so it only gets through while `EncryptCookies` leaves
            // it out.
            request = request.header("cookie", format!("sidebar_state={state}"));
        }

        request.await.assert_ok().assert_see(if open {
            r#""sidebarOpen":true"#
        } else {
            r#""sidebarOpen":false"#
        });
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn the_settings_that_change_how_a_user_signs_in_ask_for_a_fresh_verification(
    app: Application,
) -> laravel::Result<()> {
    // Signed in with nothing Keyring checked in this session, as when the
    // last verification has run out.
    let user = user("stale@example.com", true).await?;
    enrolled(&user).await?;

    for path in [
        "/settings/password",
        "/settings/security",
        "/settings/sessions",
    ] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_redirect_contains("/confirm");

        app.get(path)
            .acting_as(&user)
            .header("accept", "application/json")
            .await
            .assert_status(423);
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_without_a_second_factor_is_sent_to_add_one(
    app: Application,
) -> laravel::Result<()> {
    let user = user("password-only@example.com", true).await?;

    for path in ["/dashboard", "/settings/profile", "/settings/password"] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_redirect_to("/settings/security");
    }

    app.get("/dashboard")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first")
        .assert_json_path("redirect", "/settings/security");

    // The page they're sent to is let through, to its own fresh
    // verification.
    app.get("/settings/security")
        .acting_as(&user)
        .await
        .assert_redirect_contains("/confirm");

    Ok(())
}

#[laravel::test(app = optional_second_factor)]
async fn with_the_switch_off_a_password_is_enough(app: Application) -> laravel::Result<()> {
    let user = user("password-only@example.com", true).await?;

    visit(&app, "/dashboard", &user)
        .await
        .assert_ok()
        .assert_json_path("component", "dashboard");

    Ok(())
}

#[laravel::test(app = app)]
async fn registering_refuses_an_address_that_isnt_one(app: Application) -> laravel::Result<()> {
    for email in [
        "taylor@example.com, other@example.com",
        "taylor @example.com",
        "taylor@exa@mple.com",
        "Taylor <taylor@example.com>",
        "taylor@example.com;",
        "taylor\u{7}@example.com",
    ] {
        app.post("/register")
            .header("accept", "application/json")
            .json(json!({
                "name": "Taylor",
                "email": email,
                "password": "correct horse battery staple",
                "password_confirmation": "correct horse battery staple",
            }))
            .await
            .assert_status(422)
            .assert_json_path(
                "errors.email.0",
                "The email field must be a valid email address.",
            );
    }

    Ok(())
}

/// A browser for a sign in over several requests: it sends back the
/// cookies the app gave it, as Keyring knows a device by its cookie.
struct Browser<'a> {
    app: &'a Application,
    user_agent: &'static str,
    jar: Vec<(String, String)>,
}

impl<'a> Browser<'a> {
    fn new(app: &'a Application, user_agent: &'static str) -> Self {
        Self {
            app,
            user_agent,
            jar: Vec::new(),
        }
    }

    async fn post(&mut self, uri: &str, body: serde_json::Value) -> TestResponse {
        let mut request = self
            .app
            .post(uri)
            .json(body)
            .header("accept", "application/json")
            .header("user-agent", self.user_agent);

        for (name, value) in &self.jar {
            request = request.cookie(name, value);
        }

        let response = request.await;

        for header in response.headers().get_all("set-cookie") {
            let Some((name, _)) = header
                .to_str()
                .ok()
                .and_then(|cookie| cookie.split_once('='))
            else {
                continue;
            };
            self.jar.retain(|(held, _)| held != name);

            if let Some(value) = response.cookie(name).filter(|value| !value.is_empty()) {
                self.jar.push((name.to_owned(), value));
            }
        }

        response
    }
}

#[laravel::test(app = app)]
async fn a_trusted_browser_isnt_asked_for_the_second_factor_again(
    app: Application,
) -> laravel::Result<()> {
    // The challenge page's "don't ask again on this device": `policy` in
    // src/lib.rs lets that browser sign in with the password alone, and any
    // other is still asked.
    let user = user("taylor@example.com", true).await?;
    enrolled(&user).await?;
    let credentials = json!({
        "email": "taylor@example.com",
        "password": "correct horse battery staple",
    });
    let code = laravel_keyring::testing::totp_code_for_secret(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "sha1",
        0,
    );

    let mut trusted = Browser::new(&app, "Browser 1");
    trusted
        .post("/login", credentials.clone())
        .await
        .assert_status(202);
    trusted
        .post(
            "/login/challenge/totp",
            json!({ "code": code, "trust": true }),
        )
        .await
        .assert_ok();
    trusted.post("/logout", json!({})).await.assert_status(204);

    trusted
        .post("/login", credentials.clone())
        .await
        .assert_ok();

    // Another browser is still asked.
    let mut other = Browser::new(&app, "Browser 2");
    other.post("/login", credentials).await.assert_status(202);

    Ok(())
}
