//! The starter kit's own routes: who reaches the dashboard and the settings
//! pages, what registering and the profile save, and what an admin
//! impersonating a user may not change. Keyring's routes have the crate's
//! own tests and the contract suite.

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::http::Method;
use laravel::mail::{Email, MailFake, Message};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringServiceProvider;
use serde_json::json;

use keyring_starter_kit::users::{User, Users};

fn configured(require_second_factor: bool) -> ApplicationBuilder {
    configured_with(require_second_factor, keyring_starter_kit::keyring())
}

/// [`configured`], with a Keyring of the test's own.
fn configured_with(
    require_second_factor: bool,
    keyring: KeyringServiceProvider<Users>,
) -> ApplicationBuilder {
    keyring_starter_kit::configure_with(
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
                // The kit's other settings as it starts, whatever a local
                // .env says.
                ("PASSWORD_SIGN_IN", "true"),
                ("EMAIL_SIGN_IN", "false"),
                ("LAST_LOGIN_METHOD", "false"),
            ]),
        keyring,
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

/// Impersonation on, and an admin, `admin@example.com`, who may impersonate
/// anyone else.
fn impersonating() -> Application {
    let keyring = keyring_starter_kit::keyring().allow_impersonation_when(
        |impersonator: &User, user: &User| {
            impersonator.email == "admin@example.com" && user.email != "admin@example.com"
        },
    );

    configured_with(true, keyring)
        .with_config(|config, _| {
            config
                .section_mut::<laravel_keyring::KeyringConfig>()
                .features
                .impersonation = true;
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

/// Every email sent or queued so far, waiting a little for those that go
/// out after the answer, until one has gone to `address`.
async fn emails_to(mail: &MailFake, address: &str) -> Vec<Email> {
    let mut emails = Vec::new();

    for _ in 0..100 {
        emails = mail
            .sent::<Message>()
            .iter()
            .map(|email| (**email).clone())
            .chain(
                mail.queued::<Message>()
                    .iter()
                    .map(|email| (**email).clone()),
            )
            .filter(|email| email.has_to(address))
            .collect();
        if !emails.is_empty() {
            break;
        }
        laravel::task::sleep(std::time::Duration::from_millis(20)).await;
    }

    emails
}

#[laravel::test(app = optional_second_factor)]
async fn signing_up_saves_the_address_lowercased_and_unverified_until_its_link_is_opened(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post(
            "/register",
            json!({
                "name": "Taylor",
                "email": "Taylor@Example.com",
                "password": "saffron kettle orbit meadow",
                "password_confirmation": "saffron kettle orbit meadow",
            }),
        )
        .await
        .assert_successful();
    app.assert_database_has(
        "users",
        json!({ "email": "taylor@example.com", "email_verified_at": null }),
    )
    .await;

    // The address isn't verified, so signing in asks for the link first.
    let credentials = json!({
        "email": "taylor@example.com",
        "password": "saffron kettle orbit meadow",
    });
    browser
        .post("/login", credentials.clone())
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.email.0",
            "These credentials do not match our records.",
        );

    // Opening the link from the browser that signs in verifies it.
    let root = laravel::url::to("/");
    let root = root.trim_end_matches('/');
    let link = emails_to(&mail, "taylor@example.com")
        .await
        .iter()
        .filter_map(|email| email.text())
        .find_map(|text| {
            let (_, after) = text.split_once(&format!("Verify Email Address: {root}"))?;
            Some(after.lines().next().unwrap_or_default().to_owned())
        })
        .expect("the new address was mailed a verification link");

    browser
        .get(&link)
        .await
        .assert_status(401)
        .assert_json_path("status", "sign-in-to-verify");
    browser
        .post("/login", credentials)
        .await
        .assert_successful();

    let user = Users
        .find_for_login("taylor@example.com")
        .await?
        .expect("the user signed up");
    assert!(
        user.verified,
        "signing in from the browser that opened the link didn't verify the address"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_profile_saves_the_name_and_not_the_address(app: Application) -> laravel::Result<()> {
    let user = user("verified@example.com", true).await?;
    enrolled(&user).await?;

    app.patch("/settings/profile")
        .acting_as(&user)
        .from("/settings/profile")
        .form(json!({ "name": "Abigail", "email": "other@example.com" }))
        .await
        .assert_redirect_to("/settings/profile");
    app.assert_database_has(
        "users",
        json!({ "id": user.id, "name": "Abigail", "email": "verified@example.com" }),
    )
    .await;

    app.patch("/settings/profile")
        .acting_as(&user)
        .header("accept", "application/json")
        .json(json!({ "name": "" }))
        .await
        .assert_invalid(&["name"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_status_of_the_apps_own_or_keyrings_is_shared_with_its_message(
    app: Application,
) -> laravel::Result<()> {
    let user = user("verified@example.com", true).await?;
    enrolled(&user).await?;

    app.get("/dashboard")
        .acting_as(&user)
        .with_session(json!({ "status": "profile-updated" }))
        .await
        .assert_ok()
        .assert_see(r#""status":"profile-updated""#)
        .assert_see(r#""statusMessage":"Your profile has been saved.""#);

    let message = laravel_keyring::http::status_message("authenticator-added")
        .expect("Keyring has a message for it");
    app.get("/dashboard")
        .acting_as(&user)
        .with_session(json!({ "status": "authenticator-added" }))
        .await
        .assert_ok()
        .assert_see(&format!(r#""statusMessage":{}"#, json!(message)))
        .assert_see(r#""keyringResult":null"#)
        .assert_see(r#""keyringAlerts":[]"#);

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
        self.send(Method::POST, uri, Some(body)).await
    }

    async fn patch(&mut self, uri: &str, body: serde_json::Value) -> TestResponse {
        self.send(Method::PATCH, uri, Some(body)).await
    }

    async fn get(&mut self, uri: &str) -> TestResponse {
        self.send(Method::GET, uri, None).await
    }

    async fn delete(&mut self, uri: &str) -> TestResponse {
        self.send(Method::DELETE, uri, None).await
    }

    async fn send(
        &mut self,
        method: Method,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> TestResponse {
        let mut request = self
            .app
            .request(method, uri)
            .header("accept", "application/json")
            .header("user-agent", self.user_agent);

        if let Some(body) = body {
            request = request.json(body);
        }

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

/// Only the user changes their profile, as only they change how they sign
/// in: an admin impersonating them is refused, and nothing is saved.
#[laravel::test(app = impersonating)]
async fn an_admin_impersonating_a_user_cant_change_their_profile(
    app: Application,
) -> laravel::Result<()> {
    let admin = user("admin@example.com", true).await?;
    enrolled(&admin).await?;
    let taylor = user("taylor@example.com", true).await?;
    enrolled(&taylor).await?;
    let code = laravel_keyring::testing::totp_code_for_secret(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "sha1",
        0,
    );

    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({
                "email": "admin@example.com",
                "password": "correct horse battery staple",
            }),
        )
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code }))
        .await
        .assert_ok();
    browser
        .post(&format!("/impersonate/{}", taylor.id), json!({}))
        .await
        .assert_ok()
        .assert_json_path("status", "impersonation-started");

    browser
        .patch("/settings/profile", json!({ "name": "Abigail" }))
        .await
        .assert_forbidden()
        .assert_json_path("status", "impersonating");
    app.assert_database_has("users", json!({ "id": taylor.id, "name": "Taylor" }))
        .await;

    // Back as the admin, their own profile saves, and they're sent back.
    browser.delete("/impersonate").await.assert_ok();
    browser
        .patch("/settings/profile", json!({ "name": "Abigail" }))
        .await
        .assert_redirect();
    app.assert_database_has("users", json!({ "id": admin.id, "name": "Abigail" }))
        .await;

    Ok(())
}

/// With single sign-on turned on and providers configured (one broken and
/// left out).
fn with_sso() -> Application {
    use laravel_keyring::sso::SsoProvider;

    configured(false)
        .with_config(|config, _| {
            let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
            keyring.features.sso = true;
            keyring.sso.providers = vec![
                SsoProvider::google("google", "google-client", Some("google-secret".to_owned())),
                SsoProvider::github("broken", "", Some("github-secret".to_owned())),
                SsoProvider::github("github", "github-client", Some("github-secret".to_owned())),
            ];
        })
        .create()
}

#[laravel::test(app = optional_second_factor)]
async fn security_settings_lists_no_sso_providers_by_default(
    app: Application,
) -> laravel::Result<()> {
    let user = user("verified@example.com", true).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": user.email, "password": "correct horse battery staple" }),
        )
        .await
        .assert_ok();

    let mut request = app.get("/settings/security").header("x-inertia", "true");
    for (name, value) in &browser.jar {
        request = request.cookie(name, value);
    }
    let first = request.await;
    let version = first.header("x-inertia-version").map(str::to_owned);
    let response = match version {
        Some(version) => {
            let mut next = app
                .get("/settings/security")
                .header("x-inertia", "true")
                .header("x-inertia-version", version);
            for (name, value) in &browser.jar {
                next = next.cookie(name, value);
            }
            next.await
        }
        None => first,
    };

    response
        .assert_ok()
        .assert_json_path("component", "settings/security")
        .assert_json_path("props.providers", json!([]));

    Ok(())
}

#[laravel::test(app = with_sso)]
async fn security_settings_lists_configured_sso_providers_when_enabled(
    app: Application,
) -> laravel::Result<()> {
    let user = user("sso@example.com", true).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": user.email, "password": "correct horse battery staple" }),
        )
        .await
        .assert_ok();

    let mut request = app.get("/settings/security").header("x-inertia", "true");
    for (name, value) in &browser.jar {
        request = request.cookie(name, value);
    }
    let first = request.await;
    let version = first.header("x-inertia-version").map(str::to_owned);
    let response = match version {
        Some(version) => {
            let mut next = app
                .get("/settings/security")
                .header("x-inertia", "true")
                .header("x-inertia-version", version);
            for (name, value) in &browser.jar {
                next = next.cookie(name, value);
            }
            next.await
        }
        None => first,
    };

    response
        .assert_ok()
        .assert_json_path("component", "settings/security")
        .assert_json_path(
            "props.providers",
            json!([
                { "name": "google", "label": "Google" },
                { "name": "github", "label": "GitHub" },
            ]),
        );

    Ok(())
}
