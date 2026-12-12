//! Integration with Laravel for Rust's authentication events
//! (`laravel::auth::events`, merged in `laravel/rust-framework#411`),
//! `Auth::via_remember()` (`#1114`), and `Auth::logout_current_device()`
//! (`#383`):
//!
//! - App-initiated `auth.logout()` and `auth.logout_current_device()` end
//!   Keyring's session record (and any active impersonation) immediately at
//!   dispatch rather than after the handler returns.
//! - App-initiated `auth.login(&user).remember(true)` records the session as
//!   remembered and issues Keyring's `remembered_session` cookie so remember-me
//!   resumption works.
//! - Remember-cookie recalls are caught via `Auth::via_remember()` even when
//!   earlier middleware calls `auth.user()` before `AuthenticateSession` runs.
//! - Automatic/single-browser sign-outs (`AuthenticateSession`, impersonation)
//!   use `Auth::logout_current_device()` so other remembered browsers stay
//!   signed in.
//! - Keyring's flows dispatch Laravel's `LoggedIn`, `UserAuthenticated`,
//!   `LoggedOut`, `LoginFailed`, `LoginThrottled`, `Registered`,
//!   `EmailVerified`, `PasswordReset` and `PasswordResetLinkSent` events.

use crate::support;

use laravel::Application;
use laravel::auth::Auth;
use laravel::auth::UserProvider as _;
use laravel::auth::events::{
    LoggedIn as LaravelLoggedIn, LoggedOut as LaravelLoggedOut, LoginFailed, LoginThrottled,
    PasswordReset as LaravelPasswordReset, PasswordResetLinkSent, Registered,
    UserAuthenticated as LaravelUserAuthenticated,
};
use laravel::db;
use laravel::event;
use laravel::http::{Json, Middleware, Next, Request, Response, StatusCode};
use laravel::session::{Session, StartSession};
use laravel_keyring::events::{
    ImpersonationEndReason, ImpersonationEnded, RegisteredSessionEnded, SessionResumed,
};
use laravel_keyring::impersonation::{self, ImpersonationStart};
use laravel_keyring::{CreatesNewUsers, Input, ResetsUserPasswords};
use serde_json::json;

use self::support::{Browser, PASSWORD, User, Users, user};

const TAYLOR: &str = "taylor@example.test";
const ADA: &str = "ada@example.test";

#[laravel::input]
struct SwitchInput {
    email: String,
    #[serde(default)]
    remember: bool,
}

/// Middleware that loads the user before `AuthenticateSession` runs, to check
/// that `Auth::via_remember()` still catches remember-cookie recalls.
struct PreloadUser;

impl Middleware for PreloadUser {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (mut parts, body) = request.into_http().into_parts();
        let auth =
            <Auth<User> as laravel::axum::extract::FromRequestParts<()>>::from_request_parts(
                &mut parts,
                &(),
            )
            .await?;
        let _ = auth.user().await?;
        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));

        Ok(next.run(request).await)
    }
}

struct CreateUsers;

impl CreatesNewUsers<User> for CreateUsers {
    async fn validate(&self, input: Input) -> laravel::Result<Input> {
        Ok(input)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let email = input
            .get("email")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let password = input
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let hash = laravel::hash::make(password).await?;
        let hash_str = hash.as_str();

        db::query!("INSERT INTO users (email, password) VALUES ({email}, {hash_str})")
            .insert()
            .await?;

        Users
            .find_for_login(&email)
            .await?
            .ok_or_else(|| laravel::Error::msg("created user not found"))
    }
}

struct ResetPasswords;

impl ResetsUserPasswords<User> for ResetPasswords {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        let password = input
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let hash = laravel::hash::make(password).await?;
        Users.update_password(user, &hash).await
    }
}

async fn switch_user(auth: Auth<User>, request: Request) -> laravel::Result<StatusCode> {
    let input: SwitchInput = request.parse()?;
    auth.logout().await?;

    let next = Users
        .find_for_login(&input.email)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    auth.login(&next).remember(input.remember).await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn logout_and_check_open_count(auth: Auth<User>) -> laravel::Result<Json<serde_json::Value>> {
    let user = auth.user().await?.ok_or_else(|| laravel::abort(401))?;
    let user_id = user.id.to_string();

    auth.logout().await?;

    let open = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE user_id = {user_id} AND revoked_at IS NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);

    Ok(Json(json!({ "open": open })))
}

async fn logout_current_device(auth: Auth<User>) -> laravel::Result<StatusCode> {
    auth.logout_current_device().await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn impersonate_then_logout(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<StatusCode> {
    let input: SwitchInput = request.parse()?;
    let target = Users
        .find_for_login(&input.email)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

    match impersonation::impersonate(&auth, &session, &request, &target).await? {
        ImpersonationStart::Started => {}
        ImpersonationStart::StepUp(_) => return Err(laravel::abort(423)),
    }

    auth.logout().await?;

    Ok(StatusCode::NO_CONTENT)
}

fn app() -> Application {
    support::configure_with(
        |config| {
            config.features.impersonation = true;
            config.impersonation.requires_aal2 = false;
            config.impersonation.fresh_for = None;
            config.features.registration = true;
            config.registration.reveal_taken = true;
            config.features.reset_passwords = true;
        },
        |provider| {
            provider
                .allow_impersonation_when(|_: &User, _: &User| true)
                .create_users_using(CreateUsers)
                .reset_user_passwords_using(ResetPasswords)
        },
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/switch-user", switch_user);
            route.post("/logout-and-check", logout_and_check_open_count);
            route.post("/logout-current-device", logout_current_device);
            route.post("/impersonate-then-logout", impersonate_then_logout);
        });
    })
    .create()
}

fn preloading_app() -> Application {
    support::configure(|_| {})
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.replace((StartSession, PreloadUser));
            });
        })
        .create()
}

fn lose_the_session(browser: &mut Browser<'_>) {
    browser.drop_cookie(&laravel::config().session.cookie);
}

async fn end_reasons(id: i64) -> laravel::Result<Vec<Option<String>>> {
    let user_id = id.to_string();

    db::query!(
        "SELECT end_reason FROM keyring_sessions
        WHERE user_id = {user_id} AND replaced_by IS NULL ORDER BY authenticated_at, id"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<Option<String>>("end_reason"))
    .collect()
}

#[laravel::test(app = app)]
async fn switching_users_in_one_request_ends_the_previous_session_and_records_the_new_one(
    app: Application,
) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    let ada = user(ADA).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    browser
        .post("/switch-user", json!({ "email": ADA, "remember": true }))
        .await
        .assert_no_content();

    // Taylor's session ended immediately when `auth.logout()` fired `LoggedOut`,
    // even though the same handler went on to sign Ada in.
    assert_eq!(end_reasons(taylor).await?, [Some("logged_out".to_owned())]);
    assert_eq!(end_reasons(ada).await?, [None]);

    let listed = browser.get("/user/sessions").await;
    listed.assert_ok();
    let sessions = listed.json()["sessions"].as_array().unwrap().clone();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["current"], true);
    assert_eq!(sessions[0]["remembered"], true);

    Ok(())
}

#[laravel::test(app = app)]
async fn auth_logout_ends_the_session_record_before_the_handler_returns(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    let answer = browser.post("/logout-and-check", json!({})).await;
    answer.assert_ok();

    assert_eq!(answer.json()["open"], 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn impersonating_then_signing_out_in_the_same_handler_ends_the_impersonation(
    app: Application,
) -> laravel::Result<()> {
    let admin = user(TAYLOR).await?;
    let target = user(ADA).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    let events = event::fake().only::<ImpersonationEnded<User>>();

    browser
        .post("/impersonate-then-logout", json!({ "email": ADA }))
        .await
        .assert_no_content();

    assert!(!browser.signed_in().await);
    assert_eq!(end_reasons(target).await?, [Some("logged_out".to_owned())]);
    assert_eq!(
        end_reasons(admin).await?,
        [Some("impersonation_ended".to_owned())]
    );
    let ended = events.dispatched::<ImpersonationEnded<User>>();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].reason, ImpersonationEndReason::SignedOut);
    assert!(!ended[0].returned);

    Ok(())
}

#[laravel::test(app = app)]
async fn auth_logout_current_device_ends_this_session_without_signing_out_other_remembered_browsers(
    app: Application,
) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut first = Browser::new(&app, "Browser 1");
    let mut second = Browser::new(&app, "Browser 2");
    first
        .post("/own-login", json!({ "email": TAYLOR, "remember": true }))
        .await
        .assert_no_content();
    second
        .post("/own-login", json!({ "email": TAYLOR, "remember": true }))
        .await
        .assert_no_content();
    let events = event::fake().only::<RegisteredSessionEnded>();

    first
        .post("/logout-current-device", json!({}))
        .await
        .assert_no_content();

    assert!(!first.signed_in().await);
    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].reason, "logged_out");

    // Second browser's remember cookies still bring its session back because
    // `logout_current_device()` kept the user's remember token.
    lose_the_session(&mut second);
    second.get("/user/sessions").await.assert_ok();
    assert_eq!(
        end_reasons(id).await?.iter().flatten().collect::<Vec<_>>(),
        ["logged_out"]
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn revoking_one_session_does_not_sign_out_another_remembered_browser(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut first = Browser::new(&app, "Browser 1");
    let mut second = Browser::new(&app, "Browser 2");
    first
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    second
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();

    let first_handle = first.get("/user/sessions").await.json()["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Second browser revokes first browser's session.
    second
        .delete(&format!("/user/sessions/{first_handle}"))
        .await
        .assert_ok();

    // First browser hits AuthenticateSession and is signed out via
    // `logout_current_device()`, leaving the user's remember token intact.
    first.get("/user/sessions").await.assert_status(401);

    // Second browser's remember cookies still resume cleanly.
    lose_the_session(&mut second);
    second.get("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn apps_own_remembered_login_sets_keyrings_remember_cookie_and_resumes(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser
        .post("/own-login", json!({ "email": TAYLOR, "remember": true }))
        .await;
    answer.assert_no_content();
    assert!(answer.cookie("remember_web").is_some());
    assert!(answer.cookie("remembered_session").is_some());

    let listed = browser.get("/user/sessions").await;
    listed.assert_ok();
    assert_eq!(listed.json()["sessions"][0]["remembered"], true);

    // Dropping the session cookie mimics closing the browser; the remember
    // cookies resume the session through Keyring.
    let events = event::fake().only::<SessionResumed<User>>();
    lose_the_session(&mut browser);

    browser.get("/user/sessions").await.assert_ok();
    assert_eq!(events.dispatched::<SessionResumed<User>>().len(), 1);

    Ok(())
}

#[laravel::test(app = preloading_app)]
async fn earlier_middleware_loading_the_user_still_resumes_a_remembered_session(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/own-login", json!({ "email": TAYLOR, "remember": true }))
        .await
        .assert_no_content();

    // `PreloadUser` calls `auth.user()` before `AuthenticateSession` runs.
    // `Auth::via_remember()` still reports the recall so Keyring resumes the
    // session instead of treating it as a fresh sign in.
    let events = event::fake().only::<SessionResumed<User>>();
    lose_the_session(&mut browser);

    browser.get("/user/sessions").await.assert_ok();
    assert_eq!(events.dispatched::<SessionResumed<User>>().len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn keyrings_failed_sign_in_and_lockout_dispatch_laravels_events(
    app: Application,
) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake()
        .only::<LoginFailed<User>>()
        .only::<LoginThrottled>();

    for _ in 0..6 {
        browser.sign_in(TAYLOR, "wrong-password").await;
    }

    let failed = events.dispatched::<LoginFailed<User>>();
    assert_eq!(failed.len(), 5);
    assert_eq!(failed[0].user.as_ref().map(|u| u.id), Some(id));
    assert_eq!(failed[0].login, TAYLOR);

    let throttled = events.dispatched::<LoginThrottled>();
    assert_eq!(throttled.len(), 1);
    assert!(throttled[0].retry_after.as_secs() > 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn keyrings_sign_in_and_sign_out_dispatch_laravels_auth_events(
    app: Application,
) -> laravel::Result<()> {
    let id = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let events = event::fake()
        .only::<LaravelLoggedIn<User>>()
        .only::<LaravelUserAuthenticated<User>>()
        .only::<LaravelLoggedOut<User>>();

    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();

    let logins = events.dispatched::<LaravelLoggedIn<User>>();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].user.id, id);
    assert!(!logins[0].remember);

    let authenticated = events.dispatched::<LaravelUserAuthenticated<User>>();
    assert!(authenticated.iter().any(|event| event.user.id == id));

    let logouts = events.dispatched::<LaravelLoggedOut<User>>();
    assert_eq!(logouts.len(), 1);
    assert_eq!(logouts[0].user.id, id);

    Ok(())
}

#[laravel::test(app = app)]
async fn registration_and_password_reset_dispatch_laravels_auth_events(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let events = event::fake()
        .only::<Registered<User>>()
        .only::<PasswordResetLinkSent<User>>()
        .only::<LaravelPasswordReset<User>>();

    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/register",
            json!({
                "email": TAYLOR,
                "password": PASSWORD,
                "password_confirmation": PASSWORD,
            }),
        )
        .await
        .assert_ok();

    let registered = events.dispatched::<Registered<User>>();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].user.email, TAYLOR);

    browser.post("/logout", json!({})).await.assert_no_content();
    browser
        .post("/forgot-password", json!({ "email": TAYLOR }))
        .await
        .assert_ok();

    // `POST /forgot-password` sends the link in a background task.
    for _ in 0..200 {
        if !events
            .dispatched::<PasswordResetLinkSent<User>>()
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let sent = events.dispatched::<PasswordResetLinkSent<User>>();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].user.email, TAYLOR);

    let reset_url = mail
        .sent::<laravel::mail::Message>()
        .into_iter()
        .filter_map(|m| m.text().map(str::to_owned))
        .chain(
            mail.queued::<laravel::mail::Message>()
                .into_iter()
                .filter_map(|m| m.text().map(str::to_owned)),
        )
        .find_map(|body| {
            body.split_whitespace()
                .find(|part| part.contains("/reset-password/"))
                .map(str::to_owned)
        })
        .expect("reset link in email");
    let token = reset_url
        .split("/reset-password/")
        .nth(1)
        .unwrap()
        .split('?')
        .next()
        .unwrap()
        .to_owned();

    browser
        .post(
            "/reset-password",
            json!({
                "token": token,
                "email": TAYLOR,
                "password": "new-different-password-99!",
                "password_confirmation": "new-different-password-99!",
            }),
        )
        .await
        .assert_ok();

    let resets = events.dispatched::<LaravelPasswordReset<User>>();
    assert_eq!(resets.len(), 1);
    assert_eq!(resets[0].user.email, TAYLOR);

    Ok(())
}
