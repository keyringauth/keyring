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
//!   `EmailVerified`, `PasswordReset` and `PasswordResetLinkSent` events. An
//!   application's listener on one of them that fails is reported: Keyring's
//!   own security log entries and notices are still written, and the request
//!   is answered as it would have been.
//! - A sign-out of one browser whose record can't be ended gives the user a
//!   new remember token instead.
//! - An application's own `auth.login()` that can't be recorded is signed out
//!   again, and fails the request. The application's own `LoggedIn` and
//!   `UserAuthenticated` listeners aren't told of it, and if the record the
//!   session was on can't be ended either, it's that record's owner whose
//!   remember token changes.

use crate::support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use laravel::Application;
use laravel::auth::Auth;
use laravel::auth::UserProvider as _;
use laravel::auth::events::{
    LoggedIn as LaravelLoggedIn, LoggedOut as LaravelLoggedOut, LoginFailed, LoginThrottled,
    PasswordReset as LaravelPasswordReset, PasswordResetLinkSent, Registered,
    UserAuthenticated as LaravelUserAuthenticated,
};
use laravel::db;
use laravel::event::{self, Event};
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

/// Middleware of the application's own that signs this browser out with
/// `auth.logout_current_device()` once Keyring's `PUT /user/password` has
/// answered, in the same request.
struct SignOutAfterPasswordChange;

impl Middleware for SignOutAfterPasswordChange {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let changing = request.uri().path() == "/user/password";
        let (mut parts, body) = request.into_http().into_parts();
        let auth =
            <Auth<User> as laravel::axum::extract::FromRequestParts<()>>::from_request_parts(
                &mut parts,
                &(),
            )
            .await?;
        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));

        let response = next.run(request).await;

        if changing {
            auth.logout_current_device().await?;
        }

        Ok(response)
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
        _ => panic!("unexpected impersonation result"),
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

    let token = reset_token(&mail).expect("reset link in email");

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

/// What every email sent or queued so far says.
fn mailed(mail: &laravel::mail::MailFake) -> Vec<String> {
    mail.sent::<laravel::mail::Message>()
        .into_iter()
        .filter_map(|message| message.text().map(str::to_owned))
        .chain(
            mail.queued::<laravel::mail::Message>()
                .into_iter()
                .filter_map(|message| message.text().map(str::to_owned)),
        )
        .collect()
}

/// The token of the reset link that was mailed, if one was.
fn reset_token(mail: &laravel::mail::MailFake) -> Option<String> {
    mailed(mail).into_iter().find_map(|body| {
        let link = body
            .split_whitespace()
            .find(|part| part.contains("/reset-password/"))?;

        Some(
            link.split("/reset-password/")
                .nth(1)?
                .split('?')
                .next()?
                .to_owned(),
        )
    })
}

/// How many security log entries of a type there are.
async fn logged(kind: &str) -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM keyring_events WHERE type = {kind}")
            .scalar::<i64>()
            .await?
            .unwrap_or_default(),
    )
}

async fn remember_token() -> laravel::Result<Option<String>> {
    db::query!("SELECT remember_token FROM users WHERE email = {TAYLOR}")
        .scalar::<String>()
        .await
}

async fn remember_token_of(email: &str) -> laravel::Result<Option<String>> {
    db::query!("SELECT remember_token FROM users WHERE email = {email}")
        .scalar::<String>()
        .await
}

async fn open_sessions() -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL")
            .scalar::<i64>()
            .await?
            .unwrap_or_default(),
    )
}

async fn failing_login_failed(_: Event<LoginFailed<User>>) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

async fn failing_login_throttled(_: Event<LoginThrottled>) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

async fn failing_password_reset(_: Event<LaravelPasswordReset<User>>) -> laravel::Result<()> {
    Err(laravel::Error::msg("the application's listener is down"))
}

/// An application whose listeners on Laravel's auth events all fail.
fn with_failing_listeners() -> Application {
    support::configure_with(
        |config| {
            config.features.registration = true;
            config.registration.reveal_taken = true;
            config.features.reset_passwords = true;
        },
        |provider| {
            provider
                .create_users_using(CreateUsers)
                .reset_user_passwords_using(ResetPasswords)
        },
    )
    .with_events(|events, _| {
        events
            .listen(failing_login_failed)
            .listen(failing_login_throttled)
            .listen(failing_password_reset);
    })
    .create()
}

#[laravel::test(app = with_failing_listeners)]
async fn a_failing_listener_on_laravels_events_keeps_a_refused_sign_in_a_refusal_keyring_logs(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Refused as a wrong password is, not failed by the listener.
    for _ in 0..5 {
        browser
            .sign_in(TAYLOR, "wrong-password")
            .await
            .assert_status(422);
    }
    // And locked out as it would have been, with `LoginThrottled`'s failing.
    browser
        .sign_in(TAYLOR, "wrong-password")
        .await
        .assert_status(429);

    // Keyring's own listeners ran for each, ahead of the application's.
    assert_eq!(logged("factor_failed").await?, 5);
    assert_eq!(logged("locked_out").await?, 1);

    Ok(())
}

#[laravel::test(app = with_failing_listeners)]
async fn a_failing_password_reset_listener_still_logs_the_reset_and_sends_its_notice(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/forgot-password", json!({ "email": TAYLOR }))
        .await
        .assert_ok();

    // `POST /forgot-password` sends the link in a background task.
    let mut token = None;
    for _ in 0..200 {
        token = reset_token(&mail);
        if token.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let token = token.expect("reset link in email");
    let before = mailed(&mail).len();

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

    // The security log's entry and the "your password was changed" notice,
    // which the application's failing listener comes after.
    assert_eq!(logged("password_reset").await?, 1);
    assert_eq!(mailed(&mail).len(), before + 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_browser_signed_out_alone_whose_record_cant_be_ended_gets_a_new_remember_token(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let token = remember_token().await?;
    assert!(token.is_some());

    // The session ran out, and the registry fails as it's ended for it.
    db::query!("UPDATE keyring_sessions SET expires_at = 1")
        .update()
        .await?;
    support::refuse_sessions("fail_expiry", "UPDATE", "NEW.end_reason = 'expired'").await?;

    browser.get("/user/sessions").await.assert_server_error();

    // Its record is still open, so its "remember me" cookies would bring it
    // back: the token they carry is changed instead, as `Auth::logout` would
    // have, and the browser is signed out all the same.
    assert_eq!(open_sessions().await?, 1);
    assert_ne!(remember_token().await?, token);
    support::accept_sessions("fail_expiry").await?;
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_apps_own_login_that_cant_be_recorded_is_signed_out_and_fails_the_request(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The registry fails as the login is recorded.
    support::refuse_sessions("fail_start", "INSERT", "NEW.id IS NOT NULL").await?;

    // `auth.login()` itself answered the handler `Ok`: Laravel for Rust
    // reports what a `LoggedIn` listener returns. The request fails all the
    // same.
    browser
        .post("/own-login", json!({ "email": TAYLOR, "remember": true }))
        .await
        .assert_server_error();

    support::accept_sessions("fail_start").await?;

    // Not left signed in with no record, for the next request to record as
    // a sign in of its own.
    assert!(!browser.signed_in().await);
    assert_eq!(open_sessions().await?, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_apps_own_login_as_someone_else_that_cant_be_recorded_ends_the_session_it_was_on(
    app: Application,
) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    let ada = user(ADA).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    support::refuse_sessions("fail_start", "INSERT", "NEW.id IS NOT NULL").await?;

    browser
        .post("/own-login", json!({ "email": ADA }))
        .await
        .assert_server_error();

    support::accept_sessions("fail_start").await?;

    // Nobody is left signed in: not Ada, with no record, nor Taylor, whose
    // record the session was still on.
    assert!(!browser.signed_in().await);
    assert_eq!(end_reasons(taylor).await?, [Some("logged_out".to_owned())]);
    assert_eq!(end_reasons(ada).await?, Vec::<Option<String>>::new());

    Ok(())
}

/// How often the application's own listeners heard of a login, and what was
/// reported, in [`with_login_listeners`]: one test's, as the tests run side
/// by side.
static HEARD_LOGGED_IN: AtomicUsize = AtomicUsize::new(0);
static HEARD_AUTHENTICATED: AtomicUsize = AtomicUsize::new(0);
static REPORTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

async fn hearing_logged_in(_: Event<LaravelLoggedIn<User>>) -> laravel::Result<()> {
    HEARD_LOGGED_IN.fetch_add(1, Ordering::SeqCst);

    Ok(())
}

async fn hearing_authenticated(_: Event<LaravelUserAuthenticated<User>>) -> laravel::Result<()> {
    HEARD_AUTHENTICATED.fetch_add(1, Ordering::SeqCst);

    Ok(())
}

/// An application with listeners of its own on `LoggedIn` and
/// `UserAuthenticated`, registered after Keyring's as an application's are.
fn with_login_listeners() -> Application {
    support::configure(|_| {})
        .with_events(|events, _| {
            events
                .listen(hearing_logged_in)
                .listen(hearing_authenticated);
        })
        .with_errors(|errors, _| {
            errors.report_all(|error| {
                REPORTED
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(error.to_string());
            });
        })
        .create()
}

#[laravel::test(app = with_login_listeners)]
async fn the_apps_own_listeners_arent_told_of_a_login_that_couldnt_be_recorded(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    support::refuse_sessions("fail_start", "INSERT", "NEW.id IS NOT NULL").await?;

    browser
        .post("/own-login", json!({ "email": TAYLOR }))
        .await
        .assert_server_error();

    support::accept_sessions("fail_start").await?;

    // Keyring signed the login out again, so nothing of the application's
    // hears of it: no "new sign in" email for a request that failed.
    assert_eq!(HEARD_LOGGED_IN.load(Ordering::SeqCst), 0);
    assert_eq!(HEARD_AUTHENTICATED.load(Ordering::SeqCst), 0);

    // What kept it from being recorded is what failed the request, reported
    // once. What Keyring's listeners returned to stop the dispatch isn't.
    let reported = REPORTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        reported
            .iter()
            .filter(|reported| reported.contains("the registry is down"))
            .count(),
        1,
        "{reported:?}"
    );
    assert_eq!(reported.len(), 1, "{reported:?}");

    // A login that is recorded reaches them, as before.
    browser
        .post("/own-login", json!({ "email": TAYLOR }))
        .await
        .assert_no_content();

    assert_eq!(HEARD_LOGGED_IN.load(Ordering::SeqCst), 1);
    assert_eq!(HEARD_AUTHENTICATED.load(Ordering::SeqCst), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_apps_own_login_as_someone_else_changes_the_token_of_whoever_the_record_was(
    app: Application,
) -> laravel::Result<()> {
    user(TAYLOR).await?;
    user(ADA).await?;
    // Ada is remembered on a browser of her own.
    db::query!("UPDATE users SET remember_token = 'ada-token' WHERE email = {ADA}")
        .update()
        .await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": TAYLOR, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let token = remember_token().await?;
    assert!(token.is_some());

    // Ada's login can't be recorded, and Taylor's record, which the session
    // is still on, can't be ended as the browser is signed out for it.
    support::refuse_sessions("fail_start", "INSERT", "NEW.id IS NOT NULL").await?;
    support::refuse_sessions("fail_end", "UPDATE", "NEW.end_reason = 'logged_out'").await?;

    browser
        .post("/own-login", json!({ "email": ADA }))
        .await
        .assert_server_error();

    support::accept_sessions("fail_start").await?;
    support::accept_sessions("fail_end").await?;

    // The record left open is Taylor's, so it's Taylor's "remember me"
    // cookies that would bring it back: their token changes. Ada, who the
    // guard had just logged in, keeps hers.
    assert_eq!(open_sessions().await?, 1);
    assert_ne!(remember_token().await?, token);
    assert_eq!(remember_token_of(ADA).await?.as_deref(), Some("ada-token"));
    assert!(!browser.signed_in().await);

    Ok(())
}

fn signing_out_after_a_password_change() -> Application {
    support::configure(|config| {
        config.features.update_passwords = true;
    })
    .with_middleware(|middleware, _| {
        middleware.web(|web| {
            web.append(SignOutAfterPasswordChange);
        });
    })
    .create()
}

// A password change runs in a task of its own (`laravel::task::spawn`), and
// moves the session to a new record there. Keyring's listeners in the
// request have to see that, or they'd end the record it left.
#[laravel::test(app = signing_out_after_a_password_change)]
async fn an_apps_own_sign_out_after_a_password_change_ends_the_record_the_change_moved_to(
    app: Application,
) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    let user_id = taylor.to_string();
    let first = db::query!("SELECT id FROM keyring_sessions WHERE user_id = {user_id}")
        .scalar::<String>()
        .await?
        .expect("the sign in's record");

    browser
        .put(
            "/user/password",
            json!({
                "current_password": PASSWORD,
                "password": "new-different-password-99!",
                "password_confirmation": "new-different-password-99!",
            }),
        )
        .await
        .assert_ok();

    // The change moved the session on from the record it signed in on, and
    // the sign out ended the one it moved to: none is left open.
    let moved_to = db::query!("SELECT replaced_by FROM keyring_sessions WHERE id = {first}")
        .scalar::<Option<String>>()
        .await?
        .flatten()
        .expect("the record the change moved the session to");
    let reason = db::query!("SELECT end_reason FROM keyring_sessions WHERE id = {moved_to}")
        .scalar::<Option<String>>()
        .await?
        .flatten();
    assert_eq!(reason.as_deref(), Some("logged_out"));
    assert_eq!(open_sessions().await?, 0);
    assert!(!browser.signed_in().await);

    Ok(())
}
