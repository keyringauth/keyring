//! `Sessions`, the PHP package's service of the same name, from routes of
//! the application's own: listing a user's sessions, finding and ending one,
//! signing out everywhere, and signing the browser out.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::{Auth, Authenticated};
use laravel::db;
use laravel::event;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::events::{
    EveryoneSignedOut, LoggedOut, RegisteredSessionEnded, SessionsRevoked,
};
use laravel_keyring::{RegisteredSession, Sessions};
use serde_json::Value;

use self::support::{Browser, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";
const OTHER: &str = "jess@example.test";

fn app() -> Application {
    let app = support::configure(|_| {})
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/mine/sessions", active);
                route.get("/mine/sessions/list", list);
                route.get("/mine/sessions/current", current);
                route.get("/mine/sessions/{handle}", find);
                route.get("/mine/sessions/{handle}/still", still);
                route.delete("/mine/sessions/{handle}", revoke);
                route.post("/mine/sign-out-everywhere", everywhere);
                route.post("/mine/sign-out-others", others);
                route.post("/mine/sign-out", sign_out);
                route.post("/mine/sign-out-here", sign_out_here);
                route.post("/everyone/sign-out", everyone);
            });
        })
        .create();
    app.freeze_second();
    app
}

fn described(session: &RegisteredSession) -> Value {
    json!({
        "handle": session.handle,
        "user_agent": session.user_agent,
        "remembered": session.remembered,
        "active": session.is_active(laravel::now().timestamp().as_second()),
    })
}

async fn active(user: Authenticated<User>) -> laravel::Result<Json<Value>> {
    let sessions = Sessions::<Users>::active(&user).await?;

    Ok(Json(json!(
        sessions.iter().map(described).collect::<Vec<_>>()
    )))
}

async fn list(user: Authenticated<User>, session: Session) -> laravel::Result<Json<Value>> {
    Ok(Json(json!(Sessions::<Users>::list(&user, &session).await?)))
}

async fn current(session: Session) -> laravel::Result<Json<Value>> {
    Ok(Json(json!(
        Sessions::<Users>::current(&session)
            .await?
            .as_ref()
            .map(described)
    )))
}

async fn find(user: Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    let handle = request.route("handle").unwrap_or_default();

    Ok(Json(json!(
        Sessions::<Users>::find(&user, handle)
            .await?
            .as_ref()
            .map(described)
    )))
}

async fn still(user: Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    let handle = request.route("handle").unwrap_or_default();

    Ok(Json(json!(
        Sessions::<Users>::still_signed_in(&user, handle).await?
    )))
}

async fn revoke(user: Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    let handle = request.route("handle").unwrap_or_default();
    let Some(session) = Sessions::<Users>::find(&user, handle).await? else {
        return Err(laravel::abort(404));
    };

    Ok(Json(json!(
        Sessions::<Users>::revoke(&user, &session).await?
    )))
}

async fn everywhere(user: Authenticated<User>, session: Session) -> laravel::Result<Json<Value>> {
    let here = Sessions::<Users>::current(&session).await?;

    Ok(Json(json!(
        Sessions::<Users>::sign_out_everywhere(&user, here.as_ref()).await?
    )))
}

async fn others(
    user: Authenticated<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Json<Value>> {
    Ok(Json(json!(
        Sessions::<Users>::sign_out_others(&user, &session, &request).await?
    )))
}

async fn sign_out(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let user = Sessions::<Users>::sign_out(&auth, &session, &request, false).await?;

    Ok(Json(json!(user.map(|user| user.email))).into_response())
}

async fn sign_out_here(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let user = Sessions::<Users>::sign_out(&auth, &session, &request, true).await?;

    Ok(Json(json!(user.map(|user| user.email))).into_response())
}

async fn everyone() -> laravel::Result<Json<Value>> {
    Sessions::<Users>::sign_out_everyone().await?;

    Ok(Json(json!(true)))
}

async fn signed_in<'a>(app: &'a Application, email: &str, agent: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, agent);
    browser.sign_in(email, PASSWORD).await.assert_ok();
    browser
}

async fn end_reasons() -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE end_reason IS NOT NULL ORDER BY end_reason"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("end_reason"))
    .collect()
}

async fn remember_token(email: &str) -> laravel::Result<Option<String>> {
    Ok(
        db::query!("SELECT remember_token FROM users WHERE email = {email}")
            .scalar::<Option<String>>()
            .await?
            .flatten(),
    )
}

/// The handle of the session `browser` is on, as the route lists it.
async fn handle_of(browser: &mut Browser<'_>) -> String {
    browser.get("/mine/sessions/current").await.json()["handle"]
        .as_str()
        .expect("a handle")
        .to_owned()
}

#[laravel::test(app = app)]
async fn active_and_list_are_the_users_own_sessions(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    user(OTHER).await?;
    let mut first = signed_in(&app, EMAIL, "Browser 1").await;
    app.travel(Duration::from_secs(60));
    let mut second = signed_in(&app, EMAIL, "Browser 2").await;
    signed_in(&app, OTHER, "Browser 3").await;

    let active = second
        .get("/mine/sessions")
        .await
        .assert_ok()
        .json()
        .clone();
    // Most recently active first.
    assert_eq!(active.as_array().map(Vec::len), Some(2));
    assert_eq!(active[0]["user_agent"], "Browser 2");
    assert_eq!(active[1]["user_agent"], "Browser 1");
    assert_eq!(
        active[0]["handle"].as_str(),
        Some(handle_of(&mut second).await.as_str())
    );

    // What `GET /user/sessions` answers, without the wrapper.
    let listed = second.get("/mine/sessions/list").await.json().clone();
    let route = second.get("/user/sessions").await.json()["sessions"].clone();
    assert_eq!(listed, route);
    assert_eq!(listed[0]["current"], true);
    assert_eq!(listed[1]["current"], false);

    // Each browser is `current` on its own.
    let handle = handle_of(&mut first).await;
    let listed = first.get("/mine/sessions/list").await.json().clone();
    let current: Vec<_> = (0..2)
        .filter(|index| listed[*index]["current"] == true)
        .map(|index| listed[index]["id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(current, [Some(handle)]);

    Ok(())
}

#[laravel::test(app = app)]
async fn find_looks_only_among_the_users_own(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    user(OTHER).await?;
    let mut mine = signed_in(&app, EMAIL, "Browser 1").await;
    let mut theirs = signed_in(&app, OTHER, "Browser 2").await;
    let handle = handle_of(&mut mine).await;

    assert_eq!(
        mine.get(&format!("/mine/sessions/{handle}")).await.json()["handle"],
        handle.as_str()
    );
    theirs
        .get(&format!("/mine/sessions/{handle}"))
        .await
        .assert_exact_json(json!(null));
    mine.get("/mine/sessions/nothing")
        .await
        .assert_exact_json(json!(null));

    Ok(())
}

#[laravel::test(app = app)]
async fn revoke_ends_one_session_and_announces_it(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    user(EMAIL).await?;
    let mut first = signed_in(&app, EMAIL, "Browser 1").await;
    let mut second = signed_in(&app, EMAIL, "Browser 2").await;
    let handle = handle_of(&mut first).await;

    second
        .delete(&format!("/mine/sessions/{handle}"))
        .await
        .assert_ok()
        .assert_exact_json(json!(true));

    assert!(!first.signed_in().await);
    assert!(second.signed_in().await);
    assert_eq!(end_reasons().await?, ["revoked"]);
    events.assert_dispatched_times::<RegisteredSessionEnded>(1);

    // It's gone: there's nothing left to find.
    second
        .delete(&format!("/mine/sessions/{handle}"))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = app)]
async fn still_signed_in_follows_the_session(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, EMAIL, "Browser 1").await;
    let mut second = signed_in(&app, EMAIL, "Browser 2").await;
    let handle = handle_of(&mut first).await;
    let still = format!("/mine/sessions/{handle}/still");

    second.get(&still).await.assert_exact_json(json!(true));
    second
        .delete(&format!("/mine/sessions/{handle}"))
        .await
        .assert_ok();

    second.get(&still).await.assert_exact_json(json!(false));
    second
        .get("/mine/sessions/nothing/still")
        .await
        .assert_exact_json(json!(false));

    Ok(())
}

#[laravel::test(app = app)]
async fn sign_out_everywhere_keeps_the_session_given(app: Application) -> laravel::Result<()> {
    let events = event::fake()
        .only::<RegisteredSessionEnded>()
        .only::<SessionsRevoked<User>>();
    let id = user(EMAIL).await?;
    let mut here = signed_in(&app, EMAIL, "Browser 1").await;
    let mut elsewhere = signed_in(&app, EMAIL, "Browser 2").await;
    db::query!("UPDATE users SET remember_token = 'before' WHERE id = {id}")
        .update()
        .await?;

    here.post("/mine/sign-out-everywhere", json!({}))
        .await
        .assert_ok()
        .assert_exact_json(json!(1));

    assert!(here.signed_in().await);
    assert!(!elsewhere.signed_in().await);
    // Ended without a reason given, as the PHP package's registry ends one.
    assert_eq!(end_reasons().await?, ["revoked"]);
    assert_ne!(remember_token(EMAIL).await?.as_deref(), Some("before"));
    events.assert_dispatched_times::<RegisteredSessionEnded>(1);
    // Left to the caller, as in the PHP package.
    events.assert_not_dispatched::<SessionsRevoked<User>>();

    Ok(())
}

#[laravel::test(app = app)]
async fn sign_out_others_moves_this_session_on_and_says_how_many_ended(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<SessionsRevoked<User>>();
    let id = user(EMAIL).await?;
    let mut here = signed_in(&app, EMAIL, "Browser 1").await;
    let mut elsewhere = signed_in(&app, EMAIL, "Browser 2").await;
    let handle = handle_of(&mut here).await;
    let cookie = here.session_cookie();

    here.post("/mine/sign-out-others", json!({}))
        .await
        .assert_ok()
        .assert_exact_json(json!(1));

    assert!(here.signed_in().await);
    assert!(!elsewhere.signed_in().await);
    // The session keeps its handle on a new ID and record.
    assert_eq!(handle_of(&mut here).await, handle);
    assert_ne!(here.session_cookie(), cookie);
    assert_eq!(end_reasons().await?, ["signed_out_everywhere"]);
    events.assert_dispatched_where::<SessionsRevoked<User>>(|event| {
        event.user.id == id && event.count == 1
    });

    Ok(())
}

#[laravel::test(app = app)]
async fn sign_out_ends_the_session_and_changes_the_remember_token(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<LoggedOut<User>>();
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app, EMAIL, "Browser 1").await;
    db::query!("UPDATE users SET remember_token = 'before' WHERE id = {id}")
        .update()
        .await?;

    browser
        .post("/mine/sign-out", json!({}))
        .await
        .assert_ok()
        .assert_exact_json(json!(EMAIL));

    assert!(!browser.signed_in().await);
    assert_eq!(end_reasons().await?, ["logged_out"]);
    assert_ne!(remember_token(EMAIL).await?.as_deref(), Some("before"));
    events.assert_dispatched_where::<LoggedOut<User>>(|event| event.user.id == id);

    // A guest has nobody to sign out.
    browser
        .post("/mine/sign-out", json!({}))
        .await
        .assert_ok()
        .assert_exact_json(json!(null));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_only_this_browser_leaves_the_remember_token(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(&app, EMAIL, "Browser 1").await;
    let mut other = signed_in(&app, EMAIL, "Browser 2").await;
    db::query!("UPDATE users SET remember_token = 'before' WHERE id = {id}")
        .update()
        .await?;

    browser
        .post("/mine/sign-out-here", json!({}))
        .await
        .assert_ok();

    assert!(!browser.signed_in().await);
    assert!(other.signed_in().await);
    assert_eq!(end_reasons().await?, ["logged_out"]);
    assert_eq!(remember_token(EMAIL).await?.as_deref(), Some("before"));

    Ok(())
}

#[laravel::test(app = app)]
async fn sign_out_everyone_ends_every_users_sessions(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<EveryoneSignedOut>();
    user(EMAIL).await?;
    user(OTHER).await?;
    let mut mine = signed_in(&app, EMAIL, "Browser 1").await;
    let mut theirs = signed_in(&app, OTHER, "Browser 2").await;

    mine.post("/everyone/sign-out", json!({})).await.assert_ok();

    assert!(!mine.signed_in().await);
    assert!(!theirs.signed_in().await);
    events.assert_dispatched_times::<EveryoneSignedOut>(1);

    Ok(())
}
