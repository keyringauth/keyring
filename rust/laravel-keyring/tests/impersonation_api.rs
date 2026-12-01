//! Impersonation from the application's own routes: `impersonate()`,
//! `stop_impersonating()` and `refusal()`, as the PHP package's
//! `Keyring::impersonate()`, `stopImpersonating()` and
//! `impersonationRefusal()`.

mod support;

use laravel::Application;
use laravel::auth::{Auth, Authenticated, UserProvider};
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::impersonation::{
    self, ImpersonationRefusal, ImpersonationRefused, impersonate, stop_impersonating,
};
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

const ADMIN: &str = "admin@example.test";
const OTHER_ADMIN: &str = "admin.two@example.test";
const TAYLOR: &str = "taylor@example.test";
const JESS: &str = "jess@example.test";

fn configured(
    keyring: impl FnOnce(&mut laravel_keyring::KeyringConfig) + 'static,
    envs: Vec<(&'static str, &'static str)>,
) -> Application {
    let app = support::configure_with(
        move |config| {
            config.features.impersonation = true;
            keyring(config);
        },
        |provider| {
            provider.allow_impersonation_when(|impersonator: &User, user: &User| {
                impersonator.email.starts_with("admin") && !user.email.starts_with("admin")
            })
        },
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/admin/users/{user}/impersonate", start);
            route.delete("/admin/impersonation", stop);
            route.get("/admin/users/{user}/refusal", refusal);
        });
    })
    .with_envs(envs)
    .create();
    app.freeze_second();
    app
}

fn app() -> Application {
    configured(|_| {}, Vec::new())
}

/// Sessions kept in their cookie, so a copy of one is the whole session.
fn cookie_sessions() -> Application {
    configured(|_| {}, vec![("SESSION_DRIVER", "cookie")])
}

/// Sessions end once the level they signed in at lapses, so an admin who
/// signed in above AAL1 can't come back.
fn ends_on_lapse() -> Application {
    configured(|config| config.sessions.end_on_lapse = true, Vec::new())
}

async fn find(request: &Request) -> laravel::Result<User> {
    let id: i64 = request.route_as("user")?;

    Users
        .find(&id)
        .await?
        .ok_or_else(|| laravel::abort_with(404, "No such user."))
}

/// The application's own start, answering why Keyring refused.
async fn start(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    let user = find(&request).await?;

    match impersonate(&auth, &session, &request, &user).await {
        Ok(()) => Ok(Json(json!({ "started": user.id })).into_response()),
        Err(error) => match error.downcast_ref::<ImpersonationRefused>() {
            Some(refused) => Ok(
                Response::new(Json(json!({ "refused": refused.reason().key() })))
                    .with_status(StatusCode::FORBIDDEN),
            ),
            None => Err(error),
        },
    }
}

/// The application's own stop: who came back, or `null` when the browser
/// was signed out. Back already, it says so.
async fn stop(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    if !impersonation::active(&session) {
        return Ok(Json(json!({ "back": "already" })).into_response());
    }

    let back = stop_impersonating(&auth, &session, &request).await?;

    Ok(Json(json!({ "back": back.map(|user| user.id) })).into_response())
}

async fn refusal(me: Authenticated<User>, request: Request) -> laravel::Result<Json<Value>> {
    let user = find(&request).await?;
    let refusal = impersonation::refusal(&*me, &user).await?;

    Ok(Json(json!({
        "refusal": refusal.map(ImpersonationRefusal::key),
        "allows": impersonation::allows(&*me, &user).await?,
    })))
}

async fn signed_in_admin<'a>(app: &'a Application, email: &str) -> laravel::Result<Browser<'a>> {
    let id = user(email).await?;
    totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(app, "Admin's browser");
    browser
        .post("/login", json!({ "email": email, "password": PASSWORD }))
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    Ok(browser)
}

async fn id_of(email: &str) -> laravel::Result<i64> {
    db::query!("SELECT id FROM users WHERE email = {email}")
        .scalar::<i64>()
        .await?
        .ok_or_else(|| laravel::Error::msg("no such user"))
}

/// The `reason`s of the entries of this type on the account, oldest first.
async fn reasons(id: i64, kind: &str) -> laravel::Result<Vec<Value>> {
    let rows = db::query!(
        "SELECT meta FROM keyring_events WHERE authenticatable_id = {id} AND type = {kind}
        ORDER BY id"
    )
    .select_as::<(String,)>()
    .await?;

    Ok(rows
        .into_iter()
        .map(|(meta,)| serde_json::from_str::<Value>(&meta).unwrap()["reason"].clone())
        .collect())
}

#[laravel::test(app = app)]
async fn an_applications_own_route_starts_and_stops_an_impersonation(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    browser
        .post(&format!("/admin/users/{taylor}/impersonate"), json!({}))
        .await
        .assert_ok()
        .assert_json_path("started", taylor);
    browser
        .get("/user/sessions")
        .await
        .assert_ok()
        .assert_json_path("sessions.0.impersonated", true);

    browser
        .delete("/admin/impersonation")
        .await
        .assert_ok()
        .assert_json_path("back", admin);
    browser
        .get("/user/sessions")
        .await
        .assert_ok()
        .assert_json_path("sessions.0.impersonated", false);

    // A second stop finds nobody being impersonated.
    browser
        .delete("/admin/impersonation")
        .await
        .assert_ok()
        .assert_json_path("back", "already");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_refusal_says_why_to_the_applications_own_code(app: Application) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let other = user(OTHER_ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let jess = user(JESS).await?;

    browser
        .get(&format!("/admin/users/{admin}/refusal"))
        .await
        .assert_json_path("refusal", "self")
        .assert_json_path("allows", false);
    browser
        .get(&format!("/admin/users/{other}/refusal"))
        .await
        .assert_json_path("refusal", "not_allowed");
    browser
        .get(&format!("/admin/users/{taylor}/refusal"))
        .await
        .assert_json_path("refusal", Value::Null)
        .assert_json_path("allows", true);

    browser
        .post(&format!("/admin/users/{other}/impersonate"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "not_allowed");

    // A second start while impersonating, logged on the admin.
    browser
        .post(&format!("/admin/users/{taylor}/impersonate"), json!({}))
        .await
        .assert_ok();
    browser
        .post(&format!("/admin/users/{jess}/impersonate"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "impersonating");

    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("not_allowed"), json!("impersonating")]
    );

    Ok(())
}

#[laravel::test(app = cookie_sessions)]
async fn a_copy_of_the_session_from_before_a_start_cant_start_another(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let jess = user(JESS).await?;

    // As a second start sent alongside the first would be: Keyring's
    // session lock doesn't cover the application's own routes.
    let mut copy = Browser::new(&app, "Admin's browser");
    for (name, value) in browser.cookies() {
        copy.hold(&name, &value);
    }

    browser
        .post(&format!("/admin/users/{taylor}/impersonate"), json!({}))
        .await
        .assert_ok();
    copy.post(&format!("/admin/users/{jess}/impersonate"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "impersonating");

    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("impersonating")]
    );
    assert!(reasons(jess, "impersonation_started").await?.is_empty());

    // Once it's over, the admin may start another.
    browser.delete("/admin/impersonation").await.assert_ok();
    browser
        .post(&format!("/admin/users/{jess}/impersonate"), json!({}))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = ends_on_lapse)]
async fn a_stop_with_nothing_to_go_back_to_signs_out_and_says_nobody_came_back(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    browser
        .post(&format!("/admin/users/{taylor}/impersonate"), json!({}))
        .await
        .assert_ok();

    browser
        .delete("/admin/impersonation")
        .await
        .assert_ok()
        .assert_json_path("back", Value::Null);
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_guest_cant_start_one(app: Application) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Guest");

    browser
        .post(&format!("/admin/users/{taylor}/impersonate"), json!({}))
        .await
        .assert_status(401);

    Ok(())
}
