//! Impersonation from the application's own routes: `impersonate()`,
//! `stop_impersonating()` and `refusal()`, as the PHP package's
//! `Keyring::impersonate()`, `stopImpersonating()` and
//! `impersonationRefusal()`, and the starts Keyring's own route and those
//! share.

use crate::support;

use std::time::{Duration, Instant};

use laravel::Application;
use laravel::auth::{Auth, Authenticated, UserProvider};
use laravel::cache;
use laravel::db;
use laravel::http::{IntoResponse, Json, Method, Request, Response, StatusCode};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use laravel_keyring::impersonation::{
    self, ImpersonationRefusal, ImpersonationRefused, ImpersonationStart, impersonate,
    stop_impersonating,
};
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

const ADMIN: &str = "admin@example.test";
const OTHER_ADMIN: &str = "admin.two@example.test";
const TAYLOR: &str = "taylor@example.test";
const JESS: &str = "jess@example.test";

const START: &str = "/admin/users/{user}/impersonate";

fn builder(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    say: bool,
) -> laravel::foundation::ApplicationBuilder {
    support::configure_with(
        move |config| {
            config.features.impersonation = true;
            keyring(config);
        },
        move |provider| {
            if !say {
                return provider;
            }

            provider.allow_impersonation_when(|impersonator: &User, user: &User| {
                impersonator.email.starts_with("admin") && !user.email.starts_with("admin")
            })
        },
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post(START, start);
            route.post(
                "/admin/users/{user}/impersonate-unregistered",
                start_unregistered,
            );
            route.delete("/admin/impersonation", stop);
            route.delete("/admin/impersonation/regardless", stop_regardless);
            route.get("/admin/users/{user}/refusal", refusal);
        });
    })
}

fn configured(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    envs: Vec<(&'static str, &'static str)>,
) -> Application {
    let app = builder(keyring, true).with_envs(envs).create();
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

/// The start route takes the session lock, as `->block()` would have it.
fn blocking() -> Application {
    configured(
        |config| config.sessions.block = vec![(Method::POST, START.to_owned())],
        Vec::new(),
    )
}

/// Starting asks nothing of the session, so a test can reach what comes
/// after.
fn asks_nothing() -> Application {
    configured(
        |config| {
            config.impersonation.requires_aal2 = false;
            config.impersonation.fresh_for = None;
        },
        Vec::new(),
    )
}

/// With bearer tokens on, and starting asking what it asks by default.
fn over_bearer() -> Application {
    configured(|config| config.features.bearer_tokens = true, Vec::new())
}

fn without_the_feature() -> Application {
    let app = builder(|config| config.features.impersonation = false, true).create();
    app.freeze_second();
    app
}

fn without_a_say() -> Application {
    let app = builder(|_| {}, false).create();
    app.freeze_second();
    app
}

async fn find(request: &Request) -> laravel::Result<User> {
    let id: i64 = request.route_as("user")?;

    Users
        .find(&id)
        .await?
        .ok_or_else(|| laravel::abort_with(404, "No such user."))
}

/// The application's own start, behind nothing but the `web` group,
/// answering why Keyring refused.
async fn start(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    let user = find(&request).await?;

    match impersonate(&auth, &session, &request, &user).await {
        Ok(ImpersonationStart::Started) => Ok(Json(json!({ "started": user.id })).into_response()),
        Ok(ImpersonationStart::StepUp(answer)) => Ok(answer),
        Ok(other) => unreachable!("unexpected ImpersonationStart: {other:?}"),
        Err(error) => match error.downcast_ref::<ImpersonationRefused>() {
            Some(refused) => Ok(
                Response::new(Json(json!({ "refused": refused.reason().key() })))
                    .with_status(StatusCode::FORBIDDEN),
            ),
            None => Err(error),
        },
    }
}

/// The same, from a session that has lost its record, as one an
/// application signed in some other way could have.
async fn start_unregistered(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    session.forget("keyring.session");

    start(auth, session, request).await
}

/// The application's own stop: who came back, or `null` when the browser
/// was signed out. Back already, it says so.
async fn stop(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    if !impersonation::active(&session) {
        return Ok(Json(json!({ "back": "already" })).into_response());
    }

    stop_regardless(auth, session, request).await
}

/// A stop that doesn't look first.
async fn stop_regardless(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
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

fn copy_of<'a>(app: &'a Application, browser: &Browser<'_>) -> Browser<'a> {
    let mut copy = Browser::new(app, "Admin's browser");
    for (name, value) in browser.cookies() {
        copy.hold(&name, &value);
    }
    copy
}

fn start_uri(id: i64) -> String {
    format!("/admin/users/{id}/impersonate")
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
    .select()
    .await?;

    rows.iter()
        .map(|row| Ok(row.try_get::<Value>("meta")?["reason"].clone()))
        .collect()
}

#[laravel::test(app = over_bearer)]
async fn a_bearer_request_is_refused_before_it_is_asked_to_step_up(
    app: Application,
) -> laravel::Result<()> {
    let admin = user(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let bearer = |request: laravel::testing::TestRequest| {
        request
            .header("accept", "application/json")
            .header("sec-fetch-site", "cross-site")
    };

    // A password alone: not AAL2, so a cookie session would be asked to
    // add a second factor first.
    let guest = bearer(app.get("/login"))
        .header("keyring-session", "bearer")
        .await;
    let guest = guest.header("keyring-session-token").expect("a token");
    let signed_in = bearer(app.post("/login"))
        .header("authorization", format!("Bearer {guest}"))
        .json(json!({ "email": ADMIN, "password": PASSWORD }))
        .await;
    signed_in.assert_ok();
    let token = signed_in.header("keyring-session-token").expect("a token");

    bearer(app.post(start_uri(taylor)))
        .header("authorization", format!("Bearer {token}"))
        .json(json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "bearer");
    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("bearer")]
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_applications_own_route_starts_and_stops_an_impersonation(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    browser
        .post(&start_uri(taylor), json!({}))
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
async fn a_stop_with_nobody_being_impersonated_is_an_error(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;

    browser
        .delete("/admin/impersonation/regardless")
        .await
        .assert_status(500);
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_admin_with_no_second_factor_is_sent_to_enroll_and_nothing_starts(
    app: Application,
) -> laravel::Result<()> {
    let admin = user(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let mut browser = Browser::new(&app, "Admin's browser");
    browser.sign_in(ADMIN, PASSWORD).await.assert_ok();

    browser
        .post(&start_uri(taylor), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first");

    assert!(reasons(admin, "impersonation_started").await?.is_empty());
    browser
        .get("/user/sessions")
        .await
        .assert_json_path("sessions.0.impersonated", false);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_admin_whose_verification_is_stale_is_sent_to_confirm_and_nothing_starts(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    app.travel(Duration::from_secs(16 * 60));

    browser
        .post(&start_uri(taylor), json!({}))
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    assert!(reasons(admin, "impersonation_started").await?.is_empty());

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
        .post(&start_uri(other), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "not_allowed");

    // A second start while impersonating, logged on the admin.
    browser
        .post(&start_uri(taylor), json!({}))
        .await
        .assert_ok();
    browser
        .post(&start_uri(jess), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "impersonating");

    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("not_allowed"), json!("impersonating")]
    );

    Ok(())
}

#[laravel::test(app = without_the_feature)]
async fn with_the_feature_off_the_refusal_is_disabled(app: Application) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    let mut browser = signed_in_admin(&app, ADMIN).await?;

    browser
        .get(&format!("/admin/users/{taylor}/refusal"))
        .await
        .assert_json_path("refusal", "disabled")
        .assert_json_path("allows", false);

    Ok(())
}

#[laravel::test(app = without_a_say)]
async fn without_a_say_the_refusal_is_no_callback(app: Application) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    let mut browser = signed_in_admin(&app, ADMIN).await?;

    browser
        .get(&format!("/admin/users/{taylor}/refusal"))
        .await
        .assert_json_path("refusal", "no_callback");

    Ok(())
}

#[laravel::test(app = asks_nothing)]
async fn a_session_with_no_record_is_refused_as_unregistered(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    browser
        .post(
            &format!("/admin/users/{taylor}/impersonate-unregistered"),
            json!({}),
        )
        .await
        .assert_status(403)
        .assert_json_path("refused", "unregistered");

    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("unregistered")]
    );

    Ok(())
}

/// A session left as a request sent alongside a start, and finishing after
/// it, writes it back: with the `cookie` driver, the cookie from before the
/// start. It's refused once, which ends the impersonation it can't reach,
/// and isn't locked out after.
#[laravel::test(app = cookie_sessions)]
async fn what_a_request_sent_alongside_a_start_writes_back_isnt_locked_out(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let jess = user(JESS).await?;
    let mut written_back = copy_of(&app, &browser);

    browser
        .post(&start_uri(taylor), json!({}))
        .await
        .assert_ok();

    written_back
        .post(&start_uri(jess), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("refused", "impersonating");
    assert!(reasons(jess, "impersonation_started").await?.is_empty());

    // The impersonation it couldn't reach has ended, here with nobody left
    // holding it (whoever did would go back on their next request).
    let taylors = taylor.to_string();
    let running = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE user_id = {taylors} AND revoked_at IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(running, Some(0));
    drop(browser);

    written_back
        .post(&start_uri(jess), json!({}))
        .await
        .assert_ok()
        .assert_json_path("started", jess);
    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("impersonating")]
    );

    Ok(())
}

#[laravel::test(app = cookie_sessions)]
async fn keyrings_own_route_refuses_a_copy_from_before_a_start_too(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let jess = user(JESS).await?;
    let mut copy = copy_of(&app, &browser);

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_ok();
    copy.post(&format!("/impersonate/{jess}"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonation-refused");

    assert_eq!(
        reasons(admin, "impersonation_refused").await?,
        [json!("impersonating")]
    );
    assert!(reasons(jess, "impersonation_started").await?.is_empty());

    Ok(())
}

#[laravel::test(app = blocking)]
async fn a_route_listed_in_sessions_block_waits_for_the_session_lock(
    app: Application,
) -> laravel::Result<()> {
    let browser = signed_in_admin(&app, ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let id = browser.session_cookie();

    let lock = cache::lock(&format!("session:{id}"), Duration::from_secs(10))?;
    assert!(lock.acquire().await?);
    let started = Instant::now();

    let cookies = browser.cookies();
    let starting = async {
        let mut request = app
            .post(start_uri(taylor))
            .header("accept", "application/json")
            .json(json!({}));
        for (name, value) in &cookies {
            request = request.cookie(name, value);
        }
        let answer = request.await;

        (answer, started.elapsed())
    };
    let other_request = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        lock.release().await
    };

    let ((answer, answered_after), released) = tokio::join!(starting, other_request);

    assert!(released?);
    answer.assert_ok();
    assert!(answered_after >= Duration::from_millis(300));

    Ok(())
}

#[laravel::test(app = blocking)]
async fn two_starts_sent_at_once_on_a_blocked_route_take_turns(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let taylor = user(TAYLOR).await?;
    let jess = user(JESS).await?;
    let mut alongside = copy_of(&app, &browser);

    let (taylor_uri, jess_uri) = (start_uri(taylor), start_uri(jess));
    let (first, second) = tokio::join!(
        browser.post(&taylor_uri, json!({})),
        alongside.post(&jess_uri, json!({})),
    );
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();

    // The second reads the session the first left: the old ID's data is
    // gone, so it's a guest there, and writes nothing of the admin's back.
    assert_eq!(statuses, [200, 401]);
    let started = reasons(taylor, "impersonation_started").await?.len()
        + reasons(jess, "impersonation_started").await?.len();
    assert_eq!(started, 1, "only one of them started");

    Ok(())
}

#[laravel::test(app = app)]
async fn a_start_that_cant_take_the_admins_lock_fails_and_starts_nothing(
    app: Application,
) -> laravel::Result<()> {
    use sha2::{Digest, Sha256};

    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let admin = id_of(ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    let key = format!(
        "keyring:sessions:{}",
        hex::encode(Sha256::digest(format!(
            "{}|{admin}",
            support::session_user_type()
        )))
    );
    let lock = cache::lock(&key, Duration::from_secs(30))?;
    assert!(lock.acquire().await?);

    browser
        .post(&start_uri(taylor), json!({}))
        .await
        .assert_status(500);
    lock.release().await?;

    assert!(reasons(admin, "impersonation_started").await?.is_empty());
    browser
        .get("/user/sessions")
        .await
        .assert_json_path("sessions.0.impersonated", false);

    Ok(())
}

#[laravel::test(app = ends_on_lapse)]
async fn a_stop_with_nothing_to_go_back_to_signs_out_and_says_nobody_came_back(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_admin(&app, ADMIN).await?;
    let taylor = user(TAYLOR).await?;

    browser
        .post(&start_uri(taylor), json!({}))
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
        .post(&start_uri(taylor), json!({}))
        .await
        .assert_status(401);

    Ok(())
}
