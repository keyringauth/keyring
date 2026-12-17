//! Impersonation: what the contract suite can't reach over HTTP, or only
//! with hooks of its own, such as the application changing its mind about
//! who may impersonate whom while it runs.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::AuthorizesImpersonation;
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, totp, user};

const ADMIN: &str = "admin@example.test";
const TAYLOR: &str = "taylor@example.test";

/// Anyone at `admin@` may impersonate anyone else. The admin's row says
/// when the application changes its mind, as its own lookup would: a
/// remember token of `deny` turns them down, and `fail` fails, as a roles
/// table that's gone would. Each test has a database of its own.
struct Admins;

impl AuthorizesImpersonation<User> for Admins {
    async fn allows(&self, impersonator: &User, user: &User) -> laravel::Result<bool> {
        match impersonator.remember_token.as_deref() {
            Some("fail") => Err(laravel::Error::msg("the roles table is gone")),
            Some("deny") => Ok(false),
            _ => Ok(impersonator.email.starts_with("admin@") && !user.email.starts_with("admin@")),
        }
    }
}

/// Have the application change its mind about the admin: `deny` or `fail`.
async fn decide(token: &str) -> laravel::Result<()> {
    db::query!("UPDATE users SET remember_token = {token} WHERE email = {ADMIN}")
        .update()
        .await?;

    Ok(())
}

fn configured(keyring: impl FnOnce(&mut laravel_keyring::KeyringConfig) + 'static) -> Application {
    configured_with(keyring, Vec::new())
}

fn configured_with(
    keyring: impl FnOnce(&mut laravel_keyring::KeyringConfig) + 'static,
    envs: Vec<(&'static str, &'static str)>,
) -> Application {
    let app = support::configure_with(
        move |config| {
            config.features.impersonation = true;
            keyring(config);
        },
        |provider| provider.allow_impersonation_when(Admins),
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/banner", banner);
            route.post("/own/sign-out", own_sign_out);
            route.post("/own/keyring-sign-out", keyring_sign_out);
            route.any("/own/any-method", own_sign_out);
        });
    })
    .with_envs(envs)
    .create();
    app.freeze_second();
    app
}

fn app() -> Application {
    configured(|_| {})
}

/// A sign out of the application's own.
async fn own_sign_out(
    auth: laravel::auth::Auth<User>,
) -> laravel::Result<laravel::http::StatusCode> {
    auth.logout().await?;

    Ok(laravel::http::StatusCode::NO_CONTENT)
}

/// Keyring's sign out, called by a route of the application's own.
async fn keyring_sign_out(
    auth: laravel::auth::Auth<User>,
    session: Session,
    request: laravel::http::Request,
) -> laravel::Result<laravel::http::StatusCode> {
    laravel_keyring::Sessions::<support::Users>::sign_out(&auth, &session, &request, false).await?;

    Ok(laravel::http::StatusCode::NO_CONTENT)
}

/// What a page would share for a banner.
async fn banner(session: Session) -> laravel::Result<laravel::http::Json<Value>> {
    let impersonator = laravel_keyring::impersonation::impersonator::<User>(&session).await?;

    Ok(laravel::http::Json(json!({
        "active": laravel_keyring::impersonation::active(&session),
        "banner": laravel_keyring::impersonation::banner(&session),
        "impersonator": impersonator.map(|user| user.id),
    })))
}

/// An admin with an authenticator app, signed in with both.
async fn admin(app: &Application) -> laravel::Result<Browser<'_>> {
    signed_in_admin(app, false).await
}

/// The same, ticking "remember me" as they sign in.
async fn remembered_admin(app: &Application) -> laravel::Result<Browser<'_>> {
    signed_in_admin(app, true).await
}

async fn signed_in_admin(app: &Application, remember: bool) -> laravel::Result<Browser<'_>> {
    let id = user(ADMIN).await?;
    totp(id, MORPH_CLASS).await?;

    let mut browser = Browser::new(app, "Admin's browser");
    browser
        .post(
            "/login",
            json!({ "email": ADMIN, "password": PASSWORD, "remember": remember }),
        )
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    Ok(browser)
}

/// The admin, impersonating Taylor. Returns Taylor's ID.
async fn impersonating<'a>(app: &'a Application) -> laravel::Result<(Browser<'a>, i64)> {
    start(admin(app).await?).await
}

/// The admin who ticked "remember me", impersonating Taylor.
async fn remembered_impersonating<'a>(app: &'a Application) -> laravel::Result<(Browser<'a>, i64)> {
    start(remembered_admin(app).await?).await
}

async fn start(mut browser: Browser<'_>) -> laravel::Result<(Browser<'_>, i64)> {
    let taylor = user(TAYLOR).await?;

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_ok()
        .assert_json_path("status", "impersonation-started")
        .assert_header("clear-site-data", "\"storage\"");

    Ok((browser, taylor))
}

/// The `meta` of the entries of this type on the account, oldest first.
async fn logged(id: i64, kind: &str) -> laravel::Result<Vec<Value>> {
    let rows = db::query!(
        "SELECT meta FROM keyring_events WHERE authenticatable_id = {id} AND type = {kind}
        ORDER BY id"
    )
    .select()
    .await?;

    Ok(rows
        .iter()
        // PostgreSQL hands `meta` back as JSON, and the others as text.
        .map(
            |row| match row.try_get::<Option<Value>>("meta").ok().flatten() {
                Some(Value::String(meta)) => serde_json::from_str(&meta).unwrap_or(Value::Null),
                Some(meta) => meta,
                None => Value::Null,
            },
        )
        .collect())
}

async fn id_of(email: &str) -> laravel::Result<i64> {
    Ok(db::query!("SELECT id FROM users WHERE email = {email}")
        .scalar::<i64>()
        .await?
        .expect("the user"))
}

fn assert_back(answer: &laravel::testing::TestResponse) {
    answer
        .assert_status(409)
        .assert_json_path("status", "impersonation-ended")
        .assert_header("clear-site-data", "\"storage\"");
}

fn assert_signed_out(answer: &laravel::testing::TestResponse) {
    answer
        .assert_status(401)
        .assert_json_path("status", "signed-out")
        .assert_header("clear-site-data", "\"cache\", \"storage\"");
}

#[laravel::test(app = app)]
async fn a_banner_says_who_is_impersonating_and_until_when(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;
    let admin = id_of(ADMIN).await?;

    let answer = browser.get("/banner").await;

    answer
        .assert_ok()
        .assert_json_path("active", true)
        .assert_json_path("impersonator", admin);
    let banner = &answer.json()["banner"];
    assert_eq!(
        banner["impersonator"],
        json!({ "id": admin.to_string(), "name": ADMIN })
    );
    assert_eq!(banner["stopUrl"], json!(laravel::url::to("/impersonate")));
    assert!(banner["startedAt"].as_str().unwrap().ends_with("+00:00"));
    assert!(banner["expiresAt"].as_str().unwrap() > banner["startedAt"].as_str().unwrap());

    browser
        .delete("/impersonate")
        .await
        .assert_ok()
        .assert_header("clear-site-data", "\"storage\"");
    browser
        .get("/banner")
        .await
        .assert_json_path("active", false)
        .assert_json_path("banner", Value::Null)
        .assert_json_path("impersonator", Value::Null);

    Ok(())
}

#[laravel::test(app = app)]
async fn it_ends_back_to_the_admin_once_the_application_no_longer_allows_it(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;

    decide("deny").await?;

    assert_back(browser.get("/user/sessions").await);
    let sessions = browser.get("/user/sessions").await.json()["sessions"].clone();
    assert_eq!(sessions[0]["impersonated"], false);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0]["reason"],
        "revoked"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_that_fails_while_it_runs_counts_as_a_no(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;

    decide("fail").await?;

    assert_back(browser.get("/user/sessions").await);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0]["returned"],
        true
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_answer_that_fails_before_it_starts_is_an_error_starting_nothing(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let taylor = user(TAYLOR).await?;
    decide("fail").await?;

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(500);

    decide("allow").await?;
    let sessions = browser.get("/user/sessions").await.json()["sessions"].clone();
    assert_eq!(sessions[0]["impersonated"], false);
    assert!(logged(taylor, "impersonation_started").await?.is_empty());

    Ok(())
}

fn without_a_say() -> Application {
    let app = support::configure(|config| config.features.impersonation = true).create();
    app.freeze_second();
    app
}

#[laravel::test(app = without_a_say)]
async fn nobody_may_until_the_application_says_who(app: Application) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let taylor = user(TAYLOR).await?;
    let admin = id_of(ADMIN).await?;

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonation-refused");

    assert_eq!(
        logged(admin, "impersonation_refused").await?,
        [json!({ "reason": "no_callback", "user": taylor.to_string() })]
    );

    Ok(())
}

fn without_the_feature() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

#[laravel::test(app = without_the_feature)]
async fn the_routes_are_only_there_with_the_feature_on(app: Application) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let taylor = user(TAYLOR).await?;

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(404);
    browser.delete("/impersonate").await.assert_status(404);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_password_the_admin_changed_meanwhile_signs_out_on_the_way_back(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;
    let hash = laravel::hash::make("another password entirely").await?;
    let hash = hash.as_str();
    db::query!("UPDATE users SET password = {hash} WHERE email = {ADMIN}")
        .update()
        .await?;

    assert_signed_out(browser.get("/user/sessions").await);
    assert!(!browser.signed_in().await);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0]["reason"],
        "impersonator_session_ended"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_who_can_no_longer_be_loaded_signs_out(app: Application) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;
    let admin = id_of(ADMIN).await?;
    db::query!("DELETE FROM users WHERE id = {taylor}")
        .delete()
        .await?;

    assert_signed_out(browser.get("/user/sessions").await);
    assert!(!browser.signed_in().await);
    // On the admin's account alone: the user is gone.
    assert_eq!(
        logged(admin, "impersonation_ended").await?[0]["reason"],
        "lost"
    );

    // Their parked session ended with it. The column is text, as the PHP
    // package's sessions table keeps any key.
    let admin = admin.to_string();
    let open = db::query!(
        "SELECT COUNT(*) FROM keyring_sessions WHERE user_id = {admin} AND revoked_at IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(open, Some(0));

    Ok(())
}

fn ends_on_lapse() -> Application {
    configured(|config| config.sessions.end_on_lapse = true)
}

#[laravel::test(app = ends_on_lapse)]
async fn an_admin_who_signed_in_above_aal1_is_signed_out_where_sessions_end_with_their_level(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;

    assert_signed_out(browser.delete("/impersonate").await);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0],
        json!({
            "impersonator": id_of(ADMIN).await?.to_string(),
            "user": taylor.to_string(),
            "reason": "impersonator_session_ended",
            "returned": false,
            "role": "impersonated",
        })
    );

    Ok(())
}

fn long_and_idle() -> Application {
    configured(|config| {
        config.impersonation.lifetime = Duration::from_secs(3 * 60 * 60);
        config.sessions.idle = Duration::from_secs(30 * 60);
    })
}

#[laravel::test(app = long_and_idle)]
async fn the_admins_own_session_doesnt_idle_out_while_they_are_busy(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;

    for _ in 0..3 {
        app.travel(Duration::from_secs(20 * 60));
        browser.get("/user/sessions").await.assert_ok();
    }

    browser
        .delete("/impersonate")
        .await
        .assert_ok()
        .assert_json_path("status", "impersonation-ended");

    Ok(())
}

fn hidden() -> Application {
    configured(|config| {
        config.impersonation.show_in_sessions = false;
        config.impersonation.show_in_activity = false;
    })
}

#[laravel::test(app = hidden)]
async fn it_can_be_left_out_of_the_users_sessions_and_activity(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;
    app.travel(Duration::from_secs(30));
    let mut own = Browser::new(&app, "Taylor's browser");
    own.sign_in(TAYLOR, PASSWORD).await.assert_ok();

    let listed = own.get("/user/sessions").await.json()["sessions"].clone();
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert_eq!(listed[0]["impersonated"], false);

    // The session asking still sees itself.
    let asking = browser.get("/user/sessions").await.json()["sessions"].clone();
    assert!(
        asking
            .as_array()
            .unwrap()
            .iter()
            .any(|session| session["current"] == true && session["impersonated"] == true)
    );

    let user = User {
        id: taylor,
        email: TAYLOR.into(),
        password: None,
        remember_token: None,
    };
    let activity: Vec<String> = laravel_keyring::security_log::activity(&user, 50)
        .await?
        .into_iter()
        .map(|event| event.event_type)
        .collect();
    assert!(!activity.contains(&"impersonation_started".to_owned()));
    // Still written.
    assert_eq!(logged(taylor, "impersonation_started").await?.len(), 1);

    // Signing out everywhere else still ends it.
    app.travel(Duration::from_secs(30));
    own.delete("/user/sessions").await.assert_ok();
    assert_back(browser.get("/user/sessions").await);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_users_remember_token_is_left_alone_when_signing_out_while_impersonating(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;
    db::query!("UPDATE users SET remember_token = 'tayl0r' WHERE id = {taylor}")
        .update()
        .await?;

    browser.post("/logout", json!({})).await.assert_status(204);

    let token = db::query!("SELECT remember_token FROM users WHERE id = {taylor}")
        .scalar::<String>()
        .await?;
    assert_eq!(token.as_deref(), Some("tayl0r"));
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_fresh_verification_of_the_apps_own_is_refused_while_impersonating(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;

    browser
        .get("/danger")
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonating");

    Ok(())
}

#[laravel::test(app = app)]
async fn an_assurance_level_of_the_apps_own_is_refused_while_impersonating(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;

    browser
        .get("/aal2")
        .await
        .assert_status(403)
        .assert_json_path("status", "impersonating");

    Ok(())
}

/// Laravel for Rust's remember cookie, which a remembered admin's browser holds
/// throughout.
const REMEMBER_WEB: &str = "remember_web";

async fn remember_token(email: &str) -> laravel::Result<Option<String>> {
    Ok(
        db::query!("SELECT remember_token FROM users WHERE email = {email}")
            .scalar::<Option<String>>()
            .await?
            .flatten(),
    )
}

#[laravel::test(app = app)]
async fn signing_out_while_impersonating_takes_back_the_remember_cookie_and_changes_no_token(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = remembered_impersonating(&app).await?;
    assert!(browser.cookie(REMEMBER_WEB).is_some());
    let token = remember_token(ADMIN).await?;
    assert!(token.is_some());

    browser.post("/logout", json!({})).await.assert_status(204);

    assert!(browser.cookie(REMEMBER_WEB).is_none());
    assert_eq!(remember_token(ADMIN).await?, token);
    assert_eq!(remember_token(TAYLOR).await?, None);
    // A plain guest from here: nothing brings either account back.
    browser
        .get("/user/sessions")
        .await
        .assert_status(401)
        .assert_json_missing_path("status");
    assert!(!browser.signed_in().await);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0]["reason"],
        "signed_out"
    );

    Ok(())
}

/// Sign out at `path` while impersonating, with the registry failing as the
/// impersonation's own record is ended: the browser's cookies are the
/// admin's, so the user's remember token isn't changed in the record's
/// place, as it is for a browser signed out alone.
async fn signs_out_without_changing_the_users_token(
    app: &Application,
    path: &str,
) -> laravel::Result<()> {
    let (mut browser, taylor) = remembered_impersonating(app).await?;
    db::query!("UPDATE users SET remember_token = 'tayl0r' WHERE id = {taylor}")
        .update()
        .await?;
    let token = remember_token(ADMIN).await?;
    assert!(token.is_some());

    // The admin's parked record, which has no impersonator, still ends.
    support::refuse_sessions(
        "fail_end",
        "UPDATE",
        "NEW.end_reason = 'logged_out' AND NEW.impersonator_id IS NOT NULL",
    )
    .await?;

    browser.post(path, json!({})).await.assert_server_error();

    support::accept_sessions("fail_end").await?;

    assert_eq!(remember_token(TAYLOR).await?.as_deref(), Some("tayl0r"));
    assert_eq!(remember_token(ADMIN).await?, token);
    // Signed out all the same, and the impersonation's record is the only
    // one left open.
    assert!(browser.cookie(REMEMBER_WEB).is_none());
    assert!(!browser.signed_in().await);
    let open = db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(open, Some(1));

    Ok(())
}

#[laravel::test(app = app)]
async fn signing_out_while_impersonating_leaves_the_users_token_when_the_record_cant_be_ended(
    app: Application,
) -> laravel::Result<()> {
    signs_out_without_changing_the_users_token(&app, "/logout").await
}

#[laravel::test(app = app)]
async fn keyrings_sign_out_while_impersonating_leaves_the_users_token_when_the_record_cant_be_ended(
    app: Application,
) -> laravel::Result<()> {
    signs_out_without_changing_the_users_token(&app, "/own/keyring-sign-out").await
}

// The user changing their password elsewhere: Laravel for Rust's guard lets the
// user go, as it does every session from before the change, which is the
// impersonation's session ending, so the admin goes back, as in the PHP
// package. The guard takes Laravel for Rust's remember cookie back as it lets
// the user go, which Keyring can't stop: the admin keeps their
// `remembered_session`, which moves with their record, but not the cookie
// that would sign them back in once their session runs out.
#[laravel::test(app = app)]
async fn the_user_changing_their_password_sends_the_admin_back(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = remembered_impersonating(&app).await?;
    let held = browser.cookie("remembered_session").map(str::to_owned);
    let hash = laravel::hash::make("a brand new password for taylor").await?;
    let hash = hash.as_str();
    db::query!("UPDATE users SET password = {hash} WHERE id = {taylor}")
        .update()
        .await?;

    assert_back(browser.get("/user/sessions").await);

    let sessions = browser.get("/user/sessions").await.json()["sessions"].clone();
    assert_eq!(sessions[0]["impersonated"], false);
    assert_eq!(sessions[0]["remembered"], true);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0],
        json!({
            "impersonator": id_of(ADMIN).await?.to_string(),
            "user": taylor.to_string(),
            "reason": "revoked",
            "returned": true,
            "role": "impersonated",
        })
    );
    assert!(browser.cookie("remembered_session").is_some());
    assert_ne!(
        browser.cookie("remembered_session").map(str::to_owned),
        held
    );
    // The difference from the PHP package.
    assert!(browser.cookie(REMEMBER_WEB).is_none());

    Ok(())
}

/// Whether the answer sets the cookie with this name.
fn sets_cookie(answer: &laravel::testing::TestResponse, name: &str) -> bool {
    answer.headers().get_all("set-cookie").iter().any(|header| {
        header
            .to_str()
            .unwrap_or_default()
            .starts_with(&format!("{name}="))
    })
}

/// Sessions kept in their cookie, so a copy of one is the whole session.
fn cookie_sessions() -> Application {
    configured_with(|_| {}, vec![("SESSION_DRIVER", "cookie")])
}

/// Claim the end of the impersonation the browser is on as another request
/// would, holding `claim`, once it's over.
async fn end_claimed_elsewhere(
    app: &Application,
    browser: &mut Browser<'_>,
    claim: Value,
) -> laravel::Result<()> {
    use hmac::{Hmac, KeyInit, Mac};

    let sessions = browser.get("/user/sessions").await.json();
    let handle = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["current"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, encrypter.keys().next().unwrap())
        .expand(b"keyring:impersonation-ends", &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(handle.as_bytes());
    let key = format!(
        "keyring:impersonation-ended:{}",
        hex::encode(mac.finalize().into_bytes())
    );

    app.travel(Duration::from_secs(61 * 60));
    laravel::cache::add(&key, claim, Duration::from_secs(24 * 60 * 60)).await?;

    Ok(())
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// A request that lost the end of the impersonation to a claim holding what
/// `claim` makes of the time the impersonation ended, which is signed out on
/// a new session, as before.
async fn signed_out_on_a_new_session_after(
    app: &Application,
    claim: impl FnOnce(i64) -> Value,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(app).await?;
    let claim = claim(now() + 61 * 60);
    end_claimed_elsewhere(app, &mut browser, claim).await?;

    let answer = browser.get("/user/sessions").await;

    assert_signed_out(answer);
    assert!(sets_cookie(answer, &laravel::config().session.cookie));

    Ok(())
}

// Not a time a request could have claimed it at, or one long before this
// request was sent: signed out on a new session, as before.
#[laravel::test(app = cookie_sessions)]
async fn a_request_that_lost_the_end_to_a_claim_of_an_older_version_is_signed_out_on_a_new_session(
    app: Application,
) -> laravel::Result<()> {
    signed_out_on_a_new_session_after(&app, |_| json!(true)).await
}

#[laravel::test(app = cookie_sessions)]
async fn a_request_that_lost_the_end_to_a_claim_that_isnt_a_time_is_signed_out_on_a_new_session(
    app: Application,
) -> laravel::Result<()> {
    signed_out_on_a_new_session_after(&app, |_| json!("soon")).await
}

#[laravel::test(app = cookie_sessions)]
async fn a_request_that_lost_the_end_to_a_claim_ahead_of_the_clock_is_signed_out_on_a_new_session(
    app: Application,
) -> laravel::Result<()> {
    signed_out_on_a_new_session_after(&app, |now| json!(now + 60)).await
}

#[laravel::test(app = cookie_sessions)]
async fn a_request_sent_long_after_the_claim_is_signed_out_on_a_new_session(
    app: Application,
) -> laravel::Result<()> {
    signed_out_on_a_new_session_after(&app, |now| json!(now - 30)).await
}

// A sign out signs out, whatever ended the impersonation on its way.
#[laravel::test(app = app)]
async fn a_sign_out_signs_out_rather_than_going_back_when_the_impersonation_is_over_by_then(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = impersonating(&app).await?;
    app.travel(Duration::from_secs(61 * 60));

    assert_signed_out(browser.post("/logout", json!({})).await);

    browser.get("/user/sessions").await.assert_status(401);
    let ended = logged(taylor, "impersonation_ended").await?;
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0]["reason"], "signed_out");

    Ok(())
}

fn own_sign_out_listed() -> Application {
    configured(|keyring| keyring.impersonation.sign_out_routes = vec!["/own/*".to_owned()])
}

// A route of the application's own in `impersonation.sign_out_routes` signs
// out as Keyring's `POST /logout` does.
#[laravel::test(app = own_sign_out_listed)]
async fn a_route_of_the_applications_own_in_sign_out_routes_signs_out_rather_than_going_back(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;
    app.travel(Duration::from_secs(61 * 60));

    assert_signed_out(browser.post("/own/sign-out", json!({})).await);

    browser.get("/user/sessions").await.assert_status(401);

    Ok(())
}

/// Send a request with this method to a listed path once the impersonation
/// is over, and whether it signed the browser out rather than going back.
async fn own_sign_out_with(
    app: &Application,
    method: laravel::http::Method,
) -> laravel::Result<bool> {
    let (mut browser, _) = impersonating(app).await?;
    app.travel(Duration::from_secs(61 * 60));

    let status = browser
        .send(app.request(method, "/own/any-method").json(json!({})))
        .await
        .status();
    let signed_out = browser.get("/user/sessions").await.status() == 401;
    assert_eq!(status, if signed_out { 401 } else { 409 });

    Ok(signed_out)
}

// Any method but GET, HEAD and OPTIONS signs out on a listed path.
#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_signs_out_on_post(app: Application) -> laravel::Result<()> {
    assert!(own_sign_out_with(&app, laravel::http::Method::POST).await?);
    Ok(())
}

#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_signs_out_on_put(app: Application) -> laravel::Result<()> {
    assert!(own_sign_out_with(&app, laravel::http::Method::PUT).await?);
    Ok(())
}

#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_signs_out_on_patch(app: Application) -> laravel::Result<()> {
    assert!(own_sign_out_with(&app, laravel::http::Method::PATCH).await?);
    Ok(())
}

#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_signs_out_on_delete(app: Application) -> laravel::Result<()> {
    assert!(own_sign_out_with(&app, laravel::http::Method::DELETE).await?);
    Ok(())
}

// A page load under a listed path goes back, as one anywhere else does.
#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_goes_back_on_get(app: Application) -> laravel::Result<()> {
    assert!(!own_sign_out_with(&app, laravel::http::Method::GET).await?);
    Ok(())
}

#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_goes_back_on_head(app: Application) -> laravel::Result<()> {
    assert!(!own_sign_out_with(&app, laravel::http::Method::HEAD).await?);
    Ok(())
}

#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_goes_back_on_options(app: Application) -> laravel::Result<()> {
    assert!(!own_sign_out_with(&app, laravel::http::Method::OPTIONS).await?);
    Ok(())
}

// A listed path counts only when one of the application's routes matched
// it, as the PHP package needs a named route: a POST nothing answers under
// `/own/*` doesn't sign out. (The web middleware doesn't run without a
// matched route, so this holds without `signs_out()` checking too; the
// unit test in `src/impersonation.rs` covers that check.)
#[laravel::test(app = own_sign_out_listed)]
async fn a_listed_path_no_route_matched_doesnt_sign_out(app: Application) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;
    app.travel(Duration::from_secs(61 * 60));

    let status = browser.post("/own/nowhere", json!({})).await.status();

    assert_eq!(status, 404);
    assert_back(browser.get("/user/sessions").await);
    Ok(())
}

// One that isn't listed goes back, as any request finding it over does.
#[laravel::test(app = app)]
async fn a_route_of_the_applications_own_not_in_sign_out_routes_goes_back(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;
    app.travel(Duration::from_secs(61 * 60));

    assert_back(browser.post("/own/sign-out", json!({})).await);

    browser.get("/user/sessions").await.assert_ok();

    Ok(())
}

// Another request of the browser's ended it just before, and went back to
// the admin: the browser may keep that one's session cookie, so the
// session it went back to ends too.
#[laravel::test(app = cookie_sessions)]
async fn a_sign_out_that_lost_the_end_signs_out_the_session_another_request_went_back_to(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;
    let mut copy = Browser::new(&app, "Admin's browser");
    for (name, value) in browser.cookies() {
        copy.hold(&name, &value);
    }
    app.travel(Duration::from_secs(61 * 60));
    assert_back(browser.get("/user/sessions").await);

    assert_signed_out(copy.post("/logout", json!({})).await);

    browser.get("/user/sessions").await.assert_status(401);

    Ok(())
}

// A browser that never got the other request's answer isn't left on a
// session that keeps ending.
#[laravel::test(app = cookie_sessions)]
async fn a_copy_sent_long_after_another_request_ended_it_is_signed_out_on_a_new_session(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, _) = impersonating(&app).await?;
    let mut copy = Browser::new(&app, "Admin's browser");
    for (name, value) in browser.cookies() {
        copy.hold(&name, &value);
    }
    browser.delete("/impersonate").await.assert_ok();

    app.travel(Duration::from_secs(30));
    let answer = copy.get("/user/sessions").await;

    assert_signed_out(answer);
    assert!(sets_cookie(answer, &laravel::config().session.cookie));

    Ok(())
}

#[laravel::test(app = cookie_sessions)]
async fn a_copy_that_finds_it_over_after_another_request_ended_it_leaves_it_to_that_one(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = remembered_impersonating(&app).await?;
    let mut copy = Browser::new(&app, "Admin's browser");
    for (name, value) in browser.cookies() {
        copy.hold(&name, &value);
    }

    browser.delete("/impersonate").await.assert_ok();

    // The copy still holds the impersonation, on a record that has ended.
    // Sent just after the stop, its answer could reach the browser after
    // the stop's: it gives it no session of its own, and doesn't clear the
    // cache, which Chromium waits on.
    let answer = copy.get("/user/sessions").await;
    answer
        .assert_status(401)
        .assert_json_path("status", "signed-out")
        .assert_header("clear-site-data", "\"storage\"");
    // Nothing of the browser's "remember me" is touched either: the other
    // request's answer is the one that counts.
    let session = laravel::config().session.cookie.clone();
    for name in ["remembered_session", session.as_str(), "XSRF-TOKEN"] {
        assert!(!sets_cookie(answer, name), "the copy's answer set {name}");
    }
    // Announced and logged once, by the stop, which went back.
    let ended = logged(taylor, "impersonation_ended").await?;
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0]["reason"], "stopped");
    browser
        .get("/user/sessions")
        .await
        .assert_ok()
        .assert_json_path("sessions.0.impersonated", false);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_start_whose_record_cant_be_saved_leaves_the_admin_where_they_were(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let taylor = user(TAYLOR).await?;
    support::refuse_sessions(
        "refuse_impersonation",
        "INSERT",
        "NEW.impersonator_id IS NOT NULL",
    )
    .await?;

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(500);

    browser
        .get("/user/sessions")
        .await
        .assert_ok()
        .assert_json_path("sessions.0.impersonated", false);
    assert!(logged(taylor, "impersonation_started").await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_start_that_cant_be_logged_takes_its_record_back(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let taylor = user(TAYLOR).await?;
    db::query!("DROP TABLE keyring_events").update().await?;

    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_status(500);

    browser
        .get("/user/sessions")
        .await
        .assert_ok()
        .assert_json_path("sessions.0.impersonated", false);
    let left =
        db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE impersonator_id IS NOT NULL")
            .scalar::<i64>()
            .await?;
    assert_eq!(left, Some(0));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_sign_out_that_cant_end_the_admins_session_still_signs_out_and_changes_their_token(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = remembered_impersonating(&app).await?;
    let admin = id_of(ADMIN).await?.to_string();
    let token = remember_token(ADMIN).await?;
    support::refuse_sessions(
        "keep_admins_session",
        "UPDATE",
        &format!("NEW.user_id = '{admin}' AND NEW.revoked_at IS NOT NULL"),
    )
    .await?;

    browser.post("/logout", json!({})).await.assert_status(500);

    support::accept_sessions("keep_admins_session").await?;
    // Signed out all the same, and the cookies that could bring the admin
    // back to the session that's still open no longer can.
    assert!(!browser.signed_in().await);
    assert_ne!(remember_token(ADMIN).await?, token);
    // Announced once, as it signed out.
    let ended = logged(taylor, "impersonation_ended").await?;
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0]["reason"], "signed_out");

    Ok(())
}

#[laravel::test(app = app)]
async fn an_id_nobody_has_is_refused_as_one_that_may_not_be_impersonated(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let admin = id_of(ADMIN).await?;
    let other_admin = user("admin@second.test").await?;

    let unknown = browser
        .post("/impersonate/999999", json!({}))
        .await
        .assert_status(403)
        .json();
    let unparsable = browser
        .post("/impersonate/abc", json!({}))
        .await
        .assert_status(403)
        .json();
    let refused = browser
        .post(&format!("/impersonate/{other_admin}"), json!({}))
        .await
        .assert_status(403)
        .json();

    // Nothing in the answer says which IDs have an account.
    assert_eq!(unknown, refused);
    assert_eq!(unparsable, refused);
    assert_eq!(
        refused,
        json!({ "status": "impersonation-refused", "message": "You can't sign in as that user." })
    );

    // The log says what happened, on the admin's account.
    assert_eq!(
        logged(admin, "impersonation_refused").await?,
        [
            json!({ "reason": "not_found", "user": "999999" }),
            json!({ "reason": "not_found", "user": "abc" }),
            json!({ "reason": "not_allowed", "user": other_admin.to_string() }),
        ]
    );

    // Still the admin, impersonating nobody.
    let banner = browser.get("/banner").await.json();
    assert_eq!(banner["active"], false);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_refused_start_from_a_page_is_a_403_page(app: Application) -> laravel::Result<()> {
    let mut browser = admin(&app).await?;
    let other_admin = user("admin@second.test").await?;

    let request = app.post(format!("/impersonate/{other_admin}"));
    let answer = browser.send_for_page(request).await;

    answer.assert_status(403);
    assert!(
        answer
            .text()
            .contains("You can&#039;t sign in as that user.")
            || answer.text().contains("You can't sign in as that user."),
        "{}",
        answer.text()
    );
    assert_eq!(browser.get("/banner").await.json()["active"], false);

    Ok(())
}

fn with_email_changes() -> Application {
    configured(|keyring| {
        keyring.features.email_changes = true;
        keyring.features.reset_passwords = true;
    })
}

/// An email change of the user's from `taylor@old.test`, applied a minute
/// ago, as the PHP package stores one, whose undo token is `revert-1`.
async fn applied_change(owner: i64) -> laravel::Result<String> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Digest;

    let at = |ago: i64| {
        laravel::time::tz::Offset::UTC.to_datetime(
            laravel::time::Timestamp::from_second(laravel::now().timestamp().as_second() - ago)
                .unwrap(),
        )
    };
    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, encrypter.keys().next().unwrap())
        .expand(b"keyring:reserved-addresses", &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(b"taylor@old.test");
    let hash = hex::encode(mac.finalize().into_bytes());

    let id = support::ulid_from_parts(1_800_000_000_001, 1);
    let value = laravel::crypt::encrypt_string(TAYLOR)?;
    let previous = laravel::crypt::encrypt_string("taylor@old.test")?;
    let confirm = hex::encode(sha2::Sha256::digest(b"confirm-1"));
    let revert = hex::encode(sha2::Sha256::digest(b"revert-1"));
    let (applied, created, signed_in) = (at(60), at(120), at(600));
    let (expires, until) = (at(120 - 24 * 60 * 60), at(60 - 7 * 24 * 60 * 60));

    db::query!(
        "INSERT INTO keyring_pending_changes
            (id, authenticatable_type, authenticatable_id, attribute, value, previous_value,
                previous_value_hash, confirm_token, current_token, revert_token,
                confirmed_at, applied_at, signed_in_at, expires_at, revertable_until,
                created_at, updated_at)
        VALUES ({id}, {MORPH_CLASS}, {owner}, 'email', {value}, {previous}, {hash},
            {confirm}, NULL, {revert}, {applied}, {applied}, {signed_in}, {expires},
            {until}, {created}, {created})"
    )
    .insert()
    .await?;

    Ok(id)
}

// The undo signs out every session of the user's, the impersonated one
// included. That's the session middleware's to end, as any impersonation
// whose record ended: signing the browser out on the spot would drop the
// admin's parked session with it.
#[laravel::test(app = with_email_changes)]
async fn the_users_undo_pressed_while_impersonating_sends_the_admin_back(
    app: Application,
) -> laravel::Result<()> {
    let (mut browser, taylor) = remembered_impersonating(&app).await?;
    let change = applied_change(taylor).await?;

    browser
        .post(
            &format!("/email-changes/{change}/revert"),
            json!({ "token": "revert-1" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "email-change-reverted");

    assert_back(browser.get("/user/sessions").await);

    let sessions = browser.get("/user/sessions").await.json()["sessions"].clone();
    assert_eq!(sessions[0]["impersonated"], false);
    assert_eq!(sessions[0]["remembered"], true);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0],
        json!({
            "impersonator": id_of(ADMIN).await?.to_string(),
            "user": taylor.to_string(),
            "reason": "revoked",
            "returned": true,
            "role": "impersonated",
        })
    );
    assert!(browser.cookie("remembered_session").is_some());

    Ok(())
}

static SETTLES: tokio::sync::Notify = tokio::sync::Notify::const_new();

fn resetting_late() -> Application {
    let app = support::configure_with(
        |config| {
            config.features.impersonation = true;
            config.features.reset_passwords = true;
        },
        |provider| {
            provider
                .allow_impersonation_when(Admins)
                .reset_user_passwords_using(crate::accounts::SavesLate(&SETTLES))
        },
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/banner", banner);
        });
    })
    .create();
    app.freeze_second();
    app
}

// Settling a mark ends every session of the user, one they're being
// impersonated in too: that browser goes back to the impersonator, with
// nothing left parked. The impersonation starts once the late write has
// landed, so only settling the mark ends it.
#[laravel::test(app = resetting_late)]
async fn settling_a_mark_sends_the_impersonator_back(app: Application) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    crate::accounts::php_reset_link(TAYLOR, 0).await?;
    Browser::new(&app, "Taylor's browser")
        .post(
            "/reset-password",
            crate::accounts::reset_form("saffron kettle orbit meadow"),
        )
        .await
        .assert_server_error();
    crate::accounts::land(&SETTLES, taylor).await?;

    let mut browser = admin(&app).await?;
    browser
        .post(&format!("/impersonate/{taylor}"), json!({}))
        .await
        .assert_ok();

    assert_back(browser.get("/user/sessions").await);
    browser
        .get("/banner")
        .await
        .assert_json_path("active", false);
    assert_eq!(logged(taylor, "password_reset").await?.len(), 1);
    assert_eq!(
        logged(taylor, "impersonation_ended").await?[0]["returned"],
        json!(true)
    );

    Ok(())
}
