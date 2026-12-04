//! `SessionAssurance`, the PHP package's class of the same name, read from
//! a route of the application's own: the level the session holds, what
//! counts toward a level, and everything it proved.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::http::{Json, Request};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::config::LevelTimeouts;
use laravel_keyring::{Assurance, SessionAssurance, Verification};
use serde_json::Value;

use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

/// AAL2 counts what was proved in the last ten minutes.
fn app() -> Application {
    let app = support::configure(|keyring| {
        keyring.sessions.levels.aal2 = LevelTimeouts {
            idle: None,
            absolute: Some(Duration::from_secs(10 * 60)),
        };
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/assurance", assurance);
        });
    })
    .create();
    app.freeze_second();
    app
}

fn factors(verifications: &[Verification]) -> Vec<String> {
    let mut factors: Vec<String> = verifications
        .iter()
        .map(|verification| verification.factor.clone())
        .collect();
    factors.sort();
    factors
}

/// `?since=` is a moment in seconds since the epoch.
async fn assurance(session: Session, request: Request) -> laravel::Result<Json<Value>> {
    let since = request
        .uri()
        .query()
        .and_then(|query| query.strip_prefix("since="))
        .and_then(|since| since.parse().ok())
        .unwrap_or(0);
    let assurance = SessionAssurance::of(&session);

    Ok(Json(json!({
        "level": assurance.level(since).await?.name(),
        "aal1": factors(&assurance.counting_toward(Assurance::Aal1, since).await?),
        "aal2": factors(&assurance.counting_toward(Assurance::Aal2, since).await?),
        "all": factors(&assurance.all().await?),
    })))
}

#[laravel::test(app = app)]
async fn a_password_alone_holds_aal1(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .get("/assurance")
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "level": "AAL1",
            "aal1": ["password"],
            "aal2": ["password"],
            "all": ["password"],
        }));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_guest_has_proved_nothing(app: Application) -> laravel::Result<()> {
    Browser::new(&app, "Browser 1")
        .get("/assurance")
        .await
        .assert_ok()
        .assert_exact_json(json!({ "level": "None", "aal1": [], "aal2": [], "all": [] }));

    Ok(())
}

#[laravel::test(app = app)]
async fn each_level_counts_on_its_own_clock(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    browser
        .get("/assurance")
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "level": "AAL2",
            "aal1": ["password", "totp"],
            "aal2": ["password", "totp"],
            "all": ["password", "totp"],
        }));

    // Past AAL2's ten minutes, the session holds AAL1, and nothing counts
    // toward AAL2. Everything it proved is still there.
    app.travel(Duration::from_secs(11 * 60));

    browser
        .get("/assurance")
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "level": "AAL1",
            "aal1": ["password", "totp"],
            "aal2": [],
            "all": ["password", "totp"],
        }));

    Ok(())
}

#[laravel::test(app = app)]
async fn since_counts_only_what_was_proved_from_then(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let signed_in = laravel::now().timestamp().as_second();

    app.travel(Duration::from_secs(60));

    browser
        .get(&format!("/assurance?since={signed_in}"))
        .await
        .assert_json_path("level", "AAL1");
    browser
        .get(&format!("/assurance?since={}", signed_in + 1))
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "level": "None",
            "aal1": [],
            "aal2": [],
            "all": ["password"],
        }));

    Ok(())
}
