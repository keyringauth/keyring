//! `StepUp::unless_met()` and `StepUp::meets()`, the PHP package's methods
//! of the same names, from a route of the application's own, as an OpenID
//! Connect provider would ask them.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::Auth;
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_keyring::{Assurance, Requirement, StepUp};

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

const EMAIL: &str = "taylor@example.test";

fn routes(builder: laravel::foundation::ApplicationBuilder) -> Application {
    let app = builder
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/authorize", authorize);
                route.get("/authorize/silently", silently);
            });
        })
        .create();
    app.freeze_second();
    app
}

fn app() -> Application {
    routes(support::configure(|_| {}))
}

/// Everyone signs in with one factor, so a session can be short of AAL2
/// for a user who has a second.
fn one_factor() -> Application {
    routes(support::configure_with(
        |_| {},
        |provider| provider.policy(|_, _| Requirement::aal1()),
    ))
}

/// `?level=aal2&since=<seconds>`, either or both.
fn asked(request: &Request) -> laravel::Result<(Option<Assurance>, Option<Timestamp>)> {
    let mut level = None;
    let mut since = None;

    for pair in request.uri().query().unwrap_or_default().split('&') {
        match pair.split_once('=') {
            Some(("level", name)) => level = Some(Assurance::from_name(name)?),
            Some(("since", seconds)) => {
                since = Some(Timestamp::from_second(
                    seconds
                        .parse::<i64>()
                        .map_err(|error| laravel::Error::msg(error.to_string()))?,
                )?);
            }
            _ => {}
        }
    }

    Ok((level, since))
}

async fn authorize(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let (level, since) = asked(&request)?;

    match StepUp::<Users>::unless_met(&auth, &session, &request, level, since).await? {
        Some(response) => Ok(response),
        None => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

async fn silently(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Json<bool>> {
    let (level, since) = asked(&request)?;

    Ok(Json(
        StepUp::<Users>::meets(&auth, &session, &request, level, since).await?,
    ))
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

async fn signed_in_with_password(app: &Application) -> laravel::Result<Browser<'_>> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Ok(browser)
}

async fn signed_in_with_code(app: &Application) -> laravel::Result<Browser<'_>> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    Ok(browser)
}

#[laravel::test(app = app)]
async fn a_guest_is_turned_away(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .get("/authorize?level=aal1")
        .await
        .assert_status(401);
    browser
        .get("/authorize/silently?level=aal1")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = app)]
async fn asking_for_nothing_none_or_the_future_is_refused(app: Application) -> laravel::Result<()> {
    let mut browser = signed_in_with_password(&app).await?;

    for path in ["/authorize", "/authorize/silently"] {
        browser.get(path).await.assert_status(500);
        browser
            .get(&format!("{path}?level=none"))
            .await
            .assert_status(500);
        browser
            .get(&format!("{path}?since={}", now() + 10))
            .await
            .assert_status(500);
    }

    // A moment just ahead is another server's clock, taken as now.
    browser
        .get(&format!("/authorize?since={}", now() + 3))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_level_the_session_holds_is_met(app: Application) -> laravel::Result<()> {
    let mut browser = signed_in_with_code(&app).await?;

    browser
        .get("/authorize?level=aal2")
        .await
        .assert_no_content();
    browser
        .get("/authorize/silently?level=aal2")
        .await
        .assert_exact_json(json!(true));

    // Nothing the user has could give AAL3: off to enroll, and not met.
    browser
        .get("/authorize?level=aal3")
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first");
    browser
        .get("/authorize/silently?level=aal3")
        .await
        .assert_exact_json(json!(false));

    Ok(())
}

#[laravel::test(app = one_factor)]
async fn a_level_the_session_lacks_is_asked_for_on_the_confirm_page(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_with_password(&app).await?;
    let id = laravel::db::query!("SELECT id FROM users WHERE email = {EMAIL}")
        .scalar::<i64>()
        .await?
        .expect("Taylor");
    totp(id, MORPH_CLASS).await?;

    browser
        .get("/authorize/silently?level=aal2")
        .await
        .assert_exact_json(json!(false));
    browser
        .get("/authorize?level=aal2")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    // The confirm asks for the level afresh, as `RequireAssurance` does,
    // and once it's given the level is met.
    browser
        .post("/confirm/totp", json!({ "code": code(1) }))
        .await
        .assert_status(202);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser
        .get("/authorize?level=aal2")
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_moment_is_met_by_what_was_proved_since(app: Application) -> laravel::Result<()> {
    let mut browser = signed_in_with_password(&app).await?;
    let signed_in = now();

    app.travel(Duration::from_secs(10 * 60));

    browser
        .get(&format!("/authorize?since={signed_in}"))
        .await
        .assert_no_content();
    browser
        .get(&format!("/authorize/silently?since={signed_in}"))
        .await
        .assert_exact_json(json!(true));

    // Since a minute after signing in, the password has to be given again.
    let later = signed_in + 60;
    browser
        .get(&format!("/authorize/silently?since={later}"))
        .await
        .assert_exact_json(json!(false));
    browser
        .get(&format!("/authorize?since={later}"))
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser
        .get(&format!("/authorize?since={later}"))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_level_and_a_moment_are_asked_together(app: Application) -> laravel::Result<()> {
    let mut browser = signed_in_with_code(&app).await?;
    let signed_in = now();

    browser
        .get(&format!("/authorize?level=aal2&since={signed_in}"))
        .await
        .assert_no_content();

    app.travel(Duration::from_secs(60));
    let later = signed_in + 30;

    browser
        .get(&format!("/authorize/silently?level=aal2&since={later}"))
        .await
        .assert_exact_json(json!(false));
    browser
        .get(&format!("/authorize?level=aal2&since={later}"))
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    // Both factors again, in one confirm.
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_status(202);
    browser
        .post("/confirm/totp", json!({ "code": code(1) }))
        .await
        .assert_ok();
    browser
        .get(&format!("/authorize?level=aal2&since={later}"))
        .await
        .assert_no_content();
    browser
        .get(&format!("/authorize/silently?level=aal2&since={later}"))
        .await
        .assert_exact_json(json!(true));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_level_and_a_moment_the_account_cant_give_send_the_user_to_enroll(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_with_code(&app).await?;
    let signed_in = now();
    app.travel(Duration::from_secs(60));

    // Nothing the user has could give AAL3, however fresh: a confirm can't
    // help, so none is started, and asked silently it isn't met.
    browser
        .get(&format!("/authorize/silently?level=aal3&since={signed_in}"))
        .await
        .assert_exact_json(json!(false));
    browser
        .get(&format!("/authorize?level=aal3&since={signed_in}"))
        .await
        .assert_status(403)
        .assert_json_path("status", "enroll-first");

    // No confirm was started for it, so there's nothing to answer.
    browser
        .post("/confirm/totp", json!({ "code": code(1) }))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.code.0",
            "Your sign in timed out. Please start again.",
        );

    Ok(())
}
