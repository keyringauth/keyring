//! Step-up: changing how someone is signed in needs a verification from the
//! last 15 minutes, and `/confirm` takes one with the same challenge
//! machinery signing in uses.

mod support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Past the 15 minutes a verification counts for.
const STALE: Duration = Duration::from_secs(16 * 60);

fn assert_confirm_required(answer: &TestResponse) {
    answer.assert_status(423).assert_exact_json(json!({
        "message": "Please confirm it's you to continue.",
        "page": "confirm",
        "redirect": laravel::url::to("/confirm"),
    }));
}

fn assert_confirmed(answer: &TestResponse) {
    answer.assert_ok().assert_exact_json(json!({
        "status": "authenticated",
        "redirect": laravel::url::to("/dashboard"),
    }));
}

async fn signed_in<'a>(app: &'a Application, name: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, name);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

#[laravel::test(app = app)]
async fn a_verification_counts_for_15_minutes_and_no_longer(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;

    app.travel(Duration::from_secs(14 * 60));
    // Using the session doesn't move the window on.
    assert!(first.signed_in().await);

    app.travel(Duration::from_secs(2 * 60));
    assert_confirm_required(first.delete("/user/sessions").await);
    assert!(second.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_recent_verification_lets_the_change_through(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;

    app.travel(Duration::from_secs(14 * 60));

    first.delete("/user/sessions").await.assert_ok();
    assert!(!second.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn confirming_with_the_password_lets_the_change_through(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;
    app.travel(STALE);

    assert_confirm_required(first.delete("/user/sessions").await);

    let page = first.get("/confirm").await;
    page.assert_ok()
        .assert_json_path("page", "confirm")
        .assert_json_path("props.purpose", "confirm")
        .assert_json_path("props.factor", "password")
        .assert_json_path("props.alternatives", json!([]));

    let wrong = first
        .post(
            "/confirm/password",
            json!({ "password": "not the password" }),
        )
        .await;
    wrong.assert_unprocessable();
    assert_eq!(
        wrong.json()["errors"]["password"][0],
        "That didn't work. Check it and try again."
    );

    assert_confirmed(
        first
            .post("/confirm/password", json!({ "password": PASSWORD }))
            .await,
    );

    first.delete("/user/sessions").await.assert_ok();
    assert!(!second.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_with_an_authenticator_app_proves_both_one_page_at_a_time(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    app.travel(STALE);

    assert_confirm_required(browser.delete("/user/sessions").await);

    let page = browser.get("/confirm").await;
    page.assert_ok().assert_json_path("props.factor", "totp");
    let alternatives: Vec<Value> = page.json()["props"]["alternatives"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        alternatives
            .iter()
            .any(|alternative| alternative["factor"] == "password")
    );

    browser
        .post("/confirm/totp", json!({ "code": code(0) }))
        .await
        .assert_status(202)
        .assert_exact_json(json!({
            "status": "challenge",
            "page": "confirm",
            "redirect": laravel::url::to("/confirm"),
        }));

    // Halfway is still a 423, and the confirm carries on where it was.
    assert_confirm_required(browser.delete("/user/sessions").await);
    browser
        .get("/confirm")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "password")
        .assert_json_path("props.alternatives", json!([]));

    assert_confirmed(
        browser
            .post("/confirm/password", json!({ "password": PASSWORD }))
            .await,
    );
    browser.delete("/user/sessions").await.assert_ok();

    // Both are stamped with when they were proved, which is what counts.
    let assurance = db::query!("SELECT assurance FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await?;
    assert_eq!(assurance, Some(2));

    Ok(())
}

/// A user with a password and a passkey, signed in with the passkey alone.
async fn signed_in_with_a_passkey<'a>(
    app: &'a Application,
    key: &mut VirtualPasskey,
) -> laravel::Result<Browser<'a>> {
    let id = user(EMAIL).await?;
    key.add_to(id).await?;
    let mut browser = Browser::new(app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    Ok(browser)
}

#[laravel::test(app = app)]
async fn a_passkey_that_verifies_the_user_confirms_in_one_step(
    app: Application,
) -> laravel::Result<()> {
    let mut key = VirtualPasskey::new();
    let mut browser = signed_in_with_a_passkey(&app, &mut key).await?;
    app.travel(STALE);

    assert_confirm_required(browser.delete("/user/sessions").await);

    let page = browser.get("/confirm").await;
    page.assert_ok().assert_json_path("props.factor", "passkey");
    let options = page.json()["props"]["challenge"]["options"].clone();
    assert_eq!(options["userVerification"], "required");

    assert_confirmed(
        browser
            .post(
                "/confirm/passkey",
                json!({ "credential": key.assert(&options) }),
            )
            .await,
    );
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_answer_from_inside_another_page_never_confirms(
    app: Application,
) -> laravel::Result<()> {
    let mut key = VirtualPasskey::new();
    let mut browser = signed_in_with_a_passkey(&app, &mut key).await?;
    app.travel(STALE);

    for (cross_origin, top_origin) in [(true, None), (false, Some(key.origin.clone()))] {
        let options =
            browser.get("/confirm/passkey").await.json()["props"]["challenge"]["options"].clone();
        key.cross_origin = cross_origin;
        key.top_origin = top_origin;

        browser
            .post(
                "/confirm/passkey",
                json!({ "credential": key.assert(&options) }),
            )
            .await
            .assert_unprocessable();
        assert_confirm_required(browser.delete("/user/sessions").await);
    }

    // The same key, answering as it should.
    key.cross_origin = false;
    key.top_origin = None;
    let options =
        browser.get("/confirm/passkey").await.json()["props"]["challenge"]["options"].clone();
    assert_confirmed(
        browser
            .post(
                "/confirm/passkey",
                json!({ "credential": key.assert(&options) }),
            )
            .await,
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_options_of_a_sign_in_never_answer_a_confirm(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The login page's options, still in the session after signing in
    // with the password and the passkey on the challenge page.
    let login = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let challenge =
        browser.get("/login/challenge/passkey").await.json()["props"]["challenge"]["options"]
            .clone();
    browser
        .post(
            "/login/challenge/passkey",
            json!({ "credential": key.assert(&challenge) }),
        )
        .await
        .assert_ok();

    let confirm = browser.get("/confirm/passkey").await;
    confirm
        .assert_ok()
        .assert_json_path("props.purpose", "confirm");
    assert_ne!(
        confirm.json()["props"]["challenge"]["options"]["challenge"],
        login["challenge"]
    );

    let answer = browser
        .post(
            "/confirm/passkey",
            json!({ "credential": key.assert(&login) }),
        )
        .await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["credential"][0],
        "That didn't work. Check it and try again."
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_options_of_a_confirm_never_sign_in(app: Application) -> laravel::Result<()> {
    let mut key = VirtualPasskey::new();
    let mut browser = signed_in_with_a_passkey(&app, &mut key).await?;
    let confirm =
        browser.get("/confirm/passkey").await.json()["props"]["challenge"]["options"].clone();

    // Answered at the login page by a browser that has options of its own.
    let mut guest = Browser::new(&app, "Browser 2");
    guest.get("/login/passkey/options").await.assert_ok();
    guest
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&confirm) }),
        )
        .await
        .assert_unprocessable();
    assert!(!guest.signed_in().await);

    // And by the browser itself once it has signed out.
    browser.post("/logout", json!({})).await.assert_no_content();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&confirm) }),
        )
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_confirm_moves_the_browser_to_a_new_session_and_record(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(STALE);
    assert_confirm_required(browser.delete("/user/sessions").await);
    browser.get("/confirm").await.assert_ok();

    let before = browser.get("/user/sessions").await.json()["sessions"][0]["id"].clone();
    let copy = browser.session_cookie();
    let record = db::query!("SELECT id FROM keyring_sessions WHERE revoked_at IS NULL")
        .scalar::<String>()
        .await?
        .expect("the browser's record");

    assert_confirmed(
        browser
            .post("/confirm/password", json!({ "password": PASSWORD }))
            .await,
    );

    // A copy of the session from before the confirm is signed out.
    let stolen = app
        .get("/user/sessions")
        .header("accept", "application/json")
        .cookie(&laravel::config().session.cookie, &copy)
        .await;
    assert_eq!(stolen.status(), 401);

    // The browser carries on, on a new record, under the same handle.
    let after = browser.get("/user/sessions").await;
    after.assert_ok();
    assert_eq!(after.json()["sessions"][0]["id"], before);

    let moved =
        db::query!("SELECT replaced_by, revoked_at FROM keyring_sessions WHERE id = {record}")
            .select_one()
            .await?
            .expect("the old record");
    let replaced_by: Option<String> = moved.try_get("replaced_by")?;
    let revoked_at: Option<i64> = moved.try_get("revoked_at")?;
    assert!(replaced_by.is_some_and(|new| new != record));
    assert!(revoked_at.is_some());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_confirm_that_expired_starts_over_on_the_confirm_page(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;

    let answer = browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;

    answer.assert_unprocessable().assert_exact_json(json!({
        "message": "Your sign in timed out. Please start again.",
        "errors": { "password": ["Your sign in timed out. Please start again."] },
        "page": "confirm",
        "redirect": laravel::url::to("/confirm"),
    }));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_guest_has_nothing_to_confirm(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/confirm").await.assert_status(401);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_status(401);
    browser.delete("/user/sessions").await.assert_status(401);

    Ok(())
}
