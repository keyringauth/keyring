//! Step-up: changing how someone is signed in needs a verification from the
//! last 15 minutes, and `/confirm` takes one with the same challenge
//! machinery signing in uses.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{
    Browser, MORPH_CLASS, PASSWORD, code, recovery_codes, totp, user, user_without_password,
};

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

/// A confirm that's done. Where it sends the browser is the last page the
/// session visited, which the tests below look at on their own.
fn assert_confirmed(answer: &TestResponse) {
    answer
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(answer.json()["redirect"].is_string());
    assert_eq!(answer.json().as_object().map(serde_json::Map::len), Some(2));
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
        "reason": "expired",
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

#[laravel::test(app = app)]
async fn a_verification_exactly_15_minutes_old_still_counts(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;

    app.travel(Duration::from_secs(15 * 60));
    browser.delete("/user/sessions").await.assert_ok();

    app.travel(Duration::from_secs(1));
    assert_confirm_required(browser.delete("/user/sessions").await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_recovery_code_counts_beside_the_password_in_a_confirm(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let codes = recovery_codes(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    app.travel(STALE);

    assert_confirm_required(browser.delete("/user/sessions").await);

    // The authenticator app is lost: a recovery code stands in for it.
    browser
        .post("/confirm/recovery", json!({ "code": codes[0] }))
        .await
        .assert_status(202)
        .assert_json_path("page", "confirm");
    browser
        .get("/confirm")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "password");
    assert_confirmed(
        browser
            .post("/confirm/password", json!({ "password": PASSWORD }))
            .await,
    );
    browser.delete("/user/sessions").await.assert_ok();

    // Spent, as at sign in.
    app.travel(STALE);
    assert_confirm_required(browser.delete("/user/sessions").await);
    browser
        .post("/confirm/recovery", json!({ "code": codes[0] }))
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_who_couldnt_confirm_is_asked_to_set_something_up(
    app: Application,
) -> laravel::Result<()> {
    user_without_password(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();

    browser
        .delete("/user/sessions")
        .await
        .assert_forbidden()
        .assert_exact_json(json!({
            "status": "enroll-first",
            "message": "Set up another way to sign in, like an authenticator app or a passkey, before going on.",
            "redirect": null,
        }));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_request_for_a_page_is_sent_to_the_confirm_page_and_back(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(STALE);

    let request = app.get("/danger");
    let sent = browser.send_for_page(request).await;
    sent.assert_redirect_to(laravel::url::to("/confirm"));

    // Keyring's own routes send a page there too.
    let request = app.delete("/user/sessions");
    browser
        .send_for_page(request)
        .await
        .assert_redirect_to(laravel::url::to("/confirm"));

    browser.get("/confirm").await.assert_ok();
    let confirmed = browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    confirmed.assert_ok();
    // Back to the page that asked: the last one asked for was the
    // sessions route, whose previous page was the one that asked first.
    assert_eq!(
        confirmed.json()["redirect"],
        laravel::url::to("/danger").as_str()
    );

    browser.get("/danger").await.assert_no_content();

    Ok(())
}

// As Laravel's `url()->previous()` falls back to the site's root, which is
// this site's, so it's gone back to rather than `home`.
#[laravel::test(app = app)]
async fn a_confirm_without_a_page_to_go_back_to_goes_to_the_sites_root(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(STALE);

    assert_confirm_required(browser.delete("/user/sessions").await);
    let confirmed = browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    assert_eq!(confirmed.json()["redirect"], laravel::url::to("/").as_str());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_json_request_goes_back_to_the_last_page_after_the_confirm(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(STALE);

    // The page the browser was on when it asked.
    browser.get("/user/sessions").await.assert_ok();
    assert_confirm_required(browser.delete("/user/sessions").await);

    let confirmed = browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    assert_eq!(
        confirmed.json()["redirect"],
        laravel::url::to("/user/sessions").as_str()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn an_applications_own_route_can_ask_for_a_window_of_its_own(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;

    app.travel(Duration::from_secs(5 * 60));
    browser.get("/danger").await.assert_no_content();

    app.travel(Duration::from_secs(1));
    assert_confirm_required(browser.get("/danger").await);
    // Keyring's own routes go by their own window.
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

fn no_changes_window() -> Application {
    let app = support::configure(|keyring| keyring.changes_fresh_for = None).create();
    app.freeze_second();
    app
}

#[laravel::test(app = no_changes_window)]
async fn turning_keyrings_window_off_leaves_the_applications_routes_asking(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;
    app.travel(STALE);

    browser.delete("/user/sessions").await.assert_ok();
    assert_confirm_required(browser.get("/danger").await);

    Ok(())
}

#[laravel::test(app = app)]
async fn without_the_session_it_fails_closed(app: Application) -> laravel::Result<()> {
    app.get("/api/sessionless")
        .header("accept", "application/json")
        .await
        .assert_server_error();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_confirm_raises_the_level_with_what_the_session_proved_before(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    // Signed in by the application itself: Keyring saw nothing proved.
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();

    let level = async || {
        db::query!("SELECT assurance FROM keyring_sessions WHERE revoked_at IS NULL")
            .scalar::<i64>()
            .await
    };

    // A confirm of one factor at a time, as visiting the page asks.
    browser.get("/confirm/totp").await.assert_ok();
    assert_confirmed(
        browser
            .post("/confirm/totp", json!({ "code": code(0) }))
            .await,
    );
    assert_eq!(level().await?, Some(1));

    browser.get("/confirm/password").await.assert_ok();
    assert_confirmed(
        browser
            .post("/confirm/password", json!({ "password": PASSWORD }))
            .await,
    );
    // The password beside the app proved a moment ago: two kinds.
    assert_eq!(level().await?, Some(2));

    Ok(())
}

fn ending_on_lapse() -> Application {
    let app = support::configure(|config| config.sessions.end_on_lapse = true).create();
    app.freeze_second();
    app
}

/// Signed in with the password and the authenticator app: AAL2.
async fn signed_in_at_aal2<'a>(app: &'a Application) -> laravel::Result<Browser<'a>> {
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

#[laravel::test(app = ending_on_lapse)]
async fn a_session_ends_once_the_level_it_signed_in_at_lapses(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_at_aal2(&app).await?;

    // Used within the hour AAL2 may go unused, it carries on.
    app.travel(Duration::from_secs(50 * 60));
    assert!(browser.signed_in().await);

    // An hour and more unused lapses AAL2, and the session with it, though
    // the session itself could go two hours.
    app.travel(Duration::from_secs(61 * 60));
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = ending_on_lapse)]
async fn a_session_signed_in_with_a_password_alone_goes_by_its_own_idle_limit(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;

    app.travel(Duration::from_secs(90 * 60));
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn without_end_on_lapse_a_session_carries_on_at_a_lower_level(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = signed_in_at_aal2(&app).await?;

    app.travel(Duration::from_secs(61 * 60));
    assert!(browser.signed_in().await);

    Ok(())
}

/// Make every authenticator the user has look added `days` ago.
async fn added_days_ago(user: i64, days: i64) -> laravel::Result<()> {
    // As a timestamp column stores it: Y-m-d H:i:s in UTC.
    let at = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - days * 24 * 60 * 60,
    )?);

    db::query!(
        "UPDATE keyring_authenticators SET created_at = {at} WHERE authenticatable_id = {user}"
    )
    .update()
    .await?;

    Ok(())
}

#[laravel::test(app = app)]
async fn a_step_up_asks_for_an_established_key_that_cant_leave_its_device(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    added_days_ago(id, 8).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    app.travel(STALE);

    assert_confirm_required(browser.delete("/user/sessions").await);

    // The password and the app aren't enough: only the key is offered.
    let page = browser.get("/confirm").await;
    page.assert_ok()
        .assert_json_path("props.factor", "passkey")
        .assert_json_path("props.alternatives", json!([]));
    browser
        .post("/confirm/totp", json!({ "code": code(1) }))
        .await
        .assert_unprocessable();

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
    browser.delete("/user/sessions").await.assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_new_key_isnt_what_a_step_up_asks_for(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    added_days_ago(id, 8).await?;
    // Added a moment ago, perhaps from a stolen session.
    VirtualPasskey::new().add_to(id).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    app.travel(STALE);

    assert_confirm_required(browser.delete("/user/sessions").await);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_status(202);
    assert_confirmed(
        browser
            .post("/confirm/totp", json!({ "code": code(1) }))
            .await,
    );

    Ok(())
}
