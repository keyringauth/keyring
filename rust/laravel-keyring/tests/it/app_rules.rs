//! The rules an application gives the provider about its users: who may be
//! signed in (`allow_sign_in_when()`), whether registering signs them in
//! (`sign_in_after_registering()`), how usernames are normalised
//! (`normalize_usernames_using()`), and where emailed links start
//! (`link_root_using()`), as the PHP package's `Keyring::allowSignInWhen()`,
//! `signInAfterRegistering()`, `normalizeUsernamesUsing()` and
//! `linkRootUsing()`.

use crate::support;

use std::sync::Mutex;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use serde_json::Value;

use laravel_keyring::config::EmailCodes;

use self::support::database::{self, Driver};
use self::support::{Browser, MORPH_CLASS, PASSWORD, User, code, recovery_codes, totp, user};

const NEW_PASSWORD: &str = "saffron kettle orbit meadow";

/// The accounts the application keeps out, by address: each test bans its
/// own, as tests share the process.
static BANNED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn ban(email: &str) {
    BANNED.lock().unwrap().push(email.to_owned());
}

fn unban(email: &str) {
    BANNED.lock().unwrap().retain(|banned| banned != email);
}

fn banned(user: &User) -> bool {
    BANNED.lock().unwrap().contains(&user.email)
}

fn gated() -> Application {
    support::configure_with(
        |_| {},
        |provider| provider.allow_sign_in_when(|user: &User| !banned(user)),
    )
    .create()
}

/// The answer a wrong password gets, with the status.
async fn wrong_password(app: &Application, email: &str) -> (u16, Value) {
    let mut browser = Browser::new(app, "Wrong");
    let response = browser.sign_in(email, "not the password").await;

    (response.status().as_u16(), response.json())
}

async fn ended(email: &str) -> laravel::Result<Vec<Option<String>>> {
    // The column holds the ID as text, as the PHP package's morphs do.
    let user_id = db::query!("SELECT id FROM users WHERE email = {email}")
        .scalar::<i64>()
        .await?
        .unwrap_or_default()
        .to_string();

    db::query!(
        "SELECT end_reason FROM keyring_sessions
        WHERE user_id = {user_id}
        ORDER BY authenticated_at"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<Option<String>>("end_reason"))
    .collect()
}

async fn logged(kind: &str) -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM keyring_events WHERE type = {kind}")
            .scalar::<i64>()
            .await?
            .unwrap_or_default(),
    )
}

#[laravel::test(app = gated)]
async fn an_account_kept_out_is_answered_as_a_wrong_password_is(
    app: Application,
) -> laravel::Result<()> {
    user("kept-out@example.test").await?;
    user("let-in@example.test").await?;
    ban("kept-out@example.test");

    let refused = Browser::new(&app, "Browser 1")
        .sign_in("kept-out@example.test", PASSWORD)
        .await
        .json();
    let (status, wrong) = wrong_password(&app, "let-in@example.test").await;

    assert_eq!(status, 422);
    assert_eq!(refused, wrong);

    let mut browser = Browser::new(&app, "Browser 2");
    browser
        .sign_in("let-in@example.test", PASSWORD)
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = gated)]
async fn a_signed_in_account_that_is_kept_out_is_signed_out_everywhere(
    app: Application,
) -> laravel::Result<()> {
    user("banned-later@example.test").await?;
    let mut here = Browser::new(&app, "Browser 1");
    let mut there = Browser::new(&app, "Browser 2");
    here.sign_in("banned-later@example.test", PASSWORD)
        .await
        .assert_ok();
    there
        .sign_in("banned-later@example.test", PASSWORD)
        .await
        .assert_ok();

    ban("banned-later@example.test");

    // The first request either browser makes ends every session, as the
    // PHP package's `keepOut()`, with the `signed-out` answer.
    here.get("/user/sessions")
        .await
        .assert_status(401)
        .assert_json_path("status", "signed-out");
    assert_eq!(
        ended("banned-later@example.test").await?,
        [
            Some("not_allowed".to_owned()),
            Some("not_allowed".to_owned())
        ]
    );
    assert_eq!(logged("sessions_revoked").await?, 1);
    assert!(!there.signed_in().await);

    Ok(())
}

/// The same, with emailed codes on and the clock stopped at the start of a
/// second, so the authenticator app's codes come out exact.
fn gated_with_codes() -> Application {
    let app = support::configure_with(
        |keyring| keyring.email_codes = Some(EmailCodes::as_extra_step()),
        |provider| provider.allow_sign_in_when(|user: &User| !banned(user)),
    )
    .create();
    app.freeze_second();
    app
}

/// Past the password, on to the challenge.
async fn password_step<'a>(app: &'a Application, email: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser 1");
    browser
        .sign_in(email, PASSWORD)
        .await
        .assert_status(202)
        .assert_json_path("page", "challenge");
    browser
}

/// The answer a pending login that's over gets, as the PHP package's
/// `AttemptStore` drops one: back to the login page.
fn assert_expired(answer: &laravel::testing::TestResponse) {
    answer
        .assert_unprocessable()
        .assert_json_path("page", "login")
        .assert_json_path(
            "errors.email.0",
            "Your sign in timed out. Please start again.",
        );
}

#[laravel::test(app = gated_with_codes)]
async fn a_sign_in_waiting_for_its_second_factor_ends_once_the_account_is_kept_out(
    app: Application,
) -> laravel::Result<()> {
    const EMAIL: &str = "banned-midway@example.test";
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let recovery = recovery_codes(id).await?;
    let now = laravel::now();
    let row = laravel::str::ulid().to_string().to_lowercase();
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'email-code', 'Email', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let mail = laravel::mail::fake();

    // Each banned after the password, before the second factor.
    let mut page = password_step(&app, EMAIL).await;
    ban(EMAIL);
    assert_expired(page.get("/login/challenge").await);
    unban(EMAIL);

    let mut send = password_step(&app, EMAIL).await;
    ban(EMAIL);
    assert_expired(
        send.post("/login/challenge/email-code/send", json!({}))
            .await,
    );
    unban(EMAIL);
    assert!(
        mail.sent::<laravel::mail::Message>()
            .iter()
            .all(|sent| sent.subject() != "Your verification code")
    );

    let mut app_code = password_step(&app, EMAIL).await;
    ban(EMAIL);
    assert_expired(
        app_code
            .post("/login/challenge/totp", json!({ "code": code(0) }))
            .await,
    );
    assert!(!app_code.signed_in().await);
    unban(EMAIL);

    let mut recovery_code = password_step(&app, EMAIL).await;
    ban(EMAIL);
    assert_expired(
        recovery_code
            .post("/login/challenge/recovery", json!({ "code": recovery[0] }))
            .await,
    );
    assert!(!recovery_code.signed_in().await);
    unban(EMAIL);

    // Nothing single use was spent on them: once let in again, the same
    // code and the same recovery code still work.
    let mut again = password_step(&app, EMAIL).await;
    again
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    assert!(again.signed_in().await);

    let mut with_recovery = password_step(&app, EMAIL).await;
    with_recovery
        .post("/login/challenge/recovery", json!({ "code": recovery[0] }))
        .await
        .assert_ok();

    Ok(())
}

fn approving() -> Application {
    support::configure_with(
        |keyring| {
            keyring.features.registration = true;
            keyring.registration.reveal_taken = true;
        },
        |provider| {
            provider.sign_in_after_registering(|user: &User, _: &laravel::http::Request| {
                !user.email.starts_with("pending")
            })
        },
    )
    .create()
}

fn form(email: &str) -> Value {
    json!({ "email": email, "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD })
}

#[laravel::test(app = approving)]
async fn registering_signs_in_only_whom_the_application_says(
    app: Application,
) -> laravel::Result<()> {
    let mut pending = Browser::new(&app, "Browser 1");
    pending
        .post("/register", form("pending@example.test"))
        .await
        .assert_ok()
        .assert_json_path("status", "registered")
        .assert_json_path("page", "login");
    assert!(!pending.signed_in().await);
    // The account was made all the same.
    let made = db::query!("SELECT COUNT(*) FROM users WHERE email = 'pending@example.test'")
        .scalar::<i64>()
        .await?;
    assert_eq!(made, Some(1));

    let mut approved = Browser::new(&app, "Browser 2");
    approved
        .post("/register", form("approved@example.test"))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(approved.signed_in().await);

    Ok(())
}

fn never_after_registering() -> Application {
    support::configure_with(
        |keyring| {
            keyring.features.registration = true;
            keyring.registration.reveal_taken = true;
        },
        |provider| provider.sign_in_after_registering(false),
    )
    .create()
}

#[laravel::test(app = never_after_registering)]
async fn registering_can_sign_nobody_in(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/register", form("taylor@example.test"))
        .await
        .assert_ok()
        .assert_json_path("status", "registered");
    assert!(!browser.signed_in().await);

    browser
        .sign_in("taylor@example.test", NEW_PASSWORD)
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

fn registering_kept_out() -> Application {
    support::configure_with(
        |keyring| {
            keyring.features.registration = true;
            keyring.registration.reveal_taken = true;
        },
        |provider| provider.allow_sign_in_when(|user: &User| !user.email.starts_with("kept")),
    )
    .create()
}

#[laravel::test(app = registering_kept_out)]
async fn registering_never_signs_in_someone_kept_out(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post("/register", form("kept@example.test"))
        .await
        .assert_ok()
        .assert_json_path("status", "registered");
    assert!(!browser.signed_in().await);

    Ok(())
}

fn case_kept() -> Application {
    support::configure_with(
        |_| {},
        |provider| provider.normalize_usernames_using(|username| username.trim().to_owned()),
    )
    .create()
}

#[laravel::test(app = case_kept)]
async fn usernames_are_normalised_the_applications_own_way(
    app: Application,
) -> laravel::Result<()> {
    user("Taylor@Example.test").await?;

    assert_eq!(
        laravel_keyring::normalize_username("  Taylor@Example.test "),
        "Taylor@Example.test"
    );

    // Its case is kept, so only the name as it was stored signs in. MySQL's
    // default collation compares without case, so there any case finds it.
    let mut browser = Browser::new(&app, "Browser 1");
    if database::driver() != Driver::MySql {
        browser
            .sign_in("taylor@example.test", PASSWORD)
            .await
            .assert_unprocessable();
    }
    browser
        .sign_in(" Taylor@Example.test ", PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = support::app)]
async fn usernames_are_trimmed_and_lowercased_by_default(_app: Application) -> laravel::Result<()> {
    assert_eq!(
        laravel_keyring::normalize_username("  Taylor@Example.test "),
        "taylor@example.test"
    );

    Ok(())
}

fn rooted() -> Application {
    support::configure_with(
        |keyring| keyring.features.reset_passwords = true,
        |provider| provider.link_root_using(|| "https://tenant.example.test/".to_owned()),
    )
    .create()
}

#[laravel::test(app = rooted)]
async fn emailed_links_start_at_the_applications_own_root(app: Application) -> laravel::Result<()> {
    user("taylor@example.test").await?;
    let mail = laravel::mail::fake();

    assert_eq!(laravel_keyring::link_root(), "https://tenant.example.test");

    Browser::new(&app, "Browser 1")
        .post(
            "/forgot-password",
            json!({ "email": "taylor@example.test" }),
        )
        .await
        .assert_ok();

    // The link goes out after the answer.
    let mut bodies: Vec<String> = Vec::new();
    for _ in 0..100 {
        bodies = mail
            .sent::<laravel::mail::Message>()
            .iter()
            .map(|email| email.text().unwrap_or_default().to_owned())
            .chain(
                mail.queued::<laravel::mail::Message>()
                    .iter()
                    .map(|email| email.text().unwrap_or_default().to_owned()),
            )
            .collect();
        if !bodies.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        bodies
            .iter()
            .any(|body| body.contains("https://tenant.example.test/reset-password/")),
        "{bodies:?}"
    );

    Ok(())
}

#[laravel::test(app = support::app)]
async fn emailed_links_start_at_app_url_by_default(_app: Application) -> laravel::Result<()> {
    assert_eq!(
        laravel_keyring::link_root(),
        laravel::config().app.url.trim_end_matches('/')
    );

    Ok(())
}
