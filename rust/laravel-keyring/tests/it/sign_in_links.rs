//! An emailed code's sign-in link, as the PHP package's
//! `EmailCode::withLink()`: a button in the email that does what typing the
//! code does, in the browser that started the sign in, and nowhere else.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::mail::{MailFake, Message, SentEmail};
use laravel_keyring::config::EmailCodes;
use serde_json::{Value, json};

use self::support::{Browser, MORPH_CLASS, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";
const BUTTON: &str = "/login/challenge/email-code/link";
const INVALID: &str = "That didn't work. Check it and try again.";
const TOO_MANY_CODES: &str = "Too many wrong codes. Please start again.";

/// Emailed codes with their link, room for every answer a test sends, and
/// the clock stopped at the start of a second: the props' `expiresAt` is to
/// the second.
fn linked() -> Application {
    linked_with(|_| {})
}

fn linked_with(more: impl FnOnce(&mut laravel_keyring::KeyringConfig) + 'static) -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_extra_step().with_link());
        keyring.limits.per_account = 100;
        more(keyring);
    })
    .create();
    app.freeze_second();
    app
}

/// Emailed codes as they come, with no link.
fn unlinked() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_extra_step());
    })
    .create();
    app.freeze_second();
    app
}

/// Give the user an emailed code.
async fn email_code(id: i64) -> laravel::Result<()> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'email-code', 'Email', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

/// A user with an emailed code, and the browser signing in as them, sent a
/// code.
async fn started<'a>(app: &'a Application) -> laravel::Result<Browser<'a>> {
    let id = user(EMAIL).await?;
    email_code(id).await?;
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    send(&mut browser).await;

    Ok(browser)
}

async fn send(browser: &mut Browser<'_>) {
    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok();
}

/// The latest verification code email.
fn last_email(mail: &MailFake) -> SentEmail<Message> {
    mail.sent::<Message>()
        .into_iter()
        .rev()
        .find(|sent| sent.subject() == "Your verification code")
        .expect("a code was emailed")
}

/// The link in the latest email, as a path on the site, and the code beside
/// it.
fn sent_link(mail: &MailFake) -> (String, String) {
    let text = last_email(mail).text().unwrap_or_default().to_owned();
    let code: String = text["Your verification code is ".len()..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let link = text
        .lines()
        .find_map(|line| line.strip_prefix("Sign in: "))
        .expect("the email has the link");
    let path = &link[link.find(BUTTON).expect("the link is to the page")..];

    (path.to_owned(), code)
}

/// The page's props.
fn props(answer: &laravel::testing::TestResponse) -> Value {
    let page = answer.json();
    assert_eq!(page["page"], "sign-in-link", "{page}");

    page["props"].clone()
}

/// When something `seconds` from now is, as the page says it.
fn from_now(seconds: i64) -> String {
    let at = laravel::now().timestamp().as_second() + seconds;

    laravel::time::Timestamp::from_second(at)
        .unwrap()
        .strftime("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string()
}

fn error(answer: &laravel::testing::TestResponse, field: &str) -> String {
    answer.json()["errors"][field][0]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The security log's entry types, oldest first.
async fn logged() -> laravel::Result<Vec<String>> {
    db::query!("SELECT type FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("type"))
        .collect()
}

#[laravel::test(app = unlinked)]
async fn theres_no_link_page_or_button_unless_email_codes_send_one(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let text = last_email(&mail).text().unwrap_or_default().to_owned();

    assert!(!text.contains("Sign in"), "{text}");
    assert!(!text.contains(BUTTON), "{text}");

    browser
        .get(&format!("{BUTTON}?token=anything"))
        .await
        .assert_not_found();
    browser
        .post(BUTTON, json!({ "code": "12345678" }))
        .await
        .assert_not_found();
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_comes_in_the_same_email_as_the_code_as_a_button_beside_it(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    started(&app).await?;
    let (path, code) = sent_link(&mail);
    let email = last_email(&mail);
    let text = email.text().unwrap_or_default();
    let html = email.html().unwrap_or_default();
    let link = laravel::url::to(&path);

    assert_eq!(code.len(), 8);
    assert!(path.starts_with(&format!("{BUTTON}?token=")), "{path}");
    assert_eq!(
        text,
        format!(
            "Your verification code is {code}\n\nIt expires in 10 minutes.\n\nSign in: {link}\n\n\
             The button only works in the browser where you started signing in. Anywhere else, \
             type the code in that browser instead.\n\nIf you didn't try to sign in, someone may \
             know your password. Please change it."
        )
    );
    assert!(
        html.contains(&format!(
            "<a href=\"{}\">Sign in</a>",
            link.replace('&', "&amp;")
        )),
        "{html}"
    );

    Ok(())
}

#[laravel::test(app = linked)]
async fn opening_it_elsewhere_as_a_mail_scanner_does_changes_nothing(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    for scan in 1..=3 {
        let mut scanner = Browser::new(&app, &format!("Scanner {scan}"));
        let props = props(scanner.get(&link).await.assert_ok());
        assert_eq!(props["code"], Value::Null);
        assert_eq!(props["sameBrowser"], false);
    }

    assert_eq!(
        props(browser.get(&link).await.assert_ok())["sameBrowser"],
        true
    );
    assert!(!logged().await?.contains(&"signed_in".to_owned()));

    browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    Ok(())
}

#[laravel::test(app = linked)]
async fn the_pages_button_signs_in_the_browser_that_started(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    browser
        .get(&link)
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "page": "sign-in-link",
            "props": {
                "code": code,
                "sameBrowser": true,
                "url": BUTTON,
                "expiresAt": from_now(10 * 60),
            },
        }));

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    assert!(browser.signed_in().await);
    assert!(logged().await?.contains(&"signed_in".to_owned()));

    Ok(())
}

// Scanners keep the pages they open, and some publish them, so the page
// anywhere else asks for the code from the email rather than showing it.
#[laravel::test(app = linked)]
async fn in_another_browser_it_neither_shows_the_code_nor_signs_in(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);
    let mut elsewhere = Browser::new(&app, "Browser 2");

    elsewhere.get(&link).await.assert_exact_json(json!({
        "page": "sign-in-link",
        "props": {
            "code": null,
            "sameBrowser": false,
            "url": null,
            "expiresAt": from_now(10 * 60),
        },
    }));

    let answer = elsewhere.post(BUTTON, json!({ "code": code })).await;
    answer
        .assert_unprocessable()
        .assert_json_path("page", "login");
    assert_eq!(
        error(answer, "email"),
        "Your sign in timed out. Please start again."
    );
    assert!(!elsewhere.signed_in().await);

    browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = linked)]
async fn in_a_browser_signed_in_already_such_as_a_phone_it_shows_no_code(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    // Signed in before the emailed code was added, so the password did.
    let mut phone = Browser::new(&app, "Phone");
    phone.sign_in(EMAIL, PASSWORD).await.assert_ok();
    email_code(id).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    send(&mut browser).await;
    let (link, _) = sent_link(&mail);

    let props = props(phone.get(&link).await.assert_ok());
    assert_eq!(props["code"], Value::Null);
    assert_eq!(props["sameBrowser"], false);
    assert_eq!(props["expiresAt"], from_now(10 * 60));

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_wont_finish_a_sign_in_another_browser_has_under_way(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    started(&app).await?;
    let (link, code) = sent_link(&mail);

    // Someone else with the password, waiting for the owner to press it.
    let mut elsewhere = Browser::new(&app, "Browser 2");
    elsewhere.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    let props = props(elsewhere.get(&link).await);
    assert_eq!(props["sameBrowser"], false);
    assert_eq!(props["expiresAt"], Value::Null);

    let answer = elsewhere.post(BUTTON, json!({ "code": code })).await;
    answer.assert_unprocessable();
    assert_eq!(error(answer, "code"), INVALID);
    assert!(!elsewhere.signed_in().await);

    Ok(())
}

// Its code only finishes the attempt it was sent for, so asking for it to
// be typed into the new one would only use up a guess.
#[laravel::test(app = linked)]
async fn it_has_ended_for_a_browser_that_started_signing_in_again(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, _) = sent_link(&mail);

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser.get(&link).await.assert_exact_json(json!({
        "page": "sign-in-link",
        "props": { "code": null, "sameBrowser": false, "url": null, "expiresAt": null },
    }));

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_works_once(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await;

    let props = props(browser.get(&link).await);
    assert_eq!(props["code"], Value::Null);
    assert_eq!(props["sameBrowser"], false);
    assert_eq!(props["expiresAt"], Value::Null);

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_stops_working_once_the_code_is_typed(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await
        .assert_ok();

    let mut elsewhere = Browser::new(&app, "Browser 2");
    assert_eq!(props(elsewhere.get(&link).await)["expiresAt"], Value::Null);

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_uses_the_code_up_so_it_cant_be_typed_afterwards(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (_, code) = sent_link(&mail);
    let unspent = browser
        .post("/rewrite-pending", json!({ "read": true }))
        .await
        .json()["pending"]
        .clone();

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await;

    // The sign in from before, sent back.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/rewrite-pending", json!({ "restore": unspent }))
        .await
        .assert_status(204);

    let answer = browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await;
    answer.assert_unprocessable();
    assert_eq!(error(answer, "code"), INVALID);
    assert!(!browser.signed_in().await);

    Ok(())
}

/// The link, once something has ended its code, opens to nothing and its
/// button signs nobody in.
async fn ended(browser: &mut Browser<'_>, link: &str, code: &str) {
    let props = props(browser.get(link).await);
    assert_eq!(props["code"], Value::Null);
    assert_eq!(props["sameBrowser"], false);

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_unprocessable();
    assert!(!browser.signed_in().await);
}

#[laravel::test(app = linked)]
async fn it_ends_when_its_code_expires(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    app.travel(Duration::from_secs(11 * 60));

    ended(&mut browser, &link, &code).await;

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_ends_when_its_code_is_replaced(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    send(&mut browser).await;

    // A frontend Laravel doesn't serve is told there's nothing to show.
    browser.get(&link).await.assert_exact_json(json!({
        "page": "sign-in-link",
        "props": { "code": null, "sameBrowser": false, "url": null, "expiresAt": null },
    }));
    ended(&mut browser, &link, &code).await;

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_ends_when_its_code_runs_out_of_guesses(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    for _ in 0..5 {
        browser
            .post("/login/challenge/email-code", json!({ "code": "00000000" }))
            .await;
    }

    ended(&mut browser, &link, &code).await;

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_ends_with_the_sign_in_though_its_code_has_time_left(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    app.travel(Duration::from_secs(5 * 60));
    send(&mut browser).await;
    let (link, _) = sent_link(&mail);

    assert_eq!(
        props(browser.get(&link).await)["expiresAt"],
        from_now(5 * 60)
    );

    app.travel(Duration::from_secs(5 * 60 + 1));

    let props = props(browser.get(&link).await);
    assert_eq!(props["code"], Value::Null);
    assert_eq!(props["expiresAt"], Value::Null);

    Ok(())
}

#[laravel::test(app = linked)]
async fn a_wrong_code_sent_with_its_button_counts_against_the_same_guesses(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (_, code) = sent_link(&mail);

    for _ in 0..4 {
        browser
            .post("/login/challenge/email-code", json!({ "code": "00000000" }))
            .await;
    }

    let answer = browser.post(BUTTON, json!({ "code": "00000000" })).await;
    assert_eq!(error(answer, "code"), TOO_MANY_CODES);
    let answer = browser.post(BUTTON, json!({ "code": code })).await;
    assert_eq!(error(answer, "code"), TOO_MANY_CODES);
    assert!(!browser.signed_in().await);

    Ok(())
}

fn two_a_minute() -> Application {
    linked_with(|keyring| keyring.limits.per_account = 2)
}

#[laravel::test(app = two_a_minute)]
async fn its_button_is_held_to_the_accounts_rate_limits_like_a_typed_code(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (_, code) = sent_link(&mail);

    for _ in 0..2 {
        browser
            .post("/login/challenge/email-code", json!({ "code": "00000000" }))
            .await;
    }

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_status(429);
    assert!(!browser.signed_in().await);

    app.travel(Duration::from_secs(61));
    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = linked)]
async fn its_page_opens_sixty_times_a_minute_from_one_address(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, _) = sent_link(&mail);

    for _ in 0..60 {
        browser.get(&link).await.assert_ok();
    }

    browser.get(&link).await.assert_status(429);

    Ok(())
}

#[laravel::test(app = linked)]
async fn a_frontend_gets_the_page_and_the_sign_in_as_json(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (link, code) = sent_link(&mail);

    let answer = browser.post(BUTTON, json!({ "code": "00000000" })).await;
    answer.assert_unprocessable();
    assert_eq!(error(answer, "code"), INVALID);

    browser
        .post(BUTTON, json!({ "code": code }))
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated")
        .assert_json_path("redirect", laravel::url::to("/dashboard"));

    // Signed in, it has nothing left to show.
    assert_eq!(props(browser.get(&link).await)["expiresAt"], Value::Null);

    Ok(())
}

#[laravel::test(app = linked)]
async fn a_link_keyring_didnt_make_is_logged_and_shows_no_code(
    app: Application,
) -> laravel::Result<()> {
    started(&app).await?;
    let seal = |value: Value| laravel::crypt::encrypt_string(&value.to_string()).unwrap();
    let tokens = [
        "not-a-link".to_owned(),
        // Something else Keyring encrypted.
        seal(json!(["attempt", "code"])),
        // A link missing its parts.
        seal(json!(["keyring-sign-in-link", "attempt"])),
    ];

    for token in &tokens {
        let query: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .finish();
        let mut browser = Browser::new(&app, "Browser 2");
        let props = props(browser.get(&format!("{BUTTON}?{query}")).await.assert_ok());

        assert_eq!(props["code"], Value::Null);
        assert_eq!(props["sameBrowser"], false);
    }

    let refused: Vec<Value> =
        db::query!("SELECT meta FROM keyring_events WHERE type = 'link_refused' ORDER BY id")
            .select()
            .await?
            .iter()
            .map(|row| row.try_get::<Value>("meta"))
            .collect::<laravel::Result<_>>()?;
    assert_eq!(
        refused,
        vec![json!({ "link": "sign_in_link", "reason": "token" }); 3]
    );

    Ok(())
}

fn own_email() -> Application {
    linked_with(|keyring| {
        keyring.notifications.verification_code(|code| {
            Message::new()
                .subject("Your code")
                .text(format!("Code {}", code.code))
        });
    })
}

#[laravel::test(app = own_email)]
async fn an_applications_own_code_email_that_takes_no_link_still_signs_in(
    app: Application,
) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let text = mail.sent::<Message>()[0]
        .text()
        .unwrap_or_default()
        .to_owned();
    let code = text.strip_prefix("Code ").expect("the app's own email");

    browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = linked)]
async fn it_isnt_sent_for_a_step_up_or_to_add_the_address(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();
    let mut browser = started(&app).await?;
    let (_, code) = sent_link(&mail);
    browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await
        .assert_ok();
    app.travel(Duration::from_secs(60 * 60));

    // Adding a method asks for a step-up first: the password, then a code.
    browser
        .post("/user/authenticators/totp", json!({}))
        .await
        .assert_status(423);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    browser
        .post("/confirm/email-code/send", json!({}))
        .await
        .assert_ok();
    let step_up = last_email(&mail);

    // And adding the address again, fresh from the step-up.
    let confirmed = sent_code(&step_up);
    browser
        .post("/confirm/email-code", json!({ "code": confirmed }))
        .await
        .assert_ok();
    db::query!("DELETE FROM keyring_authenticators WHERE factor = 'email-code'")
        .delete()
        .await?;
    browser
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_ok();
    let enrolling = last_email(&mail);

    for email in [step_up, enrolling] {
        let text = email.text().unwrap_or_default();
        assert!(!text.contains("Sign in"), "{text}");
        assert!(!text.contains(BUTTON), "{text}");
    }

    Ok(())
}

/// The code in an email.
fn sent_code(email: &SentEmail<Message>) -> String {
    email.text().unwrap_or_default()["Your verification code is ".len()..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect()
}

#[cfg(feature = "inertia")]
mod inertia {
    use laravel::Application;
    use laravel::testing::prelude::*;
    use serde_json::json;

    struct HandleInertiaRequests;

    impl laravel::inertia::Middleware for HandleInertiaRequests {}

    fn app() -> Application {
        let app = super::support::configure(|keyring| {
            keyring.email_codes =
                Some(laravel_keyring::config::EmailCodes::as_extra_step().with_link());
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(HandleInertiaRequests));
            });
        })
        .create();
        app.freeze_second();
        app
    }

    #[laravel::test(app = app)]
    async fn its_page_has_the_headers_of_a_page_an_emailed_link_opens(
        app: Application,
    ) -> laravel::Result<()> {
        let mail = laravel::mail::fake();
        let mut browser = super::started(&app).await?;
        let (link, code) = super::sent_link(&mail);

        let request = app.get(&link).header("x-inertia", "true");
        browser
            .send_for_page(request)
            .await
            .assert_header("referrer-policy", "no-referrer")
            .assert_header("x-frame-options", "DENY")
            .assert_inertia()
            .component("auth/sign-in-link");

        // An Inertia app keeps the page's policy, so it loads the next in
        // full.
        let request = app
            .post(super::BUTTON)
            .header("x-inertia", "true")
            .header("referer", laravel::url::to(&link))
            .json(json!({ "code": code }))
            .header("accept", "text/html, application/xhtml+xml");
        browser
            .send_for_page(request)
            .await
            .assert_status(409)
            .assert_header("x-inertia-location", &laravel::url::to("/dashboard"));

        Ok(())
    }
}
