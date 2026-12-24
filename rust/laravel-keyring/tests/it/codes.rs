//! Code factors: emailed codes, and a code factor of the application's own
//! with its own sender, as the PHP package's `EmailCode` and `CodeFactor`.
//! The contract suite covers emailed codes over HTTP; these cover what it
//! can't see: what's kept in the cache, the application's hook, and the
//! settings that stop the application booting.

use crate::support;

use std::sync::Mutex;
use std::time::Duration;

use laravel::Application;
use laravel::cache;
use laravel::db;
use laravel::mail::Message;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringServiceProvider;
use laravel_keyring::codes::{
    Attempt, Category, CodeFactor, FactorLimits, Input, Limit, NewAuthenticator, Recipient,
    SendsCodes,
};
use laravel_keyring::config::EmailCodes;
use laravel_keyring::events::Purpose;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";

#[test]
fn code_senders_can_build_attempts_and_recipients() {
    for purpose in [Purpose::Login, Purpose::Confirm] {
        let Attempt {
            id,
            purpose: got,
            expires_at,
            ..
        } = Attempt::new("a".repeat(40), purpose, 1800);
        assert_eq!((id, got, expires_at), ("a".repeat(40), purpose, 1800));
    }

    let ttl = Duration::from_secs(60);
    let meta = serde_json::Map::from_iter([("channel".to_owned(), json!("sms"))]);
    for (id, enrolling) in [(None, true), (Some("id".to_owned()), false)] {
        let recipient = Recipient::new(
            id.clone(),
            "Phone",
            Some("private".into()),
            meta.clone(),
            ttl,
        );
        assert_eq!(recipient.enrolling, enrolling);
        assert_eq!(recipient.id, id);
        assert_eq!(recipient.name, "Phone");
        assert_eq!(recipient.secret.as_deref(), Some("private"));
        assert_eq!(recipient.meta, meta);
        assert_eq!(recipient.expires_in, ttl);
    }
}

/// Emailed codes on, with the clock stopped at the start of a second.
fn emailed() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_extra_step());
    })
    .create();
    app.freeze_second();
    app
}

/// A code the application's own sender sent: where to, and what.
#[derive(Debug, Clone)]
struct Sent {
    to: Option<String>,
    id: Option<String>,
    code: String,
    enrolling: bool,
}

/// Every code the test sender has sent, across the tests: each test sends
/// to numbers of its own.
static SENT: Mutex<Vec<Sent>> = Mutex::new(Vec::new());

/// Codes by text message, to the number the enrollment collected.
struct TextMessage;

impl SendsCodes<User> for TextMessage {
    async fn deliver(&self, _user: &User, to: &Recipient, code: &str) -> laravel::Result<()> {
        assert_eq!(to.expires_in, Duration::from_secs(300));

        SENT.lock().unwrap().push(Sent {
            to: to.secret.clone(),
            id: to.id.clone(),
            code: code.to_owned(),
            enrolling: to.enrolling,
        });

        Ok(())
    }

    async fn new_authenticator(
        &self,
        _user: &User,
        input: &Input,
    ) -> laravel::Result<NewAuthenticator> {
        let Some(phone) = input.get("phone").and_then(Value::as_str) else {
            return Err(laravel::validation::InvalidInput::new()
                .with("phone", "The phone field is required.")
                .into());
        };

        Ok(NewAuthenticator {
            secret: Some(phone.to_owned()),
            ..NewAuthenticator::default()
        })
    }
}

/// The codes sent to a number, oldest first.
fn sent_to(phone: &str) -> Vec<Sent> {
    SENT.lock()
        .unwrap()
        .iter()
        .filter(|sent| sent.to.as_deref() == Some(phone))
        .cloned()
        .collect()
}

fn text_message() -> CodeFactor<User> {
    CodeFactor::new("text", "Text message", TextMessage)
        .length(6)
        .expire_after(Duration::from_secs(300))
}

/// The application's own code factor, `text`, registered with the
/// provider.
fn texting() -> Application {
    let app =
        support::configure_with(|_| {}, |provider| provider.code_factor(text_message())).create();
    app.freeze_second();
    app
}

/// Give the user a `text` authenticator sending to `phone`. Returns its ID.
async fn phone(id: i64, phone: &str) -> laravel::Result<String> {
    authenticator_of(id, "text", phone).await
}

/// Give the user an authenticator of a code factor sending to `phone`.
/// Returns its ID.
async fn authenticator_of(id: i64, factor: &str, phone: &str) -> laravel::Result<String> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let secret = laravel::crypt::encrypt_string(phone)?;
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {factor}, 'Phone', {secret}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

/// The code in a verification code email's text: the digits after "code
/// is".
fn code_in(text: &str) -> String {
    let start = text.find("code is ").expect("the code is beside the word") + "code is ".len();

    text[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect()
}

/// The key the cache keeps an owner's code under.
fn sent_key(owner: &str) -> String {
    format!(
        "keyring:sent:{}",
        hex::encode(Sha1::digest(owner.as_bytes()))
    )
}

/// The PHP package's keyed hash of a one-time code, made here from HKDF and
/// HMAC rather than with the crate's own code.
fn code_hash(key: &[u8], factor: &str, code: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, key)
        .expand(b"keyring:one-time-codes", &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(format!("{factor}|{code}").as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

#[laravel::test(app = emailed)]
async fn an_emailed_code_is_kept_as_the_php_package_keeps_it(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_ok()
        .assert_json_path("enrollment", json!({ "length": 8, "sent": true }));

    let emails = mail.sent::<Message>();
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].subject(), "Your verification code");
    assert!(emails[0].has_to(EMAIL));
    let text = emails[0].text().unwrap_or_default().to_owned();
    assert!(text.contains("It expires in 10 minutes."), "{text}");
    assert!(
        text.contains("add this email as a sign-in method"),
        "{text}"
    );
    let code = code_in(&text);
    assert_eq!(code.len(), 8);

    // As JSON in the cache, the code's keyed hash with when it expires and
    // the enrollment it was sent for.
    let owner = format!("enrollment|email-code|{MORPH_CLASS}:{id}");
    let stored: String = cache::get(&sent_key(&owner))
        .await?
        .expect("a code is kept");
    let stored: Value = serde_json::from_str(&stored)?;
    let key = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let key = key.keys().next().unwrap();

    assert_eq!(stored["hash"], json!(code_hash(key, "email-code", &code)));
    assert_eq!(
        stored["expires_at"],
        json!(laravel::now().timestamp().as_second() + 600)
    );
    assert_eq!(stored["for"].as_str().map(str::len), Some(40));
    assert!(!stored.to_string().contains(&code));

    browser
        .post(
            "/user/authenticators/email-code/confirm",
            json!({ "code": code }),
        )
        .await
        .assert_ok()
        .assert_json_path("authenticator.factor", "email-code")
        .assert_json_path("authenticator.name", "Email")
        .assert_json_path("authenticator.hint", "t•••@example.test");

    // Used up, on the server.
    assert!(cache::get::<String>(&sent_key(&owner)).await?.is_none());
    // Neither a factor nor anything to recover.
    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'recovery'")
            .scalar::<i64>()
            .await?,
        Some(0)
    );

    Ok(())
}

#[laravel::test(app = emailed)]
async fn a_password_and_an_emailed_code_sign_in_at_aal1(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mail = laravel::mail::fake();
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

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok()
        .assert_json_path("status", "code-sent");

    let text = mail.sent::<Message>()[0]
        .text()
        .unwrap_or_default()
        .to_owned();
    assert!(text.contains("If you didn't try to sign in"), "{text}");

    browser
        .post(
            "/login/challenge/email-code",
            json!({ "code": code_in(&text) }),
        )
        .await
        .assert_ok();

    // A step, never a second factor.
    assert_eq!(
        db::query!("SELECT assurance FROM keyring_sessions")
            .scalar::<i64>()
            .await?,
        Some(1)
    );
    // And the authenticator was used, as the PHP package's `markAsUsed()`.
    assert!(
        db::query!("SELECT last_used_at FROM keyring_authenticators WHERE id = {row}")
            .scalar::<Option<laravel::time::Timestamp>>()
            .await?
            .flatten()
            .is_some()
    );

    Ok(())
}

// Mail apps that offer to copy or fill in a code guess where it is. What they
// go by isn't published, so the email does what they all seem to look for:
// one run of digits beside the word "code", and a plain-text part that says
// the same. The subject leaves it out, as mail logs keep subjects.
#[laravel::test(app = emailed)]
async fn the_code_is_where_mail_apps_look_for_one_and_not_in_the_subject(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    email_code(id).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok();

    let sent = mail.sent::<Message>();
    let text = sent[0].text().unwrap_or_default();
    let html = sent[0].html().unwrap_or_default();
    let code = code_in(text);

    assert_eq!(code.len(), 8);
    assert_eq!(sent[0].subject(), "Your verification code");
    assert!(
        text.starts_with(&format!("Your verification code is {code}\n\n")),
        "{text}"
    );
    assert!(
        html.contains(&format!("<p>Your verification code is {code}</p>")),
        "{html}"
    );
    assert!(!html.contains("<img"), "{html}");
    // Nothing else in it, the button least of all.
    assert!(!text.contains("Sign in"), "{text}");

    Ok(())
}

/// A code a sender that overrides `deliver_for()` sent: the attempt's
/// purpose and the length of its ID, or `None` through `deliver()`, and the
/// code.
type Delivered = (Option<(String, usize)>, String);

static DELIVERED_FOR: Mutex<Vec<Delivered>> = Mutex::new(Vec::new());

/// Codes by text message, with a link to the attempt at sign in and step-up.
struct LinkedTexts;

impl SendsCodes<User> for LinkedTexts {
    async fn deliver(&self, _user: &User, to: &Recipient, code: &str) -> laravel::Result<()> {
        assert!(to.enrolling);
        DELIVERED_FOR.lock().unwrap().push((None, code.to_owned()));

        Ok(())
    }

    async fn deliver_for(
        &self,
        _user: &User,
        attempt: &laravel_keyring::codes::Attempt,
        to: &Recipient,
        code: &str,
    ) -> laravel::Result<()> {
        assert!(!to.enrolling);
        assert!(attempt.expires_at > laravel::now().timestamp().as_second());
        DELIVERED_FOR.lock().unwrap().push((
            Some((attempt.purpose.key().to_owned(), attempt.id.len())),
            code.to_owned(),
        ));

        Ok(())
    }
}

fn linked_texts() -> Application {
    support::configure_with(
        |_| {},
        |provider| provider.code_factor(CodeFactor::new("linked", "Linked", LinkedTexts)),
    )
    .create()
}

#[laravel::test(app = linked_texts)]
async fn a_sign_in_sends_through_deliver_for_and_an_enrollment_through_deliver(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    authenticator_of(id, "linked", "+15555550120").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/linked/send", json!({}))
        .await
        .assert_ok();

    let (attempt, code) = DELIVERED_FOR.lock().unwrap()[0].clone();
    assert_eq!(attempt, Some(("login".to_owned(), 40)));
    browser
        .post("/login/challenge/linked", json!({ "code": code }))
        .await
        .assert_ok();

    browser
        .post(
            "/user/authenticators/linked",
            json!({ "password": PASSWORD }),
        )
        .await
        .assert_ok();
    assert_eq!(DELIVERED_FOR.lock().unwrap()[1].0, None);

    Ok(())
}

#[laravel::test(app = texting)]
async fn an_applications_code_factor_is_added_and_signs_in_through_its_sender(
    app: Application,
) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550101";
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // What the sender collects is its to validate. A first second factor
    // takes the password.
    browser
        .post("/user/authenticators/text", json!({ "password": PASSWORD }))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.phone", json!(["The phone field is required."]));

    browser
        .post(
            "/user/authenticators/text",
            json!({ "password": PASSWORD, "phone": NUMBER }),
        )
        .await
        .assert_ok()
        .assert_json_path("enrollment", json!({ "length": 6, "sent": true }));

    let enrolling = sent_to(NUMBER);
    assert_eq!(enrolling.len(), 1);
    assert!(enrolling[0].enrolling && enrolling[0].id.is_none());
    assert_eq!(enrolling[0].code.len(), 6);

    let added = browser
        .post(
            "/user/authenticators/text/confirm",
            json!({ "code": enrolling[0].code }),
        )
        .await;
    added
        .assert_ok()
        .assert_json_path("authenticator.factor", "text")
        .assert_json_path("authenticator.name", "Text message");
    // Something the user has, so it comes with recovery codes.
    assert_eq!(
        added.json()["recoveryCodes"].as_array().map(Vec::len),
        Some(8)
    );
    let id = added.json()["authenticator"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Its secret is the number, encrypted.
    let secret = db::query!("SELECT secret FROM keyring_authenticators WHERE id = {id}")
        .scalar::<String>()
        .await?
        .unwrap();
    assert_eq!(laravel::crypt::decrypt_string(&secret)?, NUMBER);

    // The next sign in asks for it, sends to it, and proves AAL2.
    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    next.get("/login/challenge")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "text")
        .assert_json_path("props.challenge.length", 6)
        .assert_json_path("props.challenge.sent", false);

    next.post("/login/challenge/text/send", json!({}))
        .await
        .assert_ok();
    let signing_in = sent_to(NUMBER);
    assert_eq!(signing_in.len(), 2);
    assert_eq!(signing_in[1].id.as_deref(), Some(id.as_str()));
    assert!(!signing_in[1].enrolling);

    next.post(
        "/login/challenge/text",
        json!({ "code": signing_in[1].code }),
    )
    .await
    .assert_ok();

    assert_eq!(
        db::query!("SELECT MAX(assurance) FROM keyring_sessions")
            .scalar::<i64>()
            .await?,
        Some(2)
    );

    Ok(())
}

#[laravel::test(app = texting)]
async fn a_code_only_proves_the_authenticator_it_was_sent_to(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let first = phone(id, "+15555550102").await?;
    let second = phone(id, "+15555550103").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser
        .post(
            "/login/challenge/text/send",
            json!({ "authenticator": first }),
        )
        .await
        .assert_ok();
    let code = sent_to("+15555550102")[0].code.clone();
    assert!(sent_to("+15555550103").is_empty());

    browser
        .post(
            "/login/challenge/text",
            json!({ "authenticator": second, "code": code }),
        )
        .await
        .assert_unprocessable();

    browser
        .post(
            "/login/challenge/text",
            json!({ "authenticator": first, "code": code }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = texting)]
async fn sending_without_naming_one_of_two_is_a_404(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    phone(id, "+15555550104").await?;
    phone(id, "+15555550105").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser
        .post("/login/challenge/text/send", json!({}))
        .await
        .assert_not_found();

    assert!(sent_to("+15555550104").is_empty() && sent_to("+15555550105").is_empty());

    Ok(())
}

#[tokio::test]
async fn emailed_codes_too_short_or_too_long_lived_stop_the_application_booting() {
    let mut too_short = EmailCodes::as_extra_step();
    too_short.length = 5;
    let mut too_long = EmailCodes::as_extra_step();
    too_long.expire_after = Duration::from_secs(601);

    for email in [too_short, too_long] {
        let app = support::configure(move |keyring| keyring.email_codes = Some(email)).create();

        let error = app.boot().await.expect_err("these can't boot");

        assert!(error.to_string().contains("[email-code]"), "{error}");
    }
}

#[tokio::test]
async fn an_applications_code_factor_needs_a_key_and_safe_codes_of_its_own() {
    type Provide = fn(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>;
    let refused: [(Provide, &str); 8] = [
        (
            |provider| provider.code_factor(CodeFactor::new("totp", "Phone", TextMessage)),
            "one of Keyring's own factors or routes",
        ),
        (
            |provider| provider.code_factor(CodeFactor::new("Not A Key", "Phone", TextMessage)),
            "lowercase letters, digits and dashes",
        ),
        (
            |provider| {
                provider.code_factor(CodeFactor::new("short", "Phone", TextMessage).length(4))
            },
            "shorter than 6 digits",
        ),
        (
            |provider| {
                provider.code_factor(
                    CodeFactor::new("lasting", "Phone", TextMessage)
                        .expire_after(Duration::from_secs(601)),
                )
            },
            "longer than 600 seconds",
        ),
        (
            |provider| {
                provider.code_factor(CodeFactor::new("long", "Phone", TextMessage).length(19))
            },
            "at most 18 digits",
        ),
        (
            |provider| {
                provider
                    .code_factor(CodeFactor::new("guessless", "Phone", TextMessage).max_guesses(0))
            },
            "no wrong guesses",
        ),
        (
            |provider| {
                provider.code_factor(
                    CodeFactor::new("proves-nothing", "Phone", TextMessage).categories([]),
                )
            },
            "proves no category",
        ),
        (
            |provider| {
                provider.code_factor(CodeFactor::new("uncounted", "Phone", TextMessage).limits(
                    FactorLimits {
                        per_account: Limit::Off,
                        ..FactorLimits::default()
                    },
                ))
            },
            "per_account limit off",
        ),
    ];

    for (provider, reason) in refused {
        let app = support::configure_with(|_| {}, provider).create();

        let error = app.boot().await.expect_err("these can't boot");

        assert!(error.to_string().contains(reason), "{error}");
    }
}

/// Give the user an emailed code. Returns its ID.
async fn email_code(id: i64) -> laravel::Result<String> {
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

    Ok(row)
}

/// The codes the mail fake has seen, oldest first.
fn emailed_codes(mail: &laravel::mail::MailFake) -> Vec<String> {
    mail.sent::<Message>()
        .iter()
        .filter(|sent| sent.subject() == "Your verification code")
        .map(|sent| code_in(sent.text().unwrap_or_default()))
        .collect()
}

/// A wrong code of the length.
fn wrong(code: &str) -> String {
    if code.starts_with('0') {
        "1".repeat(code.len())
    } else {
        "0".repeat(code.len())
    }
}

fn error(answer: &laravel::testing::TestResponse, field: &str) -> String {
    answer.json()["errors"][field][0]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[laravel::test(app = emailed)]
async fn an_enrollments_code_expires_after_ten_minutes(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_ok();
    let code = emailed_codes(&mail)[0].clone();

    // The enrollment lasts 15 minutes, its code ten.
    app.travel(Duration::from_secs(10 * 60 + 1));

    let late = browser
        .post(
            "/user/authenticators/email-code/confirm",
            json!({ "code": code }),
        )
        .await;
    late.assert_unprocessable();
    assert_eq!(
        error(late, "code"),
        "That didn't work. Check it and try again."
    );

    Ok(())
}

#[laravel::test(app = texting)]
async fn an_applications_code_expires_when_it_says(app: Application) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550106";
    let id = user(EMAIL).await?;
    phone(id, NUMBER).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/text/send", json!({}))
        .await
        .assert_ok();
    let code = sent_to(NUMBER)[0].code.clone();

    // Five minutes, as `expire_after` says, well inside the pending login.
    app.travel(Duration::from_secs(5 * 60 + 1));

    browser
        .post("/login/challenge/text", json!({ "code": code }))
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = emailed)]
async fn five_wrong_guesses_across_resends_end_the_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    email_code(id).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok();
    let first = emailed_codes(&mail)[0].clone();

    for _ in 0..3 {
        let answer = browser
            .post(
                "/login/challenge/email-code",
                json!({ "code": wrong(&first) }),
            )
            .await;
        assert_eq!(
            error(answer, "code"),
            "That didn't work. Check it and try again."
        );
    }

    // A new code brings no new guesses.
    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok();
    let second = emailed_codes(&mail)[1].clone();

    let fourth = browser
        .post(
            "/login/challenge/email-code",
            json!({ "code": wrong(&second) }),
        )
        .await;
    assert_eq!(
        error(fourth, "code"),
        "That didn't work. Check it and try again."
    );

    let fifth = browser
        .post(
            "/login/challenge/email-code",
            json!({ "code": wrong(&second) }),
        )
        .await;
    fifth.assert_unprocessable();
    assert_eq!(
        error(fifth, "code"),
        "Too many wrong codes. Please start again."
    );

    // A copy of the session from before it ran out doesn't know, and
    // sending finds out: nothing goes out, and the sign in starts again.
    browser
        .post(
            "/rewrite-pending",
            json!({ "field": "exhausted", "value": false }),
        )
        .await
        .assert_status(204);

    let send = browser
        .post("/login/challenge/email-code/send", json!({}))
        .await;
    send.assert_unprocessable()
        .assert_json_path("page", "login");
    assert_eq!(
        error(send, "email"),
        "Too many wrong codes. Please start again."
    );
    assert_eq!(emailed_codes(&mail).len(), 2);

    browser
        .get("/login/challenge")
        .await
        .assert_unprocessable()
        .assert_json_path("page", "login");

    Ok(())
}

#[laravel::test(app = emailed)]
async fn an_account_is_sent_exactly_its_limit_of_codes_at_once(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    email_code(id).await?;
    let mail = laravel::mail::fake();
    let mut browsers: Vec<Browser<'_>> = (1..=5)
        .map(|number| Browser::new(&app, &format!("Browser {number}")))
        .collect();

    for browser in &mut browsers {
        browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    }

    let [first, second, third, fourth, fifth] = &mut browsers[..] else {
        unreachable!("five browsers");
    };
    let send = json!({});
    let answers = tokio::join!(
        first.post("/login/challenge/email-code/send", send.clone()),
        second.post("/login/challenge/email-code/send", send.clone()),
        third.post("/login/challenge/email-code/send", send.clone()),
        fourth.post("/login/challenge/email-code/send", send.clone()),
        fifth.post("/login/challenge/email-code/send", send.clone()),
    );
    let statuses = [
        answers.0.status().as_u16(),
        answers.1.status().as_u16(),
        answers.2.status().as_u16(),
        answers.3.status().as_u16(),
        answers.4.status().as_u16(),
    ];

    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        3,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|status| **status == 429).count(),
        2,
        "{statuses:?}"
    );
    assert_eq!(emailed_codes(&mail).len(), 3);

    Ok(())
}

#[laravel::test(app = emailed)]
async fn another_applications_code_factor_is_no_factor_here(
    app: Application,
) -> laravel::Result<()> {
    // Another application in the process with a `text` factor.
    let _other = texting();
    let id = user(EMAIL).await?;
    email_code(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    browser
        .post("/login/challenge/text/send", json!({}))
        .await
        .assert_not_found();
    browser
        .post(
            "/user/authenticators/text",
            json!({ "phone": "+15555550107" }),
        )
        .await;
    assert!(sent_to("+15555550107").is_empty());

    Ok(())
}

/// A factor of letters to an address, one per user.
fn lettering() -> Application {
    let app = support::configure_with(
        |_| {},
        |provider| {
            provider.code_factor(
                CodeFactor::new("letter", "Letter", TextMessage)
                    .expire_after(Duration::from_secs(300))
                    .sent_to_an_address()
                    .one_per_user(),
            )
        },
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = lettering)]
async fn a_factor_sent_to_an_address_is_a_step_and_one_per_user_replaces(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    for number in ["+15555550108", "+15555550109"] {
        // A step to an address of its own, so adding one takes the password
        // as a factor would.
        browser
            .post(
                "/user/authenticators/letter",
                json!({ "phone": number, "password": PASSWORD }),
            )
            .await
            .assert_ok();
        let code = sent_to(number)[0].code.clone();

        let added = browser
            .post(
                "/user/authenticators/letter/confirm",
                json!({ "code": code }),
            )
            .await;
        added.assert_ok();
        // And comes with no recovery codes.
        assert!(added.json().get("recoveryCodes").is_none());
    }

    // The second took the first's place.
    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'letter'")
            .scalar::<i64>()
            .await?,
        Some(1)
    );

    let mut next = Browser::new(&app, "Browser 2");
    next.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    next.post("/login/challenge/letter/send", json!({}))
        .await
        .assert_ok();
    let code = sent_to("+15555550109")[1].code.clone();
    next.post("/login/challenge/letter", json!({ "code": code }))
        .await
        .assert_ok();

    // A password and a letter are AAL1.
    assert_eq!(
        db::query!("SELECT MAX(assurance) FROM keyring_sessions")
            .scalar::<i64>()
            .await?,
        Some(1)
    );

    Ok(())
}

/// Emailed codes, with two steps as the policy.
fn two_steps() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_extra_step());
        keyring.policy = laravel_keyring::Requirement::steps(2);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = two_steps)]
async fn two_steps_as_the_policy_take_a_password_and_an_emailed_code(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    email_code(id).await?;
    let mail = laravel::mail::fake();
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_status(202)
        .assert_json_path("page", "challenge");
    browser
        .get("/login/challenge")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "email-code");
    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok();
    browser
        .post(
            "/login/challenge/email-code",
            json!({ "code": emailed_codes(&mail)[0] }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");

    assert_eq!(
        db::query!("SELECT assurance FROM keyring_sessions")
            .scalar::<i64>()
            .await?,
        Some(1)
    );

    Ok(())
}

#[laravel::test(app = lettering)]
async fn a_step_to_an_address_of_its_own_takes_the_password_to_add(
    app: Application,
) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550110";
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // A copy of the session has the fresh verification but not the
    // password, and would choose where every sign in's code goes.
    browser
        .post("/user/authenticators/letter", json!({ "phone": NUMBER }))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.password",
            json!(["Enter your password to add this sign-in method."]),
        );
    assert!(sent_to(NUMBER).is_empty());
    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'letter'")
            .scalar::<i64>()
            .await?,
        Some(0)
    );

    // The owner still signs in with the password alone.
    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = lettering)]
async fn a_step_to_an_address_of_its_own_added_without_the_password_waits_to_be_established(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    // As one added before the account had a password to ask for: nothing
    // checked who added it.
    let row = laravel::str::ulid().to_string().to_lowercase();
    let secret = laravel::crypt::encrypt_string("+15555550111")?;
    let meta = json!({ "added_without_password": true });
    let now = laravel::now();
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'letter', 'Letter', {secret}, {meta}, {now}, {now},
            {now})"
    )
    .insert()
    .await?;

    // Only the password, while it's new.
    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();
    assert!(sent_to("+15555550111").is_empty());

    // Once the account has had it a while, it's asked for.
    app.travel(Duration::from_secs(7 * 24 * 60 * 60 + 1));
    let mut later = Browser::new(&app, "Browser 2");
    later.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    later
        .get("/login/challenge")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "letter");

    Ok(())
}

/// Sign ins from browsers nobody has signed in from, by someone who knows
/// the password but can't read the inbox, until the account's codes for
/// them are used up.
async fn use_up_codes_elsewhere(app: &Application) {
    for number in 1..=4 {
        let mut stranger = Browser::new(app, &format!("Stranger {number}"));
        stranger.sign_in(EMAIL, PASSWORD).await.assert_status(202);
        let sent = stranger
            .post("/login/challenge/email-code/send", json!({}))
            .await;

        if number < 4 {
            sent.assert_ok();
        } else {
            sent.assert_status(429);
        }
    }
}

/// Emailed codes on and devices off, with the clock stopped at the start of
/// a second.
fn emailed_without_devices() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_extra_step());
        keyring.features.devices = false;
    })
    .create();
    app.freeze_second();
    app
}

/// A browser that signed in to the account with the password, before it
/// asked for anything more, and signed out: it keeps what the sign in gave
/// it.
async fn signed_in_before<'a>(app: &'a Application, name: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, name);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser
}

/// The browsers the owner signed in from share one bucket of codes, apart
/// from everyone else's: the owner finishes signing in once strangers have
/// used theirs up, and a second browser of theirs finds the bucket spent.
async fn owners_browsers_share_one_bucket(app: &Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mail = laravel::mail::fake();
    let mut phone = signed_in_before(app, "Phone").await;
    let mut laptop = signed_in_before(app, "Laptop").await;
    email_code(id).await?;

    use_up_codes_elsewhere(app).await;

    phone.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    for _ in 0..3 {
        phone
            .post("/login/challenge/email-code/send", json!({}))
            .await
            .assert_ok();
    }
    phone
        .post(
            "/login/challenge/email-code",
            json!({ "code": emailed_codes(&mail).last().unwrap() }),
        )
        .await
        .assert_ok();

    // One bucket for them all: whoever can sign in can make more browsers
    // known.
    laptop.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    laptop
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_status(429);

    assert_eq!(emailed_codes(&mail).len(), 6);

    Ok(())
}

#[laravel::test(app = emailed)]
async fn the_owners_known_browsers_share_codes_of_their_own(
    app: Application,
) -> laravel::Result<()> {
    owners_browsers_share_one_bucket(&app).await
}

#[laravel::test(app = emailed_without_devices)]
async fn without_devices_browsers_that_finished_a_sign_in_share_codes_of_their_own(
    app: Application,
) -> laravel::Result<()> {
    owners_browsers_share_one_bucket(&app).await
}

#[laravel::test(app = emailed_without_devices)]
async fn without_devices_a_sign_ins_proof_cant_be_made_or_moved(
    app: Application,
) -> laravel::Result<()> {
    user("abigail@example.test").await?;
    let id = user(EMAIL).await?;
    let _mail = laravel::mail::fake();

    let mut theirs = Browser::new(&app, "Theirs");
    theirs
        .sign_in("abigail@example.test", PASSWORD)
        .await
        .assert_ok();
    let proof = theirs
        .cookie("known_browser")
        .expect("a finished sign in gives the browser its proof")
        .to_owned();
    // A sign in that hasn't finished gives nothing.
    let mut waiting = Browser::new(&app, "Waiting");
    email_code(id).await?;
    waiting.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    assert!(waiting.cookie("known_browser").is_none());

    use_up_codes_elsewhere(&app).await;

    let made = laravel::crypt::encrypt_string(r#"{"account":"user:someone","at":1}"#)?;
    for (number, value) in [proof, made, "not encrypted".to_owned()]
        .into_iter()
        .enumerate()
    {
        let mut browser = Browser::new(&app, &format!("Holder {number}"));
        browser.hold("known_browser", &value);
        browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
        browser
            .post("/login/challenge/email-code/send", json!({}))
            .await
            .assert_status(429);
    }

    Ok(())
}

#[laravel::test(app = emailed)]
async fn a_signed_out_devices_cookie_counts_with_everyone_else(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let _mail = laravel::mail::fake();
    let mut owner = signed_in_before(&app, "Owner").await;
    let now = laravel::now();
    db::query!("UPDATE keyring_devices SET revoked_at = {now}")
        .update()
        .await?;
    email_code(id).await?;

    use_up_codes_elsewhere(&app).await;

    owner.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    owner
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = emailed)]
async fn enrollments_share_one_bucket_apart_from_sign_ins(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let _mail = laravel::mail::fake();
    let mut owner = Browser::new(&app, "Owner");
    owner.sign_in(EMAIL, PASSWORD).await.assert_ok();

    for _ in 0..3 {
        owner
            .post("/user/authenticators/email-code", json!({}))
            .await
            .assert_ok();
    }
    owner
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_status(429);

    // Another signed-in browser of the account's shares it.
    let mut other = Browser::new(&app, "Other");
    other.sign_in(EMAIL, PASSWORD).await.assert_ok();
    other
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = emailed)]
async fn a_forgotten_browser_counts_with_everyone_else(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let _mail = laravel::mail::fake();
    let mut owner = Browser::new(&app, "Owner");
    owner.sign_in(EMAIL, PASSWORD).await.assert_ok();
    owner.post("/logout", json!({})).await.assert_no_content();
    email_code(id).await?;
    // The account's browsers forgotten since, as signing out everywhere or
    // a password change does: the mark the PHP package keeps.
    app.travel(Duration::from_secs(1));
    let account = format!("user:{MORPH_CLASS}:{id}");
    cache::put(
        &format!(
            "keyring:known-since:{}",
            hex::encode(Sha1::digest(account.as_bytes()))
        ),
        laravel::now().timestamp().as_second(),
        Duration::from_secs(3600),
    )
    .await?;

    use_up_codes_elsewhere(&app).await;

    owner.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    owner
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = emailed)]
async fn a_step_up_has_codes_of_its_own(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let _mail = laravel::mail::fake();
    let mut owner = Browser::new(&app, "Owner");
    owner.sign_in(EMAIL, PASSWORD).await.assert_ok();
    // Not a browser it knows: only signed in.
    owner.drop_cookie("known_device");
    email_code(id).await?;

    use_up_codes_elsewhere(&app).await;

    // Adding a method asks for a step-up first, which is signed in
    // already: the password, then a code.
    owner
        .post("/user/authenticators/totp", json!({}))
        .await
        .assert_status(423);
    owner
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    owner
        .post("/confirm/email-code/send", json!({}))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = lettering)]
async fn an_established_step_to_an_address_of_its_own_is_frozen_like_a_factor(
    app: Application,
) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550112";
    let id = user(EMAIL).await?;
    let row = laravel::str::ulid().to_string().to_lowercase();
    let secret = laravel::crypt::encrypt_string(NUMBER)?;
    let added = laravel::now().timestamp() - Duration::from_secs(8 * 24 * 60 * 60);
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'letter', 'Letter', {secret}, {added}, {added},
            {added})"
    )
    .insert()
    .await?;

    // Signed in with the password and a letter: as fresh as can be.
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/letter/send", json!({}))
        .await
        .assert_ok();
    let code = sent_to(NUMBER)[0].code.clone();
    browser
        .post("/login/challenge/letter", json!({ "code": code }))
        .await
        .assert_ok();

    // Something established was just taken off the account.
    let (change, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_sign_in_changes (id, authenticatable_type, authenticatable_id,
            changed_at, password_set_at, created_at, updated_at)
        VALUES ({change}, {MORPH_CLASS}, {id}, {now}, NULL, {now}, {now})"
    )
    .insert()
    .await?;

    let removed = browser.delete(&format!("/user/authenticators/{row}")).await;
    removed.assert_unprocessable();
    assert_eq!(removed.json()["frozen"]["reason"], "recent-change");

    let renamed = browser
        .send(
            app.patch(format!("/user/authenticators/{row}"))
                .json(json!({ "name": "Their phone" })),
        )
        .await;
    renamed.assert_unprocessable();
    assert_eq!(renamed.json()["frozen"]["reason"], "recent-change");

    let replaced = browser
        .post(
            "/user/authenticators/letter",
            json!({ "phone": "+15555550113", "password": PASSWORD }),
        )
        .await;
    replaced.assert_unprocessable();
    assert_eq!(replaced.json()["frozen"]["reason"], "recent-change");
    assert!(sent_to("+15555550113").is_empty());

    Ok(())
}

/// A browser that signed in with the password alone, and then added an
/// emailed code, which sign ins now ask for: it stops counting as known
/// until it signs in again, and its device, if it has one, stays trusted.
async fn adding_a_step_forgets_the_browsers_that_signed_in_without_it(
    app: &Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();
    let mut owner = Browser::new(app, "Owner");
    owner.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let until = laravel::now().timestamp() + Duration::from_secs(30 * 24 * 60 * 60);
    db::query!("UPDATE keyring_devices SET trusted_until = {until}")
        .update()
        .await?;
    app.travel(Duration::from_secs(1));

    owner
        .post("/user/authenticators/email-code", json!({}))
        .await
        .assert_ok();
    owner
        .post(
            "/user/authenticators/email-code/confirm",
            json!({ "code": emailed_codes(&mail)[0] }),
        )
        .await
        .assert_ok();
    owner.post("/logout", json!({})).await.assert_no_content();

    use_up_codes_elsewhere(app).await;

    owner.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    owner
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_status(429);

    let trusted =
        db::query!("SELECT COUNT(*) FROM keyring_devices WHERE trusted_until IS NOT NULL")
            .scalar::<i64>()
            .await?;
    let devices = db::query!("SELECT COUNT(*) FROM keyring_devices")
        .scalar::<i64>()
        .await?;
    assert_eq!(trusted, devices);

    Ok(())
}

#[laravel::test(app = emailed)]
async fn adding_a_step_forgets_known_devices_and_leaves_them_trusted(
    app: Application,
) -> laravel::Result<()> {
    adding_a_step_forgets_the_browsers_that_signed_in_without_it(&app).await
}

#[laravel::test(app = emailed_without_devices)]
async fn without_devices_adding_a_step_forgets_browsers_that_signed_in_without_it(
    app: Application,
) -> laravel::Result<()> {
    adding_a_step_forgets_the_browsers_that_signed_in_without_it(&app).await
}

/// A code factor that proves something the user is, and nothing they have,
/// with two steps as the policy.
fn face_codes() -> Application {
    let app = support::configure_with(
        |keyring| keyring.policy = laravel_keyring::Requirement::steps(2),
        |provider| {
            provider.code_factor(
                CodeFactor::new("face", "Face", TextMessage)
                    .expire_after(Duration::from_secs(300))
                    .categories([Category::Inherence]),
            )
        },
    )
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = face_codes)]
async fn a_code_factor_proves_the_categories_it_says(app: Application) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550120";
    let id = user(EMAIL).await?;
    authenticator_of(id, "face", NUMBER).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/face/send", json!({}))
        .await
        .assert_ok();
    browser
        .post(
            "/login/challenge/face",
            json!({ "code": sent_to(NUMBER)[0].code }),
        )
        .await
        .assert_ok();

    // Two kinds, which the policy asked for, but nothing the user has, so
    // AAL1, where a code factor that says nothing is something they have
    // and makes it AAL2.
    assert_eq!(
        db::query!("SELECT assurance FROM keyring_sessions")
            .scalar::<i64>()
            .await?,
        Some(1)
    );

    Ok(())
}

/// A code factor, `capped`, with limits of its own, and the config's for
/// the rest.
fn capped_with(limits: FactorLimits) -> Application {
    let app = support::configure_with(
        |_| {},
        move |provider| {
            provider.code_factor(
                CodeFactor::new("capped", "Phone", TextMessage)
                    .expire_after(Duration::from_secs(300))
                    .limits(limits),
            )
        },
    )
    .create();
    app.freeze_second();
    app
}

/// Two answers a minute for an account, where `limits.per_account` allows
/// five.
fn capped_per_account() -> Application {
    capped_with(FactorLimits {
        per_account: Limit::At(2),
        ..FactorLimits::default()
    })
}

/// Two answers a minute from an address, where `limits.per_ip` allows
/// twenty.
fn capped_per_ip() -> Application {
    capped_with(FactorLimits {
        per_ip: Limit::At(2),
        ..FactorLimits::default()
    })
}

/// Two wrong answers in a row, where `limits.consecutive` allows 100.
fn capped_in_a_row() -> Application {
    capped_with(FactorLimits {
        consecutive: Limit::At(2),
        ..FactorLimits::default()
    })
}

/// Sign in with the password, have a code sent to `number`, and return it.
async fn sent_at_sign_in(browser: &mut Browser<'_>, number: &str) -> String {
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/capped/send", json!({}))
        .await
        .assert_ok();

    sent_to(number).last().expect("a code").code.clone()
}

/// Two wrong answers, then the right one, which comes back as this.
async fn third_answer(browser: &mut Browser<'_>, path: &str, code: &str) -> u16 {
    for _ in 0..2 {
        browser
            .post(path, json!({ "code": "00000000" }))
            .await
            .assert_unprocessable();
    }

    browser
        .post(path, json!({ "code": code }))
        .await
        .status()
        .as_u16()
}

#[laravel::test(app = capped_per_account)]
async fn a_code_factor_can_have_limits_of_its_own(app: Application) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550121";
    let id = user(EMAIL).await?;
    authenticator_of(id, "capped", NUMBER).await?;
    support::totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let code = sent_at_sign_in(&mut browser, NUMBER).await;

    // The third in the minute is refused, the right code too.
    assert_eq!(
        third_answer(&mut browser, "/login/challenge/capped", &code).await,
        429
    );

    // Another factor keeps the config's five.
    let mut other = Browser::new(&app, "Browser 2");
    other.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    for _ in 0..3 {
        other
            .post("/login/challenge/totp", json!({ "code": "000000" }))
            .await
            .assert_unprocessable();
    }

    Ok(())
}

#[laravel::test(app = capped_per_account)]
async fn a_code_factors_own_limits_hold_on_a_step_up_too(app: Application) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550122";
    let id = user(EMAIL).await?;
    authenticator_of(id, "capped", NUMBER).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let code = sent_at_sign_in(&mut browser, NUMBER).await;
    browser
        .post("/login/challenge/capped", json!({ "code": code }))
        .await
        .assert_ok();

    // A minute on, so the sign in's answer doesn't count.
    app.travel(Duration::from_secs(61));
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/capped/send", json!({}))
        .await
        .assert_ok();
    let code = sent_to(NUMBER).last().unwrap().code.clone();

    assert_eq!(
        third_answer(&mut browser, "/confirm/capped", &code).await,
        429
    );

    Ok(())
}

#[laravel::test(app = capped_per_ip)]
async fn a_code_factor_can_have_its_own_limit_on_an_address(
    app: Application,
) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550123";
    let id = user(EMAIL).await?;
    authenticator_of(id, "capped", NUMBER).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let code = sent_at_sign_in(&mut browser, NUMBER).await;

    assert_eq!(
        third_answer(&mut browser, "/login/challenge/capped", &code).await,
        429
    );

    Ok(())
}

#[laravel::test(app = capped_in_a_row)]
async fn a_code_factor_can_have_its_own_cap_on_failures_in_a_row(
    app: Application,
) -> laravel::Result<()> {
    const NUMBER: &str = "+15555550124";
    let id = user(EMAIL).await?;
    authenticator_of(id, "capped", NUMBER).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let code = sent_at_sign_in(&mut browser, NUMBER).await;
    let refused = third_answer(&mut browser, "/login/challenge/capped", &code).await;
    assert_eq!(refused, 429);

    // However long it waits: the cap holds until it's set up again.
    app.travel(Duration::from_secs(10 * 60));
    let mut later = Browser::new(&app, "Browser 2");
    let code = sent_at_sign_in(&mut later, NUMBER).await;
    later
        .post("/login/challenge/capped", json!({ "code": code }))
        .await
        .assert_status(429);

    Ok(())
}
