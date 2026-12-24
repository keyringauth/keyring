//! The greeting each email opens with, "Hello Taylor,", from the
//! application's `notifications.greet_using()`, as the PHP package's
//! `Keyring::greetUsing()` gives it, for who each email is for: the user,
//! or a bare address. What it says, and that it's kept plain, is tested
//! with the emails themselves in `notifications::greeting`. The note to
//! an address registered again is in `verification.rs`, with a user type
//! that verifies its address.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::mail::{Email, MailFake, Message};
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use laravel_keyring::config::EmailCodes;
use laravel_keyring::notifications::Notifiable;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, user};

const EMAIL: &str = "taylor@example.test";
const NEW: &str = "taylor@new.test";

/// Every email sent or queued so far, waiting a little for those that go
/// out after the answer, until there are `count`.
async fn emails(mail: &MailFake, count: usize) -> Vec<Email> {
    let mut emails = Vec::new();

    for _ in 0..100 {
        emails = mail
            .sent::<Message>()
            .iter()
            .map(|email| (**email).clone())
            .chain(
                mail.queued::<Message>()
                    .iter()
                    .map(|email| (**email).clone()),
            )
            .collect();
        if emails.len() >= count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    emails
}

fn text_to(emails: &[Email], address: &str) -> String {
    emails
        .iter()
        .find(|email| email.has_to(address))
        .and_then(|email| email.text())
        .unwrap_or_default()
        .to_owned()
}

/// A user greeted as "Taylor", and a bare address as "there", as the
/// greeter is given it.
fn greeted(notifiable: Notifiable<'_>) -> Option<String> {
    match notifiable {
        Notifiable::User(_) => notifiable.user::<User>().map(|_| "Taylor".to_owned()),
        Notifiable::Address(address) => Some(format!("there ({address})")),
    }
}

/// A user greeted as "Taylor", and a bare address not at all.
fn users_only(notifiable: Notifiable<'_>) -> Option<String> {
    notifiable.user::<User>().map(|_| "Taylor".to_owned())
}

fn changes(greet: fn(Notifiable<'_>) -> Option<String>) -> Application {
    let app = support::configure(move |keyring| {
        keyring.features.email_changes = true;
        keyring.notifications.new_device = false;
        keyring.notifications.greet_using(greet);
    })
    .create();
    app.freeze_second();
    app
}

fn greeting_addresses() -> Application {
    changes(greeted)
}

fn greeting_users_only() -> Application {
    changes(users_only)
}

/// A greeter that panics for a bare address, which has no user.
fn panicking() -> Application {
    changes(|notifiable| Some(format!("{}", notifiable.user::<User>().expect("a user").id)))
}

async fn ask_to_change(app: &Application, to: &str) {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .post("/user/email", json!({ "email": to }))
        .await
        .assert_successful();
}

#[laravel::test(app = greeting_addresses)]
async fn an_email_changes_emails_give_the_greeter_each_bare_address(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();

    ask_to_change(&app, NEW).await;

    let emails = emails(&mail, 2).await;
    let confirm = text_to(&emails, NEW);
    assert!(
        confirm.starts_with(&format!("Hello there ({NEW}),\n\nPlease confirm")),
        "{confirm}"
    );
    let notice = text_to(&emails, EMAIL);
    assert!(
        notice.starts_with(&format!("Hello there ({EMAIL}),\n\nSomeone asked")),
        "{notice}"
    );

    Ok(())
}

#[laravel::test(app = greeting_addresses)]
async fn a_taken_address_is_greeted_as_a_bare_address(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    user(NEW).await?;
    let mail = laravel::mail::fake();

    ask_to_change(&app, NEW).await;

    let taken = text_to(&emails(&mail, 2).await, NEW);
    assert!(
        taken.starts_with(&format!("Hello there ({NEW}),\n\nSomeone tried to change")),
        "{taken}"
    );

    Ok(())
}

#[laravel::test(app = greeting_users_only)]
async fn a_bare_address_has_no_greeting_unless_the_app_has_a_name_for_it(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();

    ask_to_change(&app, NEW).await;

    for email in emails(&mail, 2).await {
        let text = email.text().unwrap_or_default();
        assert!(!text.contains("Hello"), "{text}");
    }

    Ok(())
}

#[laravel::test(app = panicking)]
async fn the_email_goes_without_a_greeting_when_the_apps_closure_panics(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();

    ask_to_change(&app, NEW).await;

    let notice = text_to(&emails(&mail, 2).await, EMAIL);
    assert!(notice.starts_with("Someone asked to change"), "{notice}");

    Ok(())
}

fn coding() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(EmailCodes::as_extra_step());
        keyring.notifications.greet_using(greeted);
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = coding)]
async fn an_emailed_code_greets_the_user_its_for(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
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
    let mail = laravel::mail::fake();

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/email-code/send", json!({}))
        .await
        .assert_ok();

    let text = text_to(&emails(&mail, 1).await, EMAIL);
    assert!(
        text.starts_with("Hello Taylor,\n\nYour verification code is "),
        "{text}"
    );

    Ok(())
}

fn own_reset_link() -> Application {
    support::configure(|keyring: &mut KeyringConfig| {
        keyring.features.reset_passwords = true;
        keyring
            .notifications
            .greet_using(greeted)
            .reset_link(|link| {
                let message = link.message();

                match &link.greeting {
                    Some(greeting) => message.text(format!("{greeting}\n\n{}", link.url)),
                    None => message,
                }
            });
    })
    .create()
}

#[laravel::test(app = own_reset_link)]
async fn a_reset_links_own_email_is_given_the_users_greeting(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post("/forgot-password", json!({ "email": EMAIL }))
        .await
        .assert_ok();

    let text = text_to(&emails(&mail, 1).await, EMAIL);
    assert!(
        text.starts_with("Hello Taylor,\n\nhttp://localhost/reset-password/"),
        "{text}"
    );

    Ok(())
}
