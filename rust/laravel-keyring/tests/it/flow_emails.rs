//! The flow emails an application replaces one by one, as the PHP package's
//! `Keyring::notifications()` and Laravel's `toMailUsing()` replace them:
//! the reset link, an email change's three and the emailed code. The
//! verification link and the email to an address registered again are in
//! `verification.rs`, with a user type that verifies its address.

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::mail::{Email, MailFake, Message};
use laravel::testing::prelude::*;
use laravel_keyring::config::EmailCodes;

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

fn own_reset_link() -> Application {
    support::configure(|keyring| {
        keyring.features.reset_passwords = true;
        keyring.notifications.reset_link(|link| {
            let user = link.user::<User>().expect("the application's user");

            Message::new().subject("Back into Acme").text(format!(
                "{} ({}): {} for {} minutes, token {}",
                user.email, link.address, link.url, link.minutes, link.token
            ))
        });
    })
    .create()
}

#[laravel::test(app = own_reset_link)]
async fn a_reset_links_own_email_is_given_the_link_and_the_user(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post("/forgot-password", json!({ "email": EMAIL }))
        .await
        .assert_ok();

    let emails = emails(&mail, 1).await;
    assert_eq!(emails.len(), 1);
    let email = &emails[0];
    assert!(email.has_to(EMAIL));
    assert_eq!(email.subject(), "Back into Acme");
    let text = email.text().unwrap_or_default();
    let token = text.rsplit("token ").next().unwrap_or_default();
    assert_eq!(token.len(), 64, "{text}");
    // The same link Keyring's own email has, made from the same token.
    assert!(
        text.starts_with(&format!(
            "{EMAIL} ({EMAIL}): http://localhost/reset-password/{token}?email=taylor%40example.test for 60 minutes"
        )),
        "{text}"
    );
    // One link stored, as ever.
    let stored = db::query!("SELECT COUNT(*) FROM password_reset_tokens WHERE email = {EMAIL}")
        .scalar::<i64>()
        .await?;
    assert_eq!(stored, Some(1));

    Ok(())
}

fn own_email_change_emails() -> Application {
    let app = support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.support_contact = Some("help@example.test".to_owned());
        // Only the change's emails go to the address.
        keyring.notifications.new_device = false;
        keyring
            .notifications
            .confirm_email_change(|confirm| {
                Message::new().subject("Confirm at Acme").text(format!(
                    "{} until {}",
                    confirm.url,
                    confirm.expires_at.as_second()
                ))
            })
            .email_change_notice(|notice| {
                Message::new().subject("Moving at Acme").text(format!(
                    "{} {} {:?} {:?}",
                    notice.email, notice.revert_url, notice.confirm_url, notice.contact
                ))
            })
            .email_address_in_use(|_| Message::new().subject("Taken at Acme").text("Taken."));
    })
    .create();
    app.freeze_second();
    app
}

async fn ask_to_change(app: &Application, to: &str) {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .post("/user/email", json!({ "email": to }))
        .await
        .assert_successful();
}

#[laravel::test(app = own_email_change_emails)]
async fn an_email_changes_own_emails_are_given_its_links(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mail = laravel::mail::fake();

    ask_to_change(&app, NEW).await;

    let emails = emails(&mail, 2).await;
    let id = db::query!("SELECT id FROM keyring_pending_changes")
        .scalar::<String>()
        .await?
        .expect("the change");
    // A day from now, the stopped clock.
    let expires = laravel::now().timestamp().as_second() + 24 * 60 * 60;

    let confirm = emails
        .iter()
        .find(|email| email.has_to(NEW))
        .expect("the email to the new address");
    assert_eq!(confirm.subject(), "Confirm at Acme");
    let text = confirm.text().unwrap_or_default();
    assert!(
        text.starts_with(&format!("http://localhost/email-changes/{id}/confirm/")),
        "{text}"
    );
    assert!(text.ends_with(&format!(" until {expires}")), "{text}");

    let notice = emails
        .iter()
        .find(|email| email.has_to(EMAIL))
        .expect("the notice to the current address");
    assert_eq!(notice.subject(), "Moving at Acme");
    let text = notice.text().unwrap_or_default();
    assert!(
        text.starts_with(&format!(
            "t•••@new.test http://localhost/email-changes/{id}/revert/"
        )),
        "{text}"
    );
    // Without a second factor this session proved, the change is confirmed
    // from here too.
    assert!(
        text.contains(&format!(
            " Some(\"http://localhost/email-changes/{id}/confirm/"
        )),
        "{text}"
    );
    assert!(text.ends_with(" Some(\"help@example.test\")"), "{text}");

    Ok(())
}

#[laravel::test(app = own_email_change_emails)]
async fn a_taken_addresss_own_email_goes_in_place_of_the_link(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    user(NEW).await?;
    let mail = laravel::mail::fake();

    ask_to_change(&app, NEW).await;

    let emails = emails(&mail, 2).await;
    let taken = emails
        .iter()
        .find(|email| email.has_to(NEW))
        .expect("the email to the new address");
    assert_eq!(taken.subject(), "Taken at Acme");
    assert_eq!(taken.text(), Some("Taken."));
    // The owner's notice is the application's too.
    assert!(
        emails
            .iter()
            .any(|email| email.has_to(EMAIL) && email.subject() == "Moving at Acme")
    );

    Ok(())
}

fn own_code() -> Application {
    let app = support::configure(|keyring| {
        let mut email_codes = EmailCodes::as_extra_step();
        email_codes.mail_using = Some(|_| Message::new().subject("mail_using's"));
        keyring.email_codes = Some(email_codes);
        keyring.notifications.verification_code(|code| {
            Message::new()
                .subject("Your Acme code")
                .text(format!("{} for {} minutes", code.code, code.minutes))
        });
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = own_code)]
async fn an_emailed_codes_own_email_goes_before_mail_using(
    app: Application,
) -> laravel::Result<()> {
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

    let sent = mail.sent::<Message>();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].has_to(EMAIL));
    assert_eq!(sent[0].subject(), "Your Acme code");
    let text = sent[0].text().unwrap_or_default().to_owned();
    let code = text.split(' ').next().unwrap_or_default().to_owned();
    assert_eq!(text, format!("{code} for 10 minutes"));

    // The code in it signs in.
    browser
        .post("/login/challenge/email-code", json!({ "code": code }))
        .await
        .assert_ok();

    Ok(())
}
