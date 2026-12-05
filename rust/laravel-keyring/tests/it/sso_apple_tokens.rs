//! Apple's refresh tokens, kept on the link and revoked when it goes, and
//! its server-to-server notifications, as the PHP package's
//! `TokenRevocationTest` and `ProviderNotificationsTest`.

use crate::support;

use std::sync::{Mutex, PoisonError};

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::events::ProviderNotified;
use laravel_keyring::sso::revocation::RevokeProviderToken;
use laravel_keyring::sso::{Apple, ProviderNotification, credential_id};
use laravel_keyring::testing::{AuthenticatorFactory, FakeIdentityProvider};
use serde_json::{Value, json};

use crate::sso_apple::{apple, binding, built, linked, location, post, signed_in_at_apple};

use self::support::{Browser, PASSWORD};

const SUBJECT: &str = "apple.tokens";

/// Every notification acted on, for the tests to find theirs by subject.
static NOTIFIED: Mutex<Vec<ProviderNotification>> = Mutex::new(Vec::new());

async fn notified(
    event: laravel::event::Event<ProviderNotified<support::User>>,
) -> laravel::Result<()> {
    NOTIFIED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(event.notification.clone());

    Ok(())
}

fn notified_about(subject: &str) -> Vec<ProviderNotification> {
    NOTIFIED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|notification| notification.subject == subject)
        .cloned()
        .collect()
}

fn app() -> Application {
    built(
        |_| {},
        |_| {},
        |builder| {
            builder.with_events(|events, _| {
                events.listen(notified);
            })
        },
    )
}

/// The link's secret as stored, and decrypted.
async fn stored_secret(subject: &str) -> laravel::Result<(Option<String>, Option<String>)> {
    let credential = credential_id(Apple::ISSUER, subject);
    let rows =
        db::query!("SELECT secret FROM keyring_authenticators WHERE credential_id = {credential}")
            .select()
            .await?;
    let stored: Option<String> = rows
        .first()
        .map(|row| row.try_get("secret"))
        .transpose()?
        .flatten();
    let decrypted = stored
        .as_deref()
        .and_then(|secret| laravel::crypt::decrypt_string(secret).ok());

    Ok((stored, decrypted))
}

async fn link_exists(subject: &str) -> laravel::Result<bool> {
    let credential = credential_id(Apple::ISSUER, subject);

    Ok(
        !db::query!("SELECT id FROM keyring_authenticators WHERE credential_id = {credential}")
            .select()
            .await?
            .is_empty(),
    )
}

async fn link_id(subject: &str) -> laravel::Result<String> {
    let credential = credential_id(Apple::ISSUER, subject);
    let rows =
        db::query!("SELECT id FROM keyring_authenticators WHERE credential_id = {credential}")
            .select()
            .await?;

    rows.first().expect("the link").try_get("id")
}

/// Signed in through Apple as the subject's user, who linked it.
async fn signed_in<'a>(
    app: &'a Application,
    apple: &FakeIdentityProvider,
    subject: &str,
) -> Browser<'a> {
    linked(apple, subject).await.expect("the link");
    let mut browser = Browser::new(app, "Browser");
    signed_in_at_apple(&mut browser, app, apple)
        .await
        .assert_ok();

    browser
}

#[laravel::test(app = app)]
async fn the_refresh_token_is_kept_on_the_link_encrypted_and_never_shown(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = signed_in(&app, &apple, SUBJECT).await;
    let token = apple.refresh_tokens().last().cloned().expect("a token");

    let (stored, decrypted) = stored_secret(SUBJECT).await?;

    assert_eq!(decrypted.as_deref(), Some(token.as_str()));
    assert!(stored.is_some_and(|stored| !stored.contains(&token)));
    let events = db::query!("SELECT meta FROM keyring_events")
        .select()
        .await?;
    for event in events {
        let meta: Option<String> = event.try_get("meta")?;
        assert!(meta.is_none_or(|meta| !meta.contains(&token)));
    }
    let sessions = browser.get("/user/sessions").await.text();
    assert!(!sessions.contains(&token));

    Ok(())
}

#[laravel::test(app = app)]
async fn each_sign_in_keeps_its_newest_token(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = signed_in(&app, &apple, SUBJECT).await;
    browser.post("/logout", json!({})).await;

    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();

    assert_eq!(
        stored_secret(SUBJECT).await?.1,
        apple.refresh_tokens().last().cloned()
    );
    assert_eq!(apple.refresh_tokens().len(), 2);

    Ok(())
}

#[laravel::test(app = app)]
async fn linking_keeps_the_token_too(app: Application) -> laravel::Result<()> {
    let apple = apple();
    apple.sign_in(json!({ "sub": "apple.token-link" }));
    support::user("apple.token-link@example.test").await?;
    let mut browser = Browser::new(&app, "Browser");
    browser
        .sign_in("apple.token-link@example.test", PASSWORD)
        .await
        .assert_ok();
    let url = browser
        .post(
            "/user/authenticators/sso",
            json!({ "provider": "apple", "password": PASSWORD }),
        )
        .await
        .assert_ok()
        .json()["enrollment"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let cookie = binding(&browser);
    let to = location(&post(&app, &apple.approve(&url), cookie.as_ref()).await);
    browser.get(&to).await.assert_ok();

    assert_eq!(
        stored_secret("apple.token-link").await?.1,
        apple.refresh_tokens().last().cloned()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn unlinking_apple_revokes_the_token(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = signed_in(&app, &apple, SUBJECT).await;
    let id = link_id(SUBJECT).await?;

    // A sign in with Apple is never fresh, so the password confirms it first.
    browser
        .delete(&format!("/user/authenticators/{id}"))
        .await
        .assert_status(423);
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser
        .delete(&format!("/user/authenticators/{id}"))
        .await
        .assert_ok();

    assert_eq!(apple.revoked(), apple.refresh_tokens());
    assert!(!link_exists(SUBJECT).await?);

    Ok(())
}

#[laravel::test(app = app)]
async fn deleting_the_account_revokes_the_token(app: Application) -> laravel::Result<()> {
    let apple = apple();
    signed_in(&app, &apple, SUBJECT).await;
    let user = support::Users
        .find_for_login(&format!("{SUBJECT}@example.test"))
        .await?
        .expect("the user");

    laravel_keyring::user_deleted(&user).await?;

    assert_eq!(apple.revoked(), apple.refresh_tokens());
    assert!(!link_exists(SUBJECT).await?);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_link_goes_even_when_apple_cant_revoke(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = signed_in(&app, &apple, SUBJECT).await;
    let id = link_id(SUBJECT).await?;
    apple.fail_revocation(Some(503));

    // A sign in with Apple is never fresh, so the password confirms it first.
    browser
        .delete(&format!("/user/authenticators/{id}"))
        .await
        .assert_status(423);
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser
        .delete(&format!("/user/authenticators/{id}"))
        .await
        .assert_ok();

    assert!(apple.revoked().is_empty());
    assert!(!link_exists(SUBJECT).await?);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_token_is_revoked_from_the_queue_encrypted_and_retried(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let mut browser = signed_in(&app, &apple, SUBJECT).await;
    let id = link_id(SUBJECT).await?;
    let token = apple.refresh_tokens().last().cloned().expect("a token");
    let queue = laravel::queue::fake();

    // A sign in with Apple is never fresh, so the password confirms it first.
    browser
        .delete(&format!("/user/authenticators/{id}"))
        .await
        .assert_status(423);
    browser.get("/confirm").await.assert_ok();
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    browser
        .delete(&format!("/user/authenticators/{id}"))
        .await
        .assert_ok();

    queue.assert_pushed_where::<RevokeProviderToken>(|job| {
        job.provider == "apple"
            && !job.token.contains(&token)
            && laravel::crypt::decrypt_string(&job.token).ok().as_deref() == Some(token.as_str())
    });
    assert!(apple.revoked().is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn the_job_revokes_once_apple_answers_again(app: Application) -> laravel::Result<()> {
    let apple = apple();
    apple.fail_revocation(Some(503));
    let job = || RevokeProviderToken {
        provider: "apple".to_owned(),
        token: laravel::crypt::encrypt_string("fake-refresh-later").expect("encrypted"),
    };

    app.job(job()).await.assert_failed();

    apple.fail_revocation(None);
    app.job(job()).await.assert_succeeded();

    assert_eq!(apple.revoked(), ["fake-refresh-later"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_job_has_nothing_to_do_for_a_provider_no_longer_configured(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();

    app.job(RevokeProviderToken {
        provider: "gone".to_owned(),
        token: laravel::crypt::encrypt_string("fake-refresh-gone").expect("encrypted"),
    })
    .await
    .assert_succeeded();

    assert!(apple.revoked().is_empty());

    Ok(())
}

// Notifications.

/// A link of the subject's own, with a token, without signing in.
async fn linked_with_token(subject: &str) -> laravel::Result<()> {
    let id = support::user(&format!("{subject}@example.test")).await?;
    AuthenticatorFactory::sso("apple", subject, Apple::ISSUER, None)
        .create_for(id)
        .await?;
    let credential = credential_id(Apple::ISSUER, subject);
    let secret = laravel::crypt::encrypt_string("fake-refresh-kept")?;
    db::query!(
        "UPDATE keyring_authenticators SET secret = {secret} WHERE credential_id = {credential}"
    )
    .update()
    .await?;

    Ok(())
}

async fn notify(app: &Application, body: Value) -> TestResponse {
    app.post("/auth/apple/notifications")
        .header("origin", "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .json(body)
        .await
}

#[laravel::test(app = app)]
async fn a_user_who_left_apple_is_unlinked_without_revoking(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();

    for kind in [
        ProviderNotification::CONSENT_REVOKED,
        ProviderNotification::ACCOUNT_DELETED,
    ] {
        let subject = format!("apple.left-{kind}");
        linked_with_token(&subject).await?;
        apple.sign_in(json!({ "sub": subject }));

        let answer = notify(&app, apple.notification(kind, json!({}), json!({}))).await;
        answer.assert_ok();
        assert_eq!(answer.headers().get_all("set-cookie").iter().count(), 0);

        assert!(!link_exists(&subject).await?);
        assert!(apple.revoked().is_empty());
        let notified = notified_about(&subject);
        assert!(notified.iter().any(|notification| notification.kind == kind
            && notification.unlinks()
            && notification.provider == "apple"));
    }

    let entries =
        db::query!("SELECT meta, severity FROM keyring_events WHERE type = 'provider_unlinked'")
            .select()
            .await?;
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let meta: String = entry.try_get("meta")?;
        let meta: Value = serde_json::from_str(&meta)?;
        let severity: String = entry.try_get("severity")?;

        assert_eq!(severity, "notice");
        assert_eq!(meta["provider"], "apple");
        assert!(meta["name"].is_string());
        assert!(
            meta["reason"] == ProviderNotification::CONSENT_REVOKED
                || meta["reason"] == ProviderNotification::ACCOUNT_DELETED
        );
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn whether_a_relay_address_forwards_mail_is_kept_on_the_link(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.relay";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    let forwarding = || async {
        let credential = credential_id(Apple::ISSUER, subject);
        let rows = db::query!(
            "SELECT meta FROM keyring_authenticators WHERE credential_id = {credential}"
        )
        .select()
        .await
        .expect("the link");
        let meta: String = rows[0].try_get("meta").expect("meta");

        serde_json::from_str::<Value>(&meta).expect("JSON")["email_forwarding"].clone()
    };

    notify(
        &app,
        apple.notification(
            ProviderNotification::EMAIL_DISABLED,
            json!({ "email": "x7kq2m9p4d@privaterelay.appleid.com", "is_private_email": "true" }),
            json!({}),
        ),
    )
    .await
    .assert_ok();
    assert_eq!(forwarding().await, Value::Bool(false));
    assert!(notified_about(subject).iter().any(|notification| {
        notification.email.as_deref() == Some("x7kq2m9p4d@privaterelay.appleid.com")
            && !notification.unlinks()
    }));

    notify(
        &app,
        apple.notification(ProviderNotification::EMAIL_ENABLED, json!({}), json!({})),
    )
    .await
    .assert_ok();
    assert_eq!(forwarding().await, Value::Bool(true));
    assert!(link_exists(subject).await?);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_notification_is_acted_on_once(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.once";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    let body = apple.notification(ProviderNotification::EMAIL_DISABLED, json!({}), json!({}));

    notify(&app, body.clone()).await.assert_ok();
    notify(&app, body).await.assert_ok();

    assert_eq!(notified_about(subject).len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn one_for_an_account_nobody_linked_or_of_a_type_it_doesnt_know_does_nothing(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.nothing";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));

    notify(
        &app,
        apple.notification(
            ProviderNotification::CONSENT_REVOKED,
            json!({ "sub": "someone-else" }),
            json!({}),
        ),
    )
    .await
    .assert_ok();
    notify(
        &app,
        apple.notification("something-new", json!({}), json!({})),
    )
    .await
    .assert_ok();

    assert!(link_exists(subject).await?);
    assert!(notified_about(subject).is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn one_that_isnt_apples_for_this_app_and_recent_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.refused";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    let now = laravel::now().timestamp().as_second();
    let kind = ProviderNotification::CONSENT_REVOKED;

    let bodies = [
        json!({}),
        json!({ "payload": "nope" }),
        apple.notification(kind, json!({}), json!({ "iss": "https://idp.test" })),
        apple.notification(kind, json!({}), json!({ "aud": "com.example.other" })),
        apple.notification(kind, json!({}), json!({ "iat": now - 2 * 86400 })),
        apple.notification(kind, json!({}), json!({ "iat": now + 3600 })),
        apple.notification(kind, json!({}), json!({ "events": null })),
        apple.notification(kind, json!({ "sub": "" }), json!({})),
    ];

    for body in bodies {
        notify(&app, body).await.assert_status(400);
    }

    apple.signed_with_unpublished_key();
    notify(&app, apple.notification(kind, json!({}), json!({})))
        .await
        .assert_status(400);
    apple.unsigned();
    notify(&app, apple.notification(kind, json!({}), json!({})))
        .await
        .assert_status(400);

    assert!(link_exists(subject).await?);
    assert!(notified_about(subject).is_empty());

    Ok(())
}

fn one_notification() -> Application {
    built(
        |_| {},
        |keyring| keyring.limits.provider_notifications = Some(1),
        |builder| builder,
    )
}

#[laravel::test(app = one_notification)]
async fn notifications_are_limited_per_address(app: Application) -> laravel::Result<()> {
    let apple = apple();
    let body = apple.notification(ProviderNotification::EMAIL_ENABLED, json!({}), json!({}));

    notify(&app, body.clone()).await.assert_ok();
    notify(&app, body).await.assert_status(429);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_provider_that_sends_none_has_no_notifications_route(
    app: Application,
) -> laravel::Result<()> {
    let _apple = apple();

    app.post("/auth/other/notifications")
        .json(json!({ "payload": "x" }))
        .await
        .assert_not_found();

    Ok(())
}
