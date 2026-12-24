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

/// The subject whose first notification a listener fails.
const LISTENER_FAILS: &str = "apple.listener-fails";

/// The subject that signs in again during the deletion listener.
const RENEWED_DURING_NOTICE: &str = "apple.renewed-during-notice";

static FAILED_ONCE: Mutex<bool> = Mutex::new(false);

async fn notified(
    event: laravel::event::Event<ProviderNotified<support::User>>,
) -> laravel::Result<()> {
    if event.notification.subject == RENEWED_DURING_NOTICE {
        let used = laravel::now()
            .checked_add(laravel::time::Span::new().minutes(2))
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let secret = laravel::crypt::encrypt_string("new-refresh")?;
        let credential = credential_id(Apple::ISSUER, RENEWED_DURING_NOTICE);
        db::query!(
            "UPDATE keyring_authenticators SET last_used_at = {used}, secret = {secret}
            WHERE credential_id = {credential}"
        )
        .update()
        .await?;
    }

    if event.notification.subject == LISTENER_FAILS {
        let mut failed = FAILED_ONCE.lock().unwrap_or_else(PoisonError::into_inner);

        if !*failed {
            *failed = true;

            return Err(laravel::Error::msg("the listener is down"));
        }
    }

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
        let meta: Option<Value> = event.try_get("meta")?;
        assert!(meta.is_none_or(|meta| !meta.to_string().contains(&token)));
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
        credential_id: None,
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
        credential_id: None,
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

/// Why each of the user's session records ended, `None` for one still
/// open.
async fn end_reasons(subject: &str) -> laravel::Result<Vec<Option<String>>> {
    let email = format!("{subject}@example.test");
    let id = db::query!("SELECT id FROM users WHERE email = {email}")
        .scalar::<i64>()
        .await?
        .expect("the user")
        .to_string();

    db::query!("SELECT end_reason FROM keyring_sessions WHERE user_id = {id}")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<Option<String>>("end_reason"))
        .collect()
}

#[laravel::test(app = app)]
async fn a_user_who_stopped_using_apple_is_signed_out_and_keeps_the_link_without_its_token(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.revoked";
    let mut browser = signed_in(&app, &apple, subject).await;

    let answer = notify(
        &app,
        apple.notification(ProviderNotification::CONSENT_REVOKED, json!({}), json!({})),
    )
    .await;

    answer.assert_ok().assert_exact_json(json!({}));
    assert_eq!(answer.headers().get_all("set-cookie").iter().count(), 0);
    browser.get("/user/sessions").await.assert_status(401);
    assert_eq!(
        end_reasons(subject).await?,
        [Some("provider_signed_out".to_owned())]
    );
    assert!(link_exists(subject).await?);
    assert_eq!(stored_secret(subject).await?.0, None);
    assert!(apple.revoked().is_empty());
    assert!(notified_about(subject).iter().any(|notification| {
        notification.signs_out() && !notification.unlinks() && notification.provider == "apple"
    }));
    let logged = db::query!("SELECT type FROM keyring_events WHERE type = 'provider_unlinked'")
        .select()
        .await?;
    assert!(logged.is_empty());

    // The link still signs them in.
    signed_in_at_apple(&mut Browser::new(&app, "Again"), &app, &apple)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_who_deleted_their_apple_account_is_unlinked_and_signed_out_even_when_it_was_their_only_way_in(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();

    for (subject, kind) in [
        ("apple.deleted", ProviderNotification::ACCOUNT_DELETED),
        ("apple.deleted-documented", "account-deleted"),
    ] {
        let email = format!("{subject}@example.test");
        db::query!("INSERT INTO users (email, password) VALUES ({email}, NULL)")
            .insert()
            .await?;
        let id = db::query!("SELECT id FROM users WHERE email = {email}")
            .scalar::<i64>()
            .await?
            .expect("the user");
        AuthenticatorFactory::sso("apple", subject, Apple::ISSUER, None)
            .create_for(id)
            .await?;
        apple.sign_in(json!({ "sub": subject }));
        let mut browser = Browser::new(&app, "Browser");
        signed_in_at_apple(&mut browser, &app, &apple)
            .await
            .assert_ok();

        notify(&app, apple.notification(kind, json!({}), json!({})))
            .await
            .assert_ok()
            .assert_exact_json(json!({}));

        assert!(!link_exists(subject).await?);
        browser.get("/user/sessions").await.assert_status(401);
        assert!(apple.revoked().is_empty());
        assert!(notified_about(subject).iter().any(|notification| {
            notification.kind == ProviderNotification::ACCOUNT_DELETED && notification.unlinks()
        }));
    }

    let entries =
        db::query!("SELECT meta, severity FROM keyring_events WHERE type = 'provider_unlinked'")
            .select()
            .await?;
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let meta: Value = entry.try_get("meta")?;
        let severity: String = entry.try_get("severity")?;

        assert_eq!(severity, "notice");
        assert_eq!(meta["provider"], "apple");
        assert!(meta["name"].is_string());
        assert_eq!(meta["reason"], ProviderNotification::ACCOUNT_DELETED);
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_link_made_after_the_event_is_left_alone_however_late_apple_sends_it(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let sent = laravel::now().timestamp().as_second() - 600;

    for kind in [
        ProviderNotification::CONSENT_REVOKED,
        ProviderNotification::ACCOUNT_DELETED,
    ] {
        let subject = format!("apple.late-{kind}");
        let mut browser = signed_in(&app, &apple, &subject).await;
        let secret = stored_secret(&subject).await?.0;

        for (event, claims) in [
            (json!({ "event_time": 0 }), json!({})),
            (json!({ "event_time": sent * 1000 }), json!({})),
            (json!({ "event_time": sent }), json!({})),
            (json!({ "event_time": null }), json!({ "iat": sent })),
        ] {
            notify(&app, apple.notification(kind, event, claims))
                .await
                .assert_ok();
        }

        assert!(link_exists(&subject).await?);
        assert_eq!(stored_secret(&subject).await?.0, secret);
        browser.get("/user/sessions").await.assert_ok();
        assert!(notified_about(&subject).is_empty());
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_who_signed_in_with_apple_again_since_stays_signed_in_however_late_the_revocation_comes(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.again";
    let id = support::user(&format!("{subject}@example.test")).await?;
    AuthenticatorFactory::sso("apple", subject, Apple::ISSUER, None)
        .established()
        .create_for(id)
        .await?;
    apple.sign_in(json!({ "sub": subject }));
    let revoked = laravel::now().timestamp().as_second() - 600;

    // They stopped using Apple ten minutes ago, then signed in with it
    // again, before Apple's notification of the first came.
    let mut browser = Browser::new(&app, "Browser");
    signed_in_at_apple(&mut browser, &app, &apple)
        .await
        .assert_ok();
    let token = stored_secret(subject).await?.1;

    notify(
        &app,
        apple.notification(
            ProviderNotification::CONSENT_REVOKED,
            json!({ "event_time": revoked * 1000 }),
            json!({}),
        ),
    )
    .await
    .assert_ok();

    assert_eq!(token, apple.refresh_tokens().last().cloned());
    assert_eq!(stored_secret(subject).await?.1, token);
    browser.get("/user/sessions").await.assert_ok();
    assert!(notified_about(subject).is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_late_revocation_ends_the_sessions_from_before_it_and_keeps_the_one_signed_in_since(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.late-partial";
    let email = format!("{subject}@example.test");
    let id = support::user(&email).await?;
    AuthenticatorFactory::sso("apple", subject, Apple::ISSUER, None)
        .established()
        .create_for(id)
        .await?;
    apple.sign_in(json!({ "sub": subject }));

    // Signed in with the password, then twenty minutes on, after they
    // stopped using Apple ten minutes ago, with Apple again.
    let mut before = Browser::new(&app, "Before");
    before.sign_in(&email, PASSWORD).await.assert_ok();
    app.travel(std::time::Duration::from_secs(20 * 60));
    let revoked = laravel::now().timestamp().as_second() - 600;
    let mut since = Browser::new(&app, "Since");
    signed_in_at_apple(&mut since, &app, &apple)
        .await
        .assert_ok();
    let token = stored_secret(subject).await?.1;

    notify(
        &app,
        apple.notification(
            ProviderNotification::CONSENT_REVOKED,
            json!({ "event_time": revoked * 1000 }),
            json!({}),
        ),
    )
    .await
    .assert_ok();

    before.get("/user/sessions").await.assert_status(401);
    since.get("/user/sessions").await.assert_ok();
    assert_eq!(stored_secret(subject).await?.1, token);
    assert!(token.is_some());
    assert!(notified_about(subject).is_empty());
    let mut reasons = end_reasons(subject).await?;
    reasons.sort();
    assert_eq!(reasons, [None, Some("provider_signed_out".to_owned())]);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_minute_of_clock_drift_either_side_of_the_latest_sign_in_is_allowed(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let used = laravel::now()
        .checked_sub(laravel::time::Span::new().minutes(5))
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    let used_at = used.timestamp().as_second();
    let leeway = laravel_keyring::sso::LEEWAY;

    // How long before the sign in the event happened, and whether it acts.
    for (before, acts) in [(leeway + 1, false), (leeway, true), (5, true), (-5, true)] {
        let subject = format!("apple.drift{before}");
        let id = support::user(&format!("{subject}@example.test")).await?;
        AuthenticatorFactory::sso("apple", &subject, Apple::ISSUER, None)
            .established()
            .create_for(id)
            .await?;
        let credential = credential_id(Apple::ISSUER, &subject);
        let secret = laravel::crypt::encrypt_string("fake-refresh-kept")?;
        db::query!(
            "UPDATE keyring_authenticators SET secret = {secret}, last_used_at = {used}
            WHERE credential_id = {credential}"
        )
        .update()
        .await?;
        apple.sign_in(json!({ "sub": subject }));

        notify(
            &app,
            apple.notification(
                ProviderNotification::CONSENT_REVOKED,
                json!({ "event_time": used_at - before }),
                json!({}),
            ),
        )
        .await
        .assert_ok();

        assert_eq!(
            stored_secret(&subject).await?.0.is_none(),
            acts,
            "{before} seconds before"
        );
        assert_eq!(notified_about(&subject).len(), usize::from(acts));
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_grant_renewed_during_the_deletion_listener_survives(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked_with_token(RENEWED_DURING_NOTICE).await?;
    apple.sign_in(json!({ "sub": RENEWED_DURING_NOTICE }));

    notify(
        &app,
        apple.notification(ProviderNotification::ACCOUNT_DELETED, json!({}), json!({})),
    )
    .await
    .assert_ok();

    assert_eq!(
        stored_secret(RENEWED_DURING_NOTICE).await?.1.as_deref(),
        Some("new-refresh")
    );
    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_events WHERE type = 'provider_unlinked'")
            .scalar::<i64>()
            .await?,
        Some(0)
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_notification_whose_work_failed_is_acted_on_when_apple_sends_it_again(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    linked_with_token(LISTENER_FAILS).await?;
    apple.sign_in(json!({ "sub": LISTENER_FAILS }));
    let body = apple.notification(ProviderNotification::ACCOUNT_DELETED, json!({}), json!({}));

    notify(&app, body.clone()).await.assert_status(500);
    assert!(link_exists(LISTENER_FAILS).await?);

    notify(&app, body).await.assert_ok();
    assert!(!link_exists(LISTENER_FAILS).await?);
    assert_eq!(notified_about(LISTENER_FAILS).len(), 1);

    Ok(())
}

/// The key a notification being acted on holds, as the PHP package names
/// it.
fn working_key(body: &Value) -> String {
    use base64::Engine;
    use sha2::Digest;

    let payload = body["payload"].as_str().unwrap_or_default();
    let claims = payload.split('.').nth(1).unwrap_or_default();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(claims)
            .expect("the claims"),
    )
    .expect("JSON");
    let id = format!("apple\0{}", claims["jti"].as_str().unwrap_or_default());

    format!(
        "keyring:sso:notification-working:{}",
        hex::encode(sha2::Sha256::digest(id.as_bytes()))
    )
}

#[laravel::test(app = app)]
async fn a_copy_that_comes_while_the_first_is_being_acted_on_is_answered_503(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.working";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    let body = apple.notification(ProviderNotification::ACCOUNT_DELETED, json!({}), json!({}));
    let working = working_key(&body);

    // Another request is acting on it.
    laravel::cache::put(&working, true, std::time::Duration::from_secs(300)).await?;

    notify(&app, body.clone())
        .await
        .assert_status(503)
        .assert_json_path("message", "The notification is being acted on.");
    assert!(link_exists(subject).await?);
    assert!(notified_about(subject).is_empty());

    // That request failed and let it go, so Apple's next try acts on it.
    laravel::cache::forget(&working).await?;
    notify(&app, body.clone()).await.assert_ok();
    assert!(!link_exists(subject).await?);
    assert!(!laravel::cache::has(&working).await?);

    // And once it's done, a copy is answered and acts on nothing.
    notify(&app, body).await.assert_ok();
    assert_eq!(notified_about(subject).len(), 1);

    Ok(())
}

fn with_audiences(audiences: Value) -> Application {
    built(
        move |provider| {
            provider
                .options
                .insert("notification_audiences".to_owned(), audiences);
        },
        |_| {},
        |builder| {
            builder.with_events(|events, _| {
                events.listen(notified);
            })
        },
    )
}

fn primary_app_id() -> Application {
    with_audiences(json!([null, "", "com.example.app"]))
}

#[laravel::test(app = primary_app_id)]
async fn one_for_a_notification_audience_such_as_the_primary_app_id_is_taken(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.audience";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    let kind = ProviderNotification::EMAIL_DISABLED;

    notify(
        &app,
        apple.notification(kind, json!({}), json!({ "aud": "com.example.app" })),
    )
    .await
    .assert_ok();
    notify(
        &app,
        apple.notification(kind, json!({}), json!({ "aud": "com.example.other" })),
    )
    .await
    .assert_status(400);

    assert_eq!(notified_about(subject).len(), 1);

    Ok(())
}

#[test]
fn notification_audiences_that_arent_a_list_of_app_ids_are_refused() {
    for audiences in [
        json!("com.example.app"),
        json!([42]),
        json!({ "app": "com.example.app" }),
    ] {
        let apple = FakeIdentityProvider::apple();
        let mut provider = apple.provider("apple");
        provider
            .options
            .insert("notification_audiences".to_owned(), audiences);

        let refused = Apple::new(&provider).expect_err("refused");

        assert!(refused.to_string().contains("notification_audiences"));
    }
}

#[laravel::test(app = app)]
async fn one_that_cant_be_checked_as_apples_keys_cant_be_read_is_answered_503(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.down";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    let body = apple.notification(ProviderNotification::EMAIL_DISABLED, json!({}), json!({}));
    apple.down();

    notify(&app, body).await.assert_status(503);

    assert!(notified_about(subject).is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn apple_is_asked_once_while_it_cant_be_read_however_many_notifications_come(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.outage";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    apple.down();
    let asked = || apple.discovery_fetches() + apple.key_fetches();
    let kind = ProviderNotification::CONSENT_REVOKED;

    for _ in 0..3 {
        notify(&app, apple.notification(kind, json!({}), json!({})))
            .await
            .assert_status(503);
    }
    assert_eq!(asked(), 1);

    // Half a minute on, it's asked again.
    app.travel(std::time::Duration::from_secs(31));
    notify(&app, apple.notification(kind, json!({}), json!({})))
        .await
        .assert_status(503);
    assert_eq!(asked(), 2);
    assert!(notified_about(subject).is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn the_token_is_left_alone_once_the_same_account_is_linked_again(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.relinked";
    linked_with_token(subject).await?;
    let credential = credential_id(Apple::ISSUER, subject);
    let job = || RevokeProviderToken {
        provider: "apple".to_owned(),
        token: laravel::crypt::encrypt_string("fake-refresh-old").expect("encrypted"),
        credential_id: Some(credential.clone()),
    };

    // The link it came from is gone, and the account is linked again.
    app.job(job()).await.assert_succeeded();
    assert!(apple.revoked().is_empty());

    db::query!("DELETE FROM keyring_authenticators WHERE credential_id = {credential}")
        .delete()
        .await?;
    app.job(job()).await.assert_succeeded();
    assert_eq!(apple.revoked(), ["fake-refresh-old"]);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_job_queued_for_a_removed_link_carries_its_account(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.carried";
    let mut browser = signed_in(&app, &apple, subject).await;
    let id = link_id(subject).await?;
    let queue = laravel::queue::fake();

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

    let credential = credential_id(Apple::ISSUER, subject);
    queue.assert_pushed_where::<RevokeProviderToken>(|job| {
        job.credential_id.as_deref() == Some(credential.as_str())
    });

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
        let meta: Value = rows[0].try_get("meta").expect("meta");

        meta["email_forwarding"].clone()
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
        apple.notification(kind, json!({}), json!({ "iat": i64::MIN })),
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

#[laravel::test(app = app)]
async fn one_naming_a_key_apples_keys_were_just_read_for_is_answered_503(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let subject = "apple.unseen-key";
    linked_with_token(subject).await?;
    apple.sign_in(json!({ "sub": subject }));
    apple.signed_with_unpublished_key();
    let kind = ProviderNotification::CONSENT_REVOKED;

    // The keys are read again for it, and don't have it.
    notify(&app, apple.notification(kind, json!({}), json!({})))
        .await
        .assert_status(400);

    // They can't be read again yet, so it can't be checked.
    notify(&app, apple.notification(kind, json!({}), json!({})))
        .await
        .assert_status(503);

    // A minute on, they're read again.
    app.travel(std::time::Duration::from_secs(61));
    notify(&app, apple.notification(kind, json!({}), json!({})))
        .await
        .assert_status(400);

    assert_eq!(
        stored_secret(subject).await?.1.as_deref(),
        Some("fake-refresh-kept")
    );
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

/// [`one_notification`], with the sender's address read from a header the
/// host sets.
fn one_notification_behind_a_proxy() -> Application {
    built(
        |_| {},
        |keyring| {
            keyring.limits.provider_notifications = Some(1);
            keyring.client_ip_using = Some(|request| {
                request
                    .header("fly-client-ip")
                    .and_then(|ip| ip.parse().ok())
                    .unwrap_or_else(|| request.ip())
            });
        },
        |builder| builder,
    )
}

#[laravel::test(app = one_notification_behind_a_proxy)]
async fn the_limit_on_notifications_goes_by_the_client_ip_the_application_works_out(
    app: Application,
) -> laravel::Result<()> {
    let apple = apple();
    let body = apple.notification(ProviderNotification::EMAIL_ENABLED, json!({}), json!({}));
    let from = |ip: &str| {
        app.post("/auth/apple/notifications")
            .header("fly-client-ip", ip)
            .json(body.clone())
    };

    from("198.51.100.7").await.assert_ok();
    from("198.51.100.7")
        .await
        .assert_status(429)
        .assert_json_path("reason", "throttled");
    from("203.0.113.9").await.assert_ok();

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
