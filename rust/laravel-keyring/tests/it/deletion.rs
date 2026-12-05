//! Deleting a user, as the PHP package's `HasKeyring` trait does from the
//! model's `deleted` event: `user_soft_deleted()` signs them out
//! everywhere, and `user_deleted()` forgets everything Keyring kept for
//! them too.

use crate::support;

use laravel::Application;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::hash::PasswordHash;
use laravel_keyring::events::RegisteredSessionEnded;

use self::support::{Browser, MORPH_CLASS, PASSWORD, Users, user};

const TAYLOR: &str = "taylor@example.test";
const ABIGAIL: &str = "abigail@example.test";

fn app() -> Application {
    support::configure(|keyring| keyring.features.reset_passwords = true).create()
}

fn now() -> i64 {
    laravel::time::Timestamp::now().as_second()
}

fn stored(at: i64) -> laravel::time::civil::DateTime {
    let at = laravel::time::Timestamp::from_second(at).unwrap();
    laravel::time::tz::Offset::UTC.to_datetime(at)
}

/// A row in each of Keyring's tables that keeps them by owner, a reset
/// link, a trusted device, an email change waiting for confirmation and a
/// remember token, for the user `id` with the address `email`. `n` keeps
/// the rows' IDs apart.
async fn seed(id: i64, email: &str, n: u8) -> laravel::Result<()> {
    let row = format!("{n:0>26}");
    let (at, later) = (stored(now()), stored(now() + 24 * 60 * 60));

    db::query!(
        "INSERT INTO keyring_authenticators (id, authenticatable_type, authenticatable_id, factor,
            name, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'totp', 'Phone', {at}, {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_devices (id, authenticatable_type, authenticatable_id, token_hash,
            trusted_until, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {row}, {later}, {at}, {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_pending_changes (id, authenticatable_type, authenticatable_id,
            attribute, value, confirm_token, revert_token, expires_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'email', 'encrypted', {row}, {row}, {later}, {at},
            {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_failure_counts (id, authenticatable_type, authenticatable_id, factor,
            authenticator, failures, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'password', 'password', 2, {at}, {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_events (id, authenticatable_type, authenticatable_id, type, ip,
            created_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'signed_in', '203.0.113.7', {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_password_holds (id, authenticatable_type, authenticatable_id,
            created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {at}, {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO keyring_sign_in_changes (id, authenticatable_type, authenticatable_id,
            changed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {at}, {at}, {at})"
    )
    .insert()
    .await?;
    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({email}, 'hashed', {at})"
    )
    .insert()
    .await?;
    db::query!("UPDATE users SET remember_token = 'the-old-token' WHERE id = {id}")
        .update()
        .await?;

    Ok(())
}

/// How many rows the user has in each of Keyring's tables that keep them
/// by owner, in the PHP package's order: authenticators, devices, pending
/// changes, failure counts, security log entries, password holds and
/// sign-in changes.
async fn owned(id: i64) -> laravel::Result<[i64; 7]> {
    let count = |found: Option<i64>| found.unwrap_or_default();

    Ok([
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_authenticators
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_devices
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_pending_changes
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_failure_counts
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_events
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_password_holds
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
        count(
            db::query!(
                "SELECT COUNT(*) FROM keyring_sign_in_changes
                WHERE authenticatable_type = {MORPH_CLASS} AND authenticatable_id = {id}"
            )
            .scalar::<i64>()
            .await?,
        ),
    ])
}

async fn reset_links(email: &str) -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM password_reset_tokens WHERE email = {email}")
            .scalar::<i64>()
            .await?
            .unwrap_or_default(),
    )
}

/// Why each of the user's session records ended, `None` for one still
/// open.
async fn end_reasons(id: i64) -> laravel::Result<Vec<Option<String>>> {
    let user_id = id.to_string();

    db::query!("SELECT end_reason FROM keyring_sessions WHERE user_id = {user_id}")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<Option<String>>("end_reason"))
        .collect()
}

async fn trusted_devices(id: i64) -> laravel::Result<i64> {
    Ok(db::query!(
        "SELECT COUNT(*) FROM keyring_devices
        WHERE authenticatable_id = {id} AND trusted_until IS NOT NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or_default())
}

async fn cancelled_changes(id: i64) -> laravel::Result<i64> {
    Ok(db::query!(
        "SELECT COUNT(*) FROM keyring_pending_changes
        WHERE authenticatable_id = {id} AND cancelled_at IS NOT NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or_default())
}

async fn remember_token(id: i64) -> laravel::Result<Option<String>> {
    Ok(
        db::query!("SELECT remember_token FROM users WHERE id = {id}")
            .scalar::<Option<String>>()
            .await?
            .flatten(),
    )
}

/// Taylor and Abigail, each signed in twice and with a row in every table.
async fn two_users(app: &Application) -> laravel::Result<(i64, i64, [Browser<'_>; 2])> {
    let (taylor, abigail) = (user(TAYLOR).await?, user(ABIGAIL).await?);
    let mut browsers = [
        Browser::new(app, "Browser 1"),
        Browser::new(app, "Browser 2"),
    ];

    for browser in &mut browsers {
        browser.sign_in(TAYLOR, PASSWORD).await.assert_ok();
    }
    for agent in ["Browser 3", "Browser 4"] {
        Browser::new(app, agent)
            .sign_in(ABIGAIL, PASSWORD)
            .await
            .assert_ok();
    }

    seed(taylor, TAYLOR, 1).await?;
    seed(abigail, ABIGAIL, 2).await?;

    Ok((taylor, abigail, browsers))
}

#[laravel::test(app = app)]
async fn a_user_deleted_for_good_is_signed_out_and_forgotten(
    app: Application,
) -> laravel::Result<()> {
    let (taylor, abigail, mut browsers) = two_users(&app).await?;
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();
    let found = Users.find(&taylor).await?.expect("Taylor");
    let kept = owned(abigail).await?;

    laravel_keyring::user_deleted(&found).await?;

    assert_eq!(
        end_reasons(taylor).await?,
        [
            Some("account_deleted".to_owned()),
            Some("account_deleted".to_owned())
        ]
    );
    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 2);
    assert!(
        announced
            .iter()
            .all(|event| event.reason == "account_deleted")
    );
    assert_eq!(owned(taylor).await?, [0; 7]);
    assert_eq!(reset_links(TAYLOR).await?, 0);

    // Nobody else's.
    assert_eq!(end_reasons(abigail).await?, [None, None]);
    assert_eq!(owned(abigail).await?, kept);
    assert_eq!(reset_links(ABIGAIL).await?, 1);

    for browser in &mut browsers {
        assert!(!browser.signed_in().await);
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_soft_deleted_user_is_signed_out_but_keeps_what_they_sign_in_with(
    app: Application,
) -> laravel::Result<()> {
    let (taylor, abigail, mut browsers) = two_users(&app).await?;
    let events = laravel::event::fake().only::<RegisteredSessionEnded>();
    let found = Users.find(&taylor).await?.expect("Taylor");
    let kept = owned(taylor).await?;

    laravel_keyring::user_soft_deleted(&found).await?;

    assert_eq!(
        end_reasons(taylor).await?,
        [
            Some("account_deleted".to_owned()),
            Some("account_deleted".to_owned())
        ]
    );
    let announced = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(announced.len(), 2);
    assert!(
        announced
            .iter()
            .all(|event| event.reason == "account_deleted")
    );
    // No "remember me" cookie or trusted device brings them back, and an
    // email change waiting for confirmation is cancelled.
    assert_ne!(
        remember_token(taylor).await?.as_deref(),
        Some("the-old-token")
    );
    assert_eq!(trusted_devices(taylor).await?, 0);
    assert_eq!(cancelled_changes(taylor).await?, 1);
    assert_eq!(reset_links(TAYLOR).await?, 0);
    // Kept, in case they're restored.
    assert_eq!(owned(taylor).await?, kept);

    // Nobody else's.
    assert_eq!(end_reasons(abigail).await?, [None, None]);
    assert_eq!(
        remember_token(abigail).await?.as_deref(),
        Some("the-old-token")
    );
    assert_eq!(trusted_devices(abigail).await?, 1);
    assert_eq!(cancelled_changes(abigail).await?, 0);
    assert_eq!(reset_links(ABIGAIL).await?, 1);

    for browser in &mut browsers {
        assert!(!browser.signed_in().await);
    }

    Ok(())
}

/// The default features: password resets off.
fn without_resets() -> Application {
    support::app()
}

#[laravel::test(app = without_resets)]
async fn without_password_resets_the_reset_links_are_left_alone(
    _app: Application,
) -> laravel::Result<()> {
    let taylor = user(TAYLOR).await?;
    seed(taylor, TAYLOR, 1).await?;
    let found = Users.find(&taylor).await?.expect("Taylor");

    // As the PHP package's: without the feature there may be no token
    // table, so nothing looks at it.
    laravel_keyring::user_deleted(&found).await?;

    assert_eq!(reset_links(TAYLOR).await?, 1);
    assert_eq!(owned(taylor).await?, [0; 7]);

    Ok(())
}

/// A user type the provider wasn't given, as an application's admins
/// signed in under a guard of their own would be.
#[derive(Clone)]
struct Admin {
    id: i64,
    email: String,
}

impl laravel::notification::ReceivesMail for Admin {
    fn mail_address(&self) -> Option<laravel::mail::Address> {
        Some(laravel::mail::Address::new(&self.email))
    }
}

impl Authenticatable for Admin {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

#[laravel::test(app = app)]
async fn deleting_a_user_of_another_type_touches_nothing(app: Application) -> laravel::Result<()> {
    let (taylor, _, _) = two_users(&app).await?;
    let kept = owned(taylor).await?;
    // An admin with Taylor's ID and address: nothing Keyring keeps is
    // theirs, as the PHP package keeps every row under the model's own type.
    let admin = Admin {
        id: taylor,
        email: TAYLOR.to_owned(),
    };

    assert!(laravel_keyring::user_deleted(&admin).await.is_err());
    assert!(laravel_keyring::user_soft_deleted(&admin).await.is_err());

    assert_eq!(end_reasons(taylor).await?, [None, None]);
    assert_eq!(owned(taylor).await?, kept);
    assert_eq!(reset_links(TAYLOR).await?, 1);
    assert_eq!(
        remember_token(taylor).await?.as_deref(),
        Some("the-old-token")
    );
    assert_eq!(trusted_devices(taylor).await?, 1);
    assert_eq!(cancelled_changes(taylor).await?, 0);

    Ok(())
}
