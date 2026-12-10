//! `force_remove_authenticator()`, `force_remove_authenticators()` and
//! `force_remove_all_authenticators()`, the PHP package's
//! `AuthenticatorChanges::forceRemove()`, `forceRemoveFactor()` and
//! `forceRemoveAll()`: the application's own code removing sign-in methods
//! as Keyring's own removal does, whatever the policy, the freeze or the
//! password would say.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::notification;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use laravel_keyring::{
    Input, ResetsUserPasswords, force_remove_all_authenticators, force_remove_authenticator,
    force_remove_authenticators,
};

use crate::accounts::{EMAIL, NEW_PASSWORD, php_reset_link, reset_form};

use self::support::{Accounts, Browser, MORPH_CLASS, User, Users, recovery_codes, totp, user};

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

async fn taylor() -> laravel::Result<(i64, User)> {
    let id = user("taylor@example.test").await?;
    let user = Users.find(&id).await?.expect("the user");

    Ok((id, user))
}

/// A confirmed link to an identity provider.
async fn link(id: i64, subject: &str) -> laravel::Result<String> {
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'sso', 'Idp', {subject}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

/// An authenticator whose enrollment was never confirmed.
async fn unconfirmed(id: i64, factor: &str) -> laravel::Result<String> {
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, {factor}, 'Unconfirmed', {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

async fn left(id: i64) -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT factor FROM keyring_authenticators WHERE authenticatable_id = {id} ORDER BY factor"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("factor"))
    .collect()
}

async fn logged() -> laravel::Result<Vec<String>> {
    db::query!("SELECT type FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("type"))
        .collect()
}

#[laravel::test(app = app)]
async fn removing_one_does_what_keyrings_own_removal_does(app: Application) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    let notifications = notification::fake();
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    // Established, so taking it starts the freeze over.
    app.travel(Duration::from_secs(8 * 24 * 60 * 60));
    let (count, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures,
                created_at, updated_at)
        VALUES ({count}, {MORPH_CLASS}, {id}, 'totp', {app_id}, 3, {now}, {now})"
    )
    .insert()
    .await?;

    // The last second factor, without the password.
    let removed = force_remove_authenticator(&user, &app_id).await?;

    let factors: Vec<&str> = removed.iter().map(|gone| gone.factor.as_str()).collect();
    assert_eq!(factors, ["totp", "recovery"]);
    assert_eq!(removed[0].id.as_deref(), Some(app_id.as_str()));
    assert!(left(id).await?.is_empty());
    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_failure_counts")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    // Announced once, as the user's own removal of it is.
    assert_eq!(logged().await?, ["authenticator_removed"]);
    assert_eq!(notifications.sent::<SecurityNotice>().len(), 1);
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::AuthenticatorRemoved
    });
    assert!(
        db::query!("SELECT changed_at FROM keyring_sign_in_changes")
            .scalar::<laravel::time::Timestamp>()
            .await?
            .is_some()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn one_that_isnt_the_users_removes_nothing(_app: Application) -> laravel::Result<()> {
    let (_, user) = taylor().await?;
    let other = support::user("other@example.test").await?;
    let theirs = totp(other, MORPH_CLASS).await?;

    assert!(force_remove_authenticator(&user, &theirs).await?.is_empty());
    assert_eq!(left(other).await?, ["totp"]);
    assert!(logged().await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn every_one_of_a_factor_goes_or_every_one_the_user_has(
    _app: Application,
) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    let _notifications = notification::fake();
    link(id, "first").await?;
    link(id, "second").await?;
    totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    let other = support::user("other@example.test").await?;
    link(other, "theirs").await?;

    let links = force_remove_authenticators(&user, "sso").await?;

    assert_eq!(links.len(), 2);
    assert!(links.iter().all(|gone| gone.factor == "sso"));
    assert_eq!(left(id).await?, ["recovery", "totp"]);

    let rest = force_remove_all_authenticators(&user).await?;

    assert_eq!(rest.len(), 2);
    assert!(left(id).await?.is_empty());
    assert_eq!(left(other).await?, ["sso"]);
    // One for each link and one for the app, whose recovery codes went with it.
    assert_eq!(logged().await?.len(), 3);

    Ok(())
}

#[laravel::test(app = app)]
async fn every_one_of_no_factor_is_refused_rather_than_removing_every_one(
    _app: Application,
) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    totp(id, MORPH_CLASS).await?;

    let refused = force_remove_authenticators(&user, "").await;

    assert!(refused.is_err_and(|error| {
        error
            .to_string()
            .contains("force_remove_all_authenticators()")
    }));
    assert_eq!(left(id).await?, ["totp"]);
    assert!(logged().await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn unconfirmed_ones_go_too(_app: Application) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    let _notifications = notification::fake();
    totp(id, MORPH_CLASS).await?;
    let app = unconfirmed(id, "totp").await?;
    unconfirmed(id, "passkey").await?;

    let removed = force_remove_authenticator(&user, &app).await?;

    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].id, Some(app));
    assert_eq!(logged().await?, ["authenticator_removed"]);

    let rest = force_remove_all_authenticators(&user).await?;

    assert_eq!(rest.len(), 2);
    assert!(left(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn one_of_a_factor_the_application_doesnt_have_goes_as_one_it_counts_on(
    _app: Application,
) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    let _notifications = notification::fake();
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, confirmed_at,
                created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'made-up', 'Unknown', 'unknown', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    totp(id, MORPH_CLASS).await?;

    let removed = force_remove_authenticator(&user, &row).await?;

    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].factor, "made-up");
    assert_eq!(left(id).await?, ["totp"]);
    assert_eq!(logged().await?, ["authenticator_removed"]);
    assert!(
        db::query!("SELECT changed_at FROM keyring_sign_in_changes")
            .scalar::<laravel::time::Timestamp>()
            .await?
            .is_some()
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn the_users_devices_stop_being_trusted(_app: Application) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    let _notifications = notification::fake();
    let app_id = totp(id, MORPH_CLASS).await?;
    let (device, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_devices
            (id, authenticatable_type, authenticatable_id, token_hash, trusted_until, created_at, updated_at)
        VALUES ({device}, {MORPH_CLASS}, {id}, 'hash', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let trusted = async || {
        db::query!("SELECT COUNT(*) FROM keyring_devices WHERE trusted_until IS NOT NULL")
            .scalar::<i64>()
            .await
    };
    assert_eq!(trusted().await?, Some(1));

    force_remove_authenticator(&user, &app_id).await?;

    assert_eq!(trusted().await?, Some(0));

    Ok(())
}

/// A reset action that takes every other sign-in method away once it has
/// saved the password, as the docs suggest.
struct ResetsAndRemoves;

impl ResetsUserPasswords<User> for ResetsAndRemoves {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        Accounts.reset(user, input).await?;
        force_remove_all_authenticators(user).await?;

        Ok(())
    }
}

fn resetting_and_removing() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.reset_passwords = true,
        |provider| provider.reset_user_passwords_using(ResetsAndRemoves),
    )
    .create();
    app.freeze_second();
    app
}

// The reset runs its action under the lock on the user, which removing
// takes as well: inside it, removing runs under the lock that's held
// rather than waiting for itself.
#[laravel::test(app = resetting_and_removing)]
async fn removing_from_the_applications_reset_action_doesnt_wait_on_the_resets_lock(
    app: Application,
) -> laravel::Result<()> {
    let (id, _) = taylor().await?;
    let _notifications = notification::fake();
    totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    php_reset_link(EMAIL, 0).await?;

    let started = std::time::Instant::now();
    let mut browser = Browser::new(&app, "Browser 1");
    let reset = tokio::time::timeout(
        Duration::from_secs(5),
        browser.post("/reset-password", reset_form(NEW_PASSWORD)),
    )
    .await
    .expect("the reset finished without waiting on its own lock");

    reset.assert_ok();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(left(id).await?.is_empty());
    assert_eq!(logged().await?, ["authenticator_removed", "password_reset"]);

    Ok(())
}

fn email_sign_in_app() -> Application {
    let app = support::configure(|keyring| {
        keyring.email_codes = Some(laravel_keyring::config::EmailCodes::as_sign_in());
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = email_sign_in_app)]
async fn forced_removal_deletes_dormant_email_code_rows_when_codes_sign_in(
    _app: Application,
) -> laravel::Result<()> {
    let (id, user) = taylor().await?;
    let _notifications = notification::fake();
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {id}, 'email-code', 'Email', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    let removed = force_remove_authenticators(&user, "email-code").await?;

    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].id, Some(row));
    assert!(left(id).await?.is_empty());

    Ok(())
}
