//! What counts after a failure halfway, and after several calls of an app's
//! own code for one user.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::testing::{AuthenticatorFactory, InteractsWithKeyring};
use laravel_keyring::{Input, UpdatesUserPasswords, UserKeyring};
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{
    Accounts, Browser, MORPH_CLASS, PASSWORD, User, Users, recovery_codes, totp, user,
    user_without_password,
};

const EMAIL: &str = "robin@example.test";
const SUPPORT: &str = "support chose this one";

async fn drop_password(session: Session) -> &'static str {
    let mut map = session
        .get::<serde_json::Map<String, Value>>("keyring.verified")
        .expect("something verified");
    map.remove("password").expect("the password among it");
    session.put("keyring.verified", map);

    "ok"
}

fn with(change: impl FnOnce(&mut laravel_keyring::KeyringConfig) + 'static) -> Application {
    let app = support::configure_with(
        |config| {
            config.features.update_passwords = true;
            config.features.reset_passwords = true;
            change(config);
        },
        |provider| provider,
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/drop", drop_password);
        });
    })
    .create();
    app.freeze_second();
    app
}

fn app() -> Application {
    with(|_| {})
}

/// An application whose password action saves, and then fails at something
/// else it does, such as an email of its own.
struct SavesThenFails;

impl UpdatesUserPasswords<User> for SavesThenFails {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        Accounts.update(user, input).await?;

        Err(laravel::Error::msg("the mailer is down"))
    }
}

fn saves_then_fails() -> Application {
    let app = support::configure_with(
        |config| {
            config.features.update_passwords = true;
            support::idp::configure(config);
        },
        |provider| provider.update_user_passwords_using(SavesThenFails),
    )
    .create();
    app.freeze_second();
    app
}

async fn aged(id: &str, seconds: i64) -> laravel::Result<()> {
    let at = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - seconds,
    )?);
    db::query!("UPDATE keyring_authenticators SET created_at = {at} WHERE id = {id}")
        .update()
        .await?;

    Ok(())
}

/// A passkey of yesterday, that the account doesn't count on yet.
async fn newer_passkey(user: i64) -> laravel::Result<String> {
    let id = VirtualPasskey::new().add_to(user).await?;
    let meta = r#"{"user_verified":true,"added_without_password":true}"#;
    db::query!("UPDATE keyring_authenticators SET meta = {meta} WHERE id = {id}")
        .update()
        .await?;
    aged(&id, 86_400).await?;

    Ok(id)
}

async fn found(id: i64) -> laravel::Result<User> {
    Ok(Users.find(&id).await?.expect("the user"))
}

async fn password_set_at() -> laravel::Result<Option<laravel::time::Timestamp>> {
    Ok(
        db::query!("SELECT password_set_at FROM keyring_sign_in_changes")
            .scalar::<Option<laravel::time::Timestamp>>()
            .await?
            .flatten(),
    )
}

async fn sign_in_with<'a>(app: &'a Application, key: &mut VirtualPasskey) -> Browser<'a> {
    let mut browser = Browser::new(app, "Passkey");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    browser
}

// Nobody typed the one before it, so it's new, also when the action fails at
// something else after saving it.
#[laravel::test(app = saves_then_fails)]
async fn a_password_saved_by_an_action_that_then_fails_is_new(
    app: Application,
) -> laravel::Result<()> {
    let id = user_without_password(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    let row = key.add_to(id).await?;
    aged(&row, 30 * 86_400).await?;
    let mut browser = sign_in_with(&app, &mut key).await;

    browser
        .put(
            "/user/password",
            json!({ "password": SUPPORT, "password_confirmation": SUPPORT }),
        )
        .await
        .assert_server_error();

    let user = found(id).await?;
    if user.password.is_none() {
        return Ok(());
    }
    let keyring = UserKeyring::of(&user).await?;
    assert!(
        password_set_at().await?.is_some() && !keyring.takes_current_password(),
        "saved without its date, so it counts at once, and its owner has to type it to get rid of it"
    );

    Ok(())
}

// So it signs in, and confirms nothing.
#[laravel::test(app = saves_then_fails)]
async fn a_password_saved_by_an_action_that_then_fails_confirms_nothing(
    app: Application,
) -> laravel::Result<()> {
    let id = user_without_password(EMAIL).await?;
    let link = AuthenticatorFactory::sso_default()
        .established()
        .create_for(id)
        .await?;
    app.put("/user/password")
        .json(json!({ "password": SUPPORT, "password_confirmation": SUPPORT }))
        .header("accept", "application/json")
        .acting_as(&found(id).await?)
        .verified_with(&[&link])
        .await
        .assert_server_error();
    if found(id).await?.password.is_none() {
        return Ok(());
    }

    let mut browser = Browser::new(&app, "Browser");
    browser.sign_in(EMAIL, SUPPORT).await.assert_ok();
    browser
        .post("/user/authenticators/totp", json!({ "password": SUPPORT }))
        .await
        .assert_status(423);

    Ok(())
}

// Without its date, the password isn't saved either.
#[laravel::test(app = app)]
async fn support_sets_a_password_and_its_date_together(_app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let before = found(id)
        .await?
        .password
        .map(|hash| hash.as_str().to_owned());
    support::refuse("keyring_sign_in_changes", "no_date", "INSERT", "1 = 1").await?;

    assert!(
        laravel_keyring::force_set_password(&Users, &found(id).await?, SUPPORT)
            .await
            .is_err()
    );
    let after = found(id)
        .await?
        .password
        .map(|hash| hash.as_str().to_owned());
    assert_eq!(
        before, after,
        "the password stands, without its date or the loss"
    );

    Ok(())
}

// A support tool may load the user once, and make each call with that value.
#[laravel::test(app = app)]
async fn supports_password_counts_with_the_user_loaded_once(
    app: Application,
) -> laravel::Result<()> {
    supports_password_counts(app, false).await
}

#[laravel::test(app = app)]
async fn supports_password_counts_with_the_user_loaded_again(
    app: Application,
) -> laravel::Result<()> {
    supports_password_counts(app, true).await
}

async fn supports_password_counts(app: Application, reload: bool) -> laravel::Result<()> {
    let id = user_without_password(EMAIL).await?;
    let passkey = VirtualPasskey::new().add_to(id).await?;
    aged(&passkey, 30 * 86_400).await?;
    aged(&totp(id, MORPH_CLASS).await?, 30 * 86_400).await?;
    let newer = newer_passkey(id).await?;

    let mut user = found(id).await?;
    laravel_keyring::force_remove_authenticator(&user, &passkey).await?;
    laravel_keyring::force_set_password(&Users, &user, SUPPORT).await?;
    app.travel(Duration::from_secs(1));
    if reload {
        user = found(id).await?;
    }
    laravel_keyring::force_remove_authenticators(&user, "totp").await?;

    let mut owner = Browser::new(&app, "Owner");
    owner.sign_in(EMAIL, SUPPORT).await.assert_ok();
    owner
        .delete_with(
            &format!("/user/authenticators/{newer}"),
            json!({ "password": SUPPORT }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = no_providers)]
async fn a_link_at_the_only_provider_dropped_keeps_nobody_out(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    support::idp::link(id, "sub-1").await?;

    Browser::new(&app, "Owner")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    Ok(())
}

fn no_providers() -> Application {
    with(|config| {
        config.features.sso = true;
        config.sso.providers = Vec::new();
    })
}

// A session with only a recovery code's proof left.
#[laravel::test(app = app)]
async fn a_confirm_after_only_a_recovery_code_is_left_gets_there_through_its_page(
    app: Application,
) -> laravel::Result<()> {
    confirms_after_only_a_code(app, true).await
}

#[laravel::test(app = app)]
async fn a_confirm_after_only_a_recovery_code_is_left_takes_the_password(
    app: Application,
) -> laravel::Result<()> {
    confirms_after_only_a_code(app, false).await
}

async fn confirms_after_only_a_code(app: Application, opens: bool) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    aged(&totp(id, MORPH_CLASS).await?, 30 * 86_400).await?;
    let codes = recovery_codes(id).await?;
    let mut owner = Browser::new(&app, "Owner");
    owner.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    owner
        .post("/login/challenge/recovery", json!({ "code": codes[0] }))
        .await
        .assert_ok();
    owner.post("/drop", json!({})).await.assert_ok();

    owner.get("/aal1").await.assert_status(423);
    if opens {
        owner.get("/confirm").await.assert_ok();
    }
    owner
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    owner.get("/aal1").await.assert_status(204);

    Ok(())
}
