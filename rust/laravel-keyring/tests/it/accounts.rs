//! Registration, password resets, password changes and holds, for what the
//! contract suite can't reach: links and holds the PHP package stored,
//! registration that says when an address is taken, and what a change or a
//! reset leaves in the tables.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_keyring::{Input, ResetsUserPasswords, UpdatesUserPasswords};
use tokio::sync::Notify;

use self::support::{Accounts, Browser, PASSWORD, User, Users, user};

pub(crate) const EMAIL: &str = "taylor@example.test";
pub(crate) const NEW_PASSWORD: &str = "saffron kettle orbit meadow";

/// A reset token, and its hash as the PHP package's broker stores it:
/// `password_hash()` with bcrypt, made by PHP.
const TOKEN: &str = "2f1b9a6c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd";
const TOKEN_HASH: &str = "$2y$04$iGWzEZKt50aDYRUVMHZ5VeveUAAirOLfAs6nsTMcV3Bk7T4irbc92";

fn resets() -> Application {
    let app = support::configure(|keyring| {
        keyring.features.reset_passwords = true;
        keyring.features.update_passwords = true;
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(1);
    })
    .create();
    app.freeze_second();
    app
}

fn revealing() -> Application {
    support::configure(|keyring| {
        keyring.features.registration = true;
        keyring.registration.reveal_taken = true;
    })
    .create()
}

/// Store a reset link for the address as the PHP side does, made `ago`
/// seconds before now.
pub(crate) async fn php_reset_link(email: &str, ago: i64) -> laravel::Result<()> {
    // As a civil time, which binds as the column's own type on every
    // database, and as `Y-m-d H:i:s` on SQLite.
    let made = laravel::time::tz::Offset::UTC.to_datetime(
        laravel::time::Timestamp::from_second(laravel::now().timestamp().as_second() - ago)
            .unwrap(),
    );

    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({email}, {TOKEN_HASH}, {made})"
    )
    .insert()
    .await?;

    Ok(())
}

pub(crate) fn reset_form(password: &str) -> serde_json::Value {
    json!({ "token": TOKEN, "email": EMAIL, "password": password, "password_confirmation": password })
}

async fn the_user() -> laravel::Result<User> {
    use laravel::auth::UserProvider;

    Ok(Users.find_for_login(EMAIL).await?.expect("the user"))
}

#[laravel::test(app = resets)]
async fn a_reset_link_the_php_package_stored_resets_the_password_once(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    php_reset_link(EMAIL, 60).await?;
    let mut signed_in = Browser::new(&app, "Browser 1");
    signed_in.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_ok()
        .assert_json_path("status", "password-reset")
        .assert_json_path("page", "login");

    // Signed out everywhere, and the link is used up.
    assert!(!signed_in.signed_in().await);
    let left = db::query!("SELECT COUNT(*) FROM password_reset_tokens")
        .scalar::<i64>()
        .await?;
    assert_eq!(left, Some(0));

    Browser::new(&app, "Browser 3")
        .sign_in(EMAIL, NEW_PASSWORD)
        .await
        .assert_ok();

    let reason = db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL ORDER BY authenticated_at LIMIT 1"
    )
    .scalar::<String>()
    .await?;
    assert_eq!(reason.as_deref(), Some("password_reset"));

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_reset_link_older_than_an_hour_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    php_reset_link(EMAIL, 61 * 60).await?;

    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.email.0", "This password reset token is invalid.");

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_reset_lifts_the_lock_failures_in_a_row_put_on_the_password(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The cap of one failure in a row: the password is refused from now on.
    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(429);

    php_reset_link(EMAIL, 0).await?;
    browser
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_ok();

    browser.sign_in(EMAIL, NEW_PASSWORD).await.assert_ok();

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_change_lifts_a_hold_and_keeps_the_password_it_was_placed_over(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let before = the_user().await?.password.expect("a password");
    assert!(
        laravel_keyring::require_password_change(&the_user().await?, Some("Found in a breach"))
            .await?
    );
    assert!(laravel_keyring::requires_password_change(&the_user().await?).await?);
    assert_eq!(
        laravel_keyring::password_change_reason(&the_user().await?)
            .await?
            .as_deref(),
        Some("Found in a breach")
    );

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.get("/user/sessions").await.assert_forbidden();

    browser
        .put(
            "/user/password",
            json!({
                "current_password": PASSWORD,
                "password": NEW_PASSWORD,
                "password_confirmation": NEW_PASSWORD,
            }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "password-updated");

    assert!(!laravel_keyring::requires_password_change(&the_user().await?).await?);
    let kept =
        db::query!("SELECT password FROM keyring_password_holds WHERE lifted_at IS NOT NULL")
            .scalar::<String>()
            .await?;
    assert_eq!(kept.as_deref(), Some(before.as_str()));
    browser.get("/user/sessions").await.assert_ok();

    // A reset back to it goes through, and puts the hold back in force.
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(PASSWORD))
        .await
        .assert_ok();
    assert!(laravel_keyring::requires_password_change(&the_user().await?).await?);

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_hold_cancelled_lets_the_user_carry_on_with_the_password_they_have(
    app: Application,
) -> laravel::Result<()> {
    use laravel::event;
    use laravel_keyring::events::PasswordChangeRequired;

    user(EMAIL).await?;
    assert!(laravel_keyring::require_password_change(&the_user().await?, None).await?);
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.get("/user/sessions").await.assert_forbidden();

    // The evidence was wrong.
    laravel_keyring::cancel_password_change(&the_user().await?).await?;

    assert!(!laravel_keyring::requires_password_change(&the_user().await?).await?);
    browser.get("/user/sessions").await.assert_ok();

    // Holding them again puts it back in force, and says so again.
    let events = event::fake().only::<PasswordChangeRequired<User>>();
    assert!(
        laravel_keyring::require_password_change(&the_user().await?, Some("Seen again")).await?
    );
    events.assert_dispatched::<PasswordChangeRequired<User>>();
    assert_eq!(
        laravel_keyring::password_change_reason(&the_user().await?)
            .await?
            .as_deref(),
        Some("Seen again")
    );

    // A session that found no hold trusts that for a minute, and no more.
    app.travel(std::time::Duration::from_secs(59));
    browser.get("/user/sessions").await.assert_ok();
    app.travel(std::time::Duration::from_secs(2));
    browser.get("/user/sessions").await.assert_forbidden();

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_user_without_a_password_is_never_held(_app: Application) -> laravel::Result<()> {
    support::user_without_password(EMAIL).await?;

    assert!(!laravel_keyring::require_password_change(&the_user().await?, None).await?);
    assert!(!laravel_keyring::requires_password_change(&the_user().await?).await?);

    Ok(())
}

#[laravel::test(app = revealing)]
async fn registration_that_says_when_an_address_is_taken_signs_new_users_in(
    app: Application,
) -> laravel::Result<()> {
    let form =
        json!({ "email": EMAIL, "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD });
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/register", form.clone())
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    Browser::new(&app, "Browser 2")
        .post("/register", form)
        .await
        .assert_unprocessable()
        .assert_json_path("errors.email.0", "The email has already been taken.");

    Ok(())
}

#[laravel::test(app = support::app)]
async fn the_flows_are_only_there_once_they_are_turned_on(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser.get("/register").await.assert_not_found();
    browser.get("/forgot-password").await.assert_not_found();
    browser
        .get("/login")
        .await
        .assert_json_path("props.canRegister", false)
        .assert_json_path("props.canResetPassword", false);

    Ok(())
}

fn change_form(current: &str, new: &str) -> serde_json::Value {
    json!({ "current_password": current, "password": new, "password_confirmation": new })
}

#[laravel::test(app = resets)]
async fn the_current_password_again_is_refused_before_anything_changes(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let before = the_user().await?.password.expect("a password");
    let mut browser = Browser::new(&app, "Browser 1");
    let mut elsewhere = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    elsewhere.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .put("/user/password", change_form(PASSWORD, PASSWORD))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.password.0",
            "That is your current password. Choose another.",
        );

    assert_eq!(the_user().await?.password, Some(before));
    assert!(browser.signed_in().await);
    assert!(elsewhere.signed_in().await);

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_wrong_current_password_is_an_invalid_proof(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // As a wrong password to add a sign-in method is.
    browser
        .put(
            "/user/password",
            change_form("not the password", "a much longer passphrase"),
        )
        .await
        .assert_unprocessable()
        .assert_exact_json(json!({
            "message": "The password is incorrect.",
            "errors": { "current_password": ["The password is incorrect."] },
            "reason": "invalid_proof",
        }));
    // One not sent is field validation, which says nothing of why.
    browser
        .put(
            "/user/password",
            json!({ "password": "a much longer passphrase", "password_confirmation": "a much longer passphrase" }),
        )
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.current_password.0",
            "The current password field is required.",
        )
        .assert_json_missing_path("reason");

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_new_password_bcrypt_would_cut_short_is_refused(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    browser
        .put("/user/password", change_form(PASSWORD, &"a".repeat(80)))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.password.0", "The password is too long. It can take up 72 bytes: that's 72 plain letters, digits and symbols, and fewer with accented letters, other alphabets or emoji.");

    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form("with a \0 in it"))
        .await
        .assert_unprocessable()
        // With every rule it breaks, as the action's rules would answer it.
        .assert_json_path(
            "errors.password",
            json!([
                "The password field must be at least 15 characters.",
                "The password can't contain a null character.",
            ]),
        );

    Ok(())
}

#[laravel::test(app = resets)]
async fn passwords_are_compared_in_nfc(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // "é" as one code point, then as "e" and a combining accent.
    browser
        .put(
            "/user/password",
            change_form(PASSWORD, "caf\u{e9} au lait please"),
        )
        .await
        .assert_ok();

    Browser::new(&app, "Browser 2")
        .sign_in(EMAIL, "cafe\u{301} au lait please")
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = resets)]
async fn other_sessions_end_as_password_changed_even_when_asked_to_stay(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let mut elsewhere = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    elsewhere.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let mut form = change_form(PASSWORD, NEW_PASSWORD);
    form["sign_out_others"] = json!(false);
    browser.put("/user/password", form).await.assert_ok();

    let reasons = db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL AND replaced_by IS NULL"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("end_reason"))
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(reasons, ["password_changed"]);
    assert!(browser.signed_in().await);
    assert!(!elsewhere.signed_in().await);

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_reset_unlinks_identity_providers(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let kind = support::MORPH_CLASS;
    let (row, now) = (
        laravel::str::ulid().to_string().to_lowercase(),
        laravel::now(),
    );
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    // A failure in a row on the link, which goes with it.
    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures,
                known_failures, created_at, updated_at)
        VALUES ('f', {kind}, {id}, 'sso', {row}, 1, 0, {now}, {now})"
    )
    .insert()
    .await?;
    support::totp(id, kind).await?;
    let older = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - 8 * 24 * 60 * 60,
    )?);
    db::query!(
        "UPDATE keyring_authenticators SET created_at = {older}
        WHERE authenticatable_id = {id} AND factor = 'totp'"
    )
    .update()
    .await?;
    php_reset_link(EMAIL, 0).await?;

    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_ok();

    // A second factor stays: a reset only proves the address.
    let factors: Vec<String> = db::query!("SELECT factor FROM keyring_authenticators")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("factor"))
        .collect::<Result<_, _>>()?;
    assert_eq!(factors, ["totp"]);

    let counted = db::query!("SELECT COUNT(*) FROM keyring_failure_counts WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(counted, Some(0));

    Ok(())
}

#[laravel::test(app = resets)]
async fn a_first_password_set_from_a_session_is_dated_until_a_reset(
    app: Application,
) -> laravel::Result<()> {
    let id = support::user_without_password(EMAIL).await?;
    let mut key = support::passkey::VirtualPasskey::new();
    key.add_to(id).await?;

    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    browser
        .put(
            "/user/password",
            json!({ "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD }),
        )
        .await
        .assert_ok();

    // Whoever holds the session could have chosen it, so it isn't
    // established until it's had a while.
    let set_at = || async {
        db::query!("SELECT password_set_at FROM keyring_sign_in_changes")
            .scalar::<Option<laravel::time::Timestamp>>()
            .await
            .map(Option::flatten)
    };
    assert!(set_at().await?.is_some());

    // A reset proves the address, and with it whoever chose the password.
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(PASSWORD))
        .await
        .assert_ok();
    assert!(set_at().await?.is_none());

    Ok(())
}

/// A password action whose write lands only once the test lets it, after
/// Keyring has stopped the action at its deadline and answered: as a
/// statement the action had sent, or a commit it began, which Laravel for
/// Rust finishes in a task of its own, can land after the action's future
/// is dropped.
pub(crate) struct SavesLate(pub(crate) &'static Notify);

static RESET_LANDS: Notify = Notify::const_new();
static CHANGE_LANDS: Notify = Notify::const_new();

impl SavesLate {
    async fn save(&self, user: &User) -> laravel::Result<()> {
        use laravel::auth::UserProvider;

        let (user, lands) = (user.clone(), self.0);
        let hash = laravel::hash::make(NEW_PASSWORD).await?;
        laravel::task::background(async move {
            lands.notified().await;
            Users.update_password(&user, &hash).await
        })?;

        std::future::pending().await
    }
}

impl ResetsUserPasswords<User> for SavesLate {
    async fn reset(&self, user: &User, _input: Input) -> laravel::Result<()> {
        self.save(user).await
    }
}

impl UpdatesUserPasswords<User> for SavesLate {
    async fn update(&self, user: &User, _input: Input) -> laravel::Result<()> {
        self.save(user).await
    }
}

fn saving_late() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            keyring.features.update_passwords = true;
            support::idp::configure(keyring);
        },
        |provider| {
            provider
                .reset_user_passwords_using(SavesLate(&RESET_LANDS))
                .update_user_passwords_using(SavesLate(&CHANGE_LANDS))
        },
    )
    .create();
    app.freeze_second();
    app
}

/// Let the late write land, and wait until it has.
pub(crate) async fn land(lands: &Notify, id: i64) -> laravel::Result<()> {
    let password = || async {
        db::query!("SELECT password FROM users WHERE id = {id}")
            .scalar::<Option<String>>()
            .await
            .map(Option::flatten)
    };
    let before = password().await?;
    lands.notify_one();

    for _ in 0..250 {
        if password().await? != before {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    panic!("the late write didn't land");
}

async fn ended_sessions() -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT end_reason FROM keyring_sessions WHERE revoked_at IS NOT NULL AND replaced_by IS NULL"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("end_reason"))
    .collect()
}

async fn reset_links() -> laravel::Result<Option<i64>> {
    db::query!("SELECT COUNT(*) FROM password_reset_tokens")
        .scalar::<i64>()
        .await
}

// Its outcome is unknown, so it fails, and does what a reset that saved
// does to whoever knew the old password, in case the write lands later.
#[laravel::test(app = saving_late)]
async fn a_reset_stopped_at_its_deadline_signs_out_as_one_that_saved(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('linked', {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    php_reset_link(EMAIL, 0).await?;
    let mut signed_in = Browser::new(&app, "Browser 1");
    signed_in.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();
    land(&RESET_LANDS, id).await?;

    assert_eq!(ended_sessions().await?, ["password_reset"]);
    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(0));
    assert_eq!(reset_links().await?, Some(0));

    Ok(())
}

#[laravel::test(app = saving_late)]
async fn a_change_stopped_at_its_deadline_ends_what_the_old_password_started(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let mut elsewhere = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    elsewhere.sign_in(EMAIL, PASSWORD).await.assert_ok();
    php_reset_link(EMAIL, 0).await?;

    browser
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();
    land(&CHANGE_LANDS, id).await?;

    assert_eq!(ended_sessions().await?, ["password_changed"]);
    // Reset links go with the address and outlive a password change.
    assert_eq!(reset_links().await?, Some(1));

    Ok(())
}

/// A password action that ends the session, drops the reset links'
/// table or hangs after saving.
#[derive(Clone, Copy)]
enum SavesThen {
    EndsSession,
    DropsTheLinks,
    Hangs,
}

impl SavesThen {
    async fn save(self, user: &User, input: Input) -> laravel::Result<()> {
        Accounts.reset(user, input).await?;

        match self {
            Self::EndsSession => {
                let owner = user.id.to_string();
                let now = laravel::now().timestamp().as_second();
                db::query!(
                    "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = 'password_reset'
                     WHERE user_id = {owner} AND revoked_at IS NULL"
                )
                .update()
                .await?;
                Ok(())
            }
            Self::DropsTheLinks => {
                db::query!("DROP TABLE password_reset_tokens")
                    .update()
                    .await?;

                Ok(())
            }
            Self::Hangs => std::future::pending().await,
        }
    }
}

impl ResetsUserPasswords<User> for SavesThen {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        self.save(user, input).await
    }
}

impl UpdatesUserPasswords<User> for SavesThen {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        self.save(user, input).await
    }
}

fn saving_then(then: SavesThen) -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            keyring.features.update_passwords = true;
            support::idp::configure(keyring);
        },
        move |provider| {
            provider
                .reset_user_passwords_using(then)
                .update_user_passwords_using(then)
        },
    )
    .create();
    app.freeze_second();
    app
}

fn saving_then_ending_the_session() -> Application {
    saving_then(SavesThen::EndsSession)
}

#[laravel::test(app = saving_then_ending_the_session)]
async fn a_password_change_cannot_renew_a_session_ended_during_the_save(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let sent = browser
        .cookie("remember_web")
        .expect("a remember cookie")
        .to_owned();

    browser
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_ok();
    assert!(
        browser
            .cookie("remember_web")
            .is_none_or(|held| held == sent)
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

fn saving_then_dropping_the_links() -> Application {
    saving_then(SavesThen::DropsTheLinks)
}

fn saving_then_hanging() -> Application {
    saving_then(SavesThen::Hangs)
}

/// Wait until the sessions ended are `reasons`, as a task the request left
/// running ends them.
async fn sessions_end(reasons: &[&str]) -> laravel::Result<()> {
    for _ in 0..750 {
        if ended_sessions().await? == reasons {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    panic!("the sessions ended are {:?}", ended_sessions().await?);
}

// Using up the link comes after the save, and its failure fails the reset,
// but only once whoever knew the old password is signed out.
#[laravel::test(app = saving_then_dropping_the_links)]
async fn a_reset_whose_link_cant_be_used_up_still_signs_out(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('linked', {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    php_reset_link(EMAIL, 0).await?;
    let mut signed_in = Browser::new(&app, "Browser 1");
    signed_in.sign_in(EMAIL, PASSWORD).await.assert_ok();

    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();

    assert_eq!(ended_sessions().await?, ["password_reset"]);
    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(0));

    Ok(())
}

// A client that goes away drops the request, but not the reset: it runs on
// to its deadline, and signs out whoever knew the old password.
#[laravel::test(app = saving_then_hanging)]
async fn a_reset_whose_client_goes_away_still_signs_out(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    php_reset_link(EMAIL, 0).await?;
    let mut signed_in = Browser::new(&app, "Browser 1");
    signed_in.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let mut leaving = Browser::new(&app, "Browser 2");
    let answered = tokio::time::timeout(
        Duration::from_millis(500),
        leaving.post("/reset-password", reset_form(NEW_PASSWORD)),
    )
    .await;
    assert!(
        answered.is_err(),
        "the reset answered before the client went"
    );

    sessions_end(&["password_reset"]).await?;
    assert_eq!(reset_links().await?, Some(0));

    Ok(())
}

#[laravel::test(app = saving_then_hanging)]
async fn a_change_whose_client_goes_away_still_ends_the_other_sessions(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let mut elsewhere = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    elsewhere.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let answered = tokio::time::timeout(
        Duration::from_millis(500),
        browser.put("/user/password", change_form(PASSWORD, NEW_PASSWORD)),
    )
    .await;
    assert!(
        answered.is_err(),
        "the change answered before the client went"
    );

    sessions_end(&["password_changed"]).await?;

    Ok(())
}

static SETTLE_LANDS: Notify = Notify::const_new();

fn saving_late_to_settle() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            keyring.features.email_changes = true;
        },
        |provider| provider.reset_user_passwords_using(SavesLate(&SETTLE_LANDS)),
    )
    .create();
    app.freeze_second();
    app
}

// Signed out at the deadline, whoever knew the old password can sign in
// with it again until the late write lands. What they start meanwhile goes
// on the first request once it has, theirs included.
#[laravel::test(app = saving_late_to_settle)]
async fn what_the_old_password_starts_after_a_reset_stopped_early_goes_once_the_write_lands(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();

    let mut late = Browser::new(&app, "Browser 2");
    late.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('linked', {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;
    let until =
        laravel::time::Timestamp::from_second(now.timestamp().as_second() + 86_400).unwrap();
    crate::email_changes::PhpChange {
        owner: id,
        from: EMAIL,
        to: "intruder@example.test",
        n: 1,
        needs_current: false,
        applied_ago: None,
        created_ago: 0,
        signed_in_ago: Some(0),
    }
    .store()
    .await?;
    db::query!(
        "INSERT INTO keyring_devices
            (id, authenticatable_type, authenticatable_id, token_hash, trusted_until, created_at, updated_at)
        VALUES ('device', {kind}, {id}, 'hash', {until}, {now}, {now})"
    )
    .update()
    .await?;

    land(&SETTLE_LANDS, id).await?;
    assert!(!late.signed_in().await);

    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(0));
    assert!(
        laravel_keyring::pending_email_change(&the_user().await?)
            .await?
            .is_none()
    );
    let trusted =
        db::query!("SELECT COUNT(*) FROM keyring_devices WHERE trusted_until IS NOT NULL")
            .scalar::<i64>()
            .await?;
    assert_eq!(trusted, Some(0));
    assert!(
        db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL")
            .scalar::<i64>()
            .await?
            == Some(0)
    );

    Ok(())
}

static ANNOUNCE_LANDS: Notify = Notify::const_new();

fn saving_late_to_announce() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.reset_passwords = true,
        |provider| provider.reset_user_passwords_using(SavesLate(&ANNOUNCE_LANDS)),
    )
    .create();
    app.freeze_second();
    app
}

/// The types of the security log's entries, oldest first.
async fn logged() -> laravel::Result<Vec<String>> {
    db::query!("SELECT type FROM keyring_events ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("type"))
        .collect()
}

/// The kinds of the security notices sent, in order, but for the new
/// devices the test's browsers sign in from.
fn noticed(
    notifications: &laravel::notification::NotificationFake,
) -> Vec<laravel_keyring::notifications::NoticeKind> {
    notifications
        .sent::<laravel_keyring::notifications::SecurityNotice>()
        .iter()
        .map(|sent| sent.notification().kind)
        .filter(|kind| *kind != laravel_keyring::notifications::NoticeKind::NewDevice)
        .collect()
}

// A reset stopped early is said as one whose outcome is unknown: logged as
// `password_outcome_unknown` and emailed. Once the password turns out to
// have changed, it's said as a reset, once.
#[laravel::test(app = saving_late_to_announce)]
async fn a_reset_stopped_early_is_said_as_unknown_and_then_as_a_reset_once_it_lands(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::notifications::NoticeKind;

    let id = user(EMAIL).await?;
    let notifications = laravel::notification::fake();
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();

    assert!(
        logged()
            .await?
            .contains(&"password_outcome_unknown".to_owned())
    );
    assert!(!logged().await?.contains(&"password_reset".to_owned()));
    let via = db::query!("SELECT meta FROM keyring_events WHERE type = 'password_outcome_unknown'")
        .scalar::<serde_json::Value>()
        .await?;
    assert_eq!(via, Some(json!({ "via": "reset" })));
    assert_eq!(
        noticed(&notifications),
        [NoticeKind::PasswordOutcomeUnknown]
    );

    let mut late = Browser::new(&app, "Browser 2");
    late.sign_in(EMAIL, PASSWORD).await.assert_ok();
    land(&ANNOUNCE_LANDS, id).await?;
    assert!(!late.signed_in().await);
    let mut after = Browser::new(&app, "Browser 3");
    after.sign_in(EMAIL, NEW_PASSWORD).await.assert_ok();
    assert!(after.signed_in().await);

    let resets = logged()
        .await?
        .into_iter()
        .filter(|kind| kind == "password_reset")
        .count();
    assert_eq!(resets, 1);
    assert_eq!(
        noticed(&notifications),
        [
            NoticeKind::PasswordOutcomeUnknown,
            NoticeKind::PasswordChanged
        ]
    );

    Ok(())
}

static BOTH_LAND: Notify = Notify::const_new();

fn saving_late_both_ways() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            keyring.features.update_passwords = true;
        },
        |provider| {
            provider
                .reset_user_passwords_using(SavesLate(&BOTH_LAND))
                .update_user_passwords_using(SavesLate(&BOTH_LAND))
        },
    )
    .create();
    app.freeze_second();
    app
}

// A change stopped after a reset was stopped doesn't make the account's mark
// a change's: the reset's identity providers still go once a write lands.
#[laravel::test(app = saving_late_both_ways)]
async fn a_change_stopped_after_a_reset_was_keeps_the_resets_second_pass(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();

    let mut browser = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('linked', {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    // Both actions' writes wait on the same signal.
    BOTH_LAND.notify_waiters();
    land(&BOTH_LAND, id).await?;
    assert!(!browser.signed_in().await);

    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(0));

    Ok(())
}

static RETRY_LANDS: Notify = Notify::const_new();
static RETRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A change action whose first write lands late, and whose retry goes
/// through at once.
struct LateThenAtOnce;

impl UpdatesUserPasswords<User> for LateThenAtOnce {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        if RETRIED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Accounts.update(user, input).await;
        }

        SavesLate(&RETRY_LANDS).save(user).await
    }
}

fn retrying() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.update_passwords = true,
        |provider| provider.update_user_passwords_using(LateThenAtOnce),
    )
    .create();
    app.freeze_second();
    app
}

// A change that goes through after one was stopped took away all a saved
// password does: the next request doesn't do it again, nor say it again. A
// late write of the stopped one still does.
#[laravel::test(app = retrying)]
async fn a_retry_that_goes_through_settles_the_stopped_change_unless_its_write_lands_late(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::notifications::NoticeKind;

    let id = user(EMAIL).await?;
    let notifications = laravel::notification::fake();
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();
    browser
        .put(
            "/user/password",
            change_form(PASSWORD, "a second choice of password"),
        )
        .await
        .assert_ok();
    let ended = ended_sessions().await?.len();

    assert!(browser.signed_in().await);
    assert_eq!(ended_sessions().await?.len(), ended);
    assert_eq!(
        noticed(&notifications),
        [
            NoticeKind::PasswordOutcomeUnknown,
            NoticeKind::PasswordChanged
        ]
    );

    land(&RETRY_LANDS, id).await?;
    assert!(!browser.signed_in().await);
    assert_eq!(noticed(&notifications).len(), 3);

    Ok(())
}

static CHANGE_SETTLES: Notify = Notify::const_new();

fn changing_late_to_settle() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.update_passwords = true;
            keyring.features.email_changes = true;
        },
        |provider| provider.update_user_passwords_using(SavesLate(&CHANGE_SETTLES)),
    )
    .create();
    app.freeze_second();
    app
}

// Signed out at the deadline, whoever knew the old password can sign in
// with it again until a stopped change's late write lands. Their session's
// next request, which the guard lets go of, takes what they started away,
// and says the change once.
#[laravel::test(app = changing_late_to_settle)]
async fn what_the_old_password_starts_after_a_change_stopped_early_goes_once_the_write_lands(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut here = Browser::new(&app, "Browser 1");
    here.sign_in(EMAIL, PASSWORD).await.assert_ok();
    here.put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();

    let mut late = Browser::new(&app, "Browser 2");
    late.sign_in(EMAIL, PASSWORD).await.assert_ok();
    crate::email_changes::PhpChange {
        owner: id,
        from: EMAIL,
        to: "intruder@example.test",
        n: 1,
        needs_current: false,
        applied_ago: None,
        created_ago: 0,
        signed_in_ago: Some(0),
    }
    .store()
    .await?;

    land(&CHANGE_SETTLES, id).await?;
    assert!(!late.signed_in().await);

    assert!(
        laravel_keyring::pending_email_change(&the_user().await?)
            .await?
            .is_none()
    );
    assert_eq!(
        db::query!("SELECT COUNT(*) FROM keyring_sessions WHERE revoked_at IS NULL")
            .scalar::<i64>()
            .await?,
        Some(0)
    );
    let changed = logged()
        .await?
        .into_iter()
        .filter(|kind| kind == "password_changed")
        .count();
    assert_eq!(changed, 1);

    Ok(())
}

static TWICE_LANDS: Notify = Notify::const_new();

fn changing_late_twice() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.update_passwords = true,
        |provider| provider.update_user_passwords_using(SavesLate(&TWICE_LANDS)),
    )
    .create();
    app.freeze_second();
    app
}

/// Count the security log's entries of a type.
async fn logged_times(kind: &str) -> laravel::Result<usize> {
    Ok(logged()
        .await?
        .into_iter()
        .filter(|logged| logged == kind)
        .count())
}

// A second change stopped on the same password renews the account's mark:
// nothing has landed since, so it lasts from the later stop.
#[laravel::test(app = changing_late_twice)]
async fn a_stop_on_the_same_password_renews_the_mark(app: Application) -> laravel::Result<()> {
    let day = Duration::from_secs(24 * 60 * 60);
    let id = user(EMAIL).await?;
    let mut first = Browser::new(&app, "Browser 1");
    first.sign_in(EMAIL, PASSWORD).await.assert_ok();
    first
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();

    app.travel(day * 20);
    let mut second = Browser::new(&app, "Browser 2");
    second.sign_in(EMAIL, PASSWORD).await.assert_ok();
    second
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();

    // Past the first stop's 30 days, `sessions.absolute`, not the second's.
    app.travel(day * 15);
    TWICE_LANDS.notify_waiters();
    land(&TWICE_LANDS, id).await?;
    Browser::new(&app, "Browser 3")
        .sign_in(EMAIL, NEW_PASSWORD)
        .await
        .assert_ok();

    assert_eq!(logged_times("password_changed").await?, 1);

    Ok(())
}

static RESET_RETRY_LANDS: Notify = Notify::const_new();
static RESET_RETRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A reset action whose first write lands late, and whose retry goes
/// through at once with the password it was sent.
struct ResetLateThenAtOnce;

impl ResetsUserPasswords<User> for ResetLateThenAtOnce {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        if RESET_RETRIED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Accounts.reset(user, input).await;
        }

        SavesLate(&RESET_RETRY_LANDS).save(user).await
    }
}

fn resetting_again() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            support::idp::configure(keyring);
        },
        |provider| provider.reset_user_passwords_using(ResetLateThenAtOnce),
    )
    .create();
    app.freeze_second();
    app
}

// A reset that goes through after one was stopped took away all a saved
// password does: a late write of the stopped one after it is said as a
// change, which proves no address, and leaves the identity providers linked
// since.
#[laravel::test(app = resetting_again)]
async fn a_late_write_after_a_reset_that_went_through_is_said_as_a_change(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 2")
        .post("/reset-password", reset_form("a second choice of password"))
        .await
        .assert_ok();
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('linked', {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    land(&RESET_RETRY_LANDS, id).await?;
    Browser::new(&app, "Browser 3")
        .sign_in(EMAIL, NEW_PASSWORD)
        .await
        .assert_ok();

    assert_eq!(logged_times("password_reset").await?, 1);
    assert_eq!(logged_times("password_changed").await?, 1);
    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(1));

    Ok(())
}

/// `PASSWORD` hashed with 5 rounds, which the tests don't use, so signing in
/// with it stores a new hash.
const PASSWORD_TO_REHASH: &str = "$2y$05$ZAWCLSs9wjBx44htKHzfQewr0.cEXdmVWlEdABc1wfT1QyhFSI/jG";

static REHASH_LANDS: Notify = Notify::const_new();

fn resetting_late_to_rehash() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.reset_passwords = true,
        |provider| provider.reset_user_passwords_using(SavesLate(&REHASH_LANDS)),
    )
    .create();
    app.freeze_second();
    app
}

// Signing in stores a new hash of a password hashed with other rounds: the
// same password, not a change, so it doesn't run a marked account's second
// pass.
#[laravel::test(app = resetting_late_to_rehash)]
async fn a_password_hashed_again_as_it_signs_in_doesnt_settle_a_mark(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    db::query!("UPDATE users SET password = {PASSWORD_TO_REHASH} WHERE id = {id}")
        .update()
        .await?;
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();

    let mut browser = Browser::new(&app, "Browser 2");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let stored = db::query!("SELECT password FROM users WHERE id = {id}")
        .scalar::<String>()
        .await?;
    assert_ne!(stored.as_deref(), Some(PASSWORD_TO_REHASH));
    assert!(browser.signed_in().await);
    assert_eq!(logged_times("password_reset").await?, 0);

    Ok(())
}

static EXPIRY_LANDS: Notify = Notify::const_new();
static EXPIRY_RETRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A change action whose first write lands late, and whose retry goes
/// through at once.
struct ChangeLateThenAtOnce;

impl UpdatesUserPasswords<User> for ChangeLateThenAtOnce {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        if EXPIRY_RETRIED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Accounts.update(user, input).await;
        }

        SavesLate(&EXPIRY_LANDS).save(user).await
    }
}

fn retrying_much_later() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.update_passwords = true,
        |provider| provider.update_user_passwords_using(ChangeLateThenAtOnce),
    )
    .create();
    app.freeze_second();
    app
}

// A change that goes through after one was stopped moves the mark on
// without making it last any longer: once it has run out, a late write
// doesn't run a second pass.
#[laravel::test(app = retrying_much_later)]
async fn a_retry_that_goes_through_keeps_the_marks_first_expiry(
    app: Application,
) -> laravel::Result<()> {
    let day = Duration::from_secs(24 * 60 * 60);
    let id = user(EMAIL).await?;
    let mut first = Browser::new(&app, "Browser 1");
    first.sign_in(EMAIL, PASSWORD).await.assert_ok();
    first
        .put("/user/password", change_form(PASSWORD, NEW_PASSWORD))
        .await
        .assert_server_error();

    app.travel(day * 20);
    let mut second = Browser::new(&app, "Browser 2");
    second.sign_in(EMAIL, PASSWORD).await.assert_ok();
    second
        .put(
            "/user/password",
            change_form(PASSWORD, "a second choice of password"),
        )
        .await
        .assert_ok();

    // Past the first stop's 30 days, `sessions.absolute`.
    app.travel(day * 15);
    land(&EXPIRY_LANDS, id).await?;
    Browser::new(&app, "Browser 3")
        .sign_in(EMAIL, NEW_PASSWORD)
        .await
        .assert_ok();

    assert_eq!(logged_times("password_changed").await?, 1);

    Ok(())
}

static THROUGH_LANDS: Notify = Notify::const_new();

fn resetting_late_then_changing() -> Application {
    let app = support::configure_with(
        |keyring| {
            keyring.features.reset_passwords = true;
            keyring.features.update_passwords = true;
        },
        |provider| {
            provider
                .reset_user_passwords_using(SavesLate(&THROUGH_LANDS))
                .update_user_passwords_using(Accounts)
        },
    )
    .create();
    app.freeze_second();
    app
}

// A change that goes through doesn't take a stopped reset's place: once the
// reset's late write lands, the identity providers linked since go.
#[laravel::test(app = resetting_late_then_changing)]
async fn a_change_that_goes_through_keeps_a_stopped_resets_second_pass(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    php_reset_link(EMAIL, 0).await?;
    Browser::new(&app, "Browser 1")
        .post("/reset-password", reset_form(NEW_PASSWORD))
        .await
        .assert_server_error();

    let mut here = Browser::new(&app, "Browser 2");
    here.sign_in(EMAIL, PASSWORD).await.assert_ok();
    here.put(
        "/user/password",
        change_form(PASSWORD, "a second choice of password"),
    )
    .await
    .assert_ok();
    let (kind, now) = (support::MORPH_CLASS, laravel::now());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ('linked', {kind}, {id}, 'sso', 'GitHub', {now}, {now}, {now})"
    )
    .insert()
    .await?;

    land(&THROUGH_LANDS, id).await?;
    assert!(!here.signed_in().await);

    let linked = db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE factor = 'sso'")
        .scalar::<i64>()
        .await?;
    assert_eq!(linked, Some(0));

    Ok(())
}

static FIRST_LANDS: Notify = Notify::const_new();

fn setting_a_first_password_late() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.update_passwords = true,
        |provider| provider.update_user_passwords_using(SavesLate(&FIRST_LANDS)),
    )
    .create();
    app.freeze_second();
    app
}

// A first password a change stopped early may still set is dated as one set
// from a session: it isn't established until it's had a while.
#[laravel::test(app = setting_a_first_password_late)]
async fn a_first_password_a_change_stopped_early_may_still_set_is_dated(
    app: Application,
) -> laravel::Result<()> {
    let id = support::user_without_password(EMAIL).await?;
    let mut key = support::passkey::VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    browser
        .put(
            "/user/password",
            json!({ "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD }),
        )
        .await
        .assert_server_error();
    land(&FIRST_LANDS, id).await?;

    let set_at = db::query!("SELECT password_set_at FROM keyring_sign_in_changes")
        .scalar::<Option<laravel::time::Timestamp>>()
        .await?
        .flatten();
    assert!(set_at.is_some());

    Ok(())
}
