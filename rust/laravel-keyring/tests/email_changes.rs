//! Email changes and protected attributes, for what the contract suite
//! can't reach: changes the PHP package stored, what an undo removes and
//! puts back, reserved addresses and their lookalikes, and the protection
//! API an application calls itself.

mod support;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::time::civil::DateTime;
use laravel::time::tz::Offset;

use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, user};

const OLD: &str = "taylor@example.test";
const NEW: &str = "taylor@new.test";

fn changes() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.features.reset_passwords = true;
        keyring.features.update_passwords = true;
    })
    .create()
}

fn revealing() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.features.registration = true;
        keyring.registration.reveal_taken = true;
    })
    .create()
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// A time `ago` seconds before now, as the PHP package stores one.
fn stored(ago: i64) -> DateTime {
    Offset::UTC.to_datetime(Timestamp::from_second(now() - ago).unwrap())
}

fn sha256(token: &str) -> String {
    use sha2::Digest;

    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

/// The keyed hash the PHP package keeps a replaced address under, for an
/// address its fold leaves as it is (lowercase ASCII without "ss").
fn lookup_hash(address: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app).unwrap();
    let key = encrypter.keys().next().unwrap();
    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, key)
        .expand(b"keyring:reserved-addresses", &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(address.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// A change as the PHP package stores one.
struct PhpChange<'a> {
    owner: i64,
    from: &'a str,
    to: &'a str,
    /// Its tokens are `confirm-{n}`, `current-{n}` and `revert-{n}`, and its
    /// ID goes up with `n`, as ULIDs made later do.
    n: u64,
    needs_current: bool,
    /// When it applied, if it has, that many seconds ago.
    applied_ago: Option<i64>,
    created_ago: i64,
    signed_in_ago: Option<i64>,
}

impl PhpChange<'_> {
    fn id(&self) -> String {
        laravel::str::Ulid::from_parts(1_800_000_000_000 + self.n, u128::from(self.n))
            .to_string()
            .to_lowercase()
    }

    async fn store(&self) -> laravel::Result<String> {
        let (id, n, owner) = (self.id(), self.n, self.owner);
        let value = laravel::crypt::encrypt_string(self.to)?;
        let previous = laravel::crypt::encrypt_string(self.from)?;
        let hash = lookup_hash(self.from);
        let confirm = sha256(&format!("confirm-{n}"));
        let current = self.needs_current.then(|| sha256(&format!("current-{n}")));
        let revert = sha256(&format!("revert-{n}"));
        let (created, signed_in) = (stored(self.created_ago), self.signed_in_ago.map(stored));
        let expires = stored(self.created_ago - 24 * 60 * 60);
        let applied = self.applied_ago.map(stored);
        let until = self.applied_ago.map(|ago| stored(ago - 7 * 24 * 60 * 60));

        db::query!(
            "INSERT INTO keyring_pending_changes
                (id, authenticatable_type, authenticatable_id, attribute, value, previous_value,
                    previous_value_hash, confirm_token, current_token, revert_token,
                    confirmed_at, applied_at, signed_in_at, expires_at, revertable_until,
                    created_at, updated_at)
            VALUES ({id}, {MORPH_CLASS}, {owner}, 'email', {value}, {previous}, {hash},
                {confirm}, {current}, {revert}, {applied}, {applied}, {signed_in}, {expires},
                {until}, {created}, {created})"
        )
        .insert()
        .await?;

        Ok(id)
    }
}

async fn email_of(id: i64) -> laravel::Result<String> {
    Ok(db::query!("SELECT email FROM users WHERE id = {id}")
        .scalar::<String>()
        .await?
        .expect("the user"))
}

async fn the_user(id: i64) -> laravel::Result<User> {
    Ok(Users.find(&id).await?.expect("the user"))
}

/// Date an authenticator `ago` seconds back.
async fn date(row: &str, ago: i64) -> laravel::Result<()> {
    let at = stored(ago);
    db::query!("UPDATE keyring_authenticators SET created_at = {at} WHERE id = {row}")
        .update()
        .await?;

    Ok(())
}

async fn authenticators(id: i64) -> laravel::Result<Vec<String>> {
    db::query!("SELECT id FROM keyring_authenticators WHERE authenticatable_id = {id} ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("id"))
        .collect::<Result<_, _>>()
}

#[laravel::test(app = changes)]
async fn a_change_the_php_package_stored_applies_here_and_marks_the_address_verified(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: None,
        created_ago: 60,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{change}/confirm"),
            json!({ "token": "confirm-1" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "email-changed");

    // Through the action, which a Keyring flow let change the address.
    assert_eq!(email_of(id).await?, NEW);
    let verified = db::query!("SELECT email_verified_at FROM users WHERE id = {id}")
        .scalar::<Option<Timestamp>>()
        .await?
        .flatten();
    assert!(verified.is_some());

    let row = db::query!(
        "SELECT applied_at, revertable_until FROM keyring_pending_changes WHERE id = {change}"
    )
    .select_one()
    .await?
    .unwrap();
    let applied = row.try_get::<Option<Timestamp>>("applied_at")?.unwrap();
    let until = row
        .try_get::<Option<Timestamp>>("revertable_until")?
        .unwrap();
    assert_eq!(until.as_second() - applied.as_second(), 7 * 24 * 60 * 60);

    // The new address signs in, and the old one is reserved for its owner.
    Browser::new(&app, "Browser 2")
        .sign_in(NEW, PASSWORD)
        .await
        .assert_ok();
    assert!(laravel_keyring::address_reserved::<User>(OLD, None).await?);
    assert!(!laravel_keyring::address_reserved(OLD, Some(&the_user(id).await?)).await?);

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_undo_puts_back_the_address_a_later_change_moved_and_closes_that_change(
    app: Application,
) -> laravel::Result<()> {
    let id = user("taylor@third.test").await?;
    let first = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: Some(3_000),
        created_ago: 3_600,
        signed_in_ago: Some(7_200),
    }
    .store()
    .await?;
    let later = PhpChange {
        owner: id,
        from: NEW,
        to: "taylor@third.test",
        n: 2,
        needs_current: false,
        applied_ago: Some(60),
        created_ago: 120,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{first}/revert"),
            json!({ "token": "revert-1" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "email-change-reverted")
        .assert_json_path("page", "forgot-password");

    assert_eq!(email_of(id).await?, OLD);

    let closed = db::query!(
        "SELECT COUNT(*) FROM keyring_pending_changes
        WHERE id = {later} AND cancelled_at IS NOT NULL AND reverted_at IS NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(closed, Some(1));

    // The later change's own link can't move the address away again.
    Browser::new(&app, "Browser 2")
        .post(
            &format!("/email-changes/{later}/revert"),
            json!({ "token": "revert-2" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "email-change-invalid");
    assert_eq!(email_of(id).await?, OLD);

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_undo_removes_what_was_added_since_the_session_that_asked_signed_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let old = support::totp(id, MORPH_CLASS).await?;
    date(&old, 30 * 24 * 60 * 60).await?;
    let new = support::totp(id, MORPH_CLASS).await?;
    date(&new, 60 * 60).await?;
    support::recovery_codes(id).await?;
    let codes = db::query!(
        "SELECT id FROM keyring_authenticators WHERE authenticatable_id = {id} AND factor = 'recovery'"
    )
    .scalar::<String>()
    .await?
    .unwrap();
    date(&codes, 60 * 60).await?;

    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: Some(60),
        created_ago: 120,
        signed_in_ago: Some(2 * 60 * 60),
    }
    .store()
    .await?;

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{change}/revert"),
            json!({ "token": "revert-1" }),
        )
        .await
        .assert_ok();

    // The app from before the session signed in stays; what came after goes.
    assert_eq!(authenticators(id).await?, [old]);

    let removed = db::query!(
        "SELECT COUNT(*) FROM keyring_events WHERE authenticatable_id = {id} AND type = 'authenticator_removed'"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(removed, Some(2));

    Ok(())
}

#[laravel::test(app = changes)]
async fn recovery_codes_go_once_nothing_they_recover_is_left(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let new = support::totp(id, MORPH_CLASS).await?;
    date(&new, 60).await?;
    support::recovery_codes(id).await?;
    let codes = db::query!(
        "SELECT id FROM keyring_authenticators WHERE authenticatable_id = {id} AND factor = 'recovery'"
    )
    .scalar::<String>()
    .await?
    .unwrap();
    date(&codes, 30 * 24 * 60 * 60).await?;

    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: Some(30),
        created_ago: 120,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{change}/revert"),
            json!({ "token": "revert-1" }),
        )
        .await
        .assert_ok();

    assert!(authenticators(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_reserved_address_is_held_in_any_spelling_until_the_undo_runs_out(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let someone = user("someone@example.test").await?;
    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: Some(60),
        created_ago: 120,
        signed_in_ago: None,
    }
    .store()
    .await?;
    let someone = the_user(someone).await?;

    for spelling in [
        OLD,
        "TAYLOR@example.test",
        "tàylor@example.test",
        " taylor@ｅｘａｍｐｌｅ.test",
    ] {
        assert!(
            laravel_keyring::address_reserved(spelling, Some(&someone)).await?,
            "{spelling}"
        );
    }
    assert!(!laravel_keyring::address_reserved::<User>("tailor@example.test", None).await?);
    assert!(!laravel_keyring::address_reserved(OLD, Some(&the_user(id).await?)).await?);

    let ended = stored(1);
    db::query!("UPDATE keyring_pending_changes SET revertable_until = {ended} WHERE id = {change}")
        .update()
        .await?;
    assert!(!laravel_keyring::address_reserved::<User>(OLD, None).await?);

    Ok(())
}

#[laravel::test(app = revealing)]
async fn registration_counts_a_reserved_address_as_taken(app: Application) -> laravel::Result<()> {
    let id = user(NEW).await?;
    PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: Some(60),
        created_ago: 120,
        signed_in_ago: None,
    }
    .store()
    .await?;

    Browser::new(&app, "Browser 1")
        .post(
            "/register",
            json!({ "email": "Tàylor@Example.test", "password": PASSWORD, "password_confirmation": PASSWORD }),
        )
        .await
        .assert_unprocessable()
        .assert_json_path("errors.email.0", "The email has already been taken.");

    Ok(())
}

#[laravel::test(app = changes)]
async fn signing_out_everywhere_else_cancels_a_change_but_not_its_undo(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: true,
        applied_ago: None,
        created_ago: 60,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(OLD, PASSWORD).await.assert_ok();

    browser.delete("/user/sessions").await.assert_ok();
    browser
        .get("/user/email")
        .await
        .assert_ok()
        .assert_json(json!({ "pending": null }));

    let row = db::query!(
        "SELECT cancelled_at, revertable_until, expires_at FROM keyring_pending_changes WHERE id = {change}"
    )
    .select_one()
    .await?
    .unwrap();
    assert!(row.try_get::<Option<Timestamp>>("cancelled_at")?.is_some());
    assert_eq!(
        row.try_get::<Option<Timestamp>>("revertable_until")?,
        row.try_get::<Option<Timestamp>>("expires_at")?
    );

    // Confirming does nothing now, and the undo link still works.
    Browser::new(&app, "Browser 2")
        .post(
            &format!("/email-changes/{change}/confirm"),
            json!({ "token": "confirm-1" }),
        )
        .await
        .assert_json_path("status", "email-change-invalid");
    Browser::new(&app, "Browser 3")
        .post(
            &format!("/email-changes/{change}/revert"),
            json!({ "token": "revert-1" }),
        )
        .await
        .assert_json_path("status", "email-change-reverted");

    Ok(())
}

#[laravel::test(app = changes)]
async fn protected_attributes_change_only_in_a_flow_or_a_logged_bypass(
    _app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::protection;

    let admin = the_user(user("admin@example.test").await?).await?;

    assert_eq!(protection::attributes(), ["password", "email"]);
    assert_eq!(
        protection::guard(&["name", "email"])
            .unwrap_err()
            .attributes,
        ["email"]
    );
    assert!(protection::guard(&["name"]).is_ok());

    let allowed = protection::without_protection(Some(&admin), Some("Support ticket 42"), async {
        protection::guard(&["email", "password"])
    })
    .await?;
    assert!(allowed.is_ok());

    // On record against whoever made the change, with the reason.
    let actor = admin.id;
    let meta = db::query!(
        "SELECT meta FROM keyring_events
        WHERE authenticatable_id = {actor} AND type = 'protection_bypassed'"
    )
    .scalar::<serde_json::Value>()
    .await?
    .unwrap();
    // Some drivers hand it back as text.
    let meta = match meta {
        serde_json::Value::String(text) => serde_json::from_str(&text)?,
        meta => meta,
    };
    assert_eq!(meta, json!({ "reason": "Support ticket 42" }));

    Ok(())
}
