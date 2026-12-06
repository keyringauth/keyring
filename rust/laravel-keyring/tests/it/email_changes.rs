//! Email changes and protected attributes, for what the contract suite
//! can't reach: changes the PHP package stored, what an undo removes and
//! puts back, reserved addresses and their lookalikes, and the protection
//! API an application calls itself.

use crate::support;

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
    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app).unwrap();

    lookup_hash_with(encrypter.keys().next().unwrap(), address)
}

fn lookup_hash_with(key: &[u8], address: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let mut derived = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, key)
        .expand(b"keyring:reserved-addresses", &mut derived)
        .unwrap();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&derived).unwrap();
    mac.update(address.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// A change as the PHP package stores one.
pub(crate) struct PhpChange<'a> {
    pub(crate) owner: i64,
    pub(crate) from: &'a str,
    pub(crate) to: &'a str,
    /// Its tokens are `confirm-{n}`, `current-{n}` and `revert-{n}`, and its
    /// ID goes up with `n`, as ULIDs made later do.
    pub(crate) n: u64,
    pub(crate) needs_current: bool,
    /// When it applied, if it has, that many seconds ago.
    pub(crate) applied_ago: Option<i64>,
    pub(crate) created_ago: i64,
    pub(crate) signed_in_ago: Option<i64>,
}

impl PhpChange<'_> {
    fn id(&self) -> String {
        laravel::str::Ulid::from_parts(1_800_000_000_000 + self.n, u128::from(self.n))
            .to_string()
            .to_lowercase()
    }

    pub(crate) async fn store(&self) -> laravel::Result<String> {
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

/// A reset link sent to the address, as the PHP side stores one.
async fn reset_link(email: &str) -> laravel::Result<()> {
    let made = stored(0);

    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({email}, 'hash', {made})"
    )
    .insert()
    .await?;

    Ok(())
}

/// The addresses reset links are kept for.
async fn reset_links() -> laravel::Result<Vec<String>> {
    db::query!("SELECT email FROM password_reset_tokens ORDER BY email")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("email"))
        .collect()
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
    reset_link(OLD).await?;
    reset_link("someone-else@example.test").await?;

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
    // A reset link sent to the address it replaced is forgotten, as the PHP
    // package's `HasKeyring` forgets it, and nobody else's.
    assert_eq!(
        reset_links().await?,
        ["someone-else@example.test".to_owned()]
    );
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
    reset_link("taylor@third.test").await?;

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
    // The link sent to the address the undo replaced is forgotten.
    assert!(reset_links().await?.is_empty());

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

/// A change from [`OLD`] to `to`, asked for a minute ago by a session that
/// signed in ten minutes before, applied `applied_ago` seconds ago if at all.
async fn change_to(id: i64, to: &str, applied_ago: Option<i64>) -> laravel::Result<String> {
    PhpChange {
        owner: id,
        from: OLD,
        to,
        n: 1,
        needs_current: false,
        applied_ago,
        created_ago: 60,
        signed_in_ago: Some(600),
    }
    .store()
    .await
}

/// Press a link's button from a new browser.
async fn press(app: &Application, uri: String, token: &str) -> u16 {
    let mut browser = Browser::new(app, "Browser 1");

    browser
        .post(&uri, json!({ "token": token }))
        .await
        .status()
        .as_u16()
}

async fn press_for_status(app: &Application, uri: String, token: &str) -> Option<String> {
    let mut browser = Browser::new(app, "Browser 1");
    let answer = browser.post(&uri, json!({ "token": token })).await;

    answer.json()["status"].as_str().map(str::to_owned)
}

/// The `meta` of the user's last entry of this type.
async fn last_meta(id: i64, kind: &str) -> laravel::Result<serde_json::Value> {
    let meta = db::query!(
        "SELECT meta FROM keyring_events WHERE authenticatable_id = {id} AND type = {kind}
        ORDER BY id DESC"
    )
    .scalar::<serde_json::Value>()
    .await?
    .unwrap_or_default();

    // Some drivers hand it back as text.
    Ok(match meta {
        serde_json::Value::String(text) => serde_json::from_str(&text)?,
        meta => meta,
    })
}

#[laravel::test(app = changes)]
async fn a_failure_after_the_address_is_saved_leaves_the_change_waiting(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, "taylor@fails-after-save.test", None).await?;

    assert_eq!(
        press(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        500
    );

    // The action's write went with the rest: nothing changed, and the
    // change still waits for its link.
    assert_eq!(email_of(id).await?, OLD);
    let pending = laravel_keyring::pending_email_change(&the_user(id).await?)
        .await?
        .expect("the change still waits");
    assert_eq!(pending.confirmed_at, None);
    assert!(!laravel_keyring::address_reserved::<User>(OLD, None).await?);

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_cancellation_that_lands_mid_confirm_leaves_the_change_applied_and_undoable(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, "taylor@cancels.test", None).await?;

    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-changed".to_owned())
    );

    // The change was claimed before the address moved, so the cancellation
    // found nothing waiting: the old address is still held, and the undo
    // still puts it back.
    assert_eq!(email_of(id).await?, "taylor@cancels.test");
    assert!(laravel_keyring::address_reserved::<User>(OLD, None).await?);

    assert_eq!(
        press_for_status(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        Some("email-change-reverted".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);

    Ok(())
}

static FAIL_ONCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

async fn fails_once(
    _event: laravel::event::Event<laravel_keyring::events::AuthenticatorRemoved<User>>,
) -> laravel::Result<()> {
    if FAIL_ONCE.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(laravel::Error::msg("the listener is down"));
    }

    Ok(())
}

fn failing_listener() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
    })
    .with_events(|events, _| {
        events.listen(fails_once);
    })
    .create()
}

#[laravel::test(app = failing_listener)]
async fn a_listener_that_fails_during_an_undo_leaves_it_whole_and_every_removal_announced(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let added = support::totp(id, MORPH_CLASS).await?;
    date(&added, 30).await?;
    support::recovery_codes(id).await?;
    let change = change_to(id, NEW, Some(30)).await?;
    let mut signed_in = Browser::new(&app, "Browser 2");
    signed_in.sign_in(NEW, PASSWORD).await;

    // The app and its recovery codes go, and the first announcement's
    // listener fails: its error answers, after the undo is done in full,
    // and the other removal is still announced.
    assert_eq!(
        press(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        500
    );

    assert_eq!(email_of(id).await?, OLD);
    assert!(authenticators(id).await?.is_empty());
    assert!(!signed_in.signed_in().await);
    let announced = db::query!(
        "SELECT COUNT(*) FROM keyring_events WHERE authenticatable_id = {id} AND type = 'authenticator_removed'"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(announced, Some(2));
    assert_eq!(
        press_for_status(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        Some("email-change-invalid".to_owned())
    );

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_failure_after_a_removal_during_an_undo_leaves_the_link_working(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let added = support::totp(id, MORPH_CLASS).await?;
    date(&added, 30).await?;
    let failures = laravel::str::ulid().to_string().to_lowercase();
    let at = stored(0);
    db::query!(
        "INSERT INTO keyring_failure_counts
            (id, authenticatable_type, authenticatable_id, factor, authenticator, failures, created_at, updated_at)
        VALUES ({failures}, {MORPH_CLASS}, {id}, 'totp', {added}, 3, {at}, {at})"
    )
    .insert()
    .await?;
    let change = change_to(id, NEW, Some(30)).await?;

    // Marking the change undone, the last thing the undo writes, fails:
    // after the address is back and the app is gone.
    support::refuse(
        "keyring_pending_changes",
        "refuse_undo",
        "UPDATE",
        "NEW.reverted_at IS NOT NULL",
    )
    .await?;

    assert_eq!(
        press(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        500
    );

    // Nothing the undo did stayed.
    assert_eq!(email_of(id).await?, NEW);
    assert_eq!(authenticators(id).await?, [added]);

    // And the link still works, clearing what was counted against the app.
    support::accept("keyring_pending_changes", "refuse_undo").await?;
    assert_eq!(
        press_for_status(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        Some("email-change-reverted".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);
    assert!(authenticators(id).await?.is_empty());
    let counted =
        db::query!("SELECT COUNT(*) FROM keyring_failure_counts WHERE authenticatable_id = {id}")
            .scalar::<i64>()
            .await?;
    assert_eq!(counted, Some(0));

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_unconfirmed_method_added_since_goes_too(app: Application) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let added = support::totp(id, MORPH_CLASS).await?;
    date(&added, 30).await?;
    db::query!("UPDATE keyring_authenticators SET confirmed_at = NULL WHERE id = {added}")
        .update()
        .await?;
    let change = change_to(id, NEW, Some(30)).await?;

    press(&app, format!("/email-changes/{change}/revert"), "revert-1").await;

    assert!(authenticators(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_confirm_finishes_a_change_whose_address_already_moved(
    app: Application,
) -> laravel::Result<()> {
    // An earlier press saved the address through an action on another
    // connection, and its claim rolled back.
    let id = user(NEW).await?;
    let change = change_to(id, NEW, None).await?;

    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-changed".to_owned())
    );

    // Finished, not cancelled: the old address is held, and the undo works.
    assert!(laravel_keyring::address_reserved::<User>(OLD, None).await?);
    assert_eq!(
        press_for_status(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        Some("email-change-reverted".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);

    Ok(())
}

fn keeping_others() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.email_changes.sign_out_others = false;
    })
    .create()
}

#[laravel::test(app = keeping_others)]
async fn a_confirm_whose_session_moved_first_is_contested(app: Application) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, "taylor@contested.test", None).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(OLD, PASSWORD).await.assert_ok();

    // The browser confirms while another request moves its record.
    browser
        .post(
            &format!("/email-changes/{change}/confirm"),
            json!({ "token": "confirm-1" }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "email-changed");

    // Neither carries on, and it's said to have been contested.
    assert!(!browser.signed_in().await);
    let contested = db::query!(
        "SELECT COUNT(*) FROM keyring_events WHERE authenticatable_id = {id} AND type = 'session_contested'"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(contested, Some(1));

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_confirm_link_stops_working_when_the_change_expires(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, NEW, None).await?;

    app.travel(std::time::Duration::from_secs(24 * 60 * 60));

    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-change-invalid".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);
    // The right token to a change that's over.
    assert_eq!(
        last_meta(id, "link_refused").await?,
        json!({ "link": "email_change_confirm", "reason": "ended" })
    );

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_wrong_token_is_said_to_be_wrong(app: Application) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, NEW, None).await?;

    press(
        &app,
        format!("/email-changes/{change}/confirm"),
        "confirm-2",
    )
    .await;

    assert_eq!(
        last_meta(id, "link_refused").await?,
        json!({ "link": "email_change_confirm", "reason": "token" })
    );

    Ok(())
}

/// Keyring's routes under a prefix with a word in it that its own paths
/// use.
fn under_revert() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.prefix = "/revert".to_owned();
    })
    .create()
}

#[laravel::test(app = under_revert)]
async fn a_links_page_is_told_apart_by_its_route_not_the_prefix(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, NEW, None).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let confirm = browser
        .get(&format!("/revert/email-changes/{change}/confirm/confirm-1"))
        .await;
    confirm.assert_ok();
    assert_eq!(confirm.json()["props"]["action"], "confirm");
    assert_eq!(
        confirm.json()["props"]["url"],
        format!("/revert/email-changes/{change}/confirm")
    );

    let revert = browser
        .get(&format!("/revert/email-changes/{change}/revert/revert-1"))
        .await;
    revert.assert_ok();
    assert_eq!(revert.json()["props"]["action"], "revert");

    Ok(())
}

#[laravel::test(app = changes)]
async fn the_undo_and_the_reservation_end_with_the_revert_window(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let change = change_to(id, NEW, Some(30)).await?;

    assert!(laravel_keyring::address_reserved::<User>(OLD, None).await?);

    app.travel(std::time::Duration::from_secs(7 * 24 * 60 * 60));

    assert!(!laravel_keyring::address_reserved::<User>(OLD, None).await?);
    assert_eq!(
        press_for_status(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        Some("email-change-invalid".to_owned())
    );
    assert_eq!(email_of(id).await?, NEW);

    Ok(())
}

#[laravel::test(app = changes)]
async fn undoing_a_change_still_waiting_closes_it_and_keeps_the_address(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, NEW, None).await?;

    assert_eq!(
        press_for_status(&app, format!("/email-changes/{change}/revert"), "revert-1").await,
        Some("email-change-reverted".to_owned())
    );

    assert_eq!(email_of(id).await?, OLD);
    assert!(
        laravel_keyring::pending_email_change(&the_user(id).await?)
            .await?
            .is_none()
    );
    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-change-invalid".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);

    Ok(())
}

#[laravel::test(app = changes)]
async fn the_last_change_is_when_it_applied_or_was_undone(app: Application) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let user = the_user(id).await?;
    assert_eq!(laravel_keyring::email_last_changed_at(&user).await?, None);

    let change = change_to(id, NEW, None).await?;
    assert_eq!(laravel_keyring::email_last_changed_at(&user).await?, None);

    press(
        &app,
        format!("/email-changes/{change}/confirm"),
        "confirm-1",
    )
    .await;
    let applied = laravel_keyring::email_last_changed_at(&user)
        .await?
        .expect("it changed");
    assert!((now() - applied.as_second()).abs() <= 1);

    app.travel(std::time::Duration::from_secs(60 * 60));
    press(&app, format!("/email-changes/{change}/revert"), "revert-1").await;
    let reverted = laravel_keyring::email_last_changed_at(&user)
        .await?
        .expect("it changed back");
    assert!(reverted.as_second() - applied.as_second() >= 60 * 60);

    Ok(())
}

/// The application's key as it was before a rotation.
const OLD_KEY: &str = "base64:YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=";

fn rotated() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
    })
    .with_config(|config, _| config.app.previous_keys = vec![OLD_KEY.to_owned()])
    .create()
}

#[laravel::test(app = rotated)]
async fn an_address_reserved_under_a_previous_key_is_still_held(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let change = change_to(id, NEW, Some(30)).await?;
    let old = laravel::crypt::Encrypter::new(OLD_KEY, laravel::config().app.cipher)?;
    let hash = lookup_hash_with(old.keys().next().unwrap(), OLD);
    db::query!(
        "UPDATE keyring_pending_changes SET previous_value_hash = {hash} WHERE id = {change}"
    )
    .update()
    .await?;

    assert!(laravel_keyring::address_reserved::<User>(OLD, None).await?);

    Ok(())
}

/// The `email_changed` email of the application's own.
fn own_email_changed() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.notifications.mail(
            laravel_keyring::notifications::NoticeKind::EmailChanged,
            |_| {
                laravel::mail::Message::new()
                    .subject("Your address moved")
                    .text("It moved.")
            },
        );
    })
    .create()
}

#[laravel::test(app = own_email_changed)]
async fn one_kinds_own_email_goes_to_the_user_and_the_address_it_replaced(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::notifications::{NoticeKind, SecurityNotice};

    let id = user(OLD).await?;
    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 9,
        needs_current: false,
        applied_ago: None,
        created_ago: 60,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;
    let notifications = laravel::notification::fake();
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{change}/confirm"),
            json!({ "token": "confirm-9" }),
        )
        .await
        .assert_ok();

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::EmailChanged
            && sent
                .mail()
                .is_some_and(|email| email.subject() == "Your address moved")
    });
    // The address the change replaced gets the same email, sent to it.
    assert!(
        mail.queued::<laravel::mail::Message>()
            .iter()
            .any(|email| email.has_to(OLD) && email.subject() == "Your address moved")
    );

    Ok(())
}

fn changes_in_new_york() -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.email_changes = true,
        |provider| provider.timezone_using(|_: &User| Some("America/New_York".to_owned())),
    )
    .create();
    app.travel_to("2026-12-03T19:41:00Z".parse::<Timestamp>().unwrap());
    app
}

#[laravel::test(app = changes_in_new_york)]
async fn the_user_sees_the_time_in_their_timezone_and_the_address_it_replaced_in_utc(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::notifications::{NoticeKind, SecurityNotice};

    let id = user(OLD).await?;
    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 10,
        needs_current: false,
        applied_ago: None,
        created_ago: 60,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;
    let notifications = laravel::notification::fake();
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{change}/confirm"),
            json!({ "token": "confirm-10" }),
        )
        .await
        .assert_ok();

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::EmailChanged
            && sent
                .mail()
                .and_then(|email| email.text())
                .is_some_and(|text| text.contains("When: Thu, Dec 3, 2026 2:41 PM"))
    });
    // A copy to the address the account no longer has isn't for a user.
    assert!(mail.queued::<laravel::mail::Message>().iter().any(|email| {
        email.has_to(OLD)
            && email
                .text()
                .is_some_and(|text| text.contains("When: Thu, Dec 3, 2026 7:41 PM"))
    }));

    Ok(())
}

fn changes_located() -> Application {
    support::configure(|keyring| {
        keyring.features.email_changes = true;
        keyring.devices.locator = Some(std::sync::Arc::new(
            laravel_keyring::location::FakeLocator::new([
                json!({ "city": "Leeds", "country": "GB" }),
            ])
            .unwrap(),
        ));
    })
    .create()
}

#[laravel::test(app = changes_located)]
async fn the_copy_for_the_address_that_may_have_taken_the_account_leaves_out_where_the_owner_was(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::notifications::{NoticeKind, SecurityNotice};

    let id = user(NEW).await?;
    let change = PhpChange {
        owner: id,
        from: OLD,
        to: NEW,
        n: 1,
        needs_current: false,
        applied_ago: Some(60),
        created_ago: 120,
        signed_in_ago: Some(600),
    }
    .store()
    .await?;
    let notifications = laravel::notification::fake();
    let mail = laravel::mail::fake();

    Browser::new(&app, "Browser 1")
        .post(
            &format!("/email-changes/{change}/revert"),
            json!({ "token": "revert-1" }),
        )
        .await
        .assert_ok();

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::EmailChangeReverted
            && sent.notification().place().as_deref() == Some("near Leeds, United Kingdom")
    });
    let copies = mail.queued::<laravel::mail::Message>();
    let copy = copies
        .iter()
        .find(|email| email.has_to(NEW))
        .expect("the copy for the new address");
    assert!(copy.text().is_some_and(|text| !text.contains("Location")));

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_change_that_needs_both_addresses_waits_for_the_second(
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
    let uri = format!("/email-changes/{change}/confirm");

    // The new address alone doesn't move the account.
    assert_eq!(
        press_for_status(&app, uri.clone(), "confirm-1").await,
        Some("email-change-confirmed".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);

    // Nor does pressing it again.
    assert_eq!(
        press_for_status(&app, uri.clone(), "confirm-1").await,
        Some("email-change-confirmed".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);

    // The current address's link finishes it.
    assert_eq!(
        press_for_status(&app, uri, "current-1").await,
        Some("email-changed".to_owned())
    );
    assert_eq!(email_of(id).await?, NEW);

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_change_to_an_address_taken_meanwhile_is_cancelled(
    app: Application,
) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, NEW, None).await?;
    let other = user(NEW).await?;

    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-change-invalid".to_owned())
    );

    // Neither account has the other's address, and the change is over.
    assert_eq!(email_of(id).await?, OLD);
    assert_eq!(email_of(other).await?, NEW);
    assert!(
        laravel_keyring::pending_email_change(&the_user(id).await?)
            .await?
            .is_none()
    );
    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-change-invalid".to_owned())
    );

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_link_to_a_change_nobody_made_is_a_404(app: Application) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let nobody = laravel::str::ulid().to_string().to_lowercase();

    assert_eq!(
        press(
            &app,
            format!("/email-changes/{nobody}/confirm"),
            "confirm-1"
        )
        .await,
        404
    );
    assert_eq!(email_of(id).await?, OLD);

    Ok(())
}

#[laravel::test(app = changes)]
async fn cancelling_a_users_changes_stops_their_links(app: Application) -> laravel::Result<()> {
    let id = user(OLD).await?;
    let change = change_to(id, NEW, None).await?;

    laravel_keyring::cancel_email_changes(&the_user(id).await?).await?;

    assert!(
        laravel_keyring::pending_email_change(&the_user(id).await?)
            .await?
            .is_none()
    );
    assert_eq!(
        press_for_status(
            &app,
            format!("/email-changes/{change}/confirm"),
            "confirm-1"
        )
        .await,
        Some("email-change-invalid".to_owned())
    );
    assert_eq!(email_of(id).await?, OLD);

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_undo_pressed_in_a_browser_it_signs_out_tells_the_next_page(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let change = change_to(id, NEW, Some(60)).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(NEW, PASSWORD).await.assert_ok();

    // As Inertia submits the link page's form.
    let request = app
        .post(format!("/email-changes/{change}/revert"))
        .header("x-inertia", "true")
        .header("accept", "text/html, application/xhtml+xml")
        .json(json!({ "token": "revert-1" }));
    browser
        .send_for_page(request)
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to("/forgot-password"));

    // Not the `signed-out` the next request would find its ended session.
    browser
        .get("/forgot-password")
        .await
        .assert_ok()
        .assert_json_path(
            "props.status",
            "Your old email address is back and every session was signed out. Please reset your password.",
        );
    assert!(!browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = changes)]
async fn a_link_for_a_change_that_doesnt_exist_loads_its_page_in_full_for_inertia(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let page = "/email-changes/01jzzzzzzzzzzzzzzzzzzzzzzz/confirm/confirm-1";
    let as_inertia = |request: laravel::testing::TestRequest| {
        request
            .header("x-inertia", "true")
            .header("accept", "text/html, application/xhtml+xml")
    };

    browser
        .send_for_page(as_inertia(app.get(page)))
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(page));
    browser
        .send_for_page(app.get(page))
        .await
        .assert_not_found();

    // Its form, from that page: the page, which is the same 404.
    let form = "/email-changes/01jzzzzzzzzzzzzzzzzzzzzzzz/confirm";
    let request = as_inertia(app.post(form))
        .header("referer", laravel::url::to(page))
        .json(json!({ "token": "confirm-1" }));
    browser
        .send_for_page(request)
        .await
        .assert_status(409)
        .assert_header("x-inertia-location", &laravel::url::to(page));

    // From another change's page, its own 404.
    let request = as_inertia(app.post(form))
        .header(
            "referer",
            laravel::url::to("/email-changes/01jyyyyyyyyyyyyyyyyyyyyyyy/confirm/confirm-1"),
        )
        .json(json!({ "token": "confirm-1" }));
    browser.send_for_page(request).await.assert_not_found();

    Ok(())
}

#[laravel::test(app = changes)]
async fn an_undo_pressed_while_signed_in_as_someone_else_takes_its_status_home(
    app: Application,
) -> laravel::Result<()> {
    let id = user(NEW).await?;
    let change = change_to(id, NEW, Some(60)).await?;
    user("someone@example.test").await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser
        .sign_in("someone@example.test", PASSWORD)
        .await
        .assert_ok();

    let request = app
        .post(format!("/email-changes/{change}/revert"))
        .header("x-inertia", "true")
        .header("accept", "text/html, application/xhtml+xml")
        .json(json!({ "token": "revert-1" }));
    browser.send_for_page(request).await.assert_status(409);

    // The reset page sends it home, the status kept for home to show.
    browser
        .get("/forgot-password")
        .await
        .assert_redirect_to(laravel::url::to("/dashboard"))
        .assert_session_has("status", "email-change-reverted");
    assert!(browser.signed_in().await);

    Ok(())
}
