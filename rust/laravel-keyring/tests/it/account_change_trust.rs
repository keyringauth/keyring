//! Integration tests for account change trust ("count only what the account
//! counts on"): `RequireOwner` middleware, `UserKeyring` trust APIs,
//! `auth.password_confirmed_at` scoping, `SignInChange` pruning retention,
//! impersonation counted AAL2, replaced recovery code expiry, unfinished /
//! unknown authenticator fallbacks, unregistered factors, accounts without an
//! email address, and recovery code regeneration not freezing the account.

use crate::support;

use std::time::Duration;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db;
use laravel::http::Json;
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_keyring::UserKeyring;
use laravel_keyring::http::{RequireAssurance, RequireOwner};
use serde_json::Value;

use self::support::passkey::VirtualPasskey;
use self::support::{
    Browser, MORPH_CLASS, PASSWORD, Users, code, recovery_codes, totp, user, user_without_password,
};

const EMAIL: &str = "robin@example.test";
const DAY: u64 = 86_400;
const LONG_PASSWORD: &str = "a much longer passphrase";
const ADDED_WITHOUT_PASSWORD: &str = r#"{"added_without_password":true}"#;

async fn ok_page() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn drop_password_verification(session: Session) -> Json<Value> {
    let mut map = session
        .get::<serde_json::Map<String, Value>>("keyring.verified")
        .expect("expected keyring.verified in session");
    let removed = map.remove("password").is_some();
    assert!(removed, "expected password verification to be present");
    session.put("keyring.verified", map);
    Json(json!({ "ok": true }))
}

async fn confirmed_at(session: Session) -> Json<Value> {
    Json(json!({
        "confirmedAt": session.get::<i64>("auth.password_confirmed_at"),
    }))
}

fn app() -> Application {
    let app = support::configure_with(
        |config| {
            config.features.impersonation = true;
            config.features.email_changes = true;
            config.features.reset_passwords = true;
        },
        |provider| {
            provider.allow_impersonation_when(
                |impersonator: &support::User, target: &support::User| impersonator.id != target.id,
            )
        },
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .middleware(RequireAssurance::<Users>::aal1())
                .group(|route| {
                    route.get("/aal1-only", ok_page);
                });
            route
                .middleware(RequireOwner::<Users>::new())
                .group(|route| {
                    route.get("/owner-only", ok_page);
                });
            route
                .middleware(RequireOwner::<Users>::within(Duration::from_secs(3600)))
                .group(|route| {
                    route.get("/owner-hour", ok_page);
                });
            route.get("/_test/confirmed-at", confirmed_at);
            route.post(
                "/_test/drop-password-verification",
                drop_password_verification,
            );
        });
    })
    .create();
    app.freeze_second();
    app
}

async fn age_authenticator(id: &str, days: i64) -> laravel::Result<()> {
    let at = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - days * 86_400,
    )?);
    db::query!("UPDATE keyring_authenticators SET created_at = {at} WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

async fn age_factor(user_id: i64, factor: &str, days: i64) -> laravel::Result<()> {
    let at = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - days * 86_400,
    )?);
    db::query!(
        "UPDATE keyring_authenticators SET created_at = {at}
        WHERE authenticatable_id = {user_id} AND factor = {factor}"
    )
    .update()
    .await?;
    Ok(())
}

async fn mark_added_without_password(id: &str) -> laravel::Result<()> {
    db::query!("UPDATE keyring_authenticators SET meta = {ADDED_WITHOUT_PASSWORD} WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

async fn insert_unregistered(user_id: i64, days_ago: i64) -> laravel::Result<String> {
    let id = laravel::str::ulid().to_string().to_lowercase();
    let at = laravel::time::tz::Offset::UTC.to_datetime(laravel::time::Timestamp::from_second(
        laravel::now().timestamp().as_second() - days_ago * 86_400,
    )?);
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, confirmed_at, created_at, updated_at)
        VALUES ({id}, {MORPH_CLASS}, {user_id}, 'dropped', 'Dropped', {at}, {at}, {at})"
    )
    .insert()
    .await?;
    Ok(id)
}

#[laravel::test(app = app)]
async fn require_owner_middleware_accepts_counted_methods_and_rejects_new_ones(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let mut new_key = VirtualPasskey::new();
    let key_id = new_key.add_to(id).await?;
    mark_added_without_password(&key_id).await?;

    // Owner proved the password (counted): RequireOwner lets them through.
    browser.get("/owner-only").await.assert_ok();

    // A browser signing in with only the new passkey hasn't proved what the
    // account counts on: RequireOwner asks to confirm (423).
    let mut intruder = Browser::new(&app, "Intruder");
    let options = intruder.get("/login/passkey/options").await.json()["options"].clone();
    intruder
        .post(
            "/login/passkey",
            json!({ "credential": new_key.assert(&options) }),
        )
        .await
        .assert_ok();

    intruder.get("/owner-only").await.assert_status(423);

    Ok(())
}

#[laravel::test(app = app)]
async fn user_keyring_exposes_counted_counts_takes_current_password_and_without_new_recovery_codes(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    age_authenticator(&app_id, 30).await?;
    recovery_codes(id).await?;
    let mut new_key = VirtualPasskey::new();
    let new_key_id = new_key.add_to(id).await?;

    let member = Users.find(&id).await?.expect("the user");
    let keyring = UserKeyring::of(&member).await?;

    assert!(keyring.takes_current_password());
    let counted_factors: Vec<String> = keyring
        .counted()
        .all()
        .into_iter()
        .map(|a| a.factor)
        .collect();
    assert!(counted_factors.contains(&"password".to_owned()));
    assert!(counted_factors.contains(&"totp".to_owned()));
    assert!(counted_factors.contains(&"recovery".to_owned()));
    assert!(!counted_factors.contains(&"passkey".to_owned()));

    assert!(keyring.counts(&app_id));
    assert!(!keyring.counts(&new_key_id));

    // New recovery codes are excluded by without_new_recovery_codes() until
    // established.
    assert!(
        keyring
            .without_new_recovery_codes()
            .of_factor("recovery")
            .is_empty()
    );

    app.travel(Duration::from_secs(8 * DAY));
    let later = UserKeyring::of(&member).await?;
    assert_eq!(
        later
            .without_new_recovery_codes()
            .of_factor("recovery")
            .len(),
        1
    );
    assert!(later.counts(&new_key_id));

    Ok(())
}

#[laravel::test(app = app)]
async fn password_confirmed_at_is_not_set_by_new_methods_or_new_recovery_codes(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    age_authenticator(&app_id, 30).await?;
    let codes = recovery_codes(id).await?;

    // A brand-new passkey added alongside established password + app.
    let mut new_key = VirtualPasskey::new();
    let new_key_id = new_key.add_to(id).await?;
    mark_added_without_password(&new_key_id).await?;

    // Signing in with the new passkey reaches AAL2 on its own, but must NOT
    // stamp auth.password_confirmed_at.
    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": new_key.assert(&options) }),
        )
        .await
        .assert_ok();

    assert!(
        browser.get("/_test/confirmed-at").await.json()["confirmedAt"].is_null(),
        "new passkey must not stamp password_confirmed_at"
    );

    // Confirming for a change with the established password + established app DOES stamp it.
    browser.get("/danger").await.assert_status(423);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_status(202);
    browser
        .post("/confirm/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    assert!(
        browser.get("/_test/confirmed-at").await.json()["confirmedAt"].is_i64(),
        "confirming with counted methods stamps password_confirmed_at"
    );

    // Confirming with established recovery codes beside password stamps it.
    age_factor(id, "recovery", 30).await?;
    let mut other = Browser::new(&app, "Browser 2");
    other.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    other
        .post("/login/challenge/totp", json!({ "code": code(1) }))
        .await
        .assert_ok();
    app.travel(Duration::from_secs(20 * 60));

    other.get("/danger").await.assert_status(423);
    other
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_status(202);
    other
        .post("/confirm/recovery", json!({ "code": codes[0] }))
        .await
        .assert_ok();
    assert!(
        other.get("/_test/confirmed-at").await.json()["confirmedAt"].is_i64(),
        "established recovery code beside password stamps password_confirmed_at"
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn pruning_keeps_sign_in_change_until_email_change_undo_window_runs_out(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let now = laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp());
    db::query!(
        "INSERT INTO keyring_sign_in_changes
            (id, authenticatable_type, authenticatable_id, changed_at, created_at, updated_at)
        VALUES ('01change000000000000000000', {MORPH_CLASS}, {id}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    // At 7 days (established_after), the row is STILL kept because an email
    // change confirmed within 1 day can still be undone for 7 days (8 days total).
    app.travel(Duration::from_secs(7 * DAY));
    app.command("keyring:prune").await.assert_successful();
    let count: i64 = db::query!("SELECT COUNT(*) FROM keyring_sign_in_changes")
        .scalar()
        .await?
        .unwrap_or(0);
    assert_eq!(count, 1);

    // At 8 days + 1 second, it is pruned.
    app.travel(Duration::from_secs(DAY + 1));
    app.command("keyring:prune").await.assert_successful();
    let count: i64 = db::query!("SELECT COUNT(*) FROM keyring_sign_in_changes")
        .scalar()
        .await?
        .unwrap_or(0);
    assert_eq!(count, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn impersonation_requires_aal2_from_what_the_account_counts_on(
    app: Application,
) -> laravel::Result<()> {
    let admin_id = user(EMAIL).await?;
    let target_id = user("taylor@example.test").await?;

    // Give the admin a brand-new app added without password + brand-new codes.
    let app_id = totp(admin_id, MORPH_CLASS).await?;
    mark_added_without_password(&app_id).await?;
    recovery_codes(admin_id).await?;

    // Sign in with password + new app -> reaches session AAL2, but NOT counted AAL2!
    let mut browser = Browser::new(&app, "Admin");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.get("/aal2").await.assert_status(423);
    browser
        .post("/confirm/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    // Session is at AAL2 for ordinary app routes...
    browser.get("/aal2").await.assert_no_content();
    // ...but impersonation needs two factors the account counts on -> 403 cannot-confirm!
    browser
        .post(&format!("/impersonate/{target_id}"), json!({}))
        .await
        .assert_forbidden()
        .assert_json_path("status", "cannot-confirm");

    // Once the app is established, impersonation works!
    age_authenticator(&app_id, 8).await?;
    browser
        .post(&format!("/impersonate/{target_id}"), json!({}))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn replaced_recovery_code_expires_after_fifteen_minutes_even_on_longer_require_owner_window(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let codes = recovery_codes(id).await?;
    age_authenticator(&app_id, 30).await?;
    age_factor(id, "recovery", 30).await?;

    // Owner signs in with password + established recovery code, then replaces codes.
    let mut browser = Browser::new(&app, "Owner");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/recovery", json!({ "code": codes[0] }))
        .await
        .assert_ok();

    browser
        .post("/user/authenticators/recovery", json!({}))
        .await
        .assert_ok();
    browser
        .post(
            "/user/authenticators/recovery/confirm",
            json!({ "code": "saved" }),
        )
        .await
        .assert_ok();

    // Within 15 minutes (Proof::REPLACED_FOR = 900s), the replaced code still counts.
    app.travel(Duration::from_secs(14 * 60));
    browser.get("/owner-hour").await.assert_ok();

    // Past 15 minutes, even though /owner-hour has a 1-hour window (and password
    // is still within the hour), the replaced recovery code proof has expired, so
    // only password remains -> short of counted AAL2 -> 423!
    app.travel(Duration::from_secs(2 * 60));
    browser.get("/owner-hour").await.assert_status(423);

    Ok(())
}

#[laravel::test(app = app)]
async fn unfinished_enrollment_and_unknown_authenticator_id_require_full_fresh_check(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    // Add a new passkey without password so Change needs password + passkey,
    // while TakeAway only needs password.
    let mut new_key = VirtualPasskey::new();
    let new_key_id = new_key.add_to(id).await?;
    mark_added_without_password(&new_key_id).await?;

    // Also insert an unconfirmed TOTP row.
    let unconfirmed_id = laravel::str::ulid().to_string().to_lowercase();
    let now = laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp());
    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, created_at, updated_at)
        VALUES ({unconfirmed_id}, {MORPH_CLASS}, {id}, 'totp', 'Unfinished', {now}, {now})"
    )
    .insert()
    .await?;

    // Owner signs in with password alone (satisfies TakeAway, NOT Change because
    // Change requires showing possession of the new passkey).
    let mut browser = Browser::new(&app, "Owner");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Unknown ID and unconfirmed row both require the full fresh check (423),
    // not TakeAway, so we don't leak existence or skip full confirmation.
    browser
        .delete("/user/authenticators/01unknown00000000000000000")
        .await
        .assert_status(423);
    browser
        .delete(&format!("/user/authenticators/{unconfirmed_id}"))
        .await
        .assert_status(423);

    // Deleting the confirmed new passkey itself uses TakeAway (passes
    // ConfirmChange without 423, and succeeds with the password)!
    browser
        .send(
            app.delete(format!("/user/authenticators/{new_key_id}"))
                .json(json!({ "password": PASSWORD })),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn unregistered_factor_allows_ending_sessions_blocks_changes_and_goes_with_reset_when_new(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let dropped_id = insert_unregistered(id, 1).await?;

    let mut browser = Browser::new(&app, "Owner");
    browser
        .post("/own-login", json!({ "email": EMAIL }))
        .await
        .assert_no_content();
    // Prove the password via confirm for ending sessions (TakeAway allows
    // unregistered factors; Change does not).
    browser.delete("/user/sessions").await.assert_status(423);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    // Ending sessions works!
    browser.delete("/user/sessions").await.assert_ok();
    // Changes are still refused (423 / cannot confirm) beside an unregistered factor.
    browser.get("/danger").await.assert_status(423);

    // A password reset removes the brand-new unregistered factor so the owner
    // can sign in again.
    let token = "reset-token-for-unregistered-factor";
    let hash = laravel::hash::make(token).await?;
    let hash = hash.as_str();
    let now = laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp());
    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at)
        VALUES ({EMAIL}, {hash}, {now})"
    )
    .insert()
    .await?;

    Browser::new(&app, "Reset")
        .post(
            "/reset-password",
            json!({
                "token": token,
                "email": EMAIL,
                "password": LONG_PASSWORD,
                "password_confirmation": LONG_PASSWORD,
            }),
        )
        .await
        .assert_ok();

    let remaining: i64 =
        db::query!("SELECT COUNT(*) FROM keyring_authenticators WHERE id = {dropped_id}")
            .scalar()
            .await?
            .unwrap_or(0);
    assert_eq!(remaining, 0);

    Ok(())
}

#[laravel::test(app = app)]
async fn account_without_email_requires_established_passkey_proof_to_add_address(
    app: Application,
) -> laravel::Result<()> {
    let id = user_without_password("").await?;
    let mut key = VirtualPasskey::new();
    let key_id = key.add_to(id).await?;
    age_authenticator(&key_id, 30).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    age_authenticator(&app_id, 30).await?;

    let mut browser = Browser::new(&app, "Owner");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok();

    let next_email = "new-address@example.test";

    // Without proof: refused with validation error on proof.
    browser
        .post("/user/email", json!({ "email": next_email }))
        .await
        .assert_unprocessable()
        .assert_json_path(
            "errors.proof.0",
            "Only a sign-in method you've had for a while, since before you signed in, can do this now.",
        );

    // TOTP code is never accepted for email changes.
    browser
        .post(
            "/user/email",
            json!({
                "email": next_email,
                "proof": { "factor": "totp", "code": code(0) },
            }),
        )
        .await
        .assert_unprocessable();

    // Established passkey proof bound to "email" + next_email succeeds!
    let proof_options = browser
        .post(
            "/user/authenticators/passkey/proof-options",
            json!({ "action": "email", "target": next_email }),
        )
        .await
        .assert_ok()
        .json()["options"]
        .clone();

    browser
        .post(
            "/user/email",
            json!({
                "email": next_email,
                "proof": {
                    "factor": "passkey",
                    "credential": key.assert(&proof_options),
                },
            }),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn new_recovery_codes_do_not_freeze_the_account(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let hash = laravel::hash::make(LONG_PASSWORD).await?;
    let hash = hash.as_str();
    db::query!("UPDATE users SET password = {hash} WHERE id = {id}")
        .update()
        .await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    recovery_codes(id).await?;
    age_authenticator(&app_id, 30).await?;
    age_factor(id, "recovery", 30).await?;

    let mut browser = Browser::new(&app, "Owner");
    browser
        .sign_in(EMAIL, LONG_PASSWORD)
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    // Replacing recovery codes does NOT start a freeze.
    browser
        .post("/user/authenticators/recovery", json!({}))
        .await
        .assert_ok();
    browser
        .post(
            "/user/authenticators/recovery/confirm",
            json!({ "code": "saved" }),
        )
        .await
        .assert_ok();

    // Removing the app right after succeeds (not frozen)!
    browser
        .send(
            app.delete(format!("/user/authenticators/{app_id}"))
                .json(json!({ "password": LONG_PASSWORD })),
        )
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app)]
async fn aal1_refuses_a_recovery_code_alone(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let app_id = totp(id, MORPH_CLASS).await?;
    let codes = recovery_codes(id).await?;
    age_authenticator(&app_id, 30).await?;
    age_factor(id, "recovery", 30).await?;

    let mut browser = Browser::new(&app, "Owner");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/recovery", json!({ "code": codes[0] }))
        .await
        .assert_ok();
    // With both password and recovery code, AAL1 passes.
    browser.get("/aal1-only").await.assert_ok();

    // Once only the recovery code proof remains, AAL1 refuses it (423).
    browser
        .post("/_test/drop-password-verification", json!({}))
        .await
        .assert_ok();
    browser.get("/aal1-only").await.assert_status(423);

    Ok(())
}

#[laravel::test(app = app)]
async fn force_set_password_validates_empty_unchanged_and_held_passwords(
    _app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let account = Users.find(&id).await?.unwrap();

    // Empty password refused.
    assert!(
        laravel_keyring::force_set_password(&Users, &account, "")
            .await
            .is_err()
    );
    // Unchanged password refused.
    assert!(
        laravel_keyring::force_set_password(&Users, &account, PASSWORD)
            .await
            .is_err()
    );

    // Held password refused, another succeeds and lifts the hold.
    laravel_keyring::require_password_change(&account, Some("breached")).await?;
    laravel_keyring::force_set_password(&Users, &account, LONG_PASSWORD).await?;
    let updated = Users.find(&id).await?.unwrap();
    assert!(!laravel_keyring::requires_password_change(&updated).await?);
    assert!(
        laravel_keyring::force_set_password(&Users, &updated, PASSWORD)
            .await
            .is_err()
    );

    Ok(())
}
