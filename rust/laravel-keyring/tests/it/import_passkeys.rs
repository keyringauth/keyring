//! `keyring:import fortify` with laravel/passkeys' `passkeys` table: each
//! passkey comes across as the PHP package imports it, and signs in.

use crate::support;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use serde_json::{Value, json};

use self::support::database::{self, Driver};
use self::support::passkey::{self, VirtualPasskey};
use self::support::{Browser, MORPH_CLASS, user};

const EMAIL: &str = "taylor@example.test";
const OTHER: &str = "jess@example.test";

/// When the tests' laravel/passkeys rows were added (2025-12-01 10:00:00),
/// and last used (2026-11-01 09:30:00).
const ADDED_AT: i64 = 1_764_583_200;
const USED_AT: i64 = ADDED_AT + 335 * 86_400 - 30 * 60;

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// RS256 offered, as laravel/passkeys offers it.
fn with_rsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ES256".to_owned(), "RS256".to_owned()];
    })
    .create();
    app.freeze_second();
    app
}

/// RS256 offered, but only for keys longer than the tests' RSA ones.
fn with_long_rsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ES256".to_owned(), "RS256".to_owned()];
        keyring.webauthn.minimum_rsa_bits = 3072;
    })
    .create();
    app.freeze_second();
    app
}

/// A row of laravel/passkeys' table.
async fn laravel_passkey(
    id: i64,
    user: i64,
    name: &str,
    credential_id: &str,
    credential: Value,
) -> laravel::Result<()> {
    let added = Timestamp::from_second(ADDED_AT).unwrap();
    let used = Timestamp::from_second(USED_AT).unwrap();

    db::query!(
        "INSERT INTO passkeys
            (id, user_id, name, credential_id, credential, last_used_at, created_at, updated_at)
        VALUES ({id}, {user}, {name}, {credential_id}, {credential}, {used}, {added}, {added})"
    )
    .insert()
    .await?;

    Ok(())
}

/// A software passkey laravel/passkeys added for the user, its record
/// changed first.
async fn made_by_laravel_passkeys(
    id: i64,
    user: i64,
    change: impl FnOnce(&mut laravel_keyring::PasskeyRecord),
) -> laravel::Result<VirtualPasskey> {
    let mut key = VirtualPasskey::new();
    let mut record = key.record_for(user).await?;
    change(&mut record);

    laravel_passkey(
        id,
        user,
        "MacBook",
        &URL_SAFE_NO_PAD.encode(&key.credential_id),
        serde_json::from_str(&record.to_json())?,
    )
    .await?;

    Ok(key)
}

/// The user's imported passkeys, as rows.
async fn imported(user: i64) -> laravel::Result<Vec<db::Row>> {
    db::query!(
        "SELECT * FROM keyring_authenticators
        WHERE authenticatable_id = {user} AND factor = 'passkey' ORDER BY created_at, id"
    )
    .select()
    .await
}

async fn factors(user: i64) -> laravel::Result<Vec<String>> {
    db::query!(
        "SELECT factor FROM keyring_authenticators WHERE authenticatable_id = {user}
        ORDER BY factor"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get("factor"))
    .collect()
}

/// The count a summary line gives.
fn count(output: &str, label: &str) -> Option<u64> {
    output
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(&format!("{label} .")))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|count| count.parse().ok())
}

/// What Fortify writes: the value serialized as PHP does, then encrypted
/// with the application key.
fn fortify(value: &str) -> String {
    laravel::crypt::encrypt_string(&format!("s:{}:\"{value}\";", value.len())).unwrap()
}

/// Give the user Fortify's authenticator app, confirmed.
async fn fortify_totp(id: i64, secret: &str) -> laravel::Result<()> {
    let confirmed = Timestamp::from_second(1_700_000_000).unwrap();

    db::query!(
        "UPDATE users SET two_factor_secret = {secret}, two_factor_confirmed_at = {confirmed}
        WHERE id = {id}"
    )
    .update()
    .await?;

    Ok(())
}

#[laravel::test(app = app)]
async fn laravel_passkeys_come_across_and_sign_in(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = made_by_laravel_passkeys(1, id, |_| {}).await?;
    let credential: Value = db::query!("SELECT credential FROM passkeys WHERE id = 1")
        .scalar::<Value>()
        .await?
        .unwrap();

    let run = app.command("keyring:import fortify").await;
    run.assert_successful();
    assert_eq!(count(run.output(), "Passkeys"), Some(1));
    assert_eq!(count(run.output(), "Passkeys refused at sign in"), Some(0));

    // Stored as the PHP package stores it: the record as it was, and what
    // it says pulled out into the columns.
    let rows = imported(id).await?;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    let record: String = row.try_get("public_key")?;
    assert_eq!(serde_json::from_str::<Value>(&record)?, credential);
    assert_eq!(row.try_get::<String>("authenticatable_type")?, MORPH_CLASS);
    assert_eq!(row.try_get::<String>("name")?, "MacBook");
    assert_eq!(
        row.try_get::<String>("credential_id")?,
        URL_SAFE_NO_PAD.encode(&key.credential_id)
    );
    assert_eq!(row.try_get::<i64>("sign_count")?, 0);
    assert_eq!(
        row.try_get::<String>("aaguid")?,
        "00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(row.try_get::<Value>("transports")?, json!(["internal"]));
    assert_eq!(
        row.try_get::<Value>("meta")?,
        json!({ "imported_from": "laravel/passkeys", "user_verified": true })
    );
    assert!(!row.try_get::<bool>("is_default")?);
    assert_eq!(row.try_get::<Option<String>>("attestation")?, None);
    assert_eq!(row.try_get::<Option<String>>("secret")?, None);
    // Added when laravel/passkeys added it, so it's established.
    let added = Timestamp::from_second(ADDED_AT).unwrap();
    assert_eq!(row.try_get::<Timestamp>("created_at")?, added);
    assert_eq!(row.try_get::<Timestamp>("confirmed_at")?, added);
    assert_eq!(
        row.try_get::<Timestamp>("last_used_at")?,
        Timestamp::from_second(USED_AT).unwrap()
    );

    // It signs in, alone.
    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    // Run again, nothing more comes across.
    let again = app.command("keyring:import fortify").await;
    again.assert_successful();
    assert_eq!(count(again.output(), "Passkeys"), Some(0));
    assert_eq!(count(again.output(), "Already imported"), Some(1));
    assert_eq!(imported(id).await?.len(), 1);

    Ok(())
}

/// A credential exactly as laravel/passkeys writes it, made with its own
/// code rather than this crate's: `StorePasskey::createPasskey()` puts
/// `WebAuthn::toJson()` (webauthn-lib 5.3's serializer) through
/// `json_decode()`, then the model's `json` cast `json_encode()`s it. So
/// webauthn-lib's key order, `otherUI` left out for being null, an empty
/// trust path as `[]`, and a user handle that's the hex of
/// `hash_hmac('sha256', 'users|1', ...)`, laravel/passkeys'
/// `getPasskeyUserHandle()`. A synced passkey from a phone. Its private
/// key is [`LARAVEL_PASSKEYS_SECRET`].
const LARAVEL_PASSKEYS_ROW: &str = r#"{"publicKeyCredentialId":"bGFyYXZlbC1wYXNza2V5cw","type":"public-key","transports":["hybrid","internal"],"attestationType":"none","trustPath":[],"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"pQECAyYgASFYIFFcPW6545a5BNP-yn9U_c0MwemXvzddylFa0KbDtANfIlggRTa-OlDzGPv5pUdZAqIhUCvvDVfgjFOyzApW8X2fk1Q","userHandle":"OGMxNzNiOGU5MGE0NTkwODIxMzMyMmU3YTAyMWE4NDllMDI3YmM1ODVmNzg1MDQ1NmY1YzRmNWM0MTU3MGU5Nw","counter":0,"backupEligible":true,"backupStatus":true,"uvInitialized":true}"#;
const LARAVEL_PASSKEYS_CREDENTIAL_ID: &str = "bGFyYXZlbC1wYXNza2V5cw";
const LARAVEL_PASSKEYS_HANDLE: &str =
    "8c173b8e90a45908213322e7a021a849e027bc585f7850456f5c4f5c41570e97";
const LARAVEL_PASSKEYS_SECRET: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];

#[laravel::test(app = app)]
async fn a_row_laravel_passkeys_wrote_comes_across_and_signs_in(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let credential: Value = serde_json::from_str(LARAVEL_PASSKEYS_ROW)?;
    // Bound as JSON, which writes it back as it came.
    assert_eq!(credential.to_string(), LARAVEL_PASSKEYS_ROW);
    laravel_passkey(
        1,
        id,
        "iPhone",
        LARAVEL_PASSKEYS_CREDENTIAL_ID,
        credential.clone(),
    )
    .await?;

    let run = app.command("keyring:import fortify").await;
    run.assert_successful();
    assert_eq!(count(run.output(), "Passkeys"), Some(1));
    assert_eq!(count(run.output(), "Passkeys refused at sign in"), Some(0));

    let rows = imported(id).await?;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    let record: String = row.try_get("public_key")?;
    if database::driver() == Driver::Sqlite {
        // As the PHP package's json_encode() of it: the same bytes.
        assert_eq!(record, LARAVEL_PASSKEYS_ROW);
    }
    assert_eq!(serde_json::from_str::<Value>(&record)?, credential);
    assert_eq!(
        row.try_get::<String>("credential_id")?,
        LARAVEL_PASSKEYS_CREDENTIAL_ID
    );
    assert_eq!(row.try_get::<String>("name")?, "iPhone");
    assert_eq!(
        row.try_get::<Value>("transports")?,
        json!(["hybrid", "internal"])
    );
    assert_eq!(
        row.try_get::<Value>("meta")?,
        json!({ "imported_from": "laravel/passkeys", "user_verified": true })
    );

    // The key laravel/passkeys registered signs in, answering with
    // laravel/passkeys' user handle and as a synced passkey.
    let mut key = VirtualPasskey::with_key(
        &LARAVEL_PASSKEYS_SECRET,
        b"laravel-passkeys",
        LARAVEL_PASSKEYS_HANDLE.as_bytes(),
    );
    key.backup_eligible = true;
    key.backed_up = true;
    let mut browser = Browser::new(&app, "Browser 1");
    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_ok()
        .assert_json_path("status", "authenticated");
    assert!(browser.signed_in().await);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_dry_run_counts_passkeys_and_writes_nothing(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;

    let run = app.command("keyring:import fortify --dry-run").await;
    run.assert_successful()
        .assert_error_output_contains("Dry run: nothing was written.");
    assert_eq!(count(run.output(), "Passkeys"), Some(1));
    assert!(imported(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_with_two_passkeys_and_fortify_gets_them_all(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    fortify_totp(id, &fortify(support::TOTP_SECRET)).await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;
    made_by_laravel_passkeys(2, id, |record| record.user_verified = false).await?;

    let run = app.command("keyring:import fortify").await;
    run.assert_successful();
    assert_eq!(count(run.output(), "Authenticator apps"), Some(1));
    assert_eq!(count(run.output(), "Passkeys"), Some(2));

    assert_eq!(factors(id).await?, ["passkey", "passkey", "totp"]);
    let meta: Vec<Value> = imported(id)
        .await?
        .iter()
        .map(|row| row.try_get("meta"))
        .collect::<laravel::Result<_>>()?;
    assert!(meta.contains(&json!({ "imported_from": "laravel/passkeys", "user_verified": false })));

    Ok(())
}

#[laravel::test(app = app)]
async fn a_failed_two_factor_import_is_finished_though_the_passkey_came_across(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    // Not what Fortify writes, so it can't be read.
    fortify_totp(id, &laravel::crypt::encrypt_string(support::TOTP_SECRET)?).await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;

    app.command("keyring:import fortify")
        .await
        .assert_exit_code(1);
    assert_eq!(factors(id).await?, ["passkey", "totp"]);

    fortify_totp(id, &fortify(support::TOTP_SECRET)).await?;
    app.command("keyring:import fortify")
        .await
        .assert_successful();

    assert_eq!(factors(id).await?, ["passkey", "totp"]);
    let secret = db::query!(
        "SELECT secret FROM keyring_authenticators WHERE authenticatable_id = {id} AND factor = 'totp'"
    )
    .scalar::<String>()
    .await?;
    assert!(secret.is_some());

    Ok(())
}

#[laravel::test(app = app)]
async fn passkeys_it_cant_import_fail_the_run(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    laravel_passkey(1, 999, "Orphan", "a", json!({})).await?;
    laravel_passkey(2, id, "Broken", "b", json!({})).await?;
    // JSON that isn't a credential record, and an ID that isn't base64url.
    laravel_passkey(3, id, "Junk", "YWJjZGVmZ2g", json!({ "counter": 0 })).await?;
    let mut record: Value =
        serde_json::from_str(&VirtualPasskey::new().record_for(id).await?.to_json())?;
    laravel_passkey(4, id, "Junk", "not base64url!", record.clone()).await?;
    // A record webauthn-lib wouldn't read back: its AAGUID isn't a UUID.
    record["aaguid"] = json!("not a uuid");
    laravel_passkey(5, id, "Junk", "Y2RlZmdoaWo", record).await?;

    app.command("keyring:import fortify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Failed passkey 1 of user 999: that user doesn't exist")
        .assert_error_output_contains(&format!(
            "Failed passkey 2 of user {id}: its credential is in an unexpected format"
        ))
        .assert_error_output_contains(&format!(
            "Failed passkey 3 of user {id}: its credential is in an unexpected format"
        ))
        .assert_error_output_contains(&format!(
            "Failed passkey 4 of user {id}: its credential is in an unexpected format"
        ))
        .assert_error_output_contains(&format!(
            "Failed passkey 5 of user {id}: its credential is in an unexpected format"
        ))
        .assert_error_output_contains(
            "Some factors could not be imported. Sort them out before removing Fortify.",
        );

    assert!(factors(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_an_earlier_run_left_out_stays_out(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    fortify_totp(id, &fortify(support::TOTP_SECRET)).await?;
    laravel_passkey(1, id, "MacBook", "YWJjZGVmZ2g", json!({})).await?;

    app.command("keyring:import fortify")
        .await
        .assert_exit_code(1);

    // Mended since, but it can't tell a row that failed from one the user
    // removed, so it stays out, and the run says which.
    db::query!("DELETE FROM passkeys").delete().await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Skipped passkey 1 of user {id}: an earlier import left this out, or they removed it since"
        ));

    assert!(imported(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_user_with_sign_in_methods_already_keeps_them(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    support::totp(id, MORPH_CLASS).await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Skipped passkey 1 of user {id}: they already have sign-in methods in Keyring, so Fortify's are left out"
        ));

    assert!(imported(id).await?.is_empty());

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_whose_algorithm_isnt_taken_comes_across_and_is_said_to_be_refused(
    app: Application,
) -> laravel::Result<()> {
    let (id, other) = (user(EMAIL).await?, user(OTHER).await?);
    let rsa = |record: &mut laravel_keyring::PasskeyRecord| {
        record.public_key = passkey::rs256_key(2048);
    };
    made_by_laravel_passkeys(1, id, rsa).await?;
    made_by_laravel_passkeys(2, id, |_| {}).await?;
    made_by_laravel_passkeys(3, other, rsa).await?;

    for dry_run in [true, false] {
        let run = app
            .command(if dry_run {
                "keyring:import fortify --dry-run"
            } else {
                "keyring:import fortify"
            })
            .await;
        run.assert_successful().assert_error_output_contains(&format!(
            "2 imported passkeys signing with RS256 will be refused at sign in: RS256 isn't in webauthn.algorithms. Add \"RS256\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey. Users {id}, {other}."
        ));
        assert_eq!(count(run.output(), "Passkeys"), Some(3));
        assert_eq!(count(run.output(), "Passkeys refused at sign in"), Some(2));
    }

    // Kept, so it's still theirs and works once the app takes RS256.
    assert_eq!(imported(id).await?.len(), 2);
    assert_eq!(imported(other).await?.len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn an_ml_dsa_passkey_comes_across_and_is_said_to_be_refused_until_its_algorithm_is_listed(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |record| {
        record.public_key = passkey::ml_dsa_key(-49, 1952);
    })
    .await?;
    // One whose public key isn't ML-DSA-65's length can't be read at all.
    made_by_laravel_passkeys(2, id, |record| {
        record.public_key = passkey::ml_dsa_key(-49, 1312);
    })
    .await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "1 imported passkey signing with ML-DSA-65 will be refused at sign in: ML-DSA-65 isn't in webauthn.algorithms. Add \"ML-DSA-65\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey. User {id}."
        ))
        .assert_error_output_contains(&format!(
            "1 imported passkey signing with a key that can't be read will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User {id}."
        ));
    assert_eq!(imported(id).await?.len(), 2);

    Ok(())
}

/// ML-DSA-65 offered.
fn with_ml_dsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ES256".to_owned(), "ML-DSA-65".to_owned()];
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = with_ml_dsa)]
async fn an_ml_dsa_passkey_isnt_said_to_be_refused_once_its_algorithm_is_listed(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |record| {
        record.public_key = passkey::ml_dsa_key(-49, 1952);
    })
    .await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_missing("refused at sign in:");

    Ok(())
}

#[laravel::test(app = with_rsa)]
async fn nothing_is_said_of_refusals_when_the_app_takes_every_algorithm(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |record| record.public_key = passkey::rs256_key(2048)).await?;
    made_by_laravel_passkeys(2, id, |_| {}).await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_missing("refused at sign in:");
    assert_eq!(imported(id).await?.len(), 2);

    Ok(())
}

#[laravel::test(app = with_long_rsa)]
async fn an_rsa_key_shorter_than_the_app_allows_is_said_to_be_refused(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |record| record.public_key = passkey::rs256_key(2048)).await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "1 imported passkey signing with RS256 will be refused at sign in: the RSA key is shorter than webauthn.minimum_rsa_bits in KeyringConfig allows. Lower that (2048 is the least Keyring takes) to keep them working, or their users will need to add a new passkey. User {id}."
        ));
    assert_eq!(imported(id).await?.len(), 1);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_passkey_whose_key_cant_be_read_comes_across_and_is_said_to_be_refused(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    // Not CBOR, CBOR that isn't a key, and a key that names no algorithm.
    for (row, key) in [
        (1, vec![0xff, 0x00]),
        (2, vec![0x01]),
        (3, vec![0xa1, 0x01, 0x02]),
    ] {
        made_by_laravel_passkeys(row, id, |record| record.public_key = key).await?;
    }

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "3 imported passkeys signing with a key that can't be read will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User {id}."
        ));
    assert_eq!(imported(id).await?.len(), 3);

    Ok(())
}

#[laravel::test(app = app)]
async fn a_name_that_isnt_valid_text_comes_across_as_what_can_be_read(
    app: Application,
) -> laravel::Result<()> {
    // PostgreSQL and strict MySQL refuse to store text that isn't UTF-8.
    if database::driver() != Driver::Sqlite {
        return Ok(());
    }

    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;
    db::query!("UPDATE passkeys SET name = CAST(X'4d6163426f6f6b20ff00' AS TEXT)")
        .update()
        .await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful();

    let rows = imported(id).await?;
    assert_eq!(rows[0].try_get::<String>("name")?, "MacBook ?");

    Ok(())
}

/// Without passkeys among the application's factors.
fn without_passkeys() -> Application {
    let app = support::configure(|keyring| keyring.factors.passkeys = false).create();
    app.freeze_second();
    app
}

#[laravel::test(app = without_passkeys)]
async fn nothing_comes_across_while_the_application_has_no_passkeys(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    made_by_laravel_passkeys(1, id, |_| {}).await?;

    // Its users couldn't sign in, as the PHP package's command refuses.
    app.command("keyring:import fortify")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Register passkey in KeyringConfig::factors first.");
    assert!(imported(id).await?.is_empty());

    Ok(())
}

/// Only ES256 offered (EdDSA removed).
fn without_eddsa() -> Application {
    let app = support::configure(|keyring| {
        keyring.webauthn.algorithms = vec!["ES256".to_owned()];
    })
    .create();
    app.freeze_second();
    app
}

#[laravel::test(app = app)]
async fn an_eddsa_passkey_comes_across_without_warning_by_default(
    app: Application,
) -> laravel::Result<()> {
    use ed25519_dalek::SigningKey;

    let id = user(EMAIL).await?;
    let public = SigningKey::from_bytes(&[0x33; 32])
        .verifying_key()
        .to_bytes();
    made_by_laravel_passkeys(1, id, |record| {
        record.public_key = laravel_keyring::PasskeyRecord::eddsa_key(&public);
    })
    .await?;

    let run = app.command("keyring:import fortify").await;
    run.assert_successful()
        .assert_error_output_missing("refused at sign in:");
    assert_eq!(count(run.output(), "Passkeys"), Some(1));
    assert_eq!(count(run.output(), "Passkeys refused at sign in"), Some(0));
    assert_eq!(imported(id).await?.len(), 1);

    Ok(())
}

#[laravel::test(app = without_eddsa)]
async fn an_eddsa_passkey_is_said_to_be_refused_when_eddsa_is_not_listed(
    app: Application,
) -> laravel::Result<()> {
    use ed25519_dalek::SigningKey;

    let id = user(EMAIL).await?;
    let public = SigningKey::from_bytes(&[0x33; 32])
        .verifying_key()
        .to_bytes();
    made_by_laravel_passkeys(1, id, |record| {
        record.public_key = laravel_keyring::PasskeyRecord::eddsa_key(&public);
    })
    .await?;
    // A small-order Ed25519 key can't be read at all.
    made_by_laravel_passkeys(2, id, |record| {
        record.public_key = laravel_keyring::PasskeyRecord::eddsa_key(&[0; 32]);
    })
    .await?;

    app.command("keyring:import fortify")
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "1 imported passkey signing with EdDSA will be refused at sign in: EdDSA isn't in webauthn.algorithms. Add \"EdDSA\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey. User {id}."
        ))
        .assert_error_output_contains(&format!(
            "1 imported passkey signing with a key that can't be read will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User {id}."
        ));
    assert_eq!(imported(id).await?.len(), 2);

    Ok(())
}
