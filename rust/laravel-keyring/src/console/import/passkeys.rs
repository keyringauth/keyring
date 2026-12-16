//! laravel/passkeys' passkeys, as the PHP package's `ImportCommand`
//! imports them: laravel/passkeys stores the same webauthn-lib
//! `CredentialRecord` JSON Keyring keeps in `public_key`, so a passkey
//! imported here signs in on either side.

use laravel::db::{self, col};
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use super::{Owned, Run};
use crate::config::KeyringConfig;
use crate::login::passkeys;

/// The rows taken at a time.
const CHUNK: i64 = 200;

/// A row of laravel/passkeys' `passkeys` table.
struct Passkey {
    id: i64,
    user_id: i64,
    name: String,
    credential_id: Option<String>,
    /// `None` when it isn't JSON at all.
    credential: Option<Value>,
    last_used_at: Option<Timestamp>,
    created_at: Option<Timestamp>,
}

impl Passkey {
    fn from_row(row: &db::Row) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            name: name(row)?,
            credential_id: row
                .try_get::<Option<String>>("credential_id")
                .ok()
                .flatten(),
            credential: row.try_get::<Option<Value>>("credential").ok().flatten(),
            last_used_at: row.try_get("last_used_at")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

/// A passkey's name as text: what can be read of one that isn't valid UTF-8
/// (SQLite keeps whatever it was given), each invalid sequence a `?`, and
/// without NUL characters, as the PHP package's `Authenticator` model
/// stores every name with `mb_scrub()`.
fn name(row: &db::Row) -> laravel::Result<String> {
    let name = match row.try_get::<String>("name") {
        Ok(name) => name,
        Err(error) => match row.try_get::<Vec<u8>>("name") {
            Ok(bytes) => scrub(&bytes),
            Err(_) => return Err(error),
        },
    };

    Ok(name.replace('\0', ""))
}

fn scrub(bytes: &[u8]) -> String {
    bytes.utf8_chunks().fold(String::new(), |mut text, chunk| {
        text.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            text.push('?');
        }
        text
    })
}

/// Bring every row of the `passkeys` table across, in order of ID.
pub(super) async fn import(
    config: &KeyringConfig,
    run: &mut Run,
    table: &str,
    dry_run: bool,
) -> laravel::Result<()> {
    let mut after = 0_i64;
    let sqlite = db::default_connection()?.driver() == db::Driver::Sqlite;

    loop {
        // SQLite's name as bytes: read as text, what isn't UTF-8 would come
        // back with each invalid sequence already replaced.
        let rows = if sqlite {
            db::query!(
                "SELECT id, user_id, CAST(name AS BLOB) AS name, credential_id, credential,
                    last_used_at, created_at
                FROM passkeys WHERE id > {after} ORDER BY id LIMIT {CHUNK}"
            )
        } else {
            db::query!(
                "SELECT id, user_id, name, credential_id, credential, last_used_at, created_at
                FROM passkeys WHERE id > {after} ORDER BY id LIMIT {CHUNK}"
            )
        }
        .select()
        .await?;

        let passkeys = rows
            .iter()
            .map(Passkey::from_row)
            .collect::<laravel::Result<Vec<_>>>()?;

        let Some(last) = passkeys.last().map(|passkey| passkey.id) else {
            return Ok(());
        };

        for passkey in &passkeys {
            import_one(config, run, table, dry_run, passkey).await?;
        }

        after = last;
    }
}

async fn import_one(
    config: &KeyringConfig,
    run: &mut Run,
    table: &str,
    dry_run: bool,
    passkey: &Passkey,
) -> laravel::Result<()> {
    let (id, user) = (passkey.id, passkey.user_id);

    // Already in Keyring, whoever it's filed under.
    let credential_id = passkey.credential_id.clone();
    let taken =
        db::query!("SELECT id FROM keyring_authenticators WHERE credential_id = {credential_id}")
            .scalar::<String>()
            .await?
            .is_some();

    if taken {
        run.already_imported += 1;

        return Ok(());
    }

    // Users the application hides are in the table all the same, so a
    // restored user keeps their passkeys.
    if !db::table(table).filter(col("id").eq(user)).exists().await? {
        run.failed.push(format!(
            "passkey {id} of user {user}: that user doesn't exist"
        ));

        return Ok(());
    }

    let owned = Owned::of(config, user).await?;

    if owned.already_in_keyring(run, user, "laravel/passkeys", &format!("passkey {id} of ")) {
        return Ok(());
    }

    // Anything else would be stored, then fail every time it's read.
    let (Some(Value::Object(record)), Some(credential_id)) =
        (&passkey.credential, &passkey.credential_id)
    else {
        return unexpected(run, passkey);
    };

    if !is_credential_id(credential_id) || !is_record(record) {
        return unexpected(run, passkey);
    }

    run.passkey += 1;

    // Imported all the same. It may be all the user has, it works again
    // the moment the app takes its algorithm, and left behind it would be
    // gone for good once the passkeys table is dropped.
    if !passkeys::can_verify(record, config) {
        let algorithm =
            passkeys::algorithm_of(record).unwrap_or_else(|| "a key that can't be read".to_owned());

        match run
            .refused
            .iter_mut()
            .find(|(named, _)| *named == algorithm)
        {
            Some((_, users)) => users.push(user),
            None => run.refused.push((algorithm, vec![user])),
        }
    }

    if dry_run {
        return Ok(());
    }

    let row = laravel::str::ulid().to_string().to_lowercase();
    let kind = &config.authenticatable_type;
    let name = &passkey.name;
    let public_key = Value::Object(record.clone()).to_string();
    let sign_count = record.get("counter").and_then(Value::as_i64).unwrap_or(0);
    // A UUID column on PostgreSQL, text elsewhere: bound as a UUID, which
    // Laravel for Rust writes as the column takes it.
    let aaguid = record
        .get("aaguid")
        .and_then(Value::as_str)
        .and_then(|aaguid| laravel::str::Uuid::parse_str(aaguid).ok());
    let transports = record.get("transports").cloned().unwrap_or(json!([]));
    let now = crate::time::now();
    let added = passkey.created_at.map_or(now, crate::time::stored);
    let last_used_at = passkey.last_used_at.map(crate::time::stored);
    let meta = json!({
        "imported_from": "laravel/passkeys",
        "user_verified": record.get("uvInitialized").and_then(Value::as_bool).unwrap_or(true),
    });

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id,
                public_key, sign_count, aaguid, transports, meta, is_default, confirmed_at,
                created_at, last_used_at, updated_at)
        VALUES ({row}, {kind}, {user}, 'passkey', {name}, {credential_id}, {public_key},
            {sign_count}, {aaguid}, {transports}, {meta}, false, {added}, {added},
            {last_used_at}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

fn unexpected(run: &mut Run, passkey: &Passkey) -> laravel::Result<()> {
    run.failed.push(format!(
        "passkey {} of user {}: its credential is in an unexpected format",
        passkey.id, passkey.user_id
    ));

    Ok(())
}

/// Whether the ID is unpadded base64url, as Keyring keeps and looks up
/// credential IDs.
fn is_credential_id(id: &str) -> bool {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    !id.is_empty()
        && URL_SAFE_NO_PAD
            .decode(id)
            .is_ok_and(|bytes| URL_SAFE_NO_PAD.encode(bytes) == id)
}

/// Whether webauthn-lib would read the JSON back as a `CredentialRecord`,
/// as the PHP package's `Ceremonies::record()` asks before a passkey is
/// stored: the IDs and the key in base64, a trust path it knows, a UUID
/// for the AAGUID, and every field of the type webauthn-lib takes.
fn is_record(record: &Map<String, Value>) -> bool {
    let base64 = |key| {
        record
            .get(key)
            .and_then(Value::as_str)
            .and_then(passkeys::decode)
            .is_some()
    };
    let string = |key| record.get(key).is_some_and(Value::is_string);
    // A PHP array: a JSON list or object.
    let array = |value: &Value| value.is_array() || value.is_object();
    let optional = |key, kind: fn(&Value) -> bool| {
        record
            .get(key)
            .is_none_or(|value| value.is_null() || kind(value))
    };

    let trust_path = match record.get("trustPath") {
        Some(Value::Object(path)) => {
            path.get("x5c").is_some_and(Value::is_array)
                || path.is_empty()
                || path.get("type").and_then(Value::as_str)
                    == Some("Webauthn\\TrustPath\\EmptyTrustPath")
        }
        Some(Value::Array(path)) => path.is_empty(),
        _ => false,
    };

    base64("publicKeyCredentialId")
        && base64("credentialPublicKey")
        && base64("userHandle")
        && string("type")
        && record.get("transports").is_some_and(array)
        && string("attestationType")
        && trust_path
        && record
            .get("aaguid")
            .and_then(Value::as_str)
            .is_some_and(|aaguid| aaguid.len() == 36 && uuid::Uuid::try_parse(aaguid).is_ok())
        && record
            .get("counter")
            .is_some_and(|counter| counter.is_i64())
        && optional("otherUI", array)
        && optional("backupEligible", Value::is_boolean)
        && optional("backupStatus", Value::is_boolean)
        && optional("uvInitialized", Value::is_boolean)
}

/// What to tell the operator about passkeys that were imported but won't
/// be accepted, and whose they are: laravel/passkeys offers RS256, which
/// Keyring only takes when the app lists it. The PHP package's wording,
/// naming `KeyringConfig` where it names `config/keyring.php`. An ML-DSA
/// key is taken once the app lists its algorithm, as ES256 and RS256 are.
/// This crate can't check EdDSA whatever the list says, so listing it isn't
/// offered as the fix.
pub(super) fn refusal(config: &KeyringConfig, algorithm: &str, users: &[i64]) -> String {
    let count = users.len();
    let passkeys = format!(
        "{count} imported {} signing with {algorithm} will be refused at sign in",
        if count == 1 { "passkey" } else { "passkeys" }
    );
    let listed = config
        .webauthn
        .algorithms
        .iter()
        .any(|name| name == algorithm);

    let why = if listed && algorithm == "RS256" {
        "the RSA key is shorter than webauthn.minimum_rsa_bits in KeyringConfig allows. Lower that (2048 is the least Keyring takes) to keep them working, or their users will need to add a new passkey".to_owned()
    } else if !listed
        && (matches!(algorithm, "ES256" | "RS256")
            || crate::login::ml_dsa::MlDsa::named(algorithm).is_some())
    {
        format!(
            "{algorithm} isn't in webauthn.algorithms. Add \"{algorithm}\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey"
        )
    } else {
        "this server can't check those signatures, so their users will need to add a new passkey"
            .to_owned()
    };

    let mut unique: Vec<i64> = Vec::new();
    for user in users {
        if !unique.contains(user) {
            unique.push(*user);
        }
    }
    let list = unique
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{passkeys}: {why}. {} {list}.",
        if unique.len() == 1 { "User" } else { "Users" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_what_can_be_read_of_it() {
        assert_eq!(scrub(b"MacBook"), "MacBook");
        assert_eq!(scrub(b"MacBook \xff"), "MacBook ?");
        assert_eq!(scrub(b"\xe2\x82 caf\xc3\xa9"), "? café");
    }

    #[test]
    fn a_credential_id_is_unpadded_base64url() {
        assert!(is_credential_id("YWJjZGVmZ2g"));
        assert!(!is_credential_id(""));
        assert!(!is_credential_id("YWJjZGVmZ2g="));
        assert!(!is_credential_id("not base64url!"));
        assert!(!is_credential_id("a+b/"));
    }

    fn record() -> Map<String, Value> {
        let Value::Object(record) = json!({
            "publicKeyCredentialId": "YWJjZGVmZ2g",
            "type": "public-key",
            "transports": ["internal"],
            "attestationType": "none",
            "trustPath": [],
            "aaguid": "00000000-0000-0000-0000-000000000000",
            "credentialPublicKey": "pQECAyYgASFYIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBIlggAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
            "userHandle": "dXNlcg",
            "counter": 0,
            "otherUI": null,
            "backupEligible": false,
            "backupStatus": false,
            "uvInitialized": true,
        }) else {
            unreachable!()
        };
        record
    }

    #[test]
    fn a_record_is_what_webauthn_lib_reads_back() {
        assert!(is_record(&record()));

        let mut certificates = record();
        certificates.insert("trustPath".into(), json!({ "x5c": ["MIIB"] }));
        assert!(is_record(&certificates));

        let mut minimal = record();
        for key in ["otherUI", "backupEligible", "backupStatus", "uvInitialized"] {
            minimal.remove(key);
        }
        assert!(is_record(&minimal));

        for (key, value) in [
            ("publicKeyCredentialId", json!(null)),
            ("credentialPublicKey", json!("not base64!")),
            ("userHandle", json!(1)),
            ("type", json!(1)),
            ("transports", json!("internal")),
            ("trustPath", json!({ "type": "something else" })),
            ("aaguid", json!("not a uuid")),
            ("counter", json!("0")),
            ("counter", json!(1.5)),
            ("otherUI", json!("x")),
            ("backupEligible", json!(1)),
            ("uvInitialized", json!("true")),
        ] {
            let mut changed = record();
            changed.insert(key.into(), value.clone());
            assert!(!is_record(&changed), "{key}: {value}");
        }

        let mut missing = record();
        missing.remove("counter");
        assert!(!is_record(&missing));
    }

    #[test]
    fn a_refusal_names_the_users_once_each() {
        let config = KeyringConfig::default();

        assert_eq!(
            refusal(&config, "RS256", &[1, 2, 1]),
            "3 imported passkeys signing with RS256 will be refused at sign in: RS256 isn't in webauthn.algorithms. Add \"RS256\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey. Users 1, 2."
        );
    }

    #[test]
    fn eddsa_is_never_offered_as_a_fix() {
        let unlisted = KeyringConfig::default();
        let mut listed = KeyringConfig::default();
        listed.webauthn.algorithms = vec!["ES256".into(), "EdDSA".into()];

        for config in [unlisted, listed] {
            assert_eq!(
                refusal(&config, "EdDSA", &[4]),
                "1 imported passkey signing with EdDSA will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User 4."
            );
        }
    }

    #[test]
    fn an_ml_dsa_key_is_sent_to_the_list() {
        assert_eq!(
            refusal(&KeyringConfig::default(), "ML-DSA-65", &[7]),
            "1 imported passkey signing with ML-DSA-65 will be refused at sign in: ML-DSA-65 isn't in webauthn.algorithms. Add \"ML-DSA-65\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey. User 7."
        );
    }

    #[test]
    fn a_short_rsa_key_is_sent_to_the_minimum() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["ES256".into(), "RS256".into()];

        assert_eq!(
            refusal(&config, "RS256", &[5]),
            "1 imported passkey signing with RS256 will be refused at sign in: the RSA key is shorter than webauthn.minimum_rsa_bits in KeyringConfig allows. Lower that (2048 is the least Keyring takes) to keep them working, or their users will need to add a new passkey. User 5."
        );
    }

    #[test]
    fn a_refusal_names_no_config_file() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["RS256".into()];

        assert_eq!(
            refusal(&config, "ES256", &[6]),
            "1 imported passkey signing with ES256 will be refused at sign in: ES256 isn't in webauthn.algorithms. Add \"ES256\" to that list in KeyringConfig to keep them working, or their users will need to add a new passkey. User 6."
        );
    }

    #[test]
    fn an_unreadable_key_cannot_be_checked() {
        let config = KeyringConfig::default();

        assert_eq!(
            refusal(&config, "a key that can't be read", &[3]),
            "1 imported passkey signing with a key that can't be read will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User 3."
        );
    }
}
