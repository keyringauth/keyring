//! Passkeys: WebAuthn assertions, to sign in with a passkey alone and as a
//! second factor, as the PHP package's `WebAuthn` factor and `Ceremonies`
//! check them.
//!
//! webauthn-rs-core checks the assertion: the client data's type, challenge
//! and origin, the relying party's hash, the user's presence and
//! verification, the backup flags, the signature and the sign counter.
//! Everything that's stored or sent stays in the PHP package's formats, and
//! is converted at the edges:
//!
//! - The options are the JSON the PHP package sends and keeps, built here.
//!   webauthn-rs's own state type is made from them when an answer comes.
//! - A passkey's record is web-auth/webauthn-lib's `CredentialRecord` JSON
//!   in `public_key`, read into a webauthn-rs `Credential` for the check,
//!   and written back as webauthn-lib updates it.
//! - What webauthn-rs leaves to its caller is done here, as webauthn-lib
//!   does it: the user handle the answer names, the options' allowed
//!   credentials, and the algorithms a key may sign with.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::crypt::Encrypter;
use laravel::session::Session;
use laravel::{cache, db};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{
    AttestationFormat, AttestationMetadata, AuthenticationState, COSEAlgorithm, COSEKey,
    Credential, ParsedAttestation, ParsedAttestationData, PublicKeyCredential,
    RegisteredExtensions, UserVerificationPolicy,
};

use super::authenticators::{self, Authenticator};
use crate::config::KeyringConfig;

/// Where the options of a sign in with a passkey alone are kept, with when
/// they stop being good: the PHP package's `WebAuthn::LOGIN_OPTIONS` for
/// the `passkey` factor.
pub(crate) const LOGIN_OPTIONS: &str = "keyring.webauthn.login.passkey";

/// The keyed hash purpose of user handles, the PHP package's
/// `KeyedHash::USER_HANDLES`.
const USER_HANDLES: &str = "webauthn-user-handles";

/// `navigator.credentials.get()` options, as the PHP package sends and keeps
/// them.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestOptions {
    challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
    rp_id: String,
    #[serde(default)]
    allow_credentials: Vec<Descriptor>,
    user_verification: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Descriptor {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transports: Vec<String>,
}

/// Options just made: as the browser gets them, and as they're kept to
/// check the answer against.
#[derive(Debug)]
pub(crate) struct Issued {
    pub browser: Value,
    pub kept: String,
}

/// A new challenge for one of `allow` to sign, or for any passkey of the
/// site's when it's empty. `required` asks the key to verify the user.
pub(crate) fn request_options(
    config: &KeyringConfig,
    allow: &[&Authenticator],
    required: bool,
) -> laravel::Result<Issued> {
    let mut challenge = [0_u8; 32];
    getrandom::fill(&mut challenge).map_err(|error| laravel::Error::msg(error.to_string()))?;

    let options = RequestOptions {
        challenge: URL_SAFE_NO_PAD.encode(challenge),
        timeout: Some(timeout(config).as_millis().try_into().unwrap_or(u64::MAX)),
        rp_id: relying_party_id(config),
        allow_credentials: allow
            .iter()
            .filter_map(|authenticator| {
                Some(Descriptor {
                    kind: "public-key".to_owned(),
                    id: authenticator.credential_id.clone()?,
                    transports: authenticator.transports.clone(),
                })
            })
            .collect(),
        user_verification: if required { "required" } else { "preferred" }.to_owned(),
    };

    Ok(Issued {
        browser: serde_json::to_value(&options)?,
        kept: serde_json::to_string(&options)?,
    })
}

/// How long the browser waits for the user: never nothing.
fn timeout(config: &KeyringConfig) -> Duration {
    config.webauthn.timeout.max(Duration::from_millis(1))
}

/// Options for a sign in with a passkey alone, kept in the session until
/// they're answered or run out, as the PHP package's `loginOptions()`. The
/// key always has to verify the user: that's what makes it enough alone.
pub(crate) fn login_options(
    session: &Session,
    config: &KeyringConfig,
    now: i64,
) -> laravel::Result<Value> {
    let issued = request_options(config, &[], true)?;
    let lifetime = config
        .webauthn
        .login_options_for
        .max(timeout(config))
        .as_secs_f64()
        .ceil();
    #[expect(clippy::cast_possible_truncation, reason = "a whole number of seconds")]
    let expires_at = now.saturating_add(lifetime as i64);

    session.put(
        LOGIN_OPTIONS,
        json!({ "options": issued.kept, "expires_at": expires_at }),
    );

    Ok(issued.browser)
}

/// Take the options of a sign in with a passkey alone out of the session,
/// if they're still good, and use them up on the server too, as the PHP
/// package's `pullLoginOptions()`. Taking them spends them whatever comes
/// of the answer, and before anyone is looked up.
pub(crate) async fn pull_login_options(
    session: &Session,
    now: i64,
) -> laravel::Result<Option<String>> {
    let issued = session.get::<Value>(LOGIN_OPTIONS);
    session.forget(LOGIN_OPTIONS);

    let Some(issued) = issued else {
        return Ok(None);
    };
    let (Some(options), Some(expires_at)) = (
        issued.get("options").and_then(Value::as_str),
        issued.get("expires_at").and_then(Value::as_i64),
    ) else {
        return Ok(None);
    };

    if expires_at < now {
        return Ok(None);
    }

    once(options, expires_at, now).await
}

/// The options of a challenge nobody has answered yet, and `None` for one
/// that has been, as the PHP package's `SpentChallenges`: an earlier copy
/// of the session still holds them, so they're remembered as answered on
/// the server, in the cache, until they'd have run out anyway. Of two
/// requests that answer one challenge together, one finds it answered.
pub(crate) async fn once(
    options: &str,
    expires_at: i64,
    now: i64,
) -> laravel::Result<Option<String>> {
    let key = format!(
        "keyring:challenge:{}",
        hex::encode(Sha1::digest(options.as_bytes()))
    );
    let lasts = u64::try_from(expires_at.saturating_sub(now))
        .unwrap_or(0)
        .max(1)
        + 1;

    Ok(cache::add(&key, true, Duration::from_secs(lasts))
        .await?
        .then(|| options.to_owned()))
}

/// The answer a browser posted as `credential`: the JSON
/// `PublicKeyCredential.toJSON()` gives, or that JSON as a string.
fn credential(input: &Value) -> Option<PublicKeyCredential> {
    match input {
        Value::String(json) => serde_json::from_str(json).ok(),
        value => serde_json::from_value(value.clone()).ok(),
    }
}

/// The credential ID an answer is for, base64url without padding as the
/// table keeps it, without checking anything.
pub(crate) fn credential_id(input: &Value) -> Option<String> {
    credential(input).map(|credential| URL_SAFE_NO_PAD.encode(credential.raw_id))
}

/// Whose passkey an answer is from, as the PHP package's `identify()`: the
/// confirmed passkey with the answer's credential ID, and its user's ID.
/// One stored under another user type than `authenticatable_type` belongs
/// to another kind of account, so it's nobody's here.
pub(crate) async fn identify(
    config: &KeyringConfig,
    input: &Value,
) -> laravel::Result<Option<(Authenticator, i64)>> {
    let Some(id) = credential_id(input) else {
        return Ok(None);
    };

    let row = db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta,
            is_default, credential_id, transports
        FROM keyring_authenticators
        WHERE factor = 'passkey' AND credential_id = {id} AND confirmed_at IS NOT NULL"
    )
    .select_one()
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    if row.try_get::<String>("authenticatable_type")? != config.authenticatable_type {
        return Ok(None);
    }

    Ok(Some((
        Authenticator::from_row(&row)?,
        row.try_get("authenticatable_id")?,
    )))
}

/// What a right answer showed about the key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asserted {
    /// Whether the key verified the user this time, with a PIN or biometric.
    pub user_verified: bool,
}

/// Check an answer from `authenticator` against the options it answers,
/// and store what it changed (the sign count, the backup flags) under the
/// row's lock, as the PHP package's `verify()` does with `consume()`, so
/// two answers can't both pass one stored count. `None` when it's wrong, or
/// the stored record can't be read.
pub(crate) async fn verify(
    config: &KeyringConfig,
    authenticator: &Authenticator,
    input: &Value,
    options: &str,
) -> laravel::Result<Option<Asserted>> {
    let (Some(response), Ok(options)) = (
        credential(input),
        serde_json::from_str::<RequestOptions>(options),
    ) else {
        return Ok(None);
    };

    let Some(core) = core(config) else {
        // APP_URL, or every origin listed, isn't a full URL: nothing can be
        // checked, as in the PHP package, which reports it.
        laravel::report(laravel::Error::msg(
            "Keyring has no origin to check passkey answers against. Set APP_URL to a full URL \
             such as https://example.com, or list full URLs in KeyringConfig::webauthn.origins.",
        ));

        return Ok(None);
    };

    // Options that name the keys they're for take only those, as
    // webauthn-lib's `CheckAllowedCredentialList`.
    if !options.allow_credentials.is_empty()
        && !options
            .allow_credentials
            .iter()
            .any(|allowed| decode(&allowed.id).is_some_and(|allowed| allowed == response.raw_id))
    {
        return Ok(None);
    }

    let Some(state) = state(&options) else {
        return Ok(None);
    };

    let mut asserted = None;

    authenticators::consume(authenticator, |mut stored| {
        let mut record: Map<String, Value> =
            serde_json::from_str(stored.public_key.as_deref()?).ok()?;
        let flags = Flags::of(&response)?;
        let credential = from_record(&record, flags)?;

        // The answer may name the user it's for. It has to be this key's,
        // as webauthn-lib's `CheckUserHandle` checks: webauthn-rs leaves it
        // to its caller.
        let stored_handle = decode(record.get("userHandle")?.as_str()?)?;
        if response
            .response
            .user_handle
            .as_ref()
            .is_some_and(|handle| !handle.is_empty() && !same(handle, &stored_handle))
        {
            return None;
        }

        // Any failure is refused alike. A count that didn't go up
        // (`CredentialPossibleCompromise`) may be a copy of the key: the PHP
        // package's `CloneSuspected` event for it isn't ported.
        let result = core
            .authenticate_single_credential(&response, &state, &credential)
            .ok()?;

        // As webauthn-lib updates a record after an assertion.
        record.insert("counter".to_owned(), json!(result.counter()));
        if record.get("backupEligible").is_none_or(Value::is_null) {
            record.insert("backupEligible".to_owned(), json!(flags.backup_eligible));
        }
        record.insert("backupStatus".to_owned(), json!(flags.backed_up));
        if record.get("uvInitialized") == Some(&Value::Bool(false)) {
            record.insert("uvInitialized".to_owned(), json!(result.user_verified()));
        }

        stored.public_key = Some(Value::Object(record).to_string());
        stored.sign_count = i64::from(result.counter());
        stored
            .meta
            .insert("backup_eligible".to_owned(), json!(flags.backup_eligible));
        stored
            .meta
            .insert("backed_up".to_owned(), json!(flags.backed_up));

        asserted = Some(Asserted {
            user_verified: result.user_verified(),
        });

        Some(stored)
    })
    .await?;

    Ok(asserted)
}

/// webauthn-rs's state for checking an answer, made from the options as
/// the PHP package keeps them. Its fields are private, so it's made the
/// way it's stored, as JSON.
fn state(options: &RequestOptions) -> Option<AuthenticationState> {
    let policy = match options.user_verification.as_str() {
        "required" => "required",
        _ => "preferred",
    };

    serde_json::from_value(json!({
        "credentials": [],
        "policy": policy,
        "challenge": URL_SAFE_NO_PAD.encode(decode(&options.challenge)?),
        "appid": null,
        // The PHP package refuses a key whose backup eligibility changed
        // since it was added.
        "allow_backup_eligible_upgrade": false,
    }))
    .ok()
}

/// The flags in an answer's authenticator data that the record keeps.
#[derive(Debug, Clone, Copy)]
struct Flags {
    backup_eligible: bool,
    backed_up: bool,
}

impl Flags {
    fn of(response: &PublicKeyCredential) -> Option<Self> {
        let flags = *response.response.authenticator_data.get(32)?;

        Some(Self {
            backup_eligible: flags & 0x08 != 0,
            backed_up: flags & 0x10 != 0,
        })
    }
}

/// A webauthn-lib `CredentialRecord`, as the PHP package stores it, as a
/// webauthn-rs `Credential`.
///
/// webauthn-rs keeps what the key's registration asked of user
/// verification, and enforces it on every sign in. webauthn-lib doesn't:
/// only the options asked for each time count. So the credential says
/// nothing was asked at registration, and the options decide.
///
/// webauthn-lib skips the check on backup eligibility for a record that
/// never noted it, so such a record takes the answer's.
///
/// Only ES256 keys are taken. The PHP package also takes EdDSA (Ed25519)
/// by default, which webauthn-rs-core can read but not verify with, and
/// RS256 when the app lists it.
fn from_record(record: &Map<String, Value>, flags: Flags) -> Option<Credential> {
    let cred_id = decode(record.get("publicKeyCredentialId")?.as_str()?)?;
    let key = decode(record.get("credentialPublicKey")?.as_str()?)?;
    let key: serde_cbor_2::Value = serde_cbor_2::from_slice(&key).ok()?;
    let cred = COSEKey::try_from(&key).ok()?;

    if cred.type_ != COSEAlgorithm::ES256 {
        return None;
    }

    let counter = u32::try_from(record.get("counter")?.as_u64()?).ok()?;
    let backup_eligible = record
        .get("backupEligible")
        .and_then(Value::as_bool)
        .unwrap_or(flags.backup_eligible);
    let backup_state = record
        .get("backupStatus")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Some(Credential {
        cred_id,
        cred,
        counter,
        transports: None,
        user_verified: false,
        backup_eligible,
        backup_state,
        registration_policy: UserVerificationPolicy::Discouraged_DO_NOT_USE,
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation {
            data: ParsedAttestationData::None,
            metadata: AttestationMetadata::None,
        },
        attestation_format: AttestationFormat::None,
    })
}

/// The WebAuthn checks for this relying party and its origins, or `None`
/// when there's no origin to check against.
fn core(config: &KeyringConfig) -> Option<WebauthnCore> {
    let origins = origins(config);

    if origins.is_empty() {
        return None;
    }

    let id = relying_party_id(config);

    Some(WebauthnCore::new_unsafe_experts_only(
        &id,
        &id,
        origins,
        timeout(config),
        Some(false),
        Some(false),
    ))
}

/// The relying party ID: the one set, or `APP_URL`'s host, as the PHP
/// package's `relyingPartyId()`.
pub(crate) fn relying_party_id(config: &KeyringConfig) -> String {
    config
        .webauthn
        .relying_party_id
        .clone()
        .filter(|id| !id.is_empty())
        .or_else(|| {
            Url::parse(&laravel::config().app.url)
                .ok()?
                .host_str()
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "localhost".to_owned())
}

/// The origins answers may come from, as scheme, host and port: the ones
/// set, or `APP_URL`'s. One that isn't a full URL is left out.
fn origins(config: &KeyringConfig) -> Vec<Url> {
    let listed = if config.webauthn.origins.is_empty() {
        vec![laravel::config().app.url.clone()]
    } else {
        config.webauthn.origins.clone()
    };

    listed
        .iter()
        .filter_map(|origin| {
            let origin = Url::parse(origin).ok()?.origin();

            origin
                .is_tuple()
                .then(|| Url::parse(&origin.ascii_serialization()).ok())
                .flatten()
        })
        .collect()
}

/// Base64url, or plain base64, with or without padding, as webauthn-lib's
/// `Base64::decode()` reads what it stored.
fn decode(value: &str) -> Option<Vec<u8>> {
    let normalised: String = value
        .trim_end_matches('=')
        .chars()
        .map(|character| match character {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();

    URL_SAFE_NO_PAD.decode(normalised).ok()
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0_u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// A passkey's record as the PHP package stores it in `public_key`: the
/// JSON web-auth/webauthn-lib writes for a `CredentialRecord`, for a key
/// added without attestation. For code that adds passkeys without an
/// enrollment, such as a contract app's test hooks; enrollment itself isn't
/// ported yet.
#[derive(Debug, Clone)]
pub struct PasskeyRecord {
    pub credential_id: Vec<u8>,
    /// The public key as COSE, the form WebAuthn registers it in. See
    /// [`PasskeyRecord::es256_key`].
    pub public_key: Vec<u8>,
    /// The handle the key knows its user by. See
    /// [`PasskeyRecord::user_handle`].
    pub user_handle: Vec<u8>,
    pub transports: Vec<String>,
    pub counter: u32,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

impl PasskeyRecord {
    /// A P-256 public key as COSE, from its coordinates: the key type (EC2),
    /// the algorithm (ES256), the curve (P-256), then `x` and `y`.
    pub fn es256_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
        let mut key = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        key.extend_from_slice(x);
        key.extend_from_slice(&[0x22, 0x58, 0x20]);
        key.extend_from_slice(y);
        key
    }

    /// The JSON webauthn-lib writes for the record.
    pub fn to_json(&self) -> String {
        json!({
            "publicKeyCredentialId": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "type": "public-key",
            "transports": self.transports,
            "attestationType": "none",
            "trustPath": [],
            "aaguid": "00000000-0000-0000-0000-000000000000",
            "credentialPublicKey": URL_SAFE_NO_PAD.encode(&self.public_key),
            "userHandle": URL_SAFE_NO_PAD.encode(&self.user_handle),
            "counter": self.counter,
            "backupEligible": self.backup_eligible,
            "backupStatus": self.backed_up,
            "uvInitialized": self.user_verified,
        })
        .to_string()
    }

    /// The handle a new passkey of the user's is to know them by, as the
    /// PHP package's `Ceremonies::userHandle()`: the one their oldest key
    /// already has, so a key added after the application key changed
    /// doesn't look like another account in their password manager, or
    /// else a keyed hash of their type and ID, never the ID itself.
    pub async fn user_handle(encrypter: &Encrypter, user_id: i64) -> laravel::Result<Vec<u8>> {
        let kind = laravel::config()
            .section::<KeyringConfig>()
            .authenticatable_type
            .clone();

        let existing = db::query!(
            "SELECT public_key FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {user_id}
                AND public_key IS NOT NULL
            ORDER BY created_at ASC, id ASC"
        )
        .scalar::<String>()
        .await?;

        let handle = existing
            .and_then(|record| serde_json::from_str::<Value>(&record).ok())
            .and_then(|record| decode(record.get("userHandle")?.as_str()?));

        if let Some(handle) = handle {
            return Ok(handle);
        }

        let key = encrypter
            .keys()
            .next()
            .ok_or_else(|| laravel::Error::msg("the application has no key"))?;

        Ok(
            crate::sessions::keyed_hash(key, USER_HANDLES, &format!("{kind}:{user_id}"))
                .into_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_ids_are_read_whichever_base64_they_are() {
        assert_eq!(decode("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(decode("+/8=").unwrap(), [0xfb, 0xff]);
        assert!(decode("not base64!").is_none());
    }

    #[test]
    fn a_records_json_is_webauthn_libs() {
        let record = PasskeyRecord {
            credential_id: vec![1, 2, 3],
            public_key: PasskeyRecord::es256_key(&[1; 32], &[2; 32]),
            user_handle: b"handle".to_vec(),
            transports: vec!["internal".to_owned()],
            counter: 0,
            user_verified: true,
            backup_eligible: false,
            backed_up: false,
        };
        let json: Value = serde_json::from_str(&record.to_json()).unwrap();

        assert_eq!(json["publicKeyCredentialId"], "AQID");
        assert_eq!(json["userHandle"], "aGFuZGxl");
        assert_eq!(json["trustPath"], json!([]));
        assert_eq!(json["uvInitialized"], true);
    }

    #[test]
    fn an_es256_key_reads_back_as_cose() {
        let key = PasskeyRecord::es256_key(&[1; 32], &[2; 32]);
        let value: serde_cbor_2::Value = serde_cbor_2::from_slice(&key).unwrap();
        let map = match value {
            serde_cbor_2::Value::Map(map) => map,
            other => panic!("not a map: {other:?}"),
        };

        assert_eq!(
            map[&serde_cbor_2::Value::Integer(3)],
            serde_cbor_2::Value::Integer(-7)
        );
        assert_eq!(
            map[&serde_cbor_2::Value::Integer(-2)],
            serde_cbor_2::Value::Bytes(vec![1; 32])
        );
    }

    #[test]
    fn options_are_the_php_packages_shape() {
        let options = RequestOptions {
            challenge: "abc".into(),
            timeout: Some(60_000),
            rp_id: "localhost".into(),
            allow_credentials: vec![],
            user_verification: "required".into(),
        };

        assert_eq!(
            serde_json::to_value(&options).unwrap(),
            json!({
                "challenge": "abc",
                "timeout": 60_000,
                "rpId": "localhost",
                "allowCredentials": [],
                "userVerification": "required",
            })
        );
    }
}
