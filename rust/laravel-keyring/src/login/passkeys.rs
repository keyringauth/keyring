//! Passkeys: WebAuthn assertions, to sign in with a passkey alone and as a
//! second factor, as the PHP package's `WebAuthn` factor and `Ceremonies`
//! check them.
//!
//! webauthn-rs-core checks the assertion: the client data's type, challenge
//! and origin, the relying party's hash, the user's presence and
//! verification, the backup flags, the signature and the sign counter. An
//! ML-DSA key, which it can't read, is checked the same way in
//! [`ml_dsa`](super::ml_dsa).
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
use laravel::cache;
use laravel::crypt::Encrypter;
use laravel::db;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::WebauthnError;
use webauthn_rs_core::proto::{
    AttestationFormat, AttestationMetadata, AuthenticationState, COSEKey, Credential,
    ParsedAttestation, ParsedAttestationData, PublicKeyCredential, RegisteredExtensions,
    UserVerificationPolicy,
};

use super::authenticators::{self, Authenticator};
use super::ed_dsa;
use super::factor::Factor;
use super::ml_dsa;
use crate::config::KeyringConfig;

/// The session key prefix where options of a sign in with a passkey alone
/// are kept: the PHP package's `WebAuthn::LOGIN_OPTIONS`.
const LOGIN_OPTIONS_PREFIX: &str = "keyring.webauthn.login";

fn login_options_key(factor: &Factor) -> String {
    format!("{LOGIN_OPTIONS_PREFIX}.{}", factor.key())
}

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

/// How many pending usernameless challenges one browser session keeps at once,
/// so multiple login tabs, React StrictMode double-mounts, or conditional
/// autofill beside an explicit click do not overwrite each other.
const MAX_LOGIN_OPTIONS: usize = 5;

/// Options for a sign in with a passkey alone, kept in the session until
/// they're answered or run out, as the PHP package's `loginOptions()`. The
/// key always has to verify the user: that's what makes it enough alone.
pub(crate) fn login_options(
    session: &Session,
    config: &KeyringConfig,
    factor: &Factor,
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

    let key = login_options_key(factor);
    let mut challenges = stored_login_options(session.get::<Value>(&key).as_ref(), now);
    challenges.push((issued.kept.clone(), expires_at));
    if challenges.len() > MAX_LOGIN_OPTIONS {
        challenges.drain(..challenges.len() - MAX_LOGIN_OPTIONS);
    }

    let serialized: Vec<Value> = challenges
        .into_iter()
        .map(|(options, exp)| json!({ "options": options, "expires_at": exp }))
        .collect();

    session.put(
        &key,
        json!({
            "options": issued.kept,
            "expires_at": expires_at,
            "challenges": serialized,
        }),
    );

    Ok(issued.browser)
}

/// Take the matching options of a sign in with a passkey alone out of the
/// session, if they're still good, and use them up on the server too, as the
/// PHP package's `pullLoginOptions()`. Taking them spends them whatever comes
/// of the answer, and before anyone is looked up.
pub(crate) async fn pull_login_options(
    session: &Session,
    factor: &Factor,
    now: i64,
    incoming_challenge: Option<&str>,
) -> laravel::Result<Option<String>> {
    let key = login_options_key(factor);
    let stored = session.get::<Value>(&key);
    let Some(stored) = stored else {
        return Ok(None);
    };
    if !stored.is_object() {
        session.forget(&key);
        return Ok(None);
    }

    let mut challenges = stored_login_options(Some(&stored), now);
    if challenges.is_empty() {
        session.forget(&key);
        return Ok(None);
    }

    let idx = if let Some(challenge) = incoming_challenge {
        let Some(pos) = challenges
            .iter()
            .rposition(|(options, _)| options_challenge(options).as_deref() == Some(challenge))
        else {
            return Ok(None);
        };
        pos
    } else {
        challenges.len() - 1
    };

    let entry = challenges.remove(idx);

    if let Some((latest_options, latest_expires)) = challenges.last().cloned() {
        let serialized: Vec<Value> = challenges
            .into_iter()
            .map(|(options, exp)| json!({ "options": options, "expires_at": exp }))
            .collect();
        session.put(
            &key,
            json!({
                "options": latest_options,
                "expires_at": latest_expires,
                "challenges": serialized,
            }),
        );
    } else {
        session.forget(&key);
    }

    once(&entry.0, entry.1, now).await
}

fn stored_login_options(stored: Option<&Value>, now: i64) -> Vec<(String, i64)> {
    let Some(stored) = stored.and_then(Value::as_object) else {
        return Vec::new();
    };

    if let Some(challenges) = stored.get("challenges").and_then(Value::as_array) {
        return challenges
            .iter()
            .filter_map(|entry| {
                let options = entry.get("options").and_then(Value::as_str)?;
                let expires_at = entry.get("expires_at").and_then(Value::as_i64)?;
                (expires_at >= now).then(|| (options.to_owned(), expires_at))
            })
            .collect();
    }

    if let (Some(options), Some(expires_at)) = (
        stored.get("options").and_then(Value::as_str),
        stored.get("expires_at").and_then(Value::as_i64),
    ) && expires_at >= now
    {
        return vec![(options.to_owned(), expires_at)];
    }

    Vec::new()
}

fn options_challenge(options_json: &str) -> Option<String> {
    let decoded: Value = serde_json::from_str(options_json).ok()?;
    decoded
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|challenge| !challenge.is_empty())
        .map(str::to_owned)
}

/// The challenge named in an incoming assertion's `clientDataJSON`, without
/// verifying the signature.
pub(crate) fn credential_challenge(input: &Value) -> Option<String> {
    let owned: Value;
    let object = match input {
        Value::String(json) => {
            owned = serde_json::from_str(json).ok()?;
            owned.as_object()?
        }
        Value::Object(map) => map,
        _ => return None,
    };
    let raw = object
        .get("response")?
        .as_object()?
        .get("clientDataJSON")?
        .as_str()?;
    let decoded = URL_SAFE_NO_PAD.decode(raw).ok()?;
    let client_data: Value = serde_json::from_slice(&decoded).ok()?;
    client_data
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|challenge| !challenge.is_empty())
        .map(str::to_owned)
}

/// Normalize real-world browser/extension WebAuthn JSON before handing it to
/// `webauthn-rs-proto`: default `clientExtensionResults: null` to `{}` and
/// accept padded/standard base64 on binary fields where PHP and Go do (`rawId`,
/// `authenticatorData`, `signature`, `userHandle`, `attestationObject`), while
/// keeping `id` and `clientDataJSON` strictly unpadded base64url.
pub(crate) fn normalize_credential_json(input: &Value) -> Option<Value> {
    let mut value = match input {
        Value::String(json) => serde_json::from_str(json).ok()?,
        other => other.clone(),
    };
    let object = value.as_object_mut()?;

    if matches!(object.get("clientExtensionResults"), Some(Value::Null)) {
        object.insert("clientExtensionResults".to_owned(), json!({}));
    }

    normalize_b64_field(object, "rawId", true);

    if let Some(response) = object.get_mut("response").and_then(Value::as_object_mut) {
        for field in ["authenticatorData", "signature", "userHandle"] {
            normalize_b64_field(response, field, false);
        }
        normalize_b64_field(response, "attestationObject", true);
    }

    Some(value)
}

fn normalize_b64_field(map: &mut Map<String, Value>, key: &str, allow_standard: bool) {
    let Some(Value::String(text)) = map.get_mut(key) else {
        return;
    };
    if text.is_empty() {
        return;
    }

    let mut normalized = text.clone();
    if allow_standard && normalized.contains(['+', '/']) {
        normalized = normalized.replace('+', "-").replace('/', "_");
    }

    if normalized.ends_with('=') {
        let stripped = normalized.trim_end_matches('=');
        let pad_len = normalized.len() - stripped.len();
        if normalized.len().is_multiple_of(4)
            && pad_len <= 2
            && !stripped.contains('=')
            && URL_SAFE_NO_PAD.decode(stripped).is_ok()
        {
            normalized = stripped.to_owned();
        }
    }

    *text = normalized;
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

/// The most a browser's answer may hold, in bytes: the body of a route that
/// takes one, and its binary fields together once they're decoded. A real
/// answer is a few kilobytes, and decoding attestation or authenticator
/// data as large as Laravel for Rust's 2 MB body limit takes many times its
/// size in memory.
pub(crate) const MOST_ANSWER_BYTES: usize = 64 * 1024;

/// A browser's answer, read and checked once for the request.
#[derive(Debug)]
pub(crate) struct Answer {
    credential: PublicKeyCredential,
    /// Whether the client data says the page that asked wasn't the top one:
    /// `crossOrigin` set, or a `topOrigin` named.
    cross_origin: bool,
}

impl Answer {
    /// The answer a browser posted as `credential`: the JSON
    /// `PublicKeyCredential.toJSON()` gives, or that JSON as a string. As
    /// webauthn-lib's denormalizer takes it: a `public-key` whose `id` is
    /// its `rawId`, which isn't empty, base64url without padding, and client data that's JSON,
    /// no larger than [`MOST_ANSWER_BYTES`]. `None` for anything else.
    pub(crate) fn parse(input: &Value) -> Option<Self> {
        let normalized = normalize_credential_json(input)?;
        let credential: PublicKeyCredential = serde_json::from_value(normalized).ok()?;

        if credential.type_ != "public-key"
            || credential.raw_id.is_empty()
            || credential.id != URL_SAFE_NO_PAD.encode(&credential.raw_id)
        {
            return None;
        }

        let response = &credential.response;
        let size = credential.raw_id.len()
            + response.authenticator_data.len()
            + response.client_data_json.len()
            + response.signature.len()
            + response.user_handle.as_ref().map_or(0, Vec::len);

        if size > MOST_ANSWER_BYTES {
            return None;
        }

        // webauthn-rs-core never looks at these two on an assertion.
        let client_data: Value =
            serde_json::from_slice(credential.response.client_data_json.as_ref()).ok()?;
        let cross_origin = client_data.get("crossOrigin").and_then(Value::as_bool) == Some(true)
            || client_data.get("topOrigin").is_some();

        Some(Self {
            credential,
            cross_origin,
        })
    }

    /// The credential ID the answer is for, base64url without padding as
    /// the table keeps it, without checking anything.
    pub(crate) fn credential_id(&self) -> String {
        self.credential.id.clone()
    }
}

/// Whose passkey an answer is from, as the PHP package's `identify()`: the
/// confirmed passkey with the answer's credential ID, and its user's ID.
/// One stored under another user type than `authenticatable_type` belongs
/// to another kind of account, so it's nobody's here.
pub(crate) async fn identify(
    config: &KeyringConfig,
    factor: &Factor,
    answer: &Answer,
) -> laravel::Result<Option<(Authenticator, i64)>> {
    let id = answer.credential_id();
    let factor_key = factor.key();

    let row = db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta,
            is_default, credential_id, transports, created_at, last_used_at, attestation
        FROM keyring_authenticators
        WHERE factor = {factor_key} AND credential_id = {id} AND confirmed_at IS NOT NULL"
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
    /// Whether the key said it may sync, so it can leave its device.
    pub backup_eligible: bool,
}

/// How checking a passkey's answer went.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Checked {
    Right(Asserted),
    /// Wrong, or the stored record can't be read.
    Wrong,
    /// Signed by the key, with a count that didn't go up, which can mean
    /// it was copied: refused, as the PHP package refuses it, and worth
    /// saying so (`CloneSuspected`).
    Cloned,
}

impl Checked {
    pub fn asserted(self) -> Option<Asserted> {
        match self {
            Self::Right(asserted) => Some(asserted),
            Self::Wrong | Self::Cloned => None,
        }
    }
}

/// Check an answer from `authenticator` against the options it answers,
/// and store what it changed (the sign count, the backup flags) under the
/// row's lock, as the PHP package's `verify()` does with `consume()`, so
/// two answers can't both pass one stored count.
///
/// Its work is on the heap so callers on the passkey sign-in and challenge
/// paths keep small futures in debug builds.
pub(crate) async fn verify(
    config: &KeyringConfig,
    authenticator: &Authenticator,
    answer: &Answer,
    options: &str,
) -> laravel::Result<Checked> {
    Box::pin(async move {
        let response = &answer.credential;
        let Ok(options) = serde_json::from_str::<RequestOptions>(options) else {
            return Ok(Checked::Wrong);
        };

        // webauthn-lib's `CheckTopOrigin`, with no top origin validator, refuses
        // an answer from inside another page's frame. Authenticator data with
        // anything but the extensions its flags say are there, or a key twice
        // in them, is refused as the PHP and Go packages refuse it.
        if answer.cross_origin
            || !super::cbor::authenticator_data(response.response.authenticator_data.as_ref())
        {
            return Ok(Checked::Wrong);
        }

        let Some(core) = core(config) else {
            // APP_URL, or every origin listed, isn't a full URL: nothing can be
            // checked, as in the PHP package, which reports it.
            laravel::report(laravel::Error::msg(
                "Keyring has no origin to check passkey answers against. Set APP_URL to a full URL \
             such as https://example.com, or list full URLs in KeyringConfig::webauthn.origins.",
            ));

            return Ok(Checked::Wrong);
        };

        // Options that name the keys they're for take only those, as
        // webauthn-lib's `CheckAllowedCredentialList`.
        if !options.allow_credentials.is_empty()
            && !options.allow_credentials.iter().any(|allowed| {
                decode(&allowed.id).is_some_and(|allowed| allowed == response.raw_id)
            })
        {
            return Ok(Checked::Wrong);
        }

        let Some(state) = state(&options) else {
            return Ok(Checked::Wrong);
        };
        let Some(challenge) = decode(&options.challenge) else {
            return Ok(Checked::Wrong);
        };

        let mut checked = Checked::Wrong;

        authenticators::consume(authenticator, |mut stored| {
            let mut record: Map<String, Value> =
                serde_json::from_str(stored.public_key.as_deref()?).ok()?;
            let flags = Flags::of(response)?;

            // The answer may name the user it's for. It has to be this key's,
            // as webauthn-lib's `CheckUserHandle` checks: webauthn-rs leaves it
            // to its caller.
            let stored_handle = decode(record.get("userHandle")?.as_str()?)?;
            if response
                .response
                .user_handle
                .as_ref()
                .is_some_and(|handle| {
                    !handle.is_empty() && !bool::from(handle.ct_eq(&stored_handle))
                })
            {
                return None;
            }

            // Any failure is refused alike. A count that didn't go up
            // (`CredentialPossibleCompromise`) may be a copy of the key, which
            // the caller says, as the PHP package's `CounterException` does.
            let (counter, user_verified) = if ml_dsa::record_claims(&record) {
                // webauthn-rs-core can't read an ML-DSA key: checked alike here.
                match ml_dsa::assert(
                    &response.raw_id,
                    response.response.client_data_json.as_ref(),
                    response.response.authenticator_data.as_ref(),
                    response.response.signature.as_ref(),
                    &record,
                    &ml_dsa::listed(config),
                    &ml_dsa::Expected {
                        client_data_type: "webauthn.get",
                        challenge: &challenge,
                        origins: core.get_allowed_origins(),
                        relying_party_id: &relying_party_id(config),
                        user_verification: options.user_verification == "required",
                    },
                ) {
                    ml_dsa::Asserted::Right(found) => (found.counter, found.user_verified),
                    ml_dsa::Asserted::Cloned => {
                        checked = Checked::Cloned;

                        return None;
                    }
                    ml_dsa::Asserted::Wrong => return None,
                }
            } else if ed_dsa::record_claims(&record) {
                // webauthn-rs-core 0.6.2 can't verify Ed25519 keys: checked alike here.
                match ed_dsa::assert(
                    &response.raw_id,
                    response.response.client_data_json.as_ref(),
                    response.response.authenticator_data.as_ref(),
                    response.response.signature.as_ref(),
                    &record,
                    ed_dsa::listed(config),
                    &ml_dsa::Expected {
                        client_data_type: "webauthn.get",
                        challenge: &challenge,
                        origins: core.get_allowed_origins(),
                        relying_party_id: &relying_party_id(config),
                        user_verification: options.user_verification == "required",
                    },
                ) {
                    ml_dsa::Asserted::Right(found) => (found.counter, found.user_verified),
                    ml_dsa::Asserted::Cloned => {
                        checked = Checked::Cloned;

                        return None;
                    }
                    ml_dsa::Asserted::Wrong => return None,
                }
            } else {
                let credential = from_record(&record, flags, config)?;

                match core.authenticate_single_credential(response, &state, &credential) {
                    Ok(result) => (result.counter(), result.user_verified()),
                    Err(WebauthnError::CredentialPossibleCompromise) => {
                        checked = Checked::Cloned;

                        return None;
                    }
                    Err(_) => return None,
                }
            };

            // As webauthn-lib updates a record after an assertion.
            record.insert("counter".to_owned(), json!(counter));
            if record.get("backupEligible").is_none_or(Value::is_null) {
                record.insert("backupEligible".to_owned(), json!(flags.backup_eligible));
            }
            record.insert("backupStatus".to_owned(), json!(flags.backed_up));
            if record.get("uvInitialized") == Some(&Value::Bool(false)) {
                record.insert("uvInitialized".to_owned(), json!(user_verified));
            }

            stored.public_key = Some(Value::Object(record).to_string());
            stored.sign_count = i64::from(counter);
            stored
                .meta
                .insert("backup_eligible".to_owned(), json!(flags.backup_eligible));
            stored
                .meta
                .insert("backed_up".to_owned(), json!(flags.backed_up));

            checked = Checked::Right(Asserted {
                user_verified,
                backup_eligible: flags.backup_eligible,
            });

            Some(stored)
        })
        .await?;

        Ok(checked)
    })
    .await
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
/// Only a key whose algorithm the application takes now is read, as the
/// PHP package's `Ceremonies::canVerify()`: ES256, and RS256 when
/// `webauthn.algorithms` lists it, with a key at least `minimum_rsa_bits`
/// long. An ML-DSA key isn't one webauthn-rs-core reads: see
/// [`ml_dsa`](super::ml_dsa). The PHP package also takes EdDSA (Ed25519) by default, which
/// webauthn-rs-core can read but not verify with, so it's refused here.
fn from_record(
    record: &Map<String, Value>,
    flags: Flags,
    config: &KeyringConfig,
) -> Option<Credential> {
    let cred_id = decode(record.get("publicKeyCredentialId")?.as_str()?)?;
    let cred = verifiable_key(record, config)?;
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

/// The public key of a record, as sign in checks signatures with it, or
/// `None` when it can't: as the PHP package's `Ceremonies::canVerify()`,
/// its algorithm is one the application takes now (and this crate can
/// check), and an RSA key is at least `minimum_rsa_bits` long.
fn verifiable_key(record: &Map<String, Value>, config: &KeyringConfig) -> Option<COSEKey> {
    let key = decode(record.get("credentialPublicKey")?.as_str()?)?;
    // A label twice, which serde_cbor_2 would read as its last, is a key
    // the PHP and Go packages can't read.
    if !super::cbor::each_key_once(&key) {
        return None;
    }
    let key: serde_cbor_2::Value = serde_cbor_2::from_slice(&key).ok()?;
    let cred = COSEKey::try_from(&key).ok()?;

    if !super::registration::algorithms(config).contains(&cred.type_) {
        return None;
    }

    if let webauthn_rs_core::proto::COSEKeyType::RSA(rsa) = &cred.key
        && super::registration::rsa_bits(&rsa.n) < config.webauthn.minimum_rsa_bits.max(2048)
    {
        return None;
    }

    Some(cred)
}

/// Whether a passkey with this record could sign in here, as the PHP
/// package's `Ceremonies::canVerify()` asks: an ML-DSA or Ed25519 key of an
/// algorithm `webauthn.algorithms` lists, or one webauthn-rs-core can check.
pub(crate) fn can_verify(record: &Map<String, Value>, config: &KeyringConfig) -> bool {
    if ml_dsa::record_claims(record) {
        return ml_dsa::record_key(record, &ml_dsa::listed(config)).is_some();
    }

    if ed_dsa::record_claims(record) {
        return ed_dsa::record_key(record, ed_dsa::listed(config)).is_some();
    }

    verifiable_key(record, config).is_some()
}

/// The algorithm a record's key signs with, as `webauthn.algorithms` would
/// name it, or its COSE number when it's none of those, as the PHP
/// package's `Ceremonies::algorithmOf()`. `None` when the key can't be read
/// as a COSE key that names its algorithm, an RS256 key as an RSA key, or
/// an ML-DSA key as an AKP key with a public key as long as its algorithm's.
pub(crate) fn algorithm_of(record: &Map<String, Value>) -> Option<String> {
    use serde_cbor_2::Value as Cbor;

    let key = decode(record.get("credentialPublicKey")?.as_str()?)?;
    if !super::cbor::each_key_once(&key) {
        return None;
    }
    let Cbor::Map(key) = serde_cbor_2::from_slice::<Cbor>(&key).ok()? else {
        return None;
    };
    let get = |label: i128| key.get(&Cbor::Integer(label));
    // An integer, or one written as text, as cose-lib reads a label.
    let integer = |value: &Cbor| match value {
        Cbor::Integer(value) => Some(*value),
        Cbor::Text(value) => value.parse::<i128>().ok(),
        _ => None,
    };

    // cose-lib's `Key` needs a key type, and `alg()` an integer.
    let kty = get(1)?;
    let algorithm = integer(get(3)?)?;

    // An RS256 key is read as an RSA key: of that type, with a modulus and
    // an exponent that are bytes, and a modulus that isn't zero.
    if algorithm == -257 {
        let rsa = matches!(kty, Cbor::Text(kty) if kty == "RSA") || integer(kty) == Some(3);
        let bytes = |label| match get(label) {
            Some(Cbor::Bytes(bytes)) if !bytes.is_empty() => Some(bytes),
            _ => None,
        };

        if !rsa || bytes(-2).is_none() || bytes(-1)?.iter().all(|byte| *byte == 0) {
            return None;
        }
    }

    if algorithm == ed_dsa::ALGORITHM {
        return ed_dsa::read(&decode(record.get("credentialPublicKey")?.as_str()?)?)
            .map(|_| "EdDSA".to_owned());
    }

    if let Some(set) = ml_dsa::MlDsa::of(algorithm) {
        return ml_dsa::read(&decode(record.get("credentialPublicKey")?.as_str()?)?)
            .map(|_| set.name().to_owned());
    }

    Some(match algorithm {
        -7 => "ES256".to_owned(),
        -8 => "EdDSA".to_owned(),
        -257 => "RS256".to_owned(),
        other => format!("COSE algorithm {other}"),
    })
}

/// The WebAuthn checks for this relying party and its origins, or `None`
/// when there's no origin to check against.
pub(crate) fn core(config: &KeyringConfig) -> Option<WebauthnCore> {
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
pub(crate) fn origins(config: &KeyringConfig) -> Vec<Url> {
    listed_origins(config)
        .iter()
        .filter_map(|origin| parse_origin(origin))
        .collect()
}

fn listed_origins(config: &KeyringConfig) -> Vec<String> {
    if config.webauthn.origins.is_empty() {
        vec![laravel::config().app.url.clone()]
    } else {
        config.webauthn.origins.clone()
    }
}

/// An origin as scheme, host and port, or `None` when it isn't a web URL.
fn parse_origin(origin: &str) -> Option<Url> {
    let origin = Url::parse(origin).ok()?.origin();

    origin
        .is_tuple()
        .then(|| Url::parse(&origin.ascii_serialization()).ok())
        .flatten()
}

/// Refuse origins and a relying party ID that no answer could ever match,
/// at startup: every origin is a full URL, and the ID is each origin's host
/// or a parent domain of it, as a browser requires.
pub(crate) fn check_origins(config: &KeyringConfig) -> laravel::Result<()> {
    let id = relying_party_id(config);
    let named = !config.webauthn.origins.is_empty();
    let source = if named {
        "KeyringConfig::webauthn.origins"
    } else {
        "APP_URL"
    };

    for listed in listed_origins(config) {
        let Some(origin) = parse_origin(&listed) else {
            return Err(laravel::Error::msg(format!(
                "{source} has {listed:?}, which isn't a full URL. Keyring checks passkey answers \
                 against it, so give an origin such as https://example.com{}.",
                if named {
                    " in KeyringConfig::webauthn.origins"
                } else {
                    " as APP_URL"
                }
            )));
        };

        let host = origin.host_str().unwrap_or_default();

        if id.is_empty() || !(host == id || host.ends_with(&format!(".{id}"))) {
            return Err(laravel::Error::msg(format!(
                "The passkey relying party ID {id:?} isn't the host of {listed:?} or a parent \
                 domain of it, so no browser would make a passkey for it. Set \
                 KeyringConfig::webauthn.relying_party_id to {host:?} or a domain it's under."
            )));
        }
    }

    Ok(())
}

/// Base64url, or plain base64, with or without padding, as webauthn-lib's
/// `Base64::decode()` reads what it stored.
pub(crate) fn decode(value: &str) -> Option<Vec<u8>> {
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

/// A passkey's record as the PHP package stores it in `public_key`: the
/// JSON web-auth/webauthn-lib writes for a `CredentialRecord`, for a key
/// added without attestation. For code that adds passkeys without an
/// enrollment, such as a contract app's test hooks. Behind the `testing`
/// feature.
#[cfg(feature = "testing")]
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

#[cfg(feature = "testing")]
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

    /// An Ed25519 public key as COSE: the key type (OKP), the algorithm
    /// (EdDSA), the curve (Ed25519), then `x`.
    pub fn eddsa_key(x: &[u8; 32]) -> Vec<u8> {
        let mut key = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        key.extend_from_slice(x);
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

    /// The handle a new passkey of the user's is to know them by: see
    /// [`user_handle`].
    pub async fn user_handle(
        config: &KeyringConfig,
        encrypter: &Encrypter,
        user_id: i64,
    ) -> laravel::Result<Vec<u8>> {
        user_handle(config, encrypter, user_id).await
    }
}

/// The handle a new key of the user's is to know them by, as the PHP
/// package's `Ceremonies::userHandle()`: the one their oldest key already
/// has, so a key added after the application key changed doesn't look like
/// another account in their password manager, or else a keyed hash of their
/// type and ID, never the ID itself.
pub(crate) async fn user_handle(
    config: &KeyringConfig,
    encrypter: &Encrypter,
    user_id: i64,
) -> laravel::Result<Vec<u8>> {
    {
        let kind = config.authenticatable_type.clone();

        let rows = db::query!(
            "SELECT public_key FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {user_id}
                AND confirmed_at IS NOT NULL AND public_key IS NOT NULL
            ORDER BY created_at ASC, id ASC"
        )
        .select()
        .await?;

        for row in &rows {
            let Some(record) = row.try_get::<Option<String>>("public_key")? else {
                continue;
            };
            let handle = serde_json::from_str::<Value>(&record)
                .ok()
                .and_then(|record| decode(record.get("userHandle")?.as_str()?))
                .filter(|handle| !handle.is_empty());

            if let Some(handle) = handle {
                return Ok(handle);
            }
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
    use laravel::Application;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use sha2::Sha256;

    use super::*;
    use crate::test_support::Table;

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

    fn options_for(challenge: &[u8; 32], verification: &str) -> RequestOptions {
        RequestOptions {
            challenge: URL_SAFE_NO_PAD.encode(challenge),
            timeout: Some(60_000),
            rp_id: "localhost".into(),
            allow_credentials: vec![],
            user_verification: verification.into(),
        }
    }

    /// The JSON webauthn-rs-core reads its state from. A new version that
    /// changes the shape of it fails here, rather than refusing every
    /// passkey: `state()` builds it from outside, as its fields are private.
    #[test]
    fn webauthn_rss_state_has_the_shape_state_makes() {
        let challenge = [7_u8; 32];

        for (asked, policy) in [("required", "required"), ("preferred", "preferred")] {
            let state = state(&options_for(&challenge, asked)).expect("a state");

            assert_eq!(
                serde_json::to_value(&state).unwrap(),
                json!({
                    "credentials": [],
                    "policy": policy,
                    "challenge": URL_SAFE_NO_PAD.encode(challenge),
                    "appid": null,
                    "allow_backup_eligible_upgrade": false,
                })
            );
        }

        // Anything else asks for no more than preferred, and a challenge
        // that isn't base64 makes none.
        assert!(state(&options_for(&challenge, "discouraged")).is_some());
        let mut broken = options_for(&challenge, "required");
        broken.challenge = "not base64!".into();
        assert!(state(&broken).is_none());
    }

    fn answer(change: impl FnOnce(&mut Value)) -> Value {
        let mut credential = json!({
            "id": "AQID",
            "rawId": "AQID",
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(
                    json!({ "type": "webauthn.get", "crossOrigin": false }).to_string()
                ),
                "authenticatorData": "AAAA",
                "signature": "AAAA",
            },
        });
        change(&mut credential);
        credential
    }

    #[test]
    fn an_answer_is_read_once_as_json_or_a_string() {
        let credential = answer(|_| {});

        assert_eq!(Answer::parse(&credential).unwrap().credential_id(), "AQID");
        assert!(Answer::parse(&Value::String(credential.to_string())).is_some());
        assert!(!Answer::parse(&credential).unwrap().cross_origin);
        assert!(Answer::parse(&json!("not json")).is_none());
        assert!(Answer::parse(&json!({})).is_none());
    }

    #[test]
    fn an_answer_too_large_to_decode_is_refused_before_it_is() {
        let with = |data: &[u8]| {
            answer(|c| c["response"]["authenticatorData"] = json!(URL_SAFE_NO_PAD.encode(data)))
        };

        assert!(Answer::parse(&with(&[0; 1024])).is_some());
        // Still well under Laravel for Rust's 2 MB, but not under Keyring's limit.
        assert!(Answer::parse(&with(&vec![0; MOST_ANSWER_BYTES])).is_none());
    }

    #[test]
    fn an_answer_is_a_public_key_with_the_id_of_its_raw_id() {
        assert!(Answer::parse(&answer(|c| c["type"] = json!("password"))).is_none());
        assert!(Answer::parse(&answer(|c| c["id"] = json!("AQIE"))).is_none());
        assert!(Answer::parse(&answer(|c| c["id"] = json!("AQID="))).is_none());
        assert!(Answer::parse(&answer(|c| c["rawId"] = json!("AQIE"))).is_none());
        // An empty ID names no key.
        assert!(
            Answer::parse(&answer(|c| {
                c["id"] = json!("");
                c["rawId"] = json!("");
            }))
            .is_none()
        );
    }

    #[test]
    fn an_answer_from_another_page_is_marked() {
        let with = |data: Value| {
            answer(|c| {
                c["response"]["clientDataJSON"] = json!(URL_SAFE_NO_PAD.encode(data.to_string()));
            })
        };

        for data in [
            json!({ "crossOrigin": true }),
            json!({ "topOrigin": "https://example.com" }),
            json!({ "crossOrigin": false, "topOrigin": null }),
        ] {
            assert!(
                Answer::parse(&with(data.clone())).unwrap().cross_origin,
                "{data}"
            );
        }

        for data in [json!({}), json!({ "crossOrigin": false })] {
            assert!(
                !Answer::parse(&with(data.clone())).unwrap().cross_origin,
                "{data}"
            );
        }

        // Client data that isn't JSON isn't an answer.
        let broken = answer(|c| c["response"]["clientDataJSON"] = json!("AAAA"));
        assert!(Answer::parse(&broken).is_none());
    }

    /// Requests on connections of their own, which commit as they would in
    /// production.
    fn shared() -> Application {
        let app = crate::test_support::shared(
            Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .with_env("APP_URL", "http://localhost")
                .with_migrations(crate::provider::migrations()),
        );
        app.freeze_second();
        app
    }

    // Both requests loaded the passkey while its row said 0, and both reach
    // the row while the test holds it: only the check on the locked row
    // stops the second.
    #[laravel::test(app = shared)]
    async fn two_requests_asserting_one_stored_count_at_once_get_it_once(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = crate::test_support::Shared::start(&app).await;
        let user = crate::test_support::fresh_id();
        let config = KeyringConfig::default();
        let key = SigningKey::from_slice(&[9; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y): ([u8; 32], [u8; 32]) = (
            point[1..33].try_into().unwrap(),
            point[33..65].try_into().unwrap(),
        );
        // Its own credential ID, as the column is unique.
        let credential_id = user.to_be_bytes().repeat(2);
        let record = PasskeyRecord {
            credential_id: credential_id.clone(),
            public_key: PasskeyRecord::es256_key(&x, &y),
            user_handle: b"handle".to_vec(),
            transports: vec![],
            counter: 0,
            user_verified: true,
            backup_eligible: false,
            backed_up: false,
        }
        .to_json();
        let (row, id) = (
            laravel::str::ulid().to_string().to_lowercase(),
            URL_SAFE_NO_PAD.encode(&credential_id),
        );
        let now = crate::time::now();
        db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key,
                    sign_count, meta, confirmed_at, created_at, updated_at)
            VALUES ({row}, {KIND}, {user}, 'passkey', 'Passkey', {id}, {record}, 0, '{{}}', {now}, {now}, {now})"
        )
        .insert()
        .await?;

        let issued = request_options(&config, &[], true)?;
        let options: RequestOptions = serde_json::from_str(&issued.kept)?;
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": options.challenge,
            "origin": laravel::config().app.url,
            "crossOrigin": false,
        })
        .to_string();
        let mut data = Sha256::digest(b"localhost").to_vec();
        data.push(0x05);
        data.extend_from_slice(&1_u32.to_be_bytes());
        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature: Signature = key.sign(&signed);
        let answer = Answer::parse(&json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&data),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            },
        }))
        .expect("an answer");

        // Two requests that loaded the row while it still said 0.
        let load = async || -> laravel::Result<Authenticator> {
            let mut found = authenticators::load(&config, user, false).await?;
            assert_eq!(found.len(), 1);

            Ok(found.remove(0))
        };
        let (one, two) = (load().await?, load().await?);

        let passed = async |authenticator| {
            Ok(verify(&config, authenticator, &answer, &issued.kept)
                .await?
                .asserted()
                .is_some())
        };
        let passed =
            crate::test_support::race(Table::Authenticators, &row, passed(&one), passed(&two))
                .await?;

        assert_eq!(passed, 1);

        Ok(())
    }

    const KIND: &str = "App\\Models\\User";
}
