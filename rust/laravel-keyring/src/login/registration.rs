//! Adding a passkey or security key: the creation options a browser signs,
//! and checking what it sends back, as the PHP package's `WebAuthn` factor
//! and `Ceremonies` do it when a key is enrolled.
//!
//! webauthn-rs-core checks the registration: the client data's type,
//! challenge and origin, the relying party's hash, the user's presence and
//! verification, the credential's algorithm, and an attestation statement's
//! signature. An ML-DSA key, which it can't read, is checked the same way
//! in [`ml_dsa`], with `none` attestation only, so a factor that asks for
//! attestation doesn't offer ML-DSA. What it leaves to its
//! caller is done here, as webauthn-lib
//! and the PHP package do it: an answer from inside another page's frame is
//! refused, a factor that doesn't ask for attestation only reads `none`, and
//! one that does only takes `packed` and `fido-u2f` statements whose
//! certificates chain to one of `webauthn.attestation_roots` (or the roots
//! `webauthn.trusts` gives for the key's model), for a model it lists, and
//! whose flags they sign. The key is stored as web-auth/webauthn-lib stores
//! a `CredentialRecord`, so the PHP side signs in with it too.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_cbor_2::Value as Cbor;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use webauthn_attestation_ca::AttestationCaListBuilder;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, COSEAlgorithm, COSEKeyType, ParsedAttestationData,
    RegisterPublicKeyCredential, RegistrationState, SerialisableAttestationData,
    UserVerificationPolicy,
};

use super::authenticators::Authenticator;
use super::cbor;
use super::ed_dsa;
use super::factor::Factor;
use super::ml_dsa;
use super::passkeys::{self, Issued};
use crate::config::{KeyProfile, KeyringConfig};

/// The COSE number of RS1, RSASSA-PKCS1-v1_5 over SHA-1, which an
/// attestation statement may not be signed with.
const RS1: i128 = -65535;

/// More certificates than any maker's chain has, as the PHP package's
/// `Attestation::LONGEST_CHAIN`.
const LONGEST_CHAIN: usize = 6;

/// The algorithms keys may use, by the names `webauthn.algorithms` gives
/// them, that webauthn-rs-core checks. EdDSA and ML-DSA are checked by this
/// crate instead: see [`offered`].
pub(crate) fn algorithms(config: &KeyringConfig) -> Vec<COSEAlgorithm> {
    config
        .webauthn
        .algorithms
        .iter()
        .filter_map(|name| match name.as_str() {
            "ES256" => Some(COSEAlgorithm::ES256),
            "RS256" => Some(COSEAlgorithm::RS256),
            _ => None,
        })
        .collect()
}

/// The COSE numbers of every algorithm `webauthn.algorithms` lists that
/// this crate can check, in its order, the first preferred. A profile's
/// creation options offer [`offered_to`] these.
pub(crate) fn offered(config: &KeyringConfig) -> Vec<i128> {
    config
        .webauthn
        .algorithms
        .iter()
        .filter_map(|name| match name.as_str() {
            "ES256" => Some(COSEAlgorithm::ES256 as i128),
            "EdDSA" => Some(ed_dsa::ALGORITHM),
            "RS256" => Some(COSEAlgorithm::RS256 as i128),
            name => ml_dsa::MlDsa::named(name).map(ml_dsa::MlDsa::cose),
        })
        .collect()
}

/// What the creation options for a key of the profile offer: every
/// algorithm [`offered`] gives, but ML-DSA only where the profile doesn't
/// ask for attestation. An ML-DSA key is checked with `none` attestation
/// only, so where attestation is required it could never be added, and a
/// key that could make an ES256 one would make that one instead.
fn offered_to(config: &KeyringConfig, profile: &KeyProfile) -> Vec<i128> {
    offered(config)
        .into_iter()
        .filter(|algorithm| !profile.require_attestation || ml_dsa::MlDsa::of(*algorithm).is_none())
        .collect()
}

/// Refuse settings no key could ever be added or checked with, at startup,
/// as the PHP package throws when the factor is used: an algorithm it
/// doesn't know, none it can check, a factor that asks for attestation
/// where only ML-DSA is listed, a model list without attestation, an AAGUID
/// that isn't a UUID, and a root certificate that can't be read.
pub(crate) fn check_settings(config: &KeyringConfig) -> laravel::Result<()> {
    let webauthn = &config.webauthn;

    if let Some(name) = webauthn.algorithms.iter().find(|name| {
        !matches!(name.as_str(), "ES256" | "EdDSA" | "RS256")
            && ml_dsa::MlDsa::named(name).is_none()
    }) {
        return Err(laravel::Error::msg(format!(
            "Keyring only knows the WebAuthn algorithms ES256, EdDSA, RS256, ML-DSA-44, ML-DSA-65 \
             and ML-DSA-87, not {name:?}. Check KeyringConfig::webauthn.algorithms."
        )));
    }

    if offered(config).is_empty() {
        return Err(laravel::Error::msg(
            "Keyring has no algorithm to check WebAuthn signatures with. List ES256, EdDSA, \
             RS256, ML-DSA-44, ML-DSA-65 or ML-DSA-87 in KeyringConfig::webauthn.algorithms.",
        ));
    }

    let profiles = [
        (Factor::Passkey, webauthn.profile(&Factor::Passkey)),
        (Factor::SecurityKey, webauthn.security_keys.clone()),
    ]
    .into_iter()
    .chain(
        webauthn
            .keys
            .iter()
            .chain(webauthn.passkeys.iter())
            .map(|keys| (Factor::Key(keys.key.clone()), Some(keys.profile.clone()))),
    );

    for (factor, profile) in profiles {
        let Some(profile) = profile.filter(|_| config.registers(&factor)) else {
            continue;
        };

        if profile.require_attestation && offered_to(config, &profile).is_empty() {
            return Err(laravel::Error::msg(format!(
                "Keyring can't add a key of the {factor} factor: it asks for attestation, and the \
                 only algorithms listed are ML-DSA, which this crate checks with `none` \
                 attestation only. List ES256, EdDSA or RS256 in \
                 KeyringConfig::webauthn.algorithms, or don't require attestation for it."
            )));
        }

        if let Some(aaguids) = &profile.aaguids {
            if !profile.require_attestation {
                return Err(laravel::Error::msg(format!(
                    "Keyring can't limit the {factor} factor to certain AAGUIDs without checking \
                     attestation: nothing vouches for the AAGUID a key reports. Set \
                     require_attestation for it."
                )));
            }

            if let Some(aaguid) = aaguids
                .iter()
                .find(|aaguid| uuid::Uuid::parse_str(aaguid).is_err())
            {
                return Err(laravel::Error::msg(format!(
                    "{aaguid:?} isn't an AAGUID: an AAGUID is a UUID, such as \
                     2fc0579f-8113-47ea-b116-bb5a8db9202a."
                )));
            }
        }
    }

    for root in &webauthn.attestation_roots {
        let mut builder = AttestationCaListBuilder::new();

        builder
            .insert_device_pem(
                root.as_bytes(),
                uuid::Uuid::nil(),
                String::new(),
                BTreeMap::new(),
            )
            .map_err(|_| {
                laravel::Error::msg(
                    "Keyring could not read a root certificate in \
                     KeyringConfig::webauthn.attestation_roots. Each one has to be a single PEM \
                     encoded certificate.",
                )
            })?;
    }

    Ok(())
}

/// `navigator.credentials.create()` options, as the PHP package sends them.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreationOptions {
    challenge: String,
    timeout: u64,
    rp: Value,
    user: UserEntity,
    pub_key_cred_params: Vec<Value>,
    authenticator_selection: Map<String, Value>,
    attestation: String,
    exclude_credentials: Vec<Value>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserEntity {
    id: String,
    name: String,
    display_name: String,
}

/// Who a key is being made for: the handle it knows them by, and the names
/// a browser shows.
pub(crate) struct Holder<'a> {
    pub handle: &'a [u8],
    pub name: &'a str,
    pub display_name: &'a str,
}

/// New creation options for a key of `factor`, excluding the keys the user
/// already has, as the PHP package's `Ceremonies::creationOptions()` makes
/// them: a 32-byte challenge, the relying party with no name of its own,
/// the algorithms the application takes, what the profile asks of the key,
/// and attestation only when the profile wants it.
pub(crate) fn creation_options(
    config: &KeyringConfig,
    profile: &KeyProfile,
    passkey: bool,
    holder: &Holder<'_>,
    exclude: &[&Authenticator],
) -> laravel::Result<Issued> {
    let mut challenge = [0_u8; 32];
    getrandom::fill(&mut challenge).map_err(|error| laravel::Error::msg(error.to_string()))?;

    let rp = passkeys::relying_party_id(config);
    let mut selection = Map::new();

    if passkey {
        selection.insert("requireResidentKey".into(), json!(true));
    } else {
        selection.insert("authenticatorAttachment".into(), json!("cross-platform"));
    }
    selection.insert(
        "userVerification".into(),
        json!(if profile.require_user_verification {
            "required"
        } else {
            "preferred"
        }),
    );
    selection.insert(
        "residentKey".into(),
        json!(if passkey { "required" } else { "discouraged" }),
    );

    let options = CreationOptions {
        challenge: URL_SAFE_NO_PAD.encode(challenge),
        timeout: u64::try_from(
            config
                .webauthn
                .timeout
                .max(Duration::from_millis(1))
                .as_millis(),
        )
        .unwrap_or(u64::MAX),
        // No name: WebAuthn deprecates it, so the options carry the relying
        // party ID in its place, as webauthn-lib writes them.
        rp: json!({ "id": rp, "name": rp }),
        user: UserEntity {
            id: URL_SAFE_NO_PAD.encode(holder.handle),
            name: holder.name.to_owned(),
            display_name: holder.display_name.to_owned(),
        },
        pub_key_cred_params: offered_to(config, profile)
            .into_iter()
            .map(|algorithm| json!({ "type": "public-key", "alg": algorithm }))
            .collect(),
        authenticator_selection: selection,
        attestation: if profile.require_attestation {
            "direct"
        } else {
            "none"
        }
        .to_owned(),
        exclude_credentials: exclude
            .iter()
            .filter_map(|authenticator| {
                let id = authenticator.credential_id.clone()?;

                Some(if authenticator.transports.is_empty() {
                    json!({ "type": "public-key", "id": id })
                } else {
                    json!({ "type": "public-key", "id": id, "transports": authenticator.transports })
                })
            })
            .collect(),
    };

    Ok(Issued {
        browser: serde_json::to_value(&options)?,
        kept: serde_json::to_string(&options)?,
    })
}

/// A key the browser just made, as it's to be stored.
#[derive(Debug, Clone)]
pub(crate) struct Registered {
    /// Base64url without padding, as the table keeps it.
    pub credential_id: String,
    /// webauthn-lib's `CredentialRecord` JSON.
    pub record: String,
    pub sign_count: i64,
    pub aaguid: String,
    /// The attestation type checked against the application's roots, when
    /// the profile asks for attestation.
    pub attestation: Option<String>,
    pub transports: Vec<String>,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

/// How checking a registration went.
#[derive(Debug)]
pub(crate) enum Registration {
    Registered(Box<Registered>),
    /// Wrong, or not a key this crate can check: "check it and try again".
    Invalid,
    /// The profile asks for attestation, and this key's doesn't show it to
    /// be a model the application takes: trying again won't help.
    NotAccepted,
}

/// Check a browser's answer to creation options for a key of the profile,
/// as the PHP package's `Ceremonies::register()`.
pub(crate) fn register(
    config: &KeyringConfig,
    profile: &KeyProfile,
    credential: &Value,
    options: &str,
) -> Registration {
    // Where the profile asks for attestation, any key it can't add is one it
    // won't take, as the PHP package answers every refusal then: "check it
    // and try again" would send someone round in circles.
    match check(config, profile, credential, options) {
        Registration::Invalid if profile.require_attestation => Registration::NotAccepted,
        checked => checked,
    }
}

fn check(
    config: &KeyringConfig,
    profile: &KeyProfile,
    credential: &Value,
    options: &str,
) -> Registration {
    let refused = || {
        if profile.require_attestation {
            Registration::NotAccepted
        } else {
            Registration::Invalid
        }
    };

    let Some(answer) = parse(credential) else {
        return Registration::Invalid;
    };
    let Ok(options) = serde_json::from_str::<CreationOptions>(options) else {
        return Registration::Invalid;
    };
    let Some(statement) = Statement::read(&answer.response.attestation_object) else {
        return Registration::Invalid;
    };

    // Without attestation only `none` is read, as webauthn-lib reads
    // nothing else then. With it, only the formats the PHP package takes.
    if !profile.require_attestation && statement.format != "none" {
        return Registration::Invalid;
    }
    if profile.require_attestation && !matches!(statement.format.as_str(), "packed" | "fido-u2f") {
        return Registration::NotAccepted;
    }

    let Some(core) = passkeys::core(config) else {
        laravel::report(laravel::Error::msg(
            "Keyring has no origin to check WebAuthn answers against. Set APP_URL to a full URL \
             such as https://example.com, or list full URLs in KeyringConfig::webauthn.origins.",
        ));

        return Registration::Invalid;
    };

    let Some(data) = AuthenticatorData::read(&statement.auth_data) else {
        return Registration::Invalid;
    };

    let (id, counter) = if ml_dsa::claims(&data.public_key) {
        // webauthn-rs-core can't read an ML-DSA key, so it's checked here,
        // and only with `none` attestation: nothing here checks a
        // statement made over one. Such a profile doesn't offer ML-DSA, so
        // only a key that ignored the options gets this far.
        if profile.require_attestation {
            return Registration::NotAccepted;
        }
        // `none` says nothing, as the PHP and Go packages read it.
        if !statement.empty {
            return Registration::Invalid;
        }

        let Some(challenge) = decode(&options.challenge) else {
            return Registration::Invalid;
        };
        let Some(made) = ml_dsa::register(
            &answer.raw_id,
            &answer.response.client_data_json,
            &statement.auth_data,
            &data.public_key,
            &ml_dsa::Expected {
                client_data_type: "webauthn.create",
                challenge: &challenge,
                origins: &passkeys::origins(config),
                relying_party_id: &passkeys::relying_party_id(config),
                user_verification: profile.require_user_verification,
            },
            &ml_dsa::listed(config),
            &excluded(&options),
        ) else {
            return Registration::Invalid;
        };

        (URL_SAFE_NO_PAD.encode(&made.credential_id), made.counter)
    } else if ed_dsa::claims(&data.public_key) {
        // webauthn-rs-core 0.6.2 can't validate or verify Ed25519 keys, so
        // they're checked here: `none` attestation when none is required, or
        // `packed` attestation chained to a trusted root when required.
        if !profile.require_attestation {
            if !statement.empty {
                return Registration::Invalid;
            }
        } else if !verify_packed_attestation(
            config,
            profile,
            &statement,
            &data,
            &answer.response.client_data_json,
        ) {
            return Registration::NotAccepted;
        }

        let Some(challenge) = decode(&options.challenge) else {
            return Registration::Invalid;
        };
        let Some(made) = ed_dsa::register(
            &answer.raw_id,
            &answer.response.client_data_json,
            &statement.auth_data,
            &data.public_key,
            &ml_dsa::Expected {
                client_data_type: "webauthn.create",
                challenge: &challenge,
                origins: &passkeys::origins(config),
                relying_party_id: &passkeys::relying_party_id(config),
                user_verification: profile.require_user_verification,
            },
            ed_dsa::listed(config),
            &excluded(&options),
        ) else {
            return refused();
        };

        (URL_SAFE_NO_PAD.encode(&made.credential_id), made.counter)
    } else {
        let Some(state) = state(&core, profile, &options, config) else {
            return Registration::Invalid;
        };

        let Ok(made) = core.register_credential(&answer, &state, None) else {
            return refused();
        };

        if profile.require_attestation
            && !vouched_for(config, profile, &statement, &data, &made.attestation.data)
        {
            return Registration::NotAccepted;
        }

        // An RSA key has to be long enough to count, as the PHP package's
        // `canVerify()` asks of every key before it's added.
        if let COSEKeyType::RSA(rsa) = &made.cred.key
            && rsa_bits(&rsa.n) < config.webauthn.minimum_rsa_bits.max(2048)
        {
            return refused();
        }

        (URL_SAFE_NO_PAD.encode(&made.cred_id), made.counter)
    };

    let Some(handle) = decode(&options.user.id) else {
        return Registration::Invalid;
    };
    let transports = transports(credential);
    let attestation = profile.require_attestation.then(|| "basic".to_owned());

    let record = json!({
        "publicKeyCredentialId": id,
        "type": "public-key",
        "transports": transports,
        "attestationType": attestation.as_deref().unwrap_or("none"),
        "trustPath": if profile.require_attestation {
            json!({ "x5c": statement.certificates.iter().map(|der| pem(der)).collect::<Vec<_>>() })
        } else {
            json!([])
        },
        "aaguid": data.aaguid.to_string(),
        "credentialPublicKey": URL_SAFE_NO_PAD.encode(&data.public_key),
        "userHandle": URL_SAFE_NO_PAD.encode(&handle),
        "counter": counter,
        "otherUI": null,
        "backupEligible": data.backup_eligible,
        "backupStatus": data.backed_up,
        "uvInitialized": data.user_verified,
    });

    Registration::Registered(Box::new(Registered {
        credential_id: id,
        record: record.to_string(),
        sign_count: i64::from(counter),
        aaguid: data.aaguid.to_string(),
        attestation,
        transports,
        user_verified: data.user_verified,
        backup_eligible: data.backup_eligible,
        backed_up: data.backed_up,
    }))
}

/// The browser's answer, as `PublicKeyCredential.toJSON()` gives it or that
/// JSON as a string: a `public-key` whose `id` is its `rawId`, no larger
/// than [`MOST_ANSWER_BYTES`](passkeys::MOST_ANSWER_BYTES), and client data
/// that's JSON from no other page's frame.
fn parse(credential: &Value) -> Option<RegisterPublicKeyCredential> {
    let normalized = passkeys::normalize_credential_json(credential)?;
    let answer: RegisterPublicKeyCredential = serde_json::from_value(normalized).ok()?;

    if answer.type_ != "public-key" || answer.id != URL_SAFE_NO_PAD.encode(&answer.raw_id) {
        return None;
    }

    // Before the attestation is decoded, which takes many times its size.
    let size = answer.raw_id.len()
        + answer.response.attestation_object.len()
        + answer.response.client_data_json.len();

    if size > passkeys::MOST_ANSWER_BYTES {
        return None;
    }

    // webauthn-rs-core never looks at `topOrigin`.
    let client_data: Value = serde_json::from_slice(&answer.response.client_data_json).ok()?;

    if client_data.get("crossOrigin").and_then(Value::as_bool) == Some(true)
        || client_data.get("topOrigin").is_some()
    {
        return None;
    }

    Some(answer)
}

/// How the browser said it can reach the key, as it sent them.
fn transports(credential: &Value) -> Vec<String> {
    let credential = match credential {
        Value::String(json) => serde_json::from_str(json).unwrap_or(Value::Null),
        value => value.clone(),
    };

    credential["response"]["transports"]
        .as_array()
        .map(|transports| {
            transports
                .iter()
                .filter_map(|transport| transport.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// webauthn-rs's state for checking the answer, made from the options as
/// they were sent. Its fields are private, so a state it builds itself is
/// given the challenge that was sent, by way of its JSON.
fn state(
    core: &webauthn_rs_core::WebauthnCore,
    profile: &KeyProfile,
    options: &CreationOptions,
    config: &KeyringConfig,
) -> Option<RegistrationState> {
    let handle = decode(&options.user.id)?;

    let builder = core
        .new_challenge_register_builder(&handle, "keyring", "keyring")
        .ok()?
        .user_verification_policy(if profile.require_user_verification {
            UserVerificationPolicy::Required
        } else {
            UserVerificationPolicy::Preferred
        })
        .attestation(if profile.require_attestation {
            AttestationConveyancePreference::Direct
        } else {
            AttestationConveyancePreference::None
        })
        .exclude_credentials(Some(excluded(options)))
        .credential_algorithms(algorithms(config));

    let (_, state) = core.generate_challenge_register(builder).ok()?;
    let mut state = serde_json::to_value(state).ok()?;
    state["challenge"] = json!(URL_SAFE_NO_PAD.encode(decode(&options.challenge)?));

    serde_json::from_value(state).ok()
}

/// The credential IDs the options excluded: the user's keys already.
fn excluded(options: &CreationOptions) -> Vec<Vec<u8>> {
    options
        .exclude_credentials
        .iter()
        .filter_map(|descriptor| decode(descriptor["id"].as_str()?))
        .collect()
}

/// Verify a `packed` attestation statement for a key checked outside
/// webauthn-rs-core (Ed25519): `x5c` with a valid signature over
/// `authData || sha256(clientDataJSON)`, WebAuthn §8.2.1 certificate
/// requirements, matching AAGUID extension if present, and a trusted chain.
fn verify_packed_attestation(
    config: &KeyringConfig,
    profile: &KeyProfile,
    statement: &Statement,
    data: &AuthenticatorData,
    client_data: &[u8],
) -> bool {
    if statement.format != "packed" || statement.certificates.is_empty() {
        return false;
    }

    let Some(alg) = statement.algorithm else {
        return false;
    };
    if alg == RS1 || COSEAlgorithm::try_from(alg).is_err() {
        return false;
    }
    let Some(signature) = statement.signature.as_deref() else {
        return false;
    };

    let Ok(attestation) = ParsedAttestationData::try_from(SerialisableAttestationData::Basic(
        statement.certificates.clone(),
    )) else {
        return false;
    };
    let ParsedAttestationData::Basic(ref certs) = attestation else {
        return false;
    };
    let Some(leaf) = certs.first() else {
        return false;
    };

    let signed = [
        statement.auth_data.as_slice(),
        Sha256::digest(client_data).as_slice(),
    ]
    .concat();

    let sig_valid = if alg == ed_dsa::ALGORITHM {
        ed_dsa::verify_x509(&statement.certificates[0], &signed, signature)
    } else {
        webauthn_rs_core::crypto::verify_signature(leaf, signature, &signed).ok() == Some(true)
    };
    if !sig_valid {
        return false;
    }

    if webauthn_rs_core::attestation::assert_packed_attest_req(leaf).is_err() {
        return false;
    }
    if webauthn_rs_core::attestation::validate_extension::<
        webauthn_rs_core::attestation::FidoGenCeAaguid,
    >(leaf, data.aaguid.as_bytes())
    .is_err()
    {
        return false;
    }

    vouched_for(config, profile, statement, data, &attestation)
}

/// Whether the attestation shows the key to be a model the profile takes,
/// as the PHP package's `vouchedFor()` and `claimsMoreThanSigned()` ask:
/// one it lists, if it lists any, with certificates that chain to one of
/// the roots, signed over something stronger than SHA-1, and with no flag
/// set that the statement doesn't sign.
fn vouched_for(
    config: &KeyringConfig,
    profile: &KeyProfile,
    statement: &Statement,
    data: &AuthenticatorData,
    attestation: &ParsedAttestationData,
) -> bool {
    if let Some(aaguids) = &profile.aaguids
        && !aaguids
            .iter()
            .any(|aaguid| uuid::Uuid::parse_str(aaguid).is_ok_and(|aaguid| aaguid == data.aaguid))
    {
        return false;
    }

    if statement.algorithm == Some(RS1)
        || statement.certificates.is_empty()
        || statement.certificates.len() > LONGEST_CHAIN
    {
        return false;
    }

    // A U2F statement signs the credential but not the flags, nor the AAGUID.
    // A U2F key sets none of the flags and has no AAGUID, so one that arrives
    // with either was changed on the way: an AAGUID there would let any U2F
    // key pass for a model the factor lists, and be trusted as one.
    if statement.format == "fido-u2f"
        && (data.user_verified || data.backup_eligible || data.backed_up || !data.aaguid.is_nil())
    {
        return false;
    }

    if !matches!(
        attestation,
        ParsedAttestationData::Basic(_)
            | ParsedAttestationData::AttCa(_)
            | ParsedAttestationData::AnonCa(_)
    ) {
        return false;
    }

    let Some(trusted) = roots_for(config, data.aaguid) else {
        return false;
    };

    if listed_as_its_own_root(&statement.certificates, &trusted) {
        return true;
    }

    let mut roots = AttestationCaListBuilder::new();

    for root in &trusted {
        if roots
            .insert_device_pem(
                root.as_bytes(),
                uuid::Uuid::nil(),
                String::new(),
                BTreeMap::new(),
            )
            .is_err()
        {
            // The config's were read as the application booted. One of the
            // application's that isn't a certificate is a mistake worth
            // hearing about, not a root to skip.
            if config.webauthn.trusts.is_some() {
                laravel::report(laravel::Error::msg(format!(
                    "Keyring: a root certificate the application's TrustsAuthenticators gave \
                     for the model {} isn't a certificate, so its keys are refused.",
                    data.aaguid.hyphenated()
                )));
            }

            return false;
        }
    }

    let roots = roots.build();

    if roots.is_empty() {
        return false;
    }

    // webauthn-rs-core's chain check takes SHA-1 signatures and short RSA
    // keys, which the PHP package's hardened one refuses.
    if !hardened_chain(&statement.certificates, &trusted) {
        return false;
    }

    let now = SystemTime::UNIX_EPOCH
        + Duration::from_secs(u64::try_from(super::unix_now()).unwrap_or_default());

    webauthn_rs_core::attestation::verify_attestation_ca_chain(attestation, &roots, now)
        .is_ok_and(|root| root.is_some())
}

/// The signatures a certificate in an attestation chain may be made with,
/// as the PHP package's `PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS`:
/// RSA (PKCS #1 v1.5) and ECDSA over SHA-224 to SHA-512, Ed25519 and Ed448.
/// Never SHA-1, and not RSASSA-PSS, which the PHP package can't check.
const HARDENED_SIGNATURES: [&str; 10] = [
    "1.2.840.113549.1.1.14",
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
    "1.2.840.10045.4.3.1",
    "1.2.840.10045.4.3.2",
    "1.2.840.10045.4.3.3",
    "1.2.840.10045.4.3.4",
    "1.3.101.112",
    "1.3.101.113",
];

/// The shortest RSA key a chain may be signed with, as the PHP package's
/// `PathValidationConfig::HARDENED_MINIMUM_RSA_KEY_SIZE`.
const HARDENED_RSA_BITS: usize = 2048;

/// Whether the key sent only its own attestation certificate, and that
/// certificate is itself one of the roots, as the PHP package's
/// `Attestation::chains()` takes it without checking a path: FIDO metadata
/// lists some models' own attestation certificate as the root. The
/// statement is still signed with its key, which webauthn-rs-core has
/// checked by now.
fn listed_as_its_own_root(certificates: &[Vec<u8>], roots: &[String]) -> bool {
    let [leaf] = certificates else {
        return false;
    };

    roots.iter().any(|root| {
        x509_parser::pem::parse_x509_pem(root.as_bytes())
            .is_ok_and(|(_, pem)| pem.contents == *leaf)
    })
}

/// Whether the attestation chain holds up to the PHP package's hardened
/// path validation, which checks each certificate's signature as it walks
/// down from the root: every certificate the key sent signed with one of
/// [`HARDENED_SIGNATURES`], and no RSA key under [`HARDENED_RSA_BITS`]
/// among those that signed one, the trusted root that signed the last of
/// them and every certificate sent but the key's own. Its own key signs
/// only the statement, which isn't sized, as in the PHP package. A
/// certificate that can't be read refuses the key.
///
/// The root is found as webauthn-rs-core then finds it, by a name exactly
/// equal to the last certificate's issuer (crypto-glue's
/// `X509Store::locate_authority_certificate`), and only a root found that
/// way is used to check the chain. So a root whose name only matches
/// loosely, as OpenSSL would match it, never signs for a chain here, and
/// needn't be sized. Any root by that exact name with a short key refuses
/// the key, though the PHP package takes the chain when another root by
/// the same name signed it.
fn hardened_chain(certificates: &[Vec<u8>], roots: &[String]) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};
    use x509_parser::public_key::PublicKey;

    fn short_rsa(certificate: &X509Certificate<'_>) -> bool {
        matches!(
            certificate.public_key().parsed(),
            Ok(PublicKey::RSA(key)) if key.key_size() < HARDENED_RSA_BITS
        )
    }

    let mut sent = Vec::new();

    for der in certificates {
        let Ok((_, certificate)) = X509Certificate::from_der(der) else {
            return false;
        };

        if !HARDENED_SIGNATURES.contains(
            &certificate
                .signature_algorithm
                .algorithm
                .to_id_string()
                .as_str(),
        ) {
            return false;
        }

        sent.push(certificate);
    }

    // Each certificate after the key's own signed the one before it.
    if sent.iter().skip(1).any(short_rsa) {
        return false;
    }

    let Some(last) = sent.last() else {
        return false;
    };

    // The root that signed the last certificate verifies its signature, so
    // its key has to be long enough too.
    for root in roots {
        let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(root.as_bytes()) else {
            continue;
        };
        let Ok(root) = pem.parse_x509() else {
            continue;
        };

        if root.subject().as_raw() == last.issuer().as_raw() && short_rsa(&root) {
            return false;
        }
    }

    true
}

/// The roots the application trusts for a model, as PEM certificates, one
/// to each: `webauthn.attestation_roots` for every model, or what the
/// application's [`TrustsAuthenticators`](crate::config::TrustsAuthenticators)
/// gives for this one, as the PHP package's `Attestation::roots()` asks
/// it. `None` for a root of the application's that's neither a PEM
/// certificate nor base64 DER, which is reported, and refuses the key.
fn roots_for(config: &KeyringConfig, aaguid: uuid::Uuid) -> Option<Vec<String>> {
    let Some(trusts) = &config.webauthn.trusts else {
        return Some(config.webauthn.attestation_roots.clone());
    };

    let mut roots = Vec::new();

    for root in trusts.roots(&aaguid.hyphenated().to_string()) {
        let Some(certificates) = pem_certificates(&root) else {
            laravel::report(laravel::Error::msg(format!(
                "Keyring: a root certificate the application's TrustsAuthenticators gave for \
                 the model {aaguid} is neither a PEM certificate nor base64 DER, so its keys \
                 are refused."
            )));
            return None;
        };

        roots.extend(certificates);
    }

    Some(roots)
}

/// Every certificate in a root as the PHP package's `TrustsAuthenticators`
/// gives one: PEM blocks, or the bare base64 a metadata statement lists,
/// each as a PEM certificate of its own. `None` for anything else.
fn pem_certificates(root: &str) -> Option<Vec<String>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    if root.contains("-----BEGIN") {
        let mut certificates = Vec::new();
        let mut rest = root;

        while let Some(start) = rest.find(BEGIN) {
            let end = rest[start..].find(END)? + start + END.len();
            certificates.push(rest[start..end].to_owned());
            rest = &rest[end..];
        }

        return (!certificates.is_empty()).then_some(certificates);
    }

    let compact: String = root.split_whitespace().collect();
    let der = STANDARD.decode(compact.as_bytes()).ok()?;

    if der.is_empty() {
        return None;
    }

    let encoded = STANDARD.encode(der);
    let lines = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect::<Vec<_>>()
        .join("\n");

    Some(vec![format!("{BEGIN}\n{lines}\n{END}\n")])
}

/// The attestation object, as far as this module reads it itself.
struct Statement {
    format: String,
    auth_data: Vec<u8>,
    /// `x5c`, DER encoded, the key's own first.
    certificates: Vec<Vec<u8>>,
    /// `alg`, the algorithm the statement is signed with.
    algorithm: Option<i128>,
    /// `sig`, the statement's signature bytes.
    signature: Option<Vec<u8>>,
    /// Whether `attStmt` is empty, as `none` has it.
    empty: bool,
}

impl Statement {
    fn read(bytes: &[u8]) -> Option<Self> {
        // serde_cbor_2 would read a key that's there twice as its last,
        // where the PHP and Go packages refuse the object.
        if !cbor::each_key_once(bytes) {
            return None;
        }
        let Cbor::Map(object) = serde_cbor_2::from_slice::<Cbor>(bytes).ok()? else {
            return None;
        };
        let field = |name: &str| object.get(&Cbor::Text(name.to_owned()));

        let Some(Cbor::Text(format)) = field("fmt") else {
            return None;
        };
        let Some(Cbor::Bytes(auth_data)) = field("authData") else {
            return None;
        };
        // Has to be there, as webauthn-rs-core requires, and has to be a
        // map, empty for `none`. One that's null, an array or anything else
        // is refused here for every key, ML-DSA or not, which is stricter
        // than webauthn-rs-core: it takes any CBOR value there, and doesn't
        // look at it for `none`.
        let Some(Cbor::Map(statement)) = field("attStmt") else {
            return None;
        };

        let certificates = match statement.get(&Cbor::Text("x5c".to_owned())) {
            Some(Cbor::Array(certificates)) => certificates
                .iter()
                .map(|certificate| match certificate {
                    Cbor::Bytes(der) => Some(der.clone()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let algorithm = match statement.get(&Cbor::Text("alg".to_owned())) {
            Some(Cbor::Integer(algorithm)) => Some(*algorithm),
            _ => None,
        };
        let signature = match statement.get(&Cbor::Text("sig".to_owned())) {
            Some(Cbor::Bytes(sig)) => Some(sig.clone()),
            _ => None,
        };

        Some(Self {
            format: format.clone(),
            auth_data: auth_data.clone(),
            certificates,
            algorithm,
            signature,
            empty: statement.is_empty(),
        })
    }
}

/// What the authenticator data says about a new key.
struct AuthenticatorData {
    user_verified: bool,
    backup_eligible: bool,
    backed_up: bool,
    aaguid: uuid::Uuid,
    /// The public key as the COSE the key sent, byte for byte.
    public_key: Vec<u8>,
}

impl AuthenticatorData {
    /// The relying party's hash, the flags, the count, then the attested
    /// credential data: the AAGUID, the credential ID's length and the ID,
    /// and the public key as CBOR. Then the extensions, when the flags say
    /// there are some, and nothing after them, with no key twice in any map,
    /// as the PHP and Go packages read it, for every key.
    fn read(bytes: &[u8]) -> Option<Self> {
        if !cbor::authenticator_data(bytes) {
            return None;
        }
        let flags = *bytes.get(32)?;
        let aaguid = uuid::Uuid::from_slice(bytes.get(37..53)?).ok()?;
        let length = usize::from(u16::from_be_bytes([*bytes.get(53)?, *bytes.get(54)?]));
        let rest = bytes.get(55 + length..)?;

        let mut deserializer = serde_cbor_2::Deserializer::from_slice(rest);
        Cbor::deserialize(&mut deserializer).ok()?;
        let public_key = rest.get(..deserializer.byte_offset())?.to_vec();

        Some(Self {
            user_verified: flags & 0x04 != 0,
            backup_eligible: flags & 0x08 != 0,
            backed_up: flags & 0x10 != 0,
            aaguid,
            public_key,
        })
    }
}

/// How long an RSA modulus is, in bits.
pub(crate) fn rsa_bits(modulus: &[u8]) -> usize {
    let significant = modulus.iter().skip_while(|byte| **byte == 0).count();
    let leading = modulus
        .iter()
        .find(|byte| **byte != 0)
        .map_or(0, |byte| byte.leading_zeros() as usize);

    (significant * 8).saturating_sub(leading)
}

/// A DER certificate as PEM, as webauthn-lib keeps a trust path.
fn pem(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .collect();

    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

fn decode(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_too_large_to_decode_is_refused_before_it_is() {
        let answer = |attestation: &[u8]| {
            json!({
                "id": "AQID",
                "rawId": "AQID",
                "type": "public-key",
                "response": {
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(json!({ "type": "webauthn.create" }).to_string()),
                    "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                },
            })
        };

        assert!(parse(&answer(&[0xa0; 1024])).is_some());
        // Still well under Laravel for Rust's 2 MB, but not under Keyring's limit.
        assert!(parse(&answer(&vec![0xa0; passkeys::MOST_ANSWER_BYTES])).is_none());
    }

    #[test]
    fn a_trusted_root_is_pem_or_the_bare_base64_a_metadata_statement_lists() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----";

        assert_eq!(pem_certificates(pem), Some(vec![pem.to_owned()]));
        assert_eq!(
            pem_certificates(&format!("{pem}\n{pem}\n")).map(|found| found.len()),
            Some(2)
        );
        assert_eq!(
            pem_certificates("AQID"),
            Some(vec![
                "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n".to_owned()
            ])
        );
        assert_eq!(pem_certificates("not a certificate"), None);
        assert_eq!(pem_certificates("-----BEGIN PRIVATE KEY-----"), None);
        assert_eq!(pem_certificates(""), None);
    }

    #[test]
    fn an_rsa_keys_length_is_counted_from_its_first_bit() {
        assert_eq!(rsa_bits(&[0x80; 256]), 2048);
        assert_eq!(rsa_bits(&[0x00, 0x01, 0xff]), 9);
        assert_eq!(rsa_bits(&[]), 0);
    }

    #[test]
    fn a_certificate_is_written_as_pem_in_lines_of_64() {
        let written = pem(&[0_u8; 60]);

        assert!(written.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(written.ends_with("\n-----END CERTIFICATE-----\n"));
        assert!(written.lines().all(|line| line.len() <= 64));
    }

    #[test]
    fn only_the_algorithms_this_crate_can_check_are_offered() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["EdDSA".into(), "ES256".into(), "RS256".into()];

        assert_eq!(
            algorithms(&config),
            [COSEAlgorithm::ES256, COSEAlgorithm::RS256]
        );
    }

    #[test]
    fn every_algorithm_this_crate_can_check_is_offered_in_the_order_listed() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec![
            "ML-DSA-65".into(),
            "EdDSA".into(),
            "ES256".into(),
            "ML-DSA-87".into(),
            "RS256".into(),
            "ML-DSA-44".into(),
        ];

        assert_eq!(offered(&config), [-49, -8, -7, -50, -257, -48]);
        assert_eq!(offered(&KeyringConfig::default()), [-7, -8]);
    }

    #[test]
    fn ml_dsa_or_eddsa_alone_is_enough_to_start() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["ML-DSA-65".into()];
        assert!(check_settings(&config).is_ok());

        config.webauthn.algorithms = vec!["EdDSA".into()];
        assert!(check_settings(&config).is_ok());

        config.webauthn.algorithms = vec!["ML-DSA-128".into()];
        assert!(
            check_settings(&config)
                .unwrap_err()
                .to_string()
                .contains("ES256, EdDSA, RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87")
        );
    }

    #[test]
    fn settings_no_key_could_meet_stop_the_application() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec![];
        assert!(check_settings(&config).is_err());

        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["ES512".into()];
        assert!(check_settings(&config).is_err());

        let mut config = KeyringConfig::default();
        config.webauthn.security_keys = Some(KeyProfile {
            aaguids: Some(vec!["2fc0579f-8113-47ea-b116-bb5a8db9202a".into()]),
            ..KeyProfile::security_keys()
        });
        assert!(check_settings(&config).is_err());

        let mut config = KeyringConfig::default();
        config.webauthn.attestation_roots = vec!["not a certificate".into()];
        assert!(check_settings(&config).is_err());

        assert!(check_settings(&KeyringConfig::default()).is_ok());
    }

    #[test]
    fn ml_dsa_isnt_offered_where_attestation_is_required() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec![
            "ML-DSA-65".into(),
            "ES256".into(),
            "EdDSA".into(),
            "ML-DSA-44".into(),
        ];

        assert_eq!(
            offered_to(&config, &KeyProfile::security_keys()),
            [-49, -7, -8, -48]
        );
        assert_eq!(
            offered_to(
                &config,
                &KeyProfile {
                    require_attestation: true,
                    ..KeyProfile::security_keys()
                }
            ),
            [-7, -8]
        );
    }

    #[test]
    fn attestation_with_only_ml_dsa_listed_stops_the_application() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["ML-DSA-65".into()];
        config.webauthn.security_keys = Some(KeyProfile {
            require_attestation: true,
            ..KeyProfile::security_keys()
        });

        assert!(
            check_settings(&config)
                .unwrap_err()
                .to_string()
                .contains("the only algorithms listed are ML-DSA")
        );

        config.webauthn.algorithms.push("EdDSA".into());
        assert!(check_settings(&config).is_ok());

        // A factor that doesn't add keys asks nothing of them.
        config.webauthn.algorithms = vec!["ML-DSA-65".into()];
        config.webauthn.security_keys = None;
        assert!(check_settings(&config).is_ok());
    }

    #[test]
    fn an_attestation_object_without_a_statement_is_refused() {
        let object = |statement: Option<Cbor>| {
            let mut object = BTreeMap::new();
            object.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
            object.insert(Cbor::Text("authData".into()), Cbor::Bytes(vec![0; 37]));
            if let Some(statement) = statement {
                object.insert(Cbor::Text("attStmt".into()), statement);
            }
            serde_cbor_2::to_vec(&Cbor::Map(object)).unwrap()
        };

        assert!(Statement::read(&object(Some(Cbor::Map(BTreeMap::new())))).is_some());
        assert!(Statement::read(&object(None)).is_none());
        assert!(Statement::read(&object(Some(Cbor::Null))).is_none());
        assert!(Statement::read(&object(Some(Cbor::Array(Vec::new())))).is_none());
    }

    // Made with OpenSSL, good until 2126, for tests alone: a P-256 root, an
    // attestation certificate with a 1024-bit RSA key it signed, and a
    // 1024-bit RSA intermediate it signed, which signed an attestation
    // certificate with a P-256 key. Every signature is over SHA-256.
    const CHAIN_ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIB7DCCAZGgAwIBAgIUSzfb/5k+PRP6wO5ZNXv3vgKbkpgwCgYIKoZIzj0EAwIw\nQjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgQ2hhaW4xGzAZBgNVBAMM\nEktleXJpbmcgQ2hhaW4gUm9vdDAgFw0yNjEyMDIwMDI2NTVaGA8yMTI2MTEwODAw\nMjY1NVowQjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgQ2hhaW4xGzAZ\nBgNVBAMMEktleXJpbmcgQ2hhaW4gUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABJRLBa8lrmHKlhgkVS4pleQSlPtsKwlvTm0XqROYbOPPDOhxdjt2CWLNKLWM\n9IjLLLd982E+N/qoTmjuRbq9Jj+jYzBhMB0GA1UdDgQWBBRYGgUjTUWkb/JTXsbj\nOd8PqdKw2TAfBgNVHSMEGDAWgBRYGgUjTUWkb/JTXsbjOd8PqdKw2TAPBgNVHRMB\nAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNJADBGAiEAzZNj\njinEFl7m0/xeOFfU5Aorl/K2FxneM9fsZw2DjOoCIQDVkAbBg5G9Tt7LJmnwOm5w\nLIDw8T/L9f5irJK3ibK0ZA==\n-----END CERTIFICATE-----";
    const RSA_LEAF: &str = "MIICQDCCAeWgAwIBAgIUG20ai4/OoklO1Ts5YI3yx0ViBVIwCgYIKoZIzj0EAwIwQjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgQ2hhaW4xGzAZBgNVBAMMEktleXJpbmcgQ2hhaW4gUm9vdDAgFw0yNjEyMDIwMDI2NTVaGA8yMTI2MTEwODAwMjY1NVowYjELMAkGA1UEBhMCVVMxFTATBgNVBAoMDEtleXJpbmcgVGVzdDEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEYMBYGA1UEAwwPS2V5cmluZyBSU0EgS2V5MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC296/6glgVP6eTWyNn/NYRAvuK2AOYepZqudOkfH0o1iubEIji+KW4g0YzPvYkVNjaQenDRU1oq8kUka+iRrDdxtkOcz9n+s1bn8DX+PrMGVMBjyH2ERu6QZa3r747ntQtA7WbFu+TTwF913tH7/mocNV83Pz+QvwZCp8ZpnWaYwIDAQABo1AwTjAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBSseE0IRS547PjNyeGi5KQzlbiNlzAfBgNVHSMEGDAWgBRYGgUjTUWkb/JTXsbjOd8PqdKw2TAKBggqhkjOPQQDAgNJADBGAiEA7y3q85N+u0GT5v59D8ApEfL7iHqOoQXjfB29C3qRaPECIQCDJ2GVDv7klF4SIdFaSQ7sMQngRgwAm/BOIqxS2o3sMg==";
    const SHORT_INTERMEDIATE: &str = "MIICOTCCAeCgAwIBAgIUG20ai4/OoklO1Ts5YI3yx0ViBVMwCgYIKoZIzj0EAwIwQjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgQ2hhaW4xGzAZBgNVBAMMEktleXJpbmcgQ2hhaW4gUm9vdDAgFw0yNjEyMDIwMDI2NTVaGA8yMTI2MTEwODAwMjY1NVowSjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgQ2hhaW4xIzAhBgNVBAMMGktleXJpbmcgU2hvcnQgSW50ZXJtZWRpYXRlMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCt1chKDI7szedEend1tlVctxE+bE4GEc9OqrYTG0so1yjDHHIA8YcGmGE7NRzeyMU0pNXgSQRECPZVavM9glA1MNmoi4NnCUpMIPwuNw0qtwVRPGYhH+uPfh6qe59VoTl3D97h6+dnhiRwOUmRn0hWhAB8feYVT/EjEjZyL9OMKwIDAQABo2MwYTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUpUGKfdJ/spooxe3cL4X8dL74FeIwHwYDVR0jBBgwFoAUWBoFI01FpG/yU17G4znfD6nSsNkwCgYIKoZIzj0EAwIDRwAwRAIgFAejY24rU/YeCV68RwqwxxMTM7kP0Pwum0Ika4+bS34CID452IbIBWu8xnmM1LPcM+4qhtmI1/uAsxraZgP6m/nF";
    const CHAINED_LEAF: &str = "MIICRDCCAa2gAwIBAgIUfILH4fAYz8KPZlmBUUFfWEquvCowDQYJKoZIhvcNAQELBQAwSjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgQ2hhaW4xIzAhBgNVBAMMGktleXJpbmcgU2hvcnQgSW50ZXJtZWRpYXRlMCAXDTI2MTIwMjAwMjY1NVoYDzIxMjYxMTA4MDAyNjU1WjBmMQswCQYDVQQGEwJVUzEVMBMGA1UECgwMS2V5cmluZyBUZXN0MSIwIAYDVQQLDBlBdXRoZW50aWNhdG9yIEF0dGVzdGF0aW9uMRwwGgYDVQQDDBNLZXlyaW5nIENoYWluZWQgS2V5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETZcbt1UqN5nQFeQku5u2Kxz4iWuLj/xKrRqcKo1+skS9MLP6eM4Jabnr/Xa4Oi+8NkqOcH6uiH6A7DGdIiv0XaNQME4wDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUCeQo64uRA2sbvzZtzKAZtbghT2cwHwYDVR0jBBgwFoAUpUGKfdJ/spooxe3cL4X8dL74FeIwDQYJKoZIhvcNAQELBQADgYEAEgbHdpyoFnDq/8MOHgH+HcCrAne5Jyi7wqqGmDU3phmjORuRYd6fzWeNGlAjB4Ufziig2Lv++BYOWegwg7O13YtV1gI3LkAlBI9mJQxEz09MzZ4ub3fENpDqy8RmPtg6Q7ApaLyjjhVl+KqIbyeBP3k53BLZy5jF6Dg3N0fs5Ao=";

    fn der(base64: &str) -> Vec<u8> {
        STANDARD.decode(base64).unwrap()
    }

    #[test]
    fn a_short_rsa_key_on_the_attestation_certificate_itself_is_not_sized() {
        // As the PHP package's path validation: only keys that signed a
        // certificate are sized, and this one signed only the statement.
        assert!(hardened_chain(&[der(RSA_LEAF)], &[CHAIN_ROOT.to_owned()]));
    }

    #[test]
    fn a_short_rsa_key_that_signed_a_certificate_refuses_the_chain() {
        assert!(!hardened_chain(
            &[der(CHAINED_LEAF), der(SHORT_INTERMEDIATE)],
            &[CHAIN_ROOT.to_owned()]
        ));
    }

    #[test]
    fn a_short_rsa_root_refuses_only_the_chain_it_signed() {
        // A root by another name signed nothing here.
        assert!(hardened_chain(
            &[der(RSA_LEAF)],
            &[CHAIN_ROOT.to_owned(), SHORT_RSA_ROOT.to_owned()]
        ));
    }

    // The 1024-bit RSA root in the integration tests' fixtures.
    const SHORT_RSA_ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIICcjCCAdugAwIBAgIURVC3Y6dc3LHVRElyXUlgbJw9A7wwDQYJKoZIhvcNAQEL\nBQAwQjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgU2hvcnQxGzAZBgNV\nBAMMEktleXJpbmcgU2hvcnQgUm9vdDAgFw0yNjEyMDEyMjAwNThaGA8yMTI2MTEw\nNzIyMDA1OFowQjELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUtleXJpbmcgU2hvcnQx\nGzAZBgNVBAMMEktleXJpbmcgU2hvcnQgUm9vdDCBnzANBgkqhkiG9w0BAQEFAAOB\njQAwgYkCgYEAwpoBIw1TY9mzo0SyXdK/IrQb7BADeqwGzMfmu/XXQW+LtGNzXDpW\n7FrnTUyN3eReaEKoavHyTG8IR3nKqpDf/rsUbfaVSWJkFUV/ToZ9vJKNoNbO/X/L\nR7XLwOn0R6cKdQ8b4AHp5VnoB7tgKunHK+/PQwMMuXBAp56Txo/ph8sCAwEAAaNj\nMGEwHQYDVR0OBBYEFAgjIga/kzfQJZIailnMNhNgjOIqMB8GA1UdIwQYMBaAFAgj\nIga/kzfQJZIailnMNhNgjOIqMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD\nAgEGMA0GCSqGSIb3DQEBCwUAA4GBAKbSPaMEfubQnGVmfI1u1rnbRkOsNSJ2Bv+6\nMu0UUx+2lhb/qUrwLQbRuq4SsqrUOYXqUDked4vhOVLdcFP6sOJ8Y9TuCunRgMEy\ngA48uV827K+BY5iOTapAdEzCI76oHZczTaiyVrIYlcWz3aO+yp5Wy4Bjv9Rs1F3s\nN1p5lWI9\n-----END CERTIFICATE-----";

    #[test]
    fn a_leaf_listed_as_a_root_is_its_own_root() {
        let leaf = der(RSA_LEAF);

        assert!(listed_as_its_own_root(
            std::slice::from_ref(&leaf),
            &[CHAIN_ROOT.to_owned(), pem(&leaf)]
        ));
        // Only alone: a chain sent with it is checked as a chain.
        assert!(!listed_as_its_own_root(
            &[leaf.clone(), der(SHORT_INTERMEDIATE)],
            &[pem(&leaf)]
        ));
        assert!(!listed_as_its_own_root(&[leaf], &[CHAIN_ROOT.to_owned()]));
    }
}
