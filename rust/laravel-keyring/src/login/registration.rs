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
        if !profile.require_attestation && !statement.empty {
            return Registration::Invalid;
        }

        // Validate the registration ceremony and Ed25519 key before parsing
        // X.509 certificates or querying TrustsAuthenticators.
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

        if profile.require_attestation
            && !verify_packed_attestation(
                config,
                profile,
                &statement,
                &data,
                &answer.response.client_data_json,
            )
        {
            return Registration::NotAccepted;
        }

        (URL_SAFE_NO_PAD.encode(&made.credential_id), made.counter)
    } else if profile.require_attestation
        && statement.format == "packed"
        && statement.algorithm == Some(ed_dsa::ALGORITHM)
    {
        // webauthn-rs-core 0.6.2 can't verify Ed25519 leaf signatures in
        // `packed` attestation statements, even when the credential key itself
        // is ES256 or RS256. Validate the credential here and verify the
        // `packed` statement via `ed_dsa::verify_x509`.
        let Some(challenge) = decode(&options.challenge) else {
            return Registration::Invalid;
        };
        let Some(made) = ml_dsa::check_registration(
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
            &excluded(&options),
        ) else {
            return refused();
        };

        let Ok(cose_value) = serde_cbor_2::from_slice::<Cbor>(&data.public_key) else {
            return refused();
        };
        let Ok(cred) = webauthn_rs_core::proto::COSEKey::try_from(&cose_value) else {
            return refused();
        };
        if !algorithms(config).contains(&cred.type_) {
            return refused();
        }
        if let COSEKeyType::RSA(rsa) = &cred.key
            && rsa_bits(&rsa.n) < config.webauthn.minimum_rsa_bits.max(2048)
        {
            return refused();
        }

        if !verify_packed_attestation(
            config,
            profile,
            &statement,
            &data,
            &answer.response.client_data_json,
        ) {
            return Registration::NotAccepted;
        }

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

const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const SECP256R1: &str = "1.2.840.10045.3.1.7";
const SECP384R1: &str = "1.3.132.0.34";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const SHA256_WITH_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.11";
const SHA384_WITH_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.12";
const SHA512_WITH_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.13";
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const FIDO_AAGUID_OID: &str = "1.3.6.1.4.1.45724.1.1.4";

/// WebAuthn §8.2 step 2: `attStmt.alg` must match the leaf certificate's
/// SubjectPublicKeyInfo algorithm and parameters before verifying `sig`.
fn packed_alg_matches_spki(alg: i128, cert: &x509_parser::prelude::X509Certificate<'_>) -> bool {
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    let params = spki.algorithm.parameters.as_ref();

    match alg {
        ed_dsa::ALGORITHM => oid == ed_dsa::ED25519_OID && params.is_none(),
        -7 => {
            oid == ID_EC_PUBLIC_KEY
                && params.is_some_and(|p| {
                    p.as_oid()
                        .ok()
                        .is_some_and(|curve| curve.to_id_string() == SECP256R1)
                })
        }
        -35 => {
            oid == ID_EC_PUBLIC_KEY
                && params.is_some_and(|p| {
                    p.as_oid()
                        .ok()
                        .is_some_and(|curve| curve.to_id_string() == SECP384R1)
                })
        }
        -257 => {
            (oid == RSA_ENCRYPTION || oid == SHA256_WITH_RSA_ENCRYPTION)
                && params.is_none_or(|p| p.as_null().is_ok())
        }
        _ => false,
    }
}

/// Hardened `id-fido-gen-ce-aaguid` (1.3.6.1.4.1.45724.1.1.4) check directly
/// on the leaf's extensions: refuse duplicates, refuse critical, and require
/// an exact 16-byte DER OCTET STRING with no trailing bytes matching `expected`.
fn check_packed_aaguid_extension(
    cert: &x509_parser::prelude::X509Certificate<'_>,
    expected: &[u8; 16],
) -> bool {
    let mut seen = false;

    for ext in cert.extensions() {
        if ext.oid.to_id_string() != FIDO_AAGUID_OID {
            continue;
        }
        if seen || ext.critical {
            return false;
        }
        seen = true;

        if ext.value.len() != 18 || ext.value[0] != 0x04 || ext.value[1] != 0x10 {
            return false;
        }
        if &ext.value[2..] != expected {
            return false;
        }
    }

    true
}

/// Verify a `packed` attestation statement checked outside webauthn-rs-core
/// (Ed25519 credential keys, or non-Ed25519 credential keys attested by an
/// Ed25519 leaf cert): `x5c` with `attStmt.alg` bound to the leaf's SPKI,
/// valid signature over `authData || sha256(clientDataJSON)`, WebAuthn §8.2.1
/// certificate requirements, hardened AAGUID extension check, and a trusted
/// chain.
fn verify_packed_attestation(
    config: &KeyringConfig,
    profile: &KeyProfile,
    statement: &Statement,
    data: &AuthenticatorData,
    client_data: &[u8],
) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};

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

    let Ok((rem, parsed_leaf)) = X509Certificate::from_der(&statement.certificates[0]) else {
        return false;
    };
    if !rem.is_empty() || !packed_alg_matches_spki(alg, &parsed_leaf) {
        return false;
    }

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
    if !check_packed_aaguid_extension(&parsed_leaf, data.aaguid.as_bytes()) {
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
    use x509_parser::prelude::{FromDer, X509Certificate};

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

    if statement.format == "packed" {
        let Ok((rem, parsed_leaf)) = X509Certificate::from_der(&statement.certificates[0]) else {
            return false;
        };
        if !rem.is_empty()
            || !statement
                .algorithm
                .is_some_and(|alg| packed_alg_matches_spki(alg, &parsed_leaf))
            || !check_packed_aaguid_extension(&parsed_leaf, data.aaguid.as_bytes())
        {
            return false;
        }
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

    let now_secs = super::unix_now();

    // crypto-glue 0.2.3 does not implement Ed25519 X.509 certificate signature
    // verification, so chains containing an Ed25519 issuer are verified here
    // under the exact same X509Store + hardened_chain rules.
    if chain_uses_ed25519(&statement.certificates) {
        return verify_chain_with_ed25519(&statement.certificates, &trusted, now_secs);
    }

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(now_secs).unwrap_or(0));

    webauthn_rs_core::attestation::verify_attestation_ca_chain(attestation, &roots, now)
        .is_ok_and(|root| root.is_some())
}

/// Whether any certificate in the chain was signed with Ed25519 (`1.3.101.112`).
fn chain_uses_ed25519(certificates: &[Vec<u8>]) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};

    certificates.iter().any(|der| {
        X509Certificate::from_der(der).is_ok_and(|(rem, cert)| {
            rem.is_empty()
                && cert.signature_algorithm.algorithm.to_id_string() == ed_dsa::ED25519_OID
        })
    })
}

/// Hardened X.509 chain verification for attestation chains containing one or
/// more Ed25519 issuers, enforcing the exact same rules as crypto-glue's
/// `X509Store` plus [`hardened_chain`].
fn verify_chain_with_ed25519(certificates: &[Vec<u8>], trusted: &[String], now_secs: i64) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};

    if certificates.is_empty() {
        return false;
    }

    let mut sent = Vec::with_capacity(certificates.len());
    for der in certificates {
        let Ok((rem, cert)) = X509Certificate::from_der(der) else {
            return false;
        };
        if !rem.is_empty() {
            return false;
        }
        sent.push(cert);
    }

    let leaf = &sent[0];
    // Leaf: valid time window, not a CA, and digitalSignature if KeyUsage is present.
    if now_secs < leaf.validity().not_before.timestamp()
        || now_secs > leaf.validity().not_after.timestamp()
    {
        return false;
    }
    match leaf.basic_constraints() {
        Ok(Some(ext)) if ext.value.ca => return false,
        Ok(_) => {}
        Err(_) => return false,
    }
    match leaf.key_usage() {
        Ok(Some(ext)) if !ext.value.digital_signature() => return false,
        Ok(_) => {}
        Err(_) => return false,
    }

    // Walk intermediates: certificates[0] <- certificates[1] <- ...
    let mut current = &sent[0];
    let mut path_length: u32 = 0;

    for (inter_der, inter) in certificates[1..].iter().zip(sent[1..].iter()) {
        if !validate_chain_pair(current, inter_der, inter, now_secs, path_length) {
            return false;
        }
        current = inter;
        let Some(next_length) = path_length.checked_add(1) else {
            return false;
        };
        path_length = next_length;
    }

    // Locate a trusted root with exact raw DN match that validates the topmost cert.
    trusted.iter().any(|root_pem| {
        let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(root_pem.as_bytes()) else {
            return false;
        };
        let Ok((rem, root)) = X509Certificate::from_der(&pem.contents) else {
            return false;
        };
        if !rem.is_empty() {
            return false;
        }

        validate_chain_pair(current, &pem.contents, &root, now_secs, path_length)
    })
}

/// Validate one `(child, authority)` link in an X.509 attestation chain:
/// exact raw DN match, authority `BasicConstraints` (`CA:TRUE` + `pathlen`),
/// authority `KeyUsage` (`keyCertSign`), authority validity window, hardened
/// signature algorithm and RSA key size >= 2048, and cryptographic signature
/// verification over `child`'s raw DER `tbsCertificate`.
fn validate_chain_pair(
    child: &x509_parser::prelude::X509Certificate<'_>,
    authority_der: &[u8],
    authority: &x509_parser::prelude::X509Certificate<'_>,
    now_secs: i64,
    path_length: u32,
) -> bool {
    use x509_parser::public_key::PublicKey;

    if authority.subject().as_raw() != child.issuer().as_raw() {
        return false;
    }

    let Ok(Some(bc)) = authority.basic_constraints() else {
        return false;
    };
    if !bc.value.ca {
        return false;
    }
    if let Some(ca_pathlen) = bc.value.path_len_constraint
        && path_length > ca_pathlen
    {
        return false;
    }

    let Ok(Some(ku)) = authority.key_usage() else {
        return false;
    };
    if !ku.value.key_cert_sign() {
        return false;
    }

    if now_secs < authority.validity().not_before.timestamp()
        || now_secs > authority.validity().not_after.timestamp()
    {
        return false;
    }

    if matches!(
        authority.public_key().parsed(),
        Ok(PublicKey::RSA(key)) if key.key_size() < HARDENED_RSA_BITS
    ) {
        return false;
    }

    let sig_oid = child.signature_algorithm.algorithm.to_id_string();
    if !HARDENED_SIGNATURES.contains(&sig_oid.as_str())
        || child.signature_algorithm != child.tbs_certificate.signature
        || child.signature_value.unused_bits != 0
    {
        return false;
    }

    let tbs_raw = child.tbs_certificate.as_ref();
    let sig_bytes = child.signature_value.as_ref();

    if sig_oid == ed_dsa::ED25519_OID {
        if child.signature_algorithm.parameters.is_some() {
            return false;
        }
        return ed_dsa::verify_x509(authority_der, tbs_raw, sig_bytes);
    }

    verify_non_ed25519_issuer_signature(&sig_oid, authority_der, authority, tbs_raw, sig_bytes)
}

/// Verify an ECDSA or RSA issuer's signature over `tbs_raw` in a mixed chain
/// that also contains an Ed25519 issuer.
fn verify_non_ed25519_issuer_signature(
    sig_oid: &str,
    authority_der: &[u8],
    authority: &x509_parser::prelude::X509Certificate<'_>,
    tbs_raw: &[u8],
    sig_bytes: &[u8],
) -> bool {
    let spki = authority.public_key();
    let spki_oid = spki.algorithm.algorithm.to_id_string();
    let spki_params = spki.algorithm.parameters.as_ref();
    let spki_curve = spki_params.and_then(|p| p.as_oid().ok().map(|o| o.to_id_string()));
    let rsa_params_ok = spki_params.is_none_or(|p| p.as_null().is_ok());

    match (sig_oid, spki_oid.as_str(), spki_curve.as_deref()) {
        (ECDSA_WITH_SHA256, ID_EC_PUBLIC_KEY, Some(SECP256R1))
        | (ECDSA_WITH_SHA384, ID_EC_PUBLIC_KEY, Some(SECP384R1)) => {
            verify_with_webauthn_x509(authority_der, tbs_raw, sig_bytes)
        }
        (SHA256_WITH_RSA_ENCRYPTION, RSA_ENCRYPTION | SHA256_WITH_RSA_ENCRYPTION, None)
            if rsa_params_ok =>
        {
            verify_with_webauthn_x509(authority_der, tbs_raw, sig_bytes)
        }
        (SHA384_WITH_RSA_ENCRYPTION, RSA_ENCRYPTION, None) if rsa_params_ok => {
            verify_rsa_pkcs1(authority, tbs_raw, sig_bytes, true)
        }
        (SHA512_WITH_RSA_ENCRYPTION, RSA_ENCRYPTION, None) if rsa_params_ok => {
            verify_rsa_pkcs1(authority, tbs_raw, sig_bytes, false)
        }
        _ => false,
    }
}

fn verify_with_webauthn_x509(authority_der: &[u8], tbs_raw: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(ParsedAttestationData::Basic(certs)) =
        ParsedAttestationData::try_from(SerialisableAttestationData::Basic(vec![
            authority_der.to_vec(),
        ]))
    else {
        return false;
    };
    let Some(cert) = certs.first() else {
        return false;
    };

    webauthn_rs_core::crypto::verify_signature(cert, sig_bytes, tbs_raw).ok() == Some(true)
}

fn verify_rsa_pkcs1(
    authority: &x509_parser::prelude::X509Certificate<'_>,
    tbs_raw: &[u8],
    sig_bytes: &[u8],
    sha384: bool,
) -> bool {
    use rsa::signature::Verifier;
    use x509_parser::public_key::PublicKey;

    let Ok(PublicKey::RSA(rsa_key)) = authority.public_key().parsed() else {
        return false;
    };
    if rsa_key.key_size() < HARDENED_RSA_BITS {
        return false;
    }
    let n = rsa::BoxedUint::from_be_slice_vartime(rsa_key.modulus);
    let e = rsa::BoxedUint::from_be_slice_vartime(rsa_key.exponent);
    let Ok(public) = rsa::PublicKey::new(n, e) else {
        return false;
    };
    let Ok(signature) = rsa::pkcs1v15::Signature::try_from(sig_bytes) else {
        return false;
    };

    if sha384 {
        rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(public)
            .verify(tbs_raw, &signature)
            .is_ok()
    } else {
        rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(public)
            .verify(tbs_raw, &signature)
            .is_ok()
    }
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
        let Ok((rem, certificate)) = X509Certificate::from_der(der) else {
            return false;
        };
        if !rem.is_empty() {
            return false;
        }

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

    mod ed25519_attestation_tests {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
        use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey};

        use super::*;
        use crate::config::TrustsAuthenticators;
        use crate::login::unix_now;

        const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
        const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        const OID_EC_PUBKEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        const OID_C: &[u8] = &[0x55, 0x04, 0x06];
        const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
        const OID_OU: &[u8] = &[0x55, 0x04, 0x0b];
        const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
        const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
        const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f];
        const OID_AAGUID: &[u8] = &[
            0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xe5, 0x1c, 0x01, 0x01, 0x04,
        ];

        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 0x80 {
                out.push(content.len() as u8);
            } else {
                let len_bytes: Vec<u8> = content
                    .len()
                    .to_be_bytes()
                    .into_iter()
                    .skip_while(|&b| b == 0)
                    .collect();
                out.push(0x80 | len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
            }
            out.extend_from_slice(content);
            out
        }

        fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
            tlv(0x30, &parts.concat())
        }

        fn oid(bytes: &[u8]) -> Vec<u8> {
            tlv(0x06, bytes)
        }

        fn bit_string(bytes: &[u8]) -> Vec<u8> {
            let mut out = vec![0];
            out.extend_from_slice(bytes);
            tlv(0x03, &out)
        }

        fn dn(cn: &str) -> Vec<u8> {
            let attr =
                |k: &[u8], tag: u8, v: &str| tlv(0x31, &seq(&[oid(k), tlv(tag, v.as_bytes())]));
            seq(&[
                attr(OID_C, 0x13, "US"),
                attr(OID_O, 0x0c, "Keyring"),
                attr(OID_OU, 0x0c, "Authenticator Attestation"),
                attr(OID_CN, 0x0c, cn),
            ])
        }

        fn ext(k: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
            let mut fields = vec![oid(k)];
            if critical {
                fields.push(tlv(0x01, &[0xff]));
            }
            fields.push(tlv(0x04, value));
            seq(&fields)
        }

        fn time_der(seconds: i64) -> Vec<u8> {
            let at = laravel::time::Timestamp::from_second(seconds).unwrap_or_default();
            if at.strftime("%Y").to_string().as_str() < "2050" {
                tlv(0x17, at.strftime("%y%m%d%H%M%SZ").to_string().as_bytes())
            } else {
                tlv(0x18, at.strftime("%Y%m%d%H%M%SZ").to_string().as_bytes())
            }
        }

        enum Key {
            Ed(EdSigningKey),
            P256(P256SigningKey),
        }

        impl Key {
            fn spki(&self) -> Vec<u8> {
                match self {
                    Self::Ed(k) => seq(&[
                        seq(&[oid(OID_ED25519)]),
                        bit_string(&k.verifying_key().to_bytes()),
                    ]),
                    Self::P256(k) => seq(&[
                        seq(&[oid(OID_EC_PUBKEY), oid(OID_P256)]),
                        bit_string(k.verifying_key().to_sec1_point(false).as_bytes()),
                    ]),
                }
            }

            fn sig_alg(&self) -> Vec<u8> {
                match self {
                    Self::Ed(_) => seq(&[oid(OID_ED25519)]),
                    Self::P256(_) => seq(&[oid(OID_ECDSA_SHA256)]),
                }
            }

            fn sign(&self, data: &[u8]) -> Vec<u8> {
                match self {
                    Self::Ed(k) => k.sign(data).to_bytes().to_vec(),
                    Self::P256(k) => {
                        let sig: P256Sig = k.sign(data);
                        sig.to_der().as_bytes().to_vec()
                    }
                }
            }

            fn cose_alg(&self) -> i128 {
                match self {
                    Self::Ed(_) => ed_dsa::ALGORITHM,
                    Self::P256(_) => -7,
                }
            }
        }

        struct CertSpec<'a> {
            subject: &'a str,
            issuer: &'a str,
            subject_key: &'a Key,
            issuer_key: &'a Key,
            not_before: i64,
            not_after: i64,
            basic_constraints: Option<(bool, Option<u8>)>,
            key_usage: Option<&'a [u8]>,
            extra_extensions: Vec<Vec<u8>>,
        }

        fn build_cert(spec: &CertSpec<'_>) -> Vec<u8> {
            let mut exts = Vec::new();
            if let Some((ca, pathlen)) = spec.basic_constraints {
                let mut fields = Vec::new();
                if ca {
                    fields.push(tlv(0x01, &[0xff]));
                    if let Some(pl) = pathlen {
                        fields.push(tlv(0x02, &[pl]));
                    }
                }
                exts.push(ext(OID_BC, true, &seq(&fields)));
            }
            if let Some(ku) = spec.key_usage {
                exts.push(ext(OID_KU, true, &tlv(0x03, ku)));
            }
            exts.extend(spec.extra_extensions.iter().cloned());

            let sig_alg = spec.issuer_key.sig_alg();
            let mut tbs_parts = vec![
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                sig_alg.clone(),
                dn(spec.issuer),
                seq(&[time_der(spec.not_before), time_der(spec.not_after)]),
                dn(spec.subject),
                spec.subject_key.spki(),
            ];
            if !exts.is_empty() {
                tbs_parts.push(tlv(0xa3, &seq(&exts)));
            }
            let tbs = seq(&tbs_parts);
            let sig = spec.issuer_key.sign(&tbs);
            seq(&[tbs, sig_alg, bit_string(&sig)])
        }

        /// `digitalSignature` (bit 0 = 0x80, 7 unused bits).
        const KU_DIGITAL_SIGNATURE: &[u8] = &[0x07, 0x80];
        /// `keyEncipherment` only (bit 2 = 0x20, 5 unused bits) — lacks `digitalSignature`.
        const KU_KEY_ENCIPHERMENT: &[u8] = &[0x05, 0x20];
        /// `keyCertSign` (bit 5 = 0x04, 2 unused bits).
        const KU_KEY_CERT_SIGN: &[u8] = &[0x02, 0x04];

        fn test_config(roots: Vec<String>) -> KeyringConfig {
            let mut config = KeyringConfig::default();
            config.webauthn.origins = vec!["https://keyring.test".into()];
            config.webauthn.relying_party_id = Some("keyring.test".into());
            config.webauthn.attestation_roots = roots;
            config
        }

        fn attested_profile() -> KeyProfile {
            KeyProfile {
                require_attestation: true,
                ..KeyProfile::passkeys()
            }
        }

        fn ed25519_cose(seed: u8) -> Vec<u8> {
            let key = EdSigningKey::from_bytes(&[seed; 32]);
            let mut map = BTreeMap::new();
            map.insert(Cbor::Integer(1), Cbor::Integer(1));
            map.insert(Cbor::Integer(3), Cbor::Integer(-8));
            map.insert(Cbor::Integer(-1), Cbor::Integer(6));
            map.insert(
                Cbor::Integer(-2),
                Cbor::Bytes(key.verifying_key().to_bytes().to_vec()),
            );
            serde_cbor_2::to_vec(&Cbor::Map(map)).unwrap()
        }

        fn es256_cose(seed: u8) -> Vec<u8> {
            let key = P256SigningKey::from_slice(&[seed; 32]).unwrap();
            let point = key.verifying_key().to_sec1_point(false);
            let bytes = point.as_bytes();
            let mut map = BTreeMap::new();
            map.insert(Cbor::Integer(1), Cbor::Integer(2));
            map.insert(Cbor::Integer(3), Cbor::Integer(-7));
            map.insert(Cbor::Integer(-1), Cbor::Integer(1));
            map.insert(Cbor::Integer(-2), Cbor::Bytes(bytes[1..33].to_vec()));
            map.insert(Cbor::Integer(-3), Cbor::Bytes(bytes[33..65].to_vec()));
            serde_cbor_2::to_vec(&Cbor::Map(map)).unwrap()
        }

        fn make_packed_registration(
            cred_cose: &[u8],
            aaguid: [u8; 16],
            leaf_key: &Key,
            alg_override: Option<i128>,
            x5c: Vec<Vec<u8>>,
            challenge_override: Option<&[u8]>,
        ) -> (Value, String) {
            let cred_id = vec![0xaa; 16];
            let challenge = vec![0xbb; 32];
            let options = serde_json::to_string(&CreationOptions {
                challenge: URL_SAFE_NO_PAD.encode(&challenge),
                timeout: 60_000,
                rp: json!({ "id": "keyring.test", "name": "keyring.test" }),
                user: UserEntity {
                    id: URL_SAFE_NO_PAD.encode(b"user-handle"),
                    name: "user@keyring.test".into(),
                    display_name: "User".into(),
                },
                pub_key_cred_params: vec![
                    json!({ "type": "public-key", "alg": -7 }),
                    json!({ "type": "public-key", "alg": -8 }),
                ],
                authenticator_selection: Map::new(),
                attestation: "direct".into(),
                exclude_credentials: vec![],
            })
            .unwrap();

            let client_data = serde_json::to_vec(&json!({
                "type": "webauthn.create",
                "challenge": URL_SAFE_NO_PAD.encode(challenge_override.unwrap_or(&challenge)),
                "origin": "https://keyring.test",
                "crossOrigin": false,
            }))
            .unwrap();

            let mut auth_data = Sha256::digest(b"keyring.test").to_vec();
            auth_data.push(0x01 | 0x04 | 0x40);
            auth_data.extend_from_slice(&1_u32.to_be_bytes());
            auth_data.extend_from_slice(&aaguid);
            auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
            auth_data.extend_from_slice(&cred_id);
            auth_data.extend_from_slice(cred_cose);

            let signed = [
                auth_data.as_slice(),
                Sha256::digest(&client_data).as_slice(),
            ]
            .concat();
            let sig = leaf_key.sign(&signed);

            let mut stmt = BTreeMap::new();
            stmt.insert(
                Cbor::Text("alg".into()),
                Cbor::Integer(alg_override.unwrap_or_else(|| leaf_key.cose_alg())),
            );
            stmt.insert(Cbor::Text("sig".into()), Cbor::Bytes(sig));
            stmt.insert(
                Cbor::Text("x5c".into()),
                Cbor::Array(x5c.into_iter().map(Cbor::Bytes).collect()),
            );

            let mut att_obj = BTreeMap::new();
            att_obj.insert(Cbor::Text("fmt".into()), Cbor::Text("packed".into()));
            att_obj.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth_data));
            att_obj.insert(Cbor::Text("attStmt".into()), Cbor::Map(stmt));
            let att_bytes = serde_cbor_2::to_vec(&Cbor::Map(att_obj)).unwrap();

            let id = URL_SAFE_NO_PAD.encode(&cred_id);
            let credential = json!({
                "id": id,
                "rawId": id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                    "attestationObject": URL_SAFE_NO_PAD.encode(&att_bytes),
                },
            });

            (credential, options)
        }

        fn test_app() -> laravel::Application {
            laravel::Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .create()
        }

        #[laravel::test(app = test_app)]
        async fn ed25519_leaf_and_ed25519_ca_chains_verify_and_enforce_x509_rules(
            _app: laravel::Application,
        ) {
            let now = unix_now();
            let past = now - 3600;
            let future = now + 86_400;
            let aaguid = [0x42; 16];

            let root_ed = Key::Ed(EdSigningKey::from_bytes(&[1; 32]));
            let inter_ed = Key::Ed(EdSigningKey::from_bytes(&[2; 32]));
            let leaf_ed = Key::Ed(EdSigningKey::from_bytes(&[3; 32]));
            let root_p256 = Key::P256(P256SigningKey::from_slice(&[4; 32]).unwrap());
            let inter_p256 = Key::P256(P256SigningKey::from_slice(&[5; 32]).unwrap());
            let leaf_p256 = Key::P256(P256SigningKey::from_slice(&[6; 32]).unwrap());

            let aaguid_ext = ext(OID_AAGUID, false, &tlv(0x04, &aaguid));

            let ed_root_cert = build_cert(&CertSpec {
                subject: "Ed25519 Root",
                issuer: "Ed25519 Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let ed_leaf_direct = build_cert(&CertSpec {
                subject: "Ed25519 Leaf",
                issuer: "Ed25519 Root",
                subject_key: &leaf_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![aaguid_ext.clone()],
            });

            let config = test_config(vec![pem(&ed_root_cert)]);
            assert!(check_settings(&config).is_ok());

            // 1. Ed25519 credential with Ed25519 leaf -> Ed25519 root passes.
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(10),
                aaguid,
                &leaf_ed,
                None,
                vec![ed_leaf_direct.clone()],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));

            // 2. ES256 credential with Ed25519 leaf (alg: -8) -> Ed25519 root passes!
            let (cred, opts) = make_packed_registration(
                &es256_cose(11),
                aaguid,
                &leaf_ed,
                None,
                vec![ed_leaf_direct.clone()],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));

            // 3. Ed25519 leaf -> Ed25519 intermediate -> Ed25519 root passes.
            let ed_inter = build_cert(&CertSpec {
                subject: "Ed25519 Inter",
                issuer: "Ed25519 Root",
                subject_key: &inter_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, Some(0))),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let ed_leaf_via_inter = build_cert(&CertSpec {
                subject: "Ed25519 Leaf",
                issuer: "Ed25519 Inter",
                subject_key: &leaf_ed,
                issuer_key: &inter_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![aaguid_ext.clone()],
            });
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(10),
                aaguid,
                &leaf_ed,
                None,
                vec![ed_leaf_via_inter.clone(), ed_inter.clone()],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));

            // 4. Mixed chain: Ed25519 leaf -> P-256 intermediate -> Ed25519 root passes.
            let p256_inter_by_ed_root = build_cert(&CertSpec {
                subject: "P256 Inter",
                issuer: "Ed25519 Root",
                subject_key: &inter_p256,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, Some(0))),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let ed_leaf_by_p256_inter = build_cert(&CertSpec {
                subject: "Ed25519 Leaf",
                issuer: "P256 Inter",
                subject_key: &leaf_ed,
                issuer_key: &inter_p256,
                not_before: past,
                not_after: future,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![aaguid_ext.clone()],
            });
            let (cred, opts) = make_packed_registration(
                &es256_cose(12),
                aaguid,
                &leaf_ed,
                None,
                vec![ed_leaf_by_p256_inter, p256_inter_by_ed_root],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));

            // 5. Mixed chain: P-256 leaf -> Ed25519 intermediate -> P-256 root passes.
            let p256_root_cert = build_cert(&CertSpec {
                subject: "P256 Root",
                issuer: "P256 Root",
                subject_key: &root_p256,
                issuer_key: &root_p256,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let ed_inter_by_p256_root = build_cert(&CertSpec {
                subject: "Ed25519 Inter",
                issuer: "P256 Root",
                subject_key: &inter_ed,
                issuer_key: &root_p256,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, Some(0))),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let p256_leaf_by_ed_inter = build_cert(&CertSpec {
                subject: "P256 Leaf",
                issuer: "Ed25519 Inter",
                subject_key: &leaf_p256,
                issuer_key: &inter_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![aaguid_ext.clone()],
            });
            let p256_root_cfg = test_config(vec![pem(&p256_root_cert)]);
            let (cred, opts) = make_packed_registration(
                &es256_cose(13),
                aaguid,
                &leaf_p256,
                None,
                vec![p256_leaf_by_ed_inter, ed_inter_by_p256_root],
                None,
            );
            assert!(matches!(
                register(&p256_root_cfg, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));

            // 6. Negative X.509 checks on Ed25519 chains:
            // (a) Expired leaf.
            let expired_leaf = build_cert(&CertSpec {
                subject: "Ed25519 Leaf",
                issuer: "Ed25519 Root",
                subject_key: &leaf_ed,
                issuer_key: &root_ed,
                not_before: past - 7200,
                not_after: past,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![aaguid_ext.clone()],
            });
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(10),
                aaguid,
                &leaf_ed,
                None,
                vec![expired_leaf],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));

            // (b) Leaf KeyUsage without digitalSignature.
            let bad_leaf_ku = build_cert(&CertSpec {
                subject: "Ed25519 Leaf",
                issuer: "Ed25519 Root",
                subject_key: &leaf_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_KEY_ENCIPHERMENT),
                extra_extensions: vec![aaguid_ext.clone()],
            });
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(10),
                aaguid,
                &leaf_ed,
                None,
                vec![bad_leaf_ku],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));

            // (c) Root with pathlen: 0 rejects an intermediate.
            let pathlen0_root = build_cert(&CertSpec {
                subject: "Ed25519 Root",
                issuer: "Ed25519 Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, Some(0))),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let pathlen0_cfg = test_config(vec![pem(&pathlen0_root)]);
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(10),
                aaguid,
                &leaf_ed,
                None,
                vec![ed_leaf_via_inter, ed_inter],
                None,
            );
            assert!(matches!(
                register(&pathlen0_cfg, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));

            // (d) Root without keyCertSign is rejected.
            let no_kcs_root = build_cert(&CertSpec {
                subject: "Ed25519 Root",
                issuer: "Ed25519 Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![],
            });
            let no_kcs_cfg = test_config(vec![pem(&no_kcs_root)]);
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(10),
                aaguid,
                &leaf_ed,
                None,
                vec![ed_leaf_direct],
                None,
            );
            assert!(matches!(
                register(&no_kcs_cfg, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));

            // (e) Root without CA:TRUE is rejected.
            let non_ca_root = build_cert(&CertSpec {
                subject: "Ed25519 Root",
                issuer: "Ed25519 Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: past,
                not_after: future,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let non_ca_cfg = test_config(vec![pem(&non_ca_root)]);
            assert!(matches!(
                register(&non_ca_cfg, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));
        }

        #[laravel::test(app = test_app)]
        async fn packed_attestation_rejects_alg_and_spki_mismatch(_app: laravel::Application) {
            let now = unix_now();
            let aaguid = [0x55; 16];
            let root_ed = Key::Ed(EdSigningKey::from_bytes(&[31; 32]));
            let leaf_ed = Key::Ed(EdSigningKey::from_bytes(&[32; 32]));
            let leaf_p256 = Key::P256(P256SigningKey::from_slice(&[33; 32]).unwrap());

            let root_cert = build_cert(&CertSpec {
                subject: "Root",
                issuer: "Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: now - 3600,
                not_after: now + 86_400,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let ed_leaf = build_cert(&CertSpec {
                subject: "Ed Leaf",
                issuer: "Root",
                subject_key: &leaf_ed,
                issuer_key: &root_ed,
                not_before: now - 3600,
                not_after: now + 86_400,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![],
            });
            let p256_leaf = build_cert(&CertSpec {
                subject: "P256 Leaf",
                issuer: "Root",
                subject_key: &leaf_p256,
                issuer_key: &root_ed,
                not_before: now - 3600,
                not_after: now + 86_400,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![],
            });
            let config = test_config(vec![pem(&root_cert)]);

            // P-256 leaf cert claiming alg -8, -35, -257, or -36 must be rejected.
            for wrong_alg in [ed_dsa::ALGORITHM, -35, -257, -36] {
                let (cred, opts) = make_packed_registration(
                    &ed25519_cose(40),
                    aaguid,
                    &leaf_p256,
                    Some(wrong_alg),
                    vec![p256_leaf.clone()],
                    None,
                );
                assert!(
                    matches!(
                        register(&config, &attested_profile(), &cred, &opts),
                        Registration::NotAccepted
                    ),
                    "P-256 leaf with alg {wrong_alg} should be rejected"
                );
            }

            // Ed25519 leaf cert claiming alg -7, -35, or -257 must be rejected.
            for wrong_alg in [-7, -35, -257] {
                let (cred, opts) = make_packed_registration(
                    &ed25519_cose(41),
                    aaguid,
                    &leaf_ed,
                    Some(wrong_alg),
                    vec![ed_leaf.clone()],
                    None,
                );
                assert!(
                    matches!(
                        register(&config, &attested_profile(), &cred, &opts),
                        Registration::NotAccepted
                    ),
                    "Ed25519 leaf with alg {wrong_alg} should be rejected"
                );
            }

            // Matching P-256 leaf (-7) and Ed25519 leaf (-8) succeed.
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(42),
                aaguid,
                &leaf_p256,
                Some(-7),
                vec![p256_leaf],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));
        }

        #[laravel::test(app = test_app)]
        async fn packed_attestation_rejects_duplicate_critical_and_trailing_aaguid_extension(
            _app: laravel::Application,
        ) {
            let now = unix_now();
            let aaguid = [0x77; 16];
            let root_ed = Key::Ed(EdSigningKey::from_bytes(&[51; 32]));
            let leaf_ed = Key::Ed(EdSigningKey::from_bytes(&[52; 32]));

            let root_cert = build_cert(&CertSpec {
                subject: "Root",
                issuer: "Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: now - 3600,
                not_after: now + 86_400,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let config = test_config(vec![pem(&root_cert)]);

            let make_leaf = |extra_extensions: Vec<Vec<u8>>| {
                build_cert(&CertSpec {
                    subject: "Leaf",
                    issuer: "Root",
                    subject_key: &leaf_ed,
                    issuer_key: &root_ed,
                    not_before: now - 3600,
                    not_after: now + 86_400,
                    basic_constraints: Some((false, None)),
                    key_usage: Some(KU_DIGITAL_SIGNATURE),
                    extra_extensions,
                })
            };

            let valid_ext = ext(OID_AAGUID, false, &tlv(0x04, &aaguid));
            let critical_ext = ext(OID_AAGUID, true, &tlv(0x04, &aaguid));
            let mut trailing_val = tlv(0x04, &aaguid);
            trailing_val.push(0x00);
            let trailing_ext = ext(OID_AAGUID, false, &trailing_val);

            // Baseline valid leaf passes.
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(53),
                aaguid,
                &leaf_ed,
                None,
                vec![make_leaf(vec![valid_ext.clone()])],
                None,
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));

            // Duplicate AAGUID extension, critical AAGUID extension, and trailing bytes are refused.
            for (what, exts) in [
                ("duplicate", vec![valid_ext.clone(), valid_ext]),
                ("critical", vec![critical_ext]),
                ("trailing bytes", vec![trailing_ext]),
            ] {
                let (cred, opts) = make_packed_registration(
                    &ed25519_cose(54),
                    aaguid,
                    &leaf_ed,
                    None,
                    vec![make_leaf(exts)],
                    None,
                );
                assert!(
                    matches!(
                        register(&config, &attested_profile(), &cred, &opts),
                        Registration::NotAccepted
                    ),
                    "{what} AAGUID extension should be rejected"
                );
            }
        }

        #[laravel::test(app = test_app)]
        async fn ed_dsa_registration_validates_ceremony_before_calling_trusts_authenticators(
            _app: laravel::Application,
        ) {
            #[derive(Debug)]
            struct CountingTrusts {
                calls: Arc<AtomicUsize>,
                root: String,
            }

            impl TrustsAuthenticators for CountingTrusts {
                fn roots(&self, _aaguid: &str) -> Vec<String> {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    vec![self.root.clone()]
                }
            }

            let now = unix_now();
            let aaguid = [0x99; 16];
            let root_ed = Key::Ed(EdSigningKey::from_bytes(&[61; 32]));
            let leaf_ed = Key::Ed(EdSigningKey::from_bytes(&[62; 32]));
            let root_cert = build_cert(&CertSpec {
                subject: "Root",
                issuer: "Root",
                subject_key: &root_ed,
                issuer_key: &root_ed,
                not_before: now - 3600,
                not_after: now + 86_400,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_KEY_CERT_SIGN),
                extra_extensions: vec![],
            });
            let leaf_cert = build_cert(&CertSpec {
                subject: "Leaf",
                issuer: "Root",
                subject_key: &leaf_ed,
                issuer_key: &root_ed,
                not_before: now - 3600,
                not_after: now + 86_400,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                extra_extensions: vec![],
            });

            let calls = Arc::new(AtomicUsize::new(0));
            let mut config = test_config(vec![]);
            config.webauthn.trusts = Some(Arc::new(CountingTrusts {
                calls: Arc::clone(&calls),
                root: pem(&root_cert),
            }));

            // Wrong challenge fails BEFORE TrustsAuthenticators::roots() is called.
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(63),
                aaguid,
                &leaf_ed,
                None,
                vec![leaf_cert.clone()],
                Some(&[0xcc; 32]),
            );
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Disallowed EdDSA fails BEFORE TrustsAuthenticators::roots() is called.
            let mut no_eddsa = config.clone();
            no_eddsa.webauthn.algorithms = vec!["ES256".into()];
            let (cred, opts) = make_packed_registration(
                &ed25519_cose(63),
                aaguid,
                &leaf_ed,
                None,
                vec![leaf_cert],
                None,
            );
            assert!(matches!(
                register(&no_eddsa, &attested_profile(), &cred, &opts),
                Registration::NotAccepted
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Valid registration calls TrustsAuthenticators::roots() once and succeeds.
            assert!(matches!(
                register(&config, &attested_profile(), &cred, &opts),
                Registration::Registered(_)
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
}
