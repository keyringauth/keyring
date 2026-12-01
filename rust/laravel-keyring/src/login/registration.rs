//! Adding a passkey or security key: the creation options a browser signs,
//! and checking what it sends back, as the PHP package's `WebAuthn` factor
//! and `Ceremonies` do it when a key is enrolled.
//!
//! webauthn-rs-core checks the registration: the client data's type,
//! challenge and origin, the relying party's hash, the user's presence and
//! verification, the credential's algorithm, and an attestation statement's
//! signature. What it leaves to its caller is done here, as webauthn-lib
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
use webauthn_attestation_ca::AttestationCaListBuilder;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, COSEAlgorithm, COSEKeyType, ParsedAttestationData,
    RegisterPublicKeyCredential, RegistrationState, UserVerificationPolicy,
};

use super::authenticators::Authenticator;
use super::factor::Factor;
use super::passkeys::{self, Issued};
use crate::config::{KeyProfile, KeyringConfig};

/// The COSE number of RS1, RSASSA-PKCS1-v1_5 over SHA-1, which an
/// attestation statement may not be signed with.
const RS1: i128 = -65535;

/// More certificates than any maker's chain has, as the PHP package's
/// `Attestation::LONGEST_CHAIN`.
const LONGEST_CHAIN: usize = 6;

/// The algorithms keys may use, by the names `webauthn.algorithms` gives
/// them, that this crate can check. EdDSA is left out: webauthn-rs-core
/// can't verify Ed25519 signatures.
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

/// Refuse settings no key could ever be added or checked with, at startup,
/// as the PHP package throws when the factor is used: an algorithm it
/// doesn't know, none it can check, a model list without attestation, an
/// AAGUID that isn't a UUID, and a root certificate that can't be read.
pub(crate) fn check_settings(config: &KeyringConfig) -> laravel::Result<()> {
    let webauthn = &config.webauthn;

    if let Some(name) = webauthn
        .algorithms
        .iter()
        .find(|name| !matches!(name.as_str(), "ES256" | "EdDSA" | "RS256"))
    {
        return Err(laravel::Error::msg(format!(
            "Keyring only knows the WebAuthn algorithms ES256, EdDSA and RS256, not {name:?}. Check \
             KeyringConfig::webauthn.algorithms."
        )));
    }

    if algorithms(config).is_empty() {
        return Err(laravel::Error::msg(
            "Keyring has no algorithm to check WebAuthn signatures with. List ES256 or RS256 in \
             KeyringConfig::webauthn.algorithms: this crate can't check EdDSA.",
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
            .map(|keys| (Factor::Key(keys.key.clone()), Some(keys.profile.clone()))),
    );

    for (factor, profile) in profiles {
        let Some(profile) = profile.filter(|_| config.registers(&factor)) else {
            continue;
        };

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
        pub_key_cred_params: algorithms(config)
            .into_iter()
            .map(|algorithm| json!({ "type": "public-key", "alg": algorithm as i32 }))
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

    let Some(state) = state(&core, profile, &options, config) else {
        return Registration::Invalid;
    };

    let Ok(made) = core.register_credential(&answer, &state, None) else {
        return refused();
    };

    let Some(data) = AuthenticatorData::read(&statement.auth_data) else {
        return Registration::Invalid;
    };

    if profile.require_attestation && !vouched_for(config, profile, &statement, &data, &made) {
        return Registration::NotAccepted;
    }

    // An RSA key has to be long enough to count, as the PHP package's
    // `canVerify()` asks of every key before it's added.
    if let COSEKeyType::RSA(rsa) = &made.cred.key
        && rsa_bits(&rsa.n) < config.webauthn.minimum_rsa_bits.max(2048)
    {
        return refused();
    }

    let id = URL_SAFE_NO_PAD.encode(&made.cred_id);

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
        "counter": made.counter,
        "otherUI": null,
        "backupEligible": data.backup_eligible,
        "backupStatus": data.backed_up,
        "uvInitialized": data.user_verified,
    });

    Registration::Registered(Box::new(Registered {
        credential_id: id,
        record: record.to_string(),
        sign_count: i64::from(made.counter),
        aaguid: data.aaguid.to_string(),
        attestation,
        transports,
        user_verified: data.user_verified,
        backup_eligible: data.backup_eligible,
        backed_up: data.backed_up,
    }))
}

/// The browser's answer, as `PublicKeyCredential.toJSON()` gives it or that
/// JSON as a string: a `public-key` whose `id` is its `rawId`, and client
/// data that's JSON from no other page's frame.
fn parse(credential: &Value) -> Option<RegisterPublicKeyCredential> {
    let answer: RegisterPublicKeyCredential = match credential {
        Value::String(json) => serde_json::from_str(json).ok()?,
        value => serde_json::from_value(value.clone()).ok()?,
    };

    if answer.type_ != "public-key" || answer.id != URL_SAFE_NO_PAD.encode(&answer.raw_id) {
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
    let excluded = options
        .exclude_credentials
        .iter()
        .filter_map(|descriptor| decode(descriptor["id"].as_str()?))
        .collect::<Vec<Vec<u8>>>();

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
        .exclude_credentials(Some(excluded))
        .credential_algorithms(algorithms(config));

    let (_, state) = core.generate_challenge_register(builder).ok()?;
    let mut state = serde_json::to_value(state).ok()?;
    state["challenge"] = json!(URL_SAFE_NO_PAD.encode(decode(&options.challenge)?));

    serde_json::from_value(state).ok()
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
    made: &webauthn_rs_core::proto::Credential,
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
        made.attestation.data,
        ParsedAttestationData::Basic(_)
            | ParsedAttestationData::AttCa(_)
            | ParsedAttestationData::AnonCa(_)
    ) {
        return false;
    }

    let Some(trusted) = roots_for(config, data.aaguid) else {
        return false;
    };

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

    webauthn_rs_core::attestation::verify_attestation_ca_chain(&made.attestation.data, &roots, now)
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

/// Whether the attestation chain holds up to the PHP package's hardened
/// path validation: every certificate the key sent signed with one of
/// [`HARDENED_SIGNATURES`], and no RSA key under [`HARDENED_RSA_BITS`]
/// among them or in the trusted root that signed the last of them. A
/// certificate that can't be read refuses the key.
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
        ) || short_rsa(&certificate)
        {
            return false;
        }

        sent.push(certificate);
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

        if root.subject() == last.issuer() && short_rsa(&root) {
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
}

impl Statement {
    fn read(bytes: &[u8]) -> Option<Self> {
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
        let statement = match field("attStmt") {
            Some(Cbor::Map(statement)) => statement.clone(),
            _ => BTreeMap::new(),
        };

        let certificates = match statement.get(&Cbor::Text("x5c".to_owned())) {
            Some(Cbor::Array(certificates)) => certificates
                .iter()
                .filter_map(|certificate| match certificate {
                    Cbor::Bytes(der) => Some(der.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let algorithm = match statement.get(&Cbor::Text("alg".to_owned())) {
            Some(Cbor::Integer(algorithm)) => Some(*algorithm),
            _ => None,
        };

        Some(Self {
            format: format.clone(),
            auth_data: auth_data.clone(),
            certificates,
            algorithm,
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
    /// and the public key as CBOR.
    fn read(bytes: &[u8]) -> Option<Self> {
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
    fn settings_no_key_could_meet_stop_the_application() {
        let mut config = KeyringConfig::default();
        config.webauthn.algorithms = vec!["EdDSA".into()];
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
}
