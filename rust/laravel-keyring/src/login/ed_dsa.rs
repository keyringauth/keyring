//! Passkeys and security keys that sign with Ed25519 (`EdDSA`, COSE
//! algorithm `-8`, key type `1` OKP, curve `6` Ed25519).
//!
//! webauthn-rs-core 0.6.2 reads an Ed25519 key's COSE shape, then refuses it
//! when validating or verifying a signature, so registrations and assertions
//! with an Ed25519 key are checked here instead, with `ed25519-dalek` and
//! strict verification matching libsodium (the PHP package's `cose-lib`) and
//! the Go module: canonical public key encoding, no small-order public keys
//! or signature `R` values, and canonical signature scalars `S`.

use ed25519_dalek::{PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, Signature, VerifyingKey};
use serde_cbor_2::Value as Cbor;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::cbor;
use super::ml_dsa::{self, Asserted, Expected, Made};
use crate::config::KeyringConfig;

/// The COSE algorithm number of EdDSA (RFC 9053).
pub(crate) const ALGORITHM: i128 = -8;

/// The COSE key type of an Octet Key Pair (OKP).
const OKP: i128 = 1;

/// The COSE curve number of Ed25519.
const ED25519: i128 = 6;

/// The OID of an Ed25519 public key in an X.509 certificate (RFC 8410).
pub(crate) const ED25519_OID: &str = "1.3.101.112";

/// Whether `webauthn.algorithms` lists `EdDSA`.
pub(crate) fn listed(config: &KeyringConfig) -> bool {
    config
        .webauthn
        .algorithms
        .iter()
        .any(|name| name == "EdDSA")
}

/// Whether a COSE key claims to be an OKP or EdDSA key (under any copy of
/// the label when it's there twice). Such a key is checked here, and refused
/// when [`read`] can't read it.
pub(crate) fn claims(key: &[u8]) -> bool {
    let Some(entries) = cbor::entries(key) else {
        return false;
    };

    entries.iter().any(|entry| match entry.label {
        Cbor::Integer(1) => is(&entry.value, OKP, "OKP"),
        Cbor::Integer(3) => integer(&entry.value) == Some(ALGORITHM),
        _ => false,
    })
}

/// An Ed25519 public key from COSE: key type OKP (`1` or `"OKP"`), algorithm
/// EdDSA (`-8`), curve Ed25519 (`6` or `"Ed25519"`), and `x` (`-2`) as 32
/// bytes that are a canonical encoding of a point on Ed25519 not of small
/// order, with no key twice in any CBOR map and no CBOR tags on the map or
/// its COSE fields. `None` for anything else.
pub(crate) fn read(key: &[u8]) -> Option<VerifyingKey> {
    let entries = cbor::entries(key)?;

    if entries
        .iter()
        .any(|entry| entry.tagged && matches!(entry.label, Cbor::Integer(1 | 3 | -1 | -2)))
    {
        return None;
    }

    if !cbor::each_key_once(key) {
        return None;
    }

    let map: std::collections::BTreeMap<Cbor, Cbor> = entries
        .into_iter()
        .map(|entry| (entry.label, entry.value))
        .collect();

    let get = |label: i128| map.get(&Cbor::Integer(label));

    if !is(get(1)?, OKP, "OKP")
        || integer(get(3)?) != Some(ALGORITHM)
        || !is(get(-1)?, ED25519, "Ed25519")
    {
        return None;
    }

    let Some(Cbor::Bytes(x)) = get(-2) else {
        return None;
    };

    verifying_key(x)
}

/// Parse a 32-byte Ed25519 public key, rejecting non-canonical encodings
/// (`y >= 2^255 - 19`) and small-order points, as libsodium and the Go
/// module do.
pub(crate) fn verifying_key(bytes: &[u8]) -> Option<VerifyingKey> {
    let raw: [u8; PUBLIC_KEY_LENGTH] = bytes.try_into().ok()?;
    if !is_canonical(&raw) {
        return None;
    }

    let key = VerifyingKey::from_bytes(&raw).ok()?;
    (!key.is_weak()).then_some(key)
}

/// libsodium's `ge25519_is_canonical()`: whether the 32-byte encoded y
/// coordinate (ignoring the sign bit) is strictly smaller than `p = 2^255 - 19`.
fn is_canonical(point: &[u8; PUBLIC_KEY_LENGTH]) -> bool {
    if point[31] & 0x7f != 0x7f || point[0] < 0xed {
        return true;
    }

    point[1..31].iter().any(|&byte| byte != 0xff)
}

/// Whether `signature` is a valid strict Ed25519 signature of `message` by
/// `key`, rejecting small-order `R` values and non-canonical `S` scalars.
pub(crate) fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    let Ok(raw): Result<[u8; SIGNATURE_LENGTH], _> = signature.try_into() else {
        return false;
    };

    key.verify_strict(message, &Signature::from_bytes(&raw))
        .is_ok()
}

/// Verify an Ed25519 signature made by the key in a DER-encoded X.509
/// certificate (for a `packed` attestation statement signed with `EdDSA`, or
/// an Ed25519 issuer in an attestation chain).
///
/// Requires exact DER with no trailing bytes, absent SPKI algorithm
/// parameters (RFC 8410 §3), and zero unused bits on the public key bit
/// string.
pub(crate) fn verify_x509(der: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};

    let Ok((rem, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    if !rem.is_empty() {
        return false;
    }
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != ED25519_OID
        || spki.algorithm.parameters.is_some()
        || spki.subject_public_key.unused_bits != 0
    {
        return false;
    }
    let Some(key) = verifying_key(spki.subject_public_key.as_ref()) else {
        return false;
    };

    verify(&key, message, signature)
}

/// Check a registration whose key claims to be Ed25519, as webauthn-rs-core
/// checks the others: [`ml_dsa::check_registration`], then a valid Ed25519
/// COSE key while `EdDSA` is allowed.
pub(crate) fn register(
    raw_id: &[u8],
    client_data: &[u8],
    auth_data: &[u8],
    public_key: &[u8],
    expected: &Expected<'_>,
    allowed: bool,
    excluded: &[Vec<u8>],
) -> Option<Made> {
    if !allowed {
        return None;
    }

    let made = ml_dsa::check_registration(
        raw_id,
        client_data,
        auth_data,
        public_key,
        expected,
        excluded,
    )?;
    let _ = read(public_key)?;

    Some(made)
}

/// Check an assertion from an Ed25519 passkey against its stored record, as
/// webauthn-rs-core checks the others: the credential is the record's,
/// [`ml_dsa::check_common`], matching backup eligibility, strict Ed25519
/// signature over `auth_data || sha256(client_data)`, and a sign counter that
/// went up unless both are zero.
pub(crate) fn assert(
    raw_id: &[u8],
    client_data: &[u8],
    auth_data: &[u8],
    signature: &[u8],
    record: &Map<String, Value>,
    allowed: bool,
    expected: &Expected<'_>,
) -> Asserted {
    let Some(flags) = ml_dsa::check_common(client_data, auth_data, expected) else {
        return Asserted::Wrong;
    };
    let Some(stored) = Stored::of(record, allowed) else {
        return Asserted::Wrong;
    };

    if stored.credential_id != raw_id
        || stored.backup_eligible.unwrap_or(flags.backup_eligible) != flags.backup_eligible
    {
        return Asserted::Wrong;
    }

    let signed = [auth_data, Sha256::digest(client_data).as_slice()].concat();

    if !verify(&stored.key, &signed, signature) {
        return Asserted::Wrong;
    }

    if (flags.counter > 0 || stored.counter > 0) && flags.counter <= stored.counter {
        return Asserted::Cloned;
    }

    Asserted::Right(flags)
}

/// What an assertion is checked against in a stored record.
struct Stored {
    credential_id: Vec<u8>,
    key: VerifyingKey,
    counter: u32,
    backup_eligible: Option<bool>,
}

impl Stored {
    fn of(record: &Map<String, Value>, allowed: bool) -> Option<Self> {
        let key = record_key(record, allowed)?;

        Some(Self {
            credential_id: super::passkeys::decode(record.get("publicKeyCredentialId")?.as_str()?)?,
            key,
            counter: u32::try_from(record.get("counter")?.as_u64()?).ok()?,
            backup_eligible: record.get("backupEligible").and_then(Value::as_bool),
        })
    }
}

/// A stored record's Ed25519 key, when `EdDSA` is allowed and the key can be
/// read.
pub(crate) fn record_key(record: &Map<String, Value>, allowed: bool) -> Option<VerifyingKey> {
    if !allowed {
        return None;
    }

    read(&super::passkeys::decode(
        record.get("credentialPublicKey")?.as_str()?,
    )?)
}

/// Whether a stored record's key claims to be Ed25519 / OKP.
pub(crate) fn record_claims(record: &Map<String, Value>) -> bool {
    record
        .get("credentialPublicKey")
        .and_then(Value::as_str)
        .and_then(super::passkeys::decode)
        .is_some_and(|key| claims(&key))
}

/// An integer, or one written as text, as `cose-lib` reads COSE labels.
fn integer(value: &Cbor) -> Option<i128> {
    match value {
        Cbor::Integer(number) => Some(*number),
        Cbor::Text(text) => text.parse::<i128>().ok(),
        _ => None,
    }
}

/// A key type or curve by its COSE number (integer or text) or name, as
/// `cose-lib` and the Go module read them.
fn is(value: &Cbor, number: i128, name: &str) -> bool {
    matches!(value, Cbor::Text(text) if text == name) || integer(value) == Some(number)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use url::Url;

    use super::*;

    fn cose(kty: Cbor, alg: Cbor, crv: Cbor, x: Cbor) -> Vec<u8> {
        let mut map = BTreeMap::new();
        map.insert(Cbor::Integer(1), kty);
        map.insert(Cbor::Integer(3), alg);
        map.insert(Cbor::Integer(-1), crv);
        map.insert(Cbor::Integer(-2), x);
        serde_cbor_2::to_vec(&Cbor::Map(map)).unwrap()
    }

    fn identity_point() -> [u8; 32] {
        let mut point = [0_u8; 32];
        point[0] = 0x01;
        point
    }

    #[test]
    fn a_valid_ed25519_cose_key_is_read() {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();

        let standard = cose(
            Cbor::Integer(1),
            Cbor::Integer(-8),
            Cbor::Integer(6),
            Cbor::Bytes(pub_bytes.to_vec()),
        );
        assert!(claims(&standard));
        assert_eq!(read(&standard).unwrap().to_bytes(), pub_bytes);

        // Named type and curve, as cose-lib accepts.
        let named = cose(
            Cbor::Text("OKP".into()),
            Cbor::Integer(-8),
            Cbor::Text("Ed25519".into()),
            Cbor::Bytes(pub_bytes.to_vec()),
        );
        assert!(claims(&named));
        assert_eq!(read(&named).unwrap().to_bytes(), pub_bytes);
    }

    #[test]
    fn malformed_cose_keys_are_refused() {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let pub_bytes = signing.verifying_key().to_bytes().to_vec();

        // Wrong key type, wrong algorithm, Ed448 curve, wrong x length, non-bytes x.
        for (what, key) in [
            (
                "wrong kty",
                cose(
                    Cbor::Integer(2),
                    Cbor::Integer(-8),
                    Cbor::Integer(6),
                    Cbor::Bytes(pub_bytes.clone()),
                ),
            ),
            (
                "wrong alg",
                cose(
                    Cbor::Integer(1),
                    Cbor::Integer(-7),
                    Cbor::Integer(6),
                    Cbor::Bytes(pub_bytes.clone()),
                ),
            ),
            (
                "ed448 curve",
                cose(
                    Cbor::Integer(1),
                    Cbor::Integer(-8),
                    Cbor::Integer(7),
                    Cbor::Bytes(vec![1; 57]),
                ),
            ),
            (
                "short x",
                cose(
                    Cbor::Integer(1),
                    Cbor::Integer(-8),
                    Cbor::Integer(6),
                    Cbor::Bytes(vec![1; 31]),
                ),
            ),
            (
                "long x",
                cose(
                    Cbor::Integer(1),
                    Cbor::Integer(-8),
                    Cbor::Integer(6),
                    Cbor::Bytes(vec![1; 33]),
                ),
            ),
            (
                "text x",
                cose(
                    Cbor::Integer(1),
                    Cbor::Integer(-8),
                    Cbor::Integer(6),
                    Cbor::Text("not bytes".into()),
                ),
            ),
        ] {
            assert!(claims(&key), "{what} should be claimed");
            assert!(read(&key).is_none(), "{what} should be refused");
        }

        // Duplicate label in CBOR map is refused.
        let mut dup = vec![0xa5];
        for (k, v) in [
            (Cbor::Integer(1), Cbor::Integer(1)),
            (Cbor::Integer(3), Cbor::Integer(-8)),
            (Cbor::Integer(3), Cbor::Integer(-8)),
            (Cbor::Integer(-1), Cbor::Integer(6)),
            (Cbor::Integer(-2), Cbor::Bytes(pub_bytes)),
        ] {
            dup.extend(serde_cbor_2::to_vec(&k).unwrap());
            dup.extend(serde_cbor_2::to_vec(&v).unwrap());
        }
        assert!(claims(&dup));
        assert!(read(&dup).is_none());
    }

    #[test]
    fn small_order_and_non_canonical_keys_are_refused() {
        // p = 2^255 - 19 (non-canonical encoding of 0).
        let mut non_canonical = [0xff_u8; 32];
        non_canonical[0] = 0xed;
        non_canonical[31] = 0x7f;

        // Identity with sign bit set.
        let mut signed_identity = identity_point();
        signed_identity[31] |= 0x80;

        // Order-8 point from libsodium's small-order list.
        let order_8 = [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ];

        for (what, point) in [
            ("identity", identity_point()),
            ("zero", [0_u8; 32]),
            ("signed identity", signed_identity),
            ("order 8", order_8),
            ("non-canonical p", non_canonical),
        ] {
            let key = cose(
                Cbor::Integer(1),
                Cbor::Integer(-8),
                Cbor::Integer(6),
                Cbor::Bytes(point.to_vec()),
            );
            assert!(read(&key).is_none(), "{what} should be refused");
        }
    }

    #[test]
    fn tampered_and_forged_signatures_are_refused() {
        let signing = SigningKey::from_bytes(&[9; 32]);
        let key = signing.verifying_key();
        let message = b"authenticator-data-plus-client-hash";
        let sig = signing.sign(message).to_bytes();

        assert!(verify(&key, message, &sig));
        assert!(!verify(&key, b"other message", &sig));

        let mut flipped = sig;
        flipped[0] ^= 0x01;
        assert!(!verify(&key, message, &flipped));
        assert!(!verify(&key, message, &sig[..63]));

        // Forged small-order R (identity) + zero S fails strict verification.
        let mut forged = [0_u8; 64];
        forged[..32].copy_from_slice(&identity_point());
        assert!(!verify(&key, message, &forged));
    }

    #[test]
    fn registration_and_assertion_verify_and_detect_clones() {
        let signing = SigningKey::from_bytes(&[11; 32]);
        let pub_cose = cose(
            Cbor::Integer(1),
            Cbor::Integer(-8),
            Cbor::Integer(6),
            Cbor::Bytes(signing.verifying_key().to_bytes().to_vec()),
        );
        let cred_id = vec![4; 16];
        let challenge = vec![2; 32];
        let origin = Url::parse("https://keyring.test").unwrap();

        let client_create = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://keyring.test",
            "crossOrigin": false,
        }))
        .unwrap();
        let mut auth_create = Sha256::digest(b"keyring.test").to_vec();
        auth_create.push(0x01 | 0x04 | 0x40);
        auth_create.extend_from_slice(&1_u32.to_be_bytes());
        auth_create.extend_from_slice(&[0; 16]);
        auth_create.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_create.extend_from_slice(&cred_id);
        auth_create.extend_from_slice(&pub_cose);

        let expected_create = Expected {
            client_data_type: "webauthn.create",
            challenge: &challenge,
            origins: std::slice::from_ref(&origin),
            relying_party_id: "keyring.test",
            user_verification: true,
        };

        assert!(
            register(
                &cred_id,
                &client_create,
                &auth_create,
                &pub_cose,
                &expected_create,
                false,
                &[],
            )
            .is_none()
        );
        let made = register(
            &cred_id,
            &client_create,
            &auth_create,
            &pub_cose,
            &expected_create,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(made.credential_id, cred_id);
        assert_eq!(made.counter, 1);

        // Assertion with higher counter passes; same counter is Cloned.
        let Value::Object(record) = json!({
            "publicKeyCredentialId": URL_SAFE_NO_PAD.encode(&cred_id),
            "credentialPublicKey": URL_SAFE_NO_PAD.encode(&pub_cose),
            "counter": 1,
            "backupEligible": false,
        }) else {
            unreachable!()
        };

        let client_get = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": "https://keyring.test",
            "crossOrigin": false,
        }))
        .unwrap();
        let expected_get = Expected {
            client_data_type: "webauthn.get",
            challenge: &challenge,
            origins: std::slice::from_ref(&origin),
            relying_party_id: "keyring.test",
            user_verification: true,
        };

        let assert_with = |counter: u32, allowed: bool| {
            let mut auth_get = Sha256::digest(b"keyring.test").to_vec();
            auth_get.push(0x01 | 0x04);
            auth_get.extend_from_slice(&counter.to_be_bytes());
            let signed = [auth_get.as_slice(), Sha256::digest(&client_get).as_slice()].concat();
            let sig = signing.sign(&signed).to_bytes();

            assert(
                &cred_id,
                &client_get,
                &auth_get,
                &sig,
                &record,
                allowed,
                &expected_get,
            )
        };

        assert!(matches!(assert_with(2, true), Asserted::Right(f) if f.counter == 2));
        assert!(matches!(assert_with(2, false), Asserted::Wrong));
        assert!(matches!(assert_with(1, true), Asserted::Cloned));
    }

    #[test]
    fn trailing_cbor_bytes_and_tags_are_refused_consistently() {
        let signing = SigningKey::from_bytes(&[13; 32]);
        let pub_bytes = signing.verifying_key().to_bytes().to_vec();

        let tag = |value: &Cbor| [vec![0xc6], serde_cbor_2::to_vec(value).unwrap()].concat();
        let entry = |label: &Cbor, value: &Cbor| {
            [
                serde_cbor_2::to_vec(label).unwrap(),
                serde_cbor_2::to_vec(value).unwrap(),
            ]
            .concat()
        };
        let (kty, alg, crv, x) = (
            (Cbor::Integer(1), Cbor::Integer(1)),
            (Cbor::Integer(3), Cbor::Integer(-8)),
            (Cbor::Integer(-1), Cbor::Integer(6)),
            (Cbor::Integer(-2), Cbor::Bytes(pub_bytes)),
        );
        let key = |entries: [Vec<u8>; 4]| [vec![0xa4], entries.concat()].concat();
        let record_for = |cose_bytes: &[u8]| {
            let Value::Object(map) = json!({
                "credentialPublicKey": URL_SAFE_NO_PAD.encode(cose_bytes),
            }) else {
                unreachable!()
            };
            map
        };

        let valid = key([
            entry(&kty.0, &kty.1),
            entry(&alg.0, &alg.1),
            entry(&crv.0, &crv.1),
            entry(&x.0, &x.1),
        ]);
        assert!(claims(&valid));
        assert!(read(&valid).is_some());
        assert_eq!(
            super::super::passkeys::algorithm_of(&record_for(&valid)).as_deref(),
            Some("EdDSA")
        );

        // Trailing byte after the CBOR map: refused by claims, read, and algorithm_of.
        let trailing = [valid.clone(), vec![0x00]].concat();
        assert!(!claims(&trailing));
        assert!(read(&trailing).is_none());
        assert_eq!(
            super::super::passkeys::algorithm_of(&record_for(&trailing)),
            None
        );

        // Top-level tagged map: claims, read, and algorithm_of all refuse it.
        let tagged_map = [vec![0xc6], valid.clone()].concat();
        assert!(!claims(&tagged_map));
        assert!(read(&tagged_map).is_none());
        assert_eq!(
            super::super::passkeys::algorithm_of(&record_for(&tagged_map)),
            None
        );

        // Tagged values or labels on any of the four COSE fields are refused by read
        // and algorithm_of while still claimed by EdDSA so webauthn-rs-core never touches them.
        for (what, tagged) in [
            (
                "kty value",
                key([
                    [serde_cbor_2::to_vec(&kty.0).unwrap(), tag(&kty.1)].concat(),
                    entry(&alg.0, &alg.1),
                    entry(&crv.0, &crv.1),
                    entry(&x.0, &x.1),
                ]),
            ),
            (
                "alg value",
                key([
                    entry(&kty.0, &kty.1),
                    [serde_cbor_2::to_vec(&alg.0).unwrap(), tag(&alg.1)].concat(),
                    entry(&crv.0, &crv.1),
                    entry(&x.0, &x.1),
                ]),
            ),
            (
                "crv value",
                key([
                    entry(&kty.0, &kty.1),
                    entry(&alg.0, &alg.1),
                    [serde_cbor_2::to_vec(&crv.0).unwrap(), tag(&crv.1)].concat(),
                    entry(&x.0, &x.1),
                ]),
            ),
            (
                "x value",
                key([
                    entry(&kty.0, &kty.1),
                    entry(&alg.0, &alg.1),
                    entry(&crv.0, &crv.1),
                    [serde_cbor_2::to_vec(&x.0).unwrap(), tag(&x.1)].concat(),
                ]),
            ),
            (
                "kty label",
                key([
                    [tag(&kty.0), serde_cbor_2::to_vec(&kty.1).unwrap()].concat(),
                    entry(&alg.0, &alg.1),
                    entry(&crv.0, &crv.1),
                    entry(&x.0, &x.1),
                ]),
            ),
        ] {
            assert!(claims(&tagged), "{what} should be claimed");
            assert!(read(&tagged).is_none(), "{what} should be refused by read");
            assert_eq!(
                super::super::passkeys::algorithm_of(&record_for(&tagged)),
                None,
                "{what} should be refused by algorithm_of"
            );
        }
    }

    #[test]
    fn non_canonical_s_and_small_order_r_signatures_are_refused() {
        // Curve25519 group order L in little-endian:
        // L = 2^252 + 27742317777372353535851937790883648493.
        const ORDER_L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];

        let signing = SigningKey::from_bytes(&[17; 32]);
        let key = signing.verifying_key();
        let message = b"ed25519-strict-test";
        let sig = signing.sign(message).to_bytes();
        assert!(verify(&key, message, &sig));

        // Add L to S (little-endian), producing S + L >= L (non-canonical malleable signature).
        let mut malleable = sig;
        let mut carry = 0_u16;
        for i in 0..32 {
            let sum = u16::from(malleable[32 + i]) + u16::from(ORDER_L[i]) + carry;
            malleable[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "S + L fits in 256 bits");
        assert!(!verify(&key, message, &malleable));

        // S == L is also non-canonical and refused.
        let mut s_equals_l = sig;
        s_equals_l[32..].copy_from_slice(&ORDER_L);
        assert!(!verify(&key, message, &s_equals_l));

        // Small-order R points (identity, signed identity, order-8) are refused.
        let mut signed_identity = identity_point();
        signed_identity[31] |= 0x80;
        let order_8 = [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ];
        for r in [identity_point(), signed_identity, order_8] {
            let mut bad_r = sig;
            bad_r[..32].copy_from_slice(&r);
            assert!(!verify(&key, message, &bad_r));
        }
    }

    #[test]
    fn verify_x509_rejects_trailing_der_forbidden_params_and_unused_bits() {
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

        let signing = SigningKey::from_bytes(&[21; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();
        // OID 1.3.101.112 (Ed25519)
        let ed25519_oid = tlv(0x06, &[0x2b, 0x65, 0x70]);

        let make_cert = |spki_params: Option<&[u8]>, unused_bits: u8| -> Vec<u8> {
            let mut alg_fields = vec![ed25519_oid.clone()];
            if let Some(params) = spki_params {
                alg_fields.push(params.to_vec());
            }
            let mut bit_str = vec![unused_bits];
            bit_str.extend_from_slice(&pub_bytes);
            let spki = seq(&[seq(&alg_fields), tlv(0x03, &bit_str)]);

            let sig_alg = seq(std::slice::from_ref(&ed25519_oid));
            let name = seq(&[tlv(
                0x31,
                &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"Test")]),
            )]);
            let validity = seq(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")]);
            let tbs = seq(&[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ]);
            let cert_sig = signing.sign(&tbs).to_bytes();
            let mut sig_bits = vec![0];
            sig_bits.extend_from_slice(&cert_sig);
            seq(&[tbs, sig_alg, tlv(0x03, &sig_bits)])
        };

        let message = b"packed-attestation-data";
        let sig = signing.sign(message).to_bytes();

        let valid_cert = make_cert(None, 0);
        assert!(verify_x509(&valid_cert, message, &sig));

        // Trailing DER byte after certificate is rejected.
        let mut with_trailing = valid_cert.clone();
        with_trailing.push(0x00);
        assert!(!verify_x509(&with_trailing, message, &sig));

        // Forbidden NULL parameter on Ed25519 SPKI (RFC 8410 §3) is rejected.
        let with_null_param = make_cert(Some(&[0x05, 0x00]), 0);
        assert!(!verify_x509(&with_null_param, message, &sig));

        // Non-zero unused_bits on SPKI BIT STRING is rejected.
        let with_unused_bits = make_cert(None, 1);
        assert!(!verify_x509(&with_unused_bits, message, &sig));
    }
}
