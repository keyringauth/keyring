//! Passkeys that sign with ML-DSA (FIPS 204), the post-quantum signature,
//! at its three security levels: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! webauthn-rs-core can't read their keys (COSE key type AKP) or check
//! their signatures, so a registration or assertion with one is checked
//! here instead, as webauthn-rs-core checks the others: the client data's
//! type, challenge and origin, the relying party's hash, the user's
//! presence and verification, the backup flags, the signature and the sign
//! counter. The signature is pure ML-DSA (not HashML-DSA) with an empty
//! context, over the authenticator data and the client data's SHA-256
//! hash, as for every other algorithm.
//!
//! None of them is offered unless `webauthn.algorithms` lists it.

use std::collections::{BTreeMap, HashSet};

use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};
use serde::Deserialize;
use serde_cbor_2::Value as Cbor;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use url::Url;
use webauthn_rs_core::proto::CollectedClientData;
use webauthn_rs_core::proto::origin::origins_match;

use crate::config::KeyringConfig;

/// The COSE key type of an ML-DSA key: AKP, the Algorithm Key Pair.
const AKP: i128 = 7;

/// The longest credential ID WebAuthn allows, in bytes.
const LONGEST_CREDENTIAL_ID: usize = 1023;

/// One of ML-DSA's parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MlDsa {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsa {
    const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The one `webauthn.algorithms` names this way.
    pub(crate) fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|set| set.name() == name)
    }

    /// The one with this COSE algorithm number.
    pub(crate) fn of(algorithm: i128) -> Option<Self> {
        Self::ALL.into_iter().find(|set| set.cose() == algorithm)
    }

    /// Its name in `webauthn.algorithms`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Its COSE algorithm number.
    pub(crate) fn cose(self) -> i128 {
        match self {
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    /// How long its public key is, encoded as FIPS 204 encodes it.
    pub(crate) fn public_key_length(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Whether `signature` is this parameter set's pure ML-DSA signature of
    /// `message`, with an empty context, by the FIPS 204 encoded `public`
    /// key. A key or signature of the wrong length is no signature.
    pub(crate) fn verify(self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        fn verify<P: MlDsaParams>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
            let Ok(public) = EncodedVerifyingKey::<P>::try_from(public) else {
                return false;
            };
            let Ok(signature) = Signature::<P>::try_from(signature) else {
                return false;
            };

            VerifyingKey::<P>::decode(&public).verify_with_context(message, &[], &signature)
        }

        match self {
            Self::MlDsa44 => verify::<MlDsa44>(public, message, signature),
            Self::MlDsa65 => verify::<MlDsa65>(public, message, signature),
            Self::MlDsa87 => verify::<MlDsa87>(public, message, signature),
        }
    }
}

/// The parameter sets `webauthn.algorithms` lists, in its order.
pub(crate) fn listed(config: &KeyringConfig) -> Vec<MlDsa> {
    config
        .webauthn
        .algorithms
        .iter()
        .filter_map(|name| MlDsa::named(name))
        .collect()
}

/// An ML-DSA public key, read from COSE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicKey {
    pub algorithm: MlDsa,
    pub public: Vec<u8>,
}

/// Whether a COSE key claims to be an ML-DSA one: of type AKP, or naming an
/// ML-DSA algorithm, under any copy of the label when it's there twice.
/// Such a key is checked here, and refused when [`read`] can't read it.
pub(crate) fn claims(key: &[u8]) -> bool {
    let Some(entries) = entries(key) else {
        return false;
    };

    entries.iter().any(|entry| match entry.label {
        Cbor::Integer(1) => is_akp(&entry.value),
        Cbor::Integer(3) => integer(&entry.value).and_then(MlDsa::of).is_some(),
        _ => false,
    })
}

/// An ML-DSA public key as COSE: of type AKP, with an ML-DSA algorithm,
/// and its public key in `pub` (-1) as bytes exactly as long as that
/// algorithm's, with no label in it twice, and no tag on those three
/// labels or their values, as the PHP package's `AkpKey::fromCbor()` reads
/// one. `None` for anything else.
pub(crate) fn read(key: &[u8]) -> Option<PublicKey> {
    let entries = entries(key)?;

    if entries
        .iter()
        .any(|entry| entry.tagged && matches!(entry.label, Cbor::Integer(1 | 3 | -1)))
    {
        return None;
    }

    let key = once(entries)?;

    if !is_akp(key.get(&Cbor::Integer(1))?) {
        return None;
    }

    let algorithm = MlDsa::of(integer(key.get(&Cbor::Integer(3))?)?)?;
    let Some(Cbor::Bytes(public)) = key.get(&Cbor::Integer(-1)) else {
        return None;
    };

    (public.len() == algorithm.public_key_length()).then(|| PublicKey {
        algorithm,
        public: public.clone(),
    })
}

/// A CBOR map's labels and their values, when each label is in it once.
fn labels(map: &[u8]) -> Option<BTreeMap<Cbor, Cbor>> {
    once(entries(map)?)
}

/// A map's entries by their labels, when each label is in it once.
/// serde_cbor_2 keeps the last of a label that's there twice, where the
/// PHP and Go packages refuse the map, so a key they refuse isn't read
/// here either. Labels are the same as cbor-php's normalized map has them:
/// an integer, text or bytes by what they read as (1 and "1" alike),
/// anything else by its encoding.
fn once(entries: Vec<Entry>) -> Option<BTreeMap<Cbor, Cbor>> {
    let mut seen = HashSet::new();
    let mut labels = BTreeMap::new();

    for Entry { label, value, .. } in entries {
        let same_as = match &label {
            Cbor::Integer(number) => number.to_string().into_bytes(),
            Cbor::Text(text) => text.clone().into_bytes(),
            Cbor::Bytes(bytes) => bytes.clone(),
            other => [vec![0], serde_cbor_2::to_vec(other).ok()?].concat(),
        };

        if !seen.insert(same_as) {
            return None;
        }

        labels.insert(label, value);
    }

    Some(labels)
}

/// One of a CBOR map's entries, and whether its label or value was tagged:
/// serde_cbor_2 reads a tagged value as its content, without saying so.
struct Entry {
    label: Cbor,
    value: Cbor,
    tagged: bool,
}

/// A CBOR map's entries in the order they came, a label that's there twice
/// included, when `map` is one untagged map and nothing after it.
fn entries(map: &[u8]) -> Option<Vec<Entry>> {
    let (&head, mut rest) = map.split_first()?;
    if head >> 5 != 5 {
        return None;
    }
    let count = match head & 0x1f {
        count @ 0..=23 => Some(u64::from(count)),
        size @ 24..=27 => {
            let (count, after) = rest.split_at_checked(1 << (size - 24))?;
            rest = after;
            Some(
                count
                    .iter()
                    .fold(0, |count, byte| count << 8 | u64::from(*byte)),
            )
        }
        31 => None,
        _ => return None,
    };

    // One value, and whether it was tagged, with `rest` moved past it.
    let item = |rest: &mut &[u8]| -> Option<(Cbor, bool)> {
        let tagged = *rest.first()? >> 5 == 6;
        let mut deserializer = serde_cbor_2::Deserializer::from_slice(rest);
        let value = Cbor::deserialize(&mut deserializer).ok()?;
        *rest = rest.get(deserializer.byte_offset()..)?;

        Some((value, tagged))
    };

    let mut entries = Vec::new();
    loop {
        match count {
            Some(count) if entries.len() as u64 == count => break,
            None if rest.first() == Some(&0xff) => {
                rest = &rest[1..];
                break;
            }
            _ => {}
        }

        let (label, label_tagged) = item(&mut rest)?;
        let (value, value_tagged) = item(&mut rest)?;
        entries.push(Entry {
            label,
            value,
            tagged: label_tagged || value_tagged,
        });
    }

    rest.is_empty().then_some(entries)
}

/// A key type that's AKP: the integer 7, as the PHP and Go packages read
/// it. Not the name as text, nor 7 written as text.
fn is_akp(kty: &Cbor) -> bool {
    integer(kty) == Some(AKP)
}

/// An integer, as CBOR encodes one. Not one written as text: the PHP and
/// Go packages take neither, so a key one of them refuses isn't taken here.
fn integer(value: &Cbor) -> Option<i128> {
    match value {
        Cbor::Integer(value) => Some(*value),
        _ => None,
    }
}

/// What both ceremonies check alike, from the server's side.
pub(crate) struct Expected<'a> {
    pub client_data_type: &'a str,
    pub challenge: &'a [u8],
    pub origins: &'a [Url],
    pub relying_party_id: &'a str,
    pub user_verification: bool,
}

/// The authenticator data's fixed part.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Flags {
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub counter: u32,
}

/// Check the client data and the authenticator data's fixed part as
/// webauthn-rs-core does: the type, the challenge and an origin the
/// application takes, exactly, then the relying party's hash, the user's
/// presence, and their verification when it's asked for. A key can't say
/// it's backed up without saying it may be.
fn check_common(client_data: &[u8], data: &[u8], expected: &Expected<'_>) -> Option<Flags> {
    let client: CollectedClientData = serde_json::from_slice(client_data).ok()?;

    if client.type_ != expected.client_data_type
        || client.challenge != expected.challenge
        || client.cross_origin == Some(true)
        || !expected
            .origins
            .iter()
            .any(|origin| origins_match(false, false, &client.origin, origin))
    {
        return None;
    }

    let flags = *data.get(32)?;
    let counter = u32::from_be_bytes(data.get(33..37)?.try_into().ok()?);
    let found = Flags {
        user_verified: flags & 0x04 != 0,
        backup_eligible: flags & 0x08 != 0,
        backed_up: flags & 0x10 != 0,
        counter,
    };

    if data.get(..32)? != Sha256::digest(expected.relying_party_id.as_bytes()).as_slice()
        || flags & 0x01 == 0
        || (expected.user_verification && !found.user_verified)
        || (found.backed_up && !found.backup_eligible)
    {
        return None;
    }

    Some(found)
}

/// A new ML-DSA key, checked.
#[derive(Debug)]
pub(crate) struct Made {
    pub credential_id: Vec<u8>,
    pub counter: u32,
}

/// Check a registration whose key claims to be ML-DSA, with `none`
/// attestation, as webauthn-rs-core checks the others: what
/// [`check_common`] checks, then attested credential data whose
/// credential ID is the answer's, isn't too long and isn't one of
/// `excluded`, and an ML-DSA key of an algorithm `allowed` lists, whose
/// public key is as long as that algorithm's, with nothing after it but
/// the extensions the flags say are there.
pub(crate) fn register(
    raw_id: &[u8],
    client_data: &[u8],
    auth_data: &[u8],
    public_key: &[u8],
    expected: &Expected<'_>,
    allowed: &[MlDsa],
    excluded: &[Vec<u8>],
) -> Option<Made> {
    let flags = check_common(client_data, auth_data, expected)?;

    // Attested credential data, with an ID no longer than WebAuthn allows.
    if auth_data.get(32)? & 0x40 == 0 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([
        *auth_data.get(53)?,
        *auth_data.get(54)?,
    ]));
    let credential_id = auth_data.get(55..55 + length)?;

    if length == 0
        || length > LONGEST_CREDENTIAL_ID
        || credential_id != raw_id
        || excluded.iter().any(|excluded| excluded == credential_id)
    {
        return None;
    }

    // The key, then extensions only when the flag says there are some, as
    // the PHP and Go packages read authenticator data: one map of them,
    // and nothing after it.
    let after_key = auth_data.get(55 + length..)?.strip_prefix(public_key)?;
    let just_extensions = if auth_data.get(32)? & 0x80 != 0 {
        labels(after_key).is_some()
    } else {
        after_key.is_empty()
    };

    if !just_extensions {
        return None;
    }

    let key = read(public_key)?;

    if !allowed.contains(&key.algorithm) {
        return None;
    }

    Some(Made {
        credential_id: credential_id.to_vec(),
        counter: flags.counter,
    })
}

/// How checking an ML-DSA passkey's answer went.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Asserted {
    Right(Flags),
    Wrong,
    /// Signed by the key, with a count that didn't go up.
    Cloned,
}

/// Check an answer from an ML-DSA passkey against its stored record, as
/// webauthn-rs-core checks the others: the credential is the record's,
/// what [`check_common`] checks, the same backup eligibility the record
/// noted (the answer's, when it never noted one), the signature, and a
/// count that went up, unless both are zero.
pub(crate) fn assert(
    raw_id: &[u8],
    client_data: &[u8],
    auth_data: &[u8],
    signature: &[u8],
    record: &Map<String, Value>,
    allowed: &[MlDsa],
    expected: &Expected<'_>,
) -> Asserted {
    let Some(flags) = check_common(client_data, auth_data, expected) else {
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

    if !stored
        .key
        .algorithm
        .verify(&stored.key.public, &signed, signature)
    {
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
    key: PublicKey,
    counter: u32,
    backup_eligible: Option<bool>,
}

impl Stored {
    fn of(record: &Map<String, Value>, allowed: &[MlDsa]) -> Option<Self> {
        let key = record_key(record, allowed)?;

        Some(Self {
            credential_id: super::passkeys::decode(record.get("publicKeyCredentialId")?.as_str()?)?,
            key,
            counter: u32::try_from(record.get("counter")?.as_u64()?).ok()?,
            backup_eligible: record.get("backupEligible").and_then(Value::as_bool),
        })
    }
}

/// A stored record's ML-DSA key, when it has one of an algorithm `allowed`
/// lists that can be read.
pub(crate) fn record_key(record: &Map<String, Value>, allowed: &[MlDsa]) -> Option<PublicKey> {
    let key = read(&super::passkeys::decode(
        record.get("credentialPublicKey")?.as_str()?,
    )?)?;

    allowed.contains(&key.algorithm).then_some(key)
}

/// Whether a stored record's key claims to be ML-DSA.
pub(crate) fn record_claims(record: &Map<String, Value>) -> bool {
    record
        .get("credentialPublicKey")
        .and_then(Value::as_str)
        .and_then(super::passkeys::decode)
        .is_some_and(|key| claims(&key))
}

#[cfg(test)]
mod tests {
    use ml_dsa::{KeyExport, Keypair, Signer, SigningKey};

    use super::*;

    fn cose(kty: Cbor, alg: i128, public: Vec<u8>) -> Vec<u8> {
        let mut key = BTreeMap::new();
        key.insert(Cbor::Integer(1), kty);
        key.insert(Cbor::Integer(3), Cbor::Integer(alg));
        key.insert(Cbor::Integer(-1), Cbor::Bytes(public));

        serde_cbor_2::to_vec(&Cbor::Map(key)).unwrap()
    }

    #[test]
    fn each_parameter_set_has_its_name_number_and_key_length() {
        for (name, number, length) in [
            ("ML-DSA-44", -48, 1312),
            ("ML-DSA-65", -49, 1952),
            ("ML-DSA-87", -50, 2592),
        ] {
            let set = MlDsa::named(name).unwrap();
            assert_eq!(set.name(), name);
            assert_eq!(set.cose(), number);
            assert_eq!(MlDsa::of(number), Some(set));
            assert_eq!(set.public_key_length(), length);
        }

        assert_eq!(MlDsa::named("ML-DSA"), None);
        assert_eq!(MlDsa::of(-7), None);
    }

    #[test]
    fn a_key_is_read_only_with_the_length_its_algorithm_has() {
        assert_eq!(
            read(&cose(Cbor::Integer(7), -49, vec![1; 1952])),
            Some(PublicKey {
                algorithm: MlDsa::MlDsa65,
                public: vec![1; 1952]
            })
        );

        // Only integers: not the key type's name, nor numbers written as
        // text, which the PHP and Go packages refuse too.
        assert!(read(&cose(Cbor::Text("AKP".into()), -48, vec![1; 1312])).is_none());
        assert!(read(&cose(Cbor::Text("7".into()), -48, vec![1; 1312])).is_none());
        let mut text_alg = BTreeMap::new();
        text_alg.insert(Cbor::Integer(1), Cbor::Integer(7));
        text_alg.insert(Cbor::Integer(3), Cbor::Text("-48".into()));
        text_alg.insert(Cbor::Integer(-1), Cbor::Bytes(vec![1; 1312]));
        let text_alg = serde_cbor_2::to_vec(&Cbor::Map(text_alg)).unwrap();
        assert!(read(&text_alg).is_none());
        // Its key type is AKP, so it's still this module's to refuse.
        assert!(claims(&text_alg));

        // Another set's length, a key type that isn't AKP, an algorithm
        // that isn't ML-DSA.
        assert!(read(&cose(Cbor::Integer(7), -49, vec![1; 1312])).is_none());
        assert!(read(&cose(Cbor::Integer(7), -50, vec![1; 2591])).is_none());
        assert!(read(&cose(Cbor::Integer(2), -49, vec![1; 1952])).is_none());
        assert!(read(&cose(Cbor::Integer(7), -7, vec![1; 1952])).is_none());

        // Still ML-DSA's to refuse, not webauthn-rs-core's to read.
        assert!(claims(&cose(Cbor::Integer(7), -49, vec![1; 1312])));
        assert!(claims(&cose(Cbor::Integer(2), -49, vec![1; 1952])));
        assert!(!claims(&cose(Cbor::Integer(2), -7, vec![1; 32])));
    }

    /// A COSE key as CBOR, its entries in this order, a label twice if
    /// they have one twice.
    fn cose_entries(entries: &[(Cbor, Cbor)]) -> Vec<u8> {
        let mut key = vec![0xa0 | u8::try_from(entries.len()).unwrap()];
        for (label, value) in entries {
            key.extend(serde_cbor_2::to_vec(label).unwrap());
            key.extend(serde_cbor_2::to_vec(value).unwrap());
        }

        key
    }

    #[test]
    fn a_key_with_a_label_in_it_twice_is_refused() {
        let kty = (Cbor::Integer(1), Cbor::Integer(7));
        let alg = (Cbor::Integer(3), Cbor::Integer(-48));
        let public = (Cbor::Integer(-1), Cbor::Bytes(vec![1; 1312]));

        assert!(read(&cose_entries(&[kty.clone(), alg.clone(), public.clone()])).is_some());

        for twice in [
            // The same value again, or another one, which serde_cbor_2
            // would keep in place of the first.
            vec![kty.clone(), alg.clone(), public.clone(), alg.clone()],
            vec![
                kty.clone(),
                (Cbor::Integer(3), Cbor::Integer(-7)),
                public.clone(),
                alg.clone(),
            ],
            vec![
                kty.clone(),
                alg.clone(),
                (Cbor::Integer(-1), Cbor::Bytes(vec![2; 1312])),
                public.clone(),
            ],
            // 1 written as text is the same label as 1, as cbor-php reads it.
            vec![
                kty.clone(),
                alg.clone(),
                public.clone(),
                (Cbor::Text("1".into()), Cbor::Integer(7)),
            ],
            // A label no one reads, twice.
            vec![
                kty.clone(),
                alg.clone(),
                public.clone(),
                (Cbor::Integer(-2), Cbor::Null),
                (Cbor::Integer(-2), Cbor::Null),
            ],
        ] {
            let key = cose_entries(&twice);

            assert!(read(&key).is_none(), "{twice:?}");
            // Still this module's to refuse, not webauthn-rs-core's to read.
            assert!(claims(&key), "{twice:?}");
        }

        // An ML-DSA algorithm, then one that isn't: claimed, so refused
        // here, though serde_cbor_2 keeps the last, an EC2 key's.
        let ml_dsa_first = cose_entries(&[
            alg.clone(),
            (Cbor::Integer(3), Cbor::Integer(-7)),
            (Cbor::Integer(1), Cbor::Integer(2)),
        ]);
        assert!(claims(&ml_dsa_first));
        assert!(read(&ml_dsa_first).is_none());

        // "01" isn't 1, as cbor-php reads it.
        assert!(
            read(&cose_entries(&[
                kty,
                alg,
                public,
                (Cbor::Text("01".into()), Cbor::Null)
            ]))
            .is_some()
        );
    }

    #[test]
    fn a_key_with_a_tag_on_its_type_algorithm_or_public_key_is_refused() {
        // Tag 6, which no one gives a meaning to, before one value.
        let tag = |value: &Cbor| [vec![0xc6], serde_cbor_2::to_vec(value).unwrap()].concat();
        let entry = |label: &Cbor, value: &Cbor| {
            [
                serde_cbor_2::to_vec(label).unwrap(),
                serde_cbor_2::to_vec(value).unwrap(),
            ]
            .concat()
        };
        let (kty, alg, public) = (
            (Cbor::Integer(1), Cbor::Integer(7)),
            (Cbor::Integer(3), Cbor::Integer(-48)),
            (Cbor::Integer(-1), Cbor::Bytes(vec![1; 1312])),
        );
        let key = |entries: [Vec<u8>; 3]| [vec![0xa3], entries.concat()].concat();

        let untagged = key([
            entry(&kty.0, &kty.1),
            entry(&alg.0, &alg.1),
            entry(&public.0, &public.1),
        ]);
        assert!(read(&untagged).is_some());
        // An indefinite-length map is read too.
        let mut indefinite = untagged.clone();
        indefinite[0] = 0xbf;
        indefinite.push(0xff);
        assert!(read(&indefinite).is_some());

        for (what, tagged) in [
            (
                "kty",
                key([
                    [serde_cbor_2::to_vec(&kty.0).unwrap(), tag(&kty.1)].concat(),
                    entry(&alg.0, &alg.1),
                    entry(&public.0, &public.1),
                ]),
            ),
            (
                "alg",
                key([
                    entry(&kty.0, &kty.1),
                    [serde_cbor_2::to_vec(&alg.0).unwrap(), tag(&alg.1)].concat(),
                    entry(&public.0, &public.1),
                ]),
            ),
            (
                "pub",
                key([
                    entry(&kty.0, &kty.1),
                    entry(&alg.0, &alg.1),
                    [serde_cbor_2::to_vec(&public.0).unwrap(), tag(&public.1)].concat(),
                ]),
            ),
            (
                "a label",
                key([
                    [tag(&kty.0), serde_cbor_2::to_vec(&kty.1).unwrap()].concat(),
                    entry(&alg.0, &alg.1),
                    entry(&public.0, &public.1),
                ]),
            ),
            ("the key", [vec![0xc6], untagged.clone()].concat()),
        ] {
            assert!(read(&tagged).is_none(), "{what} tagged");
        }

        // A tag on a label nothing reads is the PHP package's to ignore too.
        let mut other = vec![0xa4];
        other.extend(&untagged[1..]);
        other.extend(
            [
                serde_cbor_2::to_vec(&Cbor::Integer(-2)).unwrap(),
                tag(&Cbor::Null),
            ]
            .concat(),
        );
        assert!(read(&other).is_some());

        // Nor anything after the map.
        assert!(read(&[untagged, vec![0]].concat()).is_none());
    }

    #[test]
    fn only_a_pure_signature_with_an_empty_context_verifies() {
        let key = SigningKey::<MlDsa44>::from_seed(&[7; 32].into());
        let public = key.verifying_key().to_bytes();
        let signature = key.sign(b"signed").encode();

        assert!(MlDsa::MlDsa44.verify(&public, b"signed", &signature));
        assert!(!MlDsa::MlDsa44.verify(&public, b"changed", &signature));
        // Under another set, or cut short.
        assert!(!MlDsa::MlDsa65.verify(&public, b"signed", &signature));
        assert!(!MlDsa::MlDsa44.verify(&public[1..], b"signed", &signature));
        assert!(!MlDsa::MlDsa44.verify(&public, b"signed", &signature[1..]));

        let in_context = key
            .expanded_key()
            .sign_deterministic(b"signed", b"keyring")
            .unwrap()
            .encode();
        assert!(!MlDsa::MlDsa44.verify(&public, b"signed", &in_context));
    }

    const ORIGIN: &str = "https://keyring.test";
    const RP_ID: &str = "keyring.test";

    /// One ceremony with an ML-DSA-44 key, right in every way until a test
    /// changes one thing.
    struct Ceremony {
        /// The type the client data says, and the one the server expects.
        client_data_type: &'static str,
        expected_type: &'static str,
        challenge: Vec<u8>,
        sent_challenge: Vec<u8>,
        origin: &'static str,
        cross_origin: bool,
        rp_id: &'static str,
        /// User present and verified, unless a test changes them.
        flags: u8,
        counter: u32,
        user_verification: bool,
        raw_id: Vec<u8>,
        credential_id: Vec<u8>,
        excluded: Vec<Vec<u8>>,
        allowed: Vec<MlDsa>,
        signer: SigningKey<MlDsa44>,
        /// What the authenticator data has after the key at registration.
        after_key: Vec<u8>,
        /// What the stored record holds, at sign-in.
        stored_id: Vec<u8>,
        stored_public: Vec<u8>,
        stored_counter: u32,
        stored_backup_eligible: Option<bool>,
    }

    fn signer(seed: u8) -> SigningKey<MlDsa44> {
        SigningKey::<MlDsa44>::from_seed(&[seed; 32].into())
    }

    impl Ceremony {
        fn new(client_data_type: &'static str) -> Self {
            let signer = signer(7);
            let public = signer.verifying_key().to_bytes().to_vec();

            Self {
                client_data_type,
                expected_type: client_data_type,
                challenge: vec![1; 32],
                sent_challenge: vec![1; 32],
                origin: ORIGIN,
                cross_origin: false,
                rp_id: RP_ID,
                flags: 0x01 | 0x04,
                counter: 1,
                user_verification: true,
                raw_id: vec![9; 16],
                credential_id: vec![9; 16],
                excluded: vec![vec![8; 16]],
                allowed: vec![MlDsa::MlDsa44],
                signer,
                after_key: Vec::new(),
                stored_id: vec![9; 16],
                stored_public: public,
                stored_counter: 0,
                stored_backup_eligible: Some(false),
            }
        }

        fn registration() -> Self {
            Self::new("webauthn.create")
        }

        fn assertion() -> Self {
            Self::new("webauthn.get")
        }

        fn client_data(&self) -> Vec<u8> {
            json_bytes(&serde_json::json!({
                "type": self.client_data_type,
                "challenge": base64url(&self.challenge),
                "origin": self.origin,
                "crossOrigin": self.cross_origin,
            }))
        }

        /// The relying party's hash, the flags and the count.
        fn auth_data(&self, flags: u8) -> Vec<u8> {
            let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
            data.push(flags);
            data.extend_from_slice(&self.counter.to_be_bytes());
            data
        }

        fn origins() -> Vec<Url> {
            vec![Url::parse(ORIGIN).unwrap()]
        }

        fn check(&self) -> Option<Flags> {
            check_common(
                &self.client_data(),
                &self.auth_data(self.flags),
                &Expected {
                    client_data_type: self.expected_type,
                    challenge: &self.sent_challenge,
                    origins: &Self::origins(),
                    relying_party_id: RP_ID,
                    user_verification: self.user_verification,
                },
            )
        }

        fn public_key(&self) -> Vec<u8> {
            cose(
                Cbor::Integer(7),
                -48,
                self.signer.verifying_key().to_bytes().to_vec(),
            )
        }

        fn register(&self) -> Option<Made> {
            let public_key = self.public_key();
            let mut data = self.auth_data(self.flags | 0x40);
            data.extend_from_slice(&[0; 16]);
            data.extend_from_slice(
                &u16::try_from(self.credential_id.len())
                    .unwrap()
                    .to_be_bytes(),
            );
            data.extend_from_slice(&self.credential_id);
            data.extend_from_slice(&public_key);
            data.extend_from_slice(&self.after_key);

            register(
                &self.raw_id,
                &self.client_data(),
                &data,
                &public_key,
                &Expected {
                    client_data_type: self.expected_type,
                    challenge: &self.sent_challenge,
                    origins: &Self::origins(),
                    relying_party_id: RP_ID,
                    user_verification: self.user_verification,
                },
                &self.allowed,
                &self.excluded,
            )
        }

        fn assert(&self) -> Asserted {
            let client_data = self.client_data();
            let data = self.auth_data(self.flags);
            let signed = [data.as_slice(), Sha256::digest(&client_data).as_slice()].concat();
            let signature = self.signer.sign(&signed).encode().to_vec();

            let mut record = Map::new();
            record.insert(
                "publicKeyCredentialId".into(),
                Value::String(base64url(&self.stored_id)),
            );
            record.insert(
                "credentialPublicKey".into(),
                Value::String(base64url(&cose(
                    Cbor::Integer(7),
                    -48,
                    self.stored_public.clone(),
                ))),
            );
            record.insert("counter".into(), self.stored_counter.into());
            if let Some(eligible) = self.stored_backup_eligible {
                record.insert("backupEligible".into(), eligible.into());
            }

            assert(
                &self.raw_id,
                &client_data,
                &data,
                &signature,
                &record,
                &self.allowed,
                &Expected {
                    client_data_type: self.expected_type,
                    challenge: &self.sent_challenge,
                    origins: &Self::origins(),
                    relying_party_id: RP_ID,
                    user_verification: self.user_verification,
                },
            )
        }
    }

    fn base64url(bytes: &[u8]) -> String {
        use base64::Engine;

        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn json_bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    type Change = (&'static str, fn(&mut Ceremony));

    /// What both ceremonies refuse alike, one thing changed at a time.
    fn common_changes() -> Vec<Change> {
        vec![
            ("another challenge", |c| c.challenge = vec![2; 32]),
            ("the other ceremony's client data type", |c| {
                c.client_data_type = if c.expected_type == "webauthn.create" {
                    "webauthn.get"
                } else {
                    "webauthn.create"
                };
            }),
            ("another origin", |c| c.origin = "https://evil.test"),
            ("a subdomain's origin", |c| {
                c.origin = "https://login.keyring.test";
            }),
            ("from another page's frame", |c| c.cross_origin = true),
            ("another relying party's hash", |c| c.rp_id = "evil.test"),
            ("the user not present", |c| c.flags &= !0x01),
            ("the user not verified when it's required", |c| {
                c.flags &= !0x04;
            }),
            ("backed up without being eligible", |c| c.flags |= 0x10),
        ]
    }

    #[test]
    fn check_common_refuses_any_one_thing_wrong() {
        for kind in ["webauthn.create", "webauthn.get"] {
            let right = Ceremony::new(kind);
            let flags = right.check().expect("the baseline is right");
            assert!(flags.user_verified && !flags.backup_eligible);
            assert_eq!(flags.counter, 1);

            for (what, change) in common_changes() {
                let mut ceremony = Ceremony::new(kind);
                change(&mut ceremony);
                assert!(ceremony.check().is_none(), "{kind}: {what} was taken");
            }

            // Authenticator data too short to hold the flags and count.
            let ceremony = Ceremony::new(kind);
            assert!(
                check_common(
                    &ceremony.client_data(),
                    &ceremony.auth_data(ceremony.flags)[..36],
                    &Expected {
                        client_data_type: kind,
                        challenge: &ceremony.sent_challenge,
                        origins: &Ceremony::origins(),
                        relying_party_id: RP_ID,
                        user_verification: true,
                    },
                )
                .is_none()
            );
        }

        // Unverified is fine when verification isn't asked for, and backed up
        // when eligible.
        let mut ceremony = Ceremony::assertion();
        ceremony.flags = 0x01 | 0x08 | 0x10;
        ceremony.user_verification = false;
        let flags = ceremony.check().unwrap();
        assert!(!flags.user_verified && flags.backup_eligible && flags.backed_up);
    }

    #[test]
    fn register_refuses_any_one_thing_wrong() {
        let made = Ceremony::registration()
            .register()
            .expect("the baseline is right");
        assert_eq!(made.credential_id, vec![9; 16]);
        assert_eq!(made.counter, 1);

        let mut changes = common_changes();
        changes.extend::<[Change; 11]>([
            ("a byte after the key", |c| c.after_key = vec![0]),
            ("extensions without the flag", |c| {
                c.after_key = serde_cbor_2::to_vec(&Cbor::Map(BTreeMap::new())).unwrap();
            }),
            ("the extensions flag without extensions", |c| {
                c.flags |= 0x80
            }),
            ("extensions that aren't a map", |c| {
                c.flags |= 0x80;
                c.after_key = serde_cbor_2::to_vec(&Cbor::Array(Vec::new())).unwrap();
            }),
            ("a byte after the extensions", |c| {
                c.flags |= 0x80;
                c.after_key = vec![0xa0, 0];
            }),
            ("a raw ID that isn't the attested credential's", |c| {
                c.raw_id = vec![10; 16];
            }),
            ("a credential the user already has", |c| {
                c.excluded.push(c.credential_id.clone());
            }),
            ("an empty credential ID", |c| {
                c.credential_id = Vec::new();
                c.raw_id = Vec::new();
            }),
            ("a credential ID longer than WebAuthn allows", |c| {
                c.credential_id = vec![9; LONGEST_CREDENTIAL_ID + 1];
                c.raw_id = c.credential_id.clone();
            }),
            ("an algorithm not listed", |c| {
                c.allowed = vec![MlDsa::MlDsa65]
            }),
            ("no algorithm listed", |c| c.allowed = Vec::new()),
        ]);

        for (what, change) in changes {
            let mut ceremony = Ceremony::registration();
            change(&mut ceremony);
            assert!(ceremony.register().is_none(), "{what} was taken");
        }

        // Extensions the flag says are there are fine.
        let mut ceremony = Ceremony::registration();
        ceremony.flags |= 0x80;
        ceremony.after_key = cose_entries(&[(Cbor::Text("credProtect".into()), Cbor::Integer(2))]);
        assert!(ceremony.register().is_some());
    }

    #[test]
    fn register_refuses_authenticator_data_without_a_credential() {
        let ceremony = Ceremony::registration();
        let public_key = ceremony.public_key();

        assert!(
            register(
                &ceremony.raw_id,
                &ceremony.client_data(),
                &ceremony.auth_data(ceremony.flags),
                &public_key,
                &Expected {
                    client_data_type: "webauthn.create",
                    challenge: &ceremony.sent_challenge,
                    origins: &Ceremony::origins(),
                    relying_party_id: RP_ID,
                    user_verification: true,
                },
                &ceremony.allowed,
                &[],
            )
            .is_none()
        );
    }

    #[test]
    fn assert_refuses_any_one_thing_wrong() {
        let Asserted::Right(flags) = Ceremony::assertion().assert() else {
            panic!("the baseline is right");
        };
        assert_eq!(flags.counter, 1);

        let mut changes = common_changes();
        changes.extend::<[Change; 8]>([
            ("backup eligibility gained since registration", |c| {
                c.flags |= 0x08;
            }),
            ("backup eligibility lost since registration", |c| {
                c.stored_backup_eligible = Some(true);
            }),
            ("a raw ID that isn't the stored credential's", |c| {
                c.raw_id = vec![10; 16];
            }),
            ("a stored key of the wrong length", |c| {
                c.stored_public.pop();
            }),
            ("a stored key of another set's length", |c| {
                c.stored_public = vec![1; MlDsa::MlDsa65.public_key_length()];
            }),
            ("a signature from another key", |c| c.signer = signer(8)),
            ("an algorithm no longer listed", |c| {
                c.allowed = vec![MlDsa::MlDsa65];
            }),
            ("no algorithm listed", |c| c.allowed = Vec::new()),
        ]);

        for (what, change) in changes {
            let mut ceremony = Ceremony::assertion();
            change(&mut ceremony);
            assert!(
                matches!(ceremony.assert(), Asserted::Wrong),
                "{what} was taken"
            );
        }
    }

    #[test]
    fn assert_says_when_the_count_did_not_go_up() {
        let mut ceremony = Ceremony::assertion();
        ceremony.stored_counter = 1;
        assert!(matches!(ceremony.assert(), Asserted::Cloned));

        // Neither counting is a synced passkey's way, not a clone's.
        ceremony.stored_counter = 0;
        ceremony.counter = 0;
        assert!(matches!(ceremony.assert(), Asserted::Right(_)));

        // Eligibility the record never noted is taken from the answer.
        let mut ceremony = Ceremony::assertion();
        ceremony.stored_backup_eligible = None;
        ceremony.flags |= 0x08;
        assert!(matches!(ceremony.assert(), Asserted::Right(_)));
    }
}
