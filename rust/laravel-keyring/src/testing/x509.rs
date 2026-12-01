//! The few X.509 certificates a [`VirtualManufacturer`](super::VirtualManufacturer)
//! makes, encoded by hand: P-256 keys signing with ECDSA and SHA-256, with
//! the subject a `packed` attestation certificate has to have, and the
//! extensions a chain to a root needs.

use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha1::Sha1;
use sha2::Digest;

const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const COUNTRY: &[u8] = &[0x55, 0x04, 0x06];
const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
const UNIT: &[u8] = &[0x55, 0x04, 0x0b];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
/// FIDO's `id-fido-gen-ce-aaguid`, 1.3.6.1.4.1.45724.1.1.4.
const AAGUID: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xe5, 0x1c, 0x01, 0x01, 0x04,
];

/// A certificate to make.
pub(crate) struct Certificate<'a> {
    /// The subject's common name.
    pub name: &'a str,
    pub key: &'a VerifyingKey,
    /// The issuer's common name, or `None` for a root, which signs itself.
    pub issuer: Option<&'a str>,
    /// The key that signs it: the issuer's, or the root's own.
    pub signer: &'a SigningKey,
    /// Whether it's a certificate authority's.
    pub authority: bool,
    pub path_length: Option<u8>,
    /// The model it's for, named in FIDO's extension.
    pub aaguid: Option<[u8; 16]>,
    /// How many days it lasts.
    pub days: u32,
}

impl Certificate<'_> {
    /// Its DER encoding, signed.
    pub(crate) fn der(&self) -> Vec<u8> {
        let algorithm = sequence(&[oid(ECDSA_WITH_SHA256)]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let now = i64::try_from(now).unwrap_or(0);
        let not_before = now - 24 * 60 * 60;
        let not_after = now + i64::from(self.days) * 24 * 60 * 60;

        let mut extensions = vec![
            extension(BASIC_CONSTRAINTS, true, &self.basic_constraints()),
            extension(SUBJECT_KEY_ID, false, &tlv(0x04, &key_id(self.key))),
        ];
        if self.authority {
            // keyCertSign, and cRLSign for a root.
            let usage = if self.issuer.is_none() {
                tlv(0x03, &[0x01, 0x06])
            } else {
                tlv(0x03, &[0x02, 0x04])
            };
            extensions.push(extension(KEY_USAGE, true, &usage));
        }
        extensions.push(extension(
            AUTHORITY_KEY_ID,
            false,
            &sequence(&[tlv(0x80, &key_id(self.signer.verifying_key()))]),
        ));
        if let Some(aaguid) = self.aaguid {
            extensions.push(extension(AAGUID, false, &tlv(0x04, &aaguid)));
        }

        let tbs = sequence(&[
            tlv(0xa0, &integer(&[2])),
            integer(&serial()),
            algorithm.clone(),
            name(self.issuer.unwrap_or(self.name)),
            sequence(&[time(not_before), time(not_after)]),
            name(self.name),
            public_key(self.key),
            tlv(0xa3, &sequence(&extensions)),
        ]);
        let signature: Signature = self.signer.sign(&tbs);

        sequence(&[tbs, algorithm, bit_string(signature.to_der().as_bytes())])
    }

    fn basic_constraints(&self) -> Vec<u8> {
        let mut fields = Vec::new();

        if self.authority {
            fields.push(tlv(0x01, &[0xff]));

            if let Some(length) = self.path_length {
                fields.push(integer(&[length]));
            }
        }

        sequence(&fields)
    }
}

/// A certificate as PEM.
pub(crate) fn pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect();

    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// A P-256 public key as PEM, in its `SubjectPublicKeyInfo`.
pub(crate) fn public_key_pem(key: &VerifyingKey) -> String {
    pem(&public_key(key)).replace("CERTIFICATE", "PUBLIC KEY")
}

/// C=US, O=Keyring, OU=Authenticator Attestation, CN=`common`: the
/// subject a `packed` attestation certificate has to have.
fn name(common: &str) -> Vec<u8> {
    let attribute = |kind: &[u8], tag: u8, value: &str| {
        tlv(0x31, &sequence(&[oid(kind), tlv(tag, value.as_bytes())]))
    };

    sequence(&[
        attribute(COUNTRY, 0x13, "US"),
        attribute(ORGANIZATION, 0x0c, "Keyring"),
        attribute(UNIT, 0x0c, "Authenticator Attestation"),
        attribute(COMMON_NAME, 0x0c, common),
    ])
}

fn public_key(key: &VerifyingKey) -> Vec<u8> {
    sequence(&[
        sequence(&[oid(EC_PUBLIC_KEY), oid(PRIME256V1)]),
        bit_string(key.to_sec1_point(false).as_bytes()),
    ])
}

/// The SHA-1 of the public key, as OpenSSL names a key.
fn key_id(key: &VerifyingKey) -> Vec<u8> {
    Sha1::digest(key.to_sec1_point(false).as_bytes()).to_vec()
}

fn extension(kind: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = vec![oid(kind)];

    if critical {
        fields.push(tlv(0x01, &[0xff]));
    }
    fields.push(tlv(0x04, value));

    sequence(&fields)
}

/// UTCTime until 2050, and GeneralizedTime from then, as RFC 5280 has it.
fn time(seconds: i64) -> Vec<u8> {
    let at = laravel::time::Timestamp::from_second(seconds).unwrap_or_default();

    if at.strftime("%Y").to_string().as_str() < "2050" {
        tlv(0x17, at.strftime("%y%m%d%H%M%SZ").to_string().as_bytes())
    } else {
        tlv(0x18, at.strftime("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}

/// A positive serial number, 8 random bytes.
fn serial() -> Vec<u8> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).expect("the system has randomness");
    bytes[0] = (bytes[0] & 0x7f) | 0x01;

    bytes.to_vec()
}

fn integer(bytes: &[u8]) -> Vec<u8> {
    let mut value = bytes.to_vec();

    if value.first().is_some_and(|first| first & 0x80 != 0) {
        value.insert(0, 0);
    }

    tlv(0x02, &value)
}

fn oid(encoded: &[u8]) -> Vec<u8> {
    tlv(0x06, encoded)
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = vec![0];
    value.extend_from_slice(bytes);

    tlv(0x03, &value)
}

fn sequence(fields: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &fields.concat())
}

/// A tag, its content's length and the content.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    let length = content.len();

    if length < 0x80 {
        encoded.push(u8::try_from(length).unwrap_or_default());
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        encoded.push(0x80 | u8::try_from(bytes.len()).unwrap_or_default());
        encoded.extend_from_slice(&bytes);
    }

    encoded.extend_from_slice(content);
    encoded
}
