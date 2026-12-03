//! A JSON Web Signature in compact form (RFC 7515), as an ID token is sent,
//! the PHP package's `SignedToken`. Parsing one checks nothing but its
//! shape: what it claims is only worth reading once [`SignedToken::signed_by`]
//! says one of the provider's keys signed it.
//!
//! Only asymmetric algorithms are taken, so the key that checks a signature
//! can never make one. `none` signs nothing, and with HS256 the provider's
//! public key would be the secret. The algorithm the token names must also
//! be the one its key is for, so a token can't pick how its own key is read.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

/// RS256 is what OpenID Connect requires every provider to offer, ES256 and
/// EdDSA (or Ed25519, as RFC 9864 renames it) are what newer ones sign with,
/// and PS256 is RS256's successor.
pub(crate) const ALGORITHMS: &[&str] = &["RS256", "PS256", "ES256", "EdDSA", "Ed25519"];

/// Far longer than any ID token, and short enough that a hostile one can't
/// cost much to look at.
const LONGEST: usize = 64 * 1024;

/// The shortest RSA key a signature is checked with: its own floor, not the
/// one passkeys have.
pub(crate) const SHORTEST_RSA_KEY: usize = 2048;

/// The longest RSA key, as web-auth/cose-lib's `RsaKeyValidator` allows.
const LONGEST_RSA_KEY: usize = 16384;

/// How deep the header and claims may nest, as PHP's `json_decode()` is
/// given.
const DEEPEST: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct SignedToken {
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    signed: String,
    signature: Vec<u8>,
}

impl SignedToken {
    /// The token, when it's a compact JWS with JSON objects inside and no
    /// critical header parameters. The error says what it isn't.
    pub fn parse(token: &str) -> Result<Self, &'static str> {
        if token.len() > LONGEST {
            return Err("It is longer than 64 KiB.");
        }

        let parts: Vec<&str> = token.split('.').collect();
        let base64url = |part: &str| {
            part.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        };

        let [header, claims, signature] = parts[..] else {
            return Err("It is not a signed JWT in compact form.");
        };

        if header.is_empty()
            || claims.is_empty()
            || !base64url(header)
            || !base64url(claims)
            || !base64url(signature)
        {
            return Err("It is not a signed JWT in compact form.");
        }

        let header_object = object(header)?;

        // Extensions that must be understood: Keyring understands none.
        if header_object.contains_key("crit") {
            return Err("It names critical header parameters.");
        }

        Ok(Self {
            header: header_object,
            claims: object(claims)?,
            signed: format!("{header}.{claims}"),
            signature: decode(signature)?,
        })
    }

    pub fn algorithm(&self) -> Option<&str> {
        self.header.get("alg").and_then(Value::as_str)
    }

    pub fn key_id(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    /// Whether this JSON Web Key (RFC 7517) signed the token, with an
    /// algorithm Keyring takes and the key is for. A key that names its use,
    /// operations or algorithm has to allow this one, an EC key has to be on
    /// P-256 and an OKP key Ed25519, and an RSA key has to be at least
    /// [`SHORTEST_RSA_KEY`] bits long.
    pub fn signed_by(&self, jwk: &Map<String, Value>) -> bool {
        let Some(algorithm) = self.algorithm().filter(|alg| ALGORITHMS.contains(alg)) else {
            return false;
        };

        // A member that's null isn't there, as PHP's `isset()` reads it.
        let member = |name: &str| jwk.get(name).filter(|value| !value.is_null());

        if member("alg").is_some_and(|alg| alg.as_str() != Some(algorithm))
            || member("use").is_some_and(|usage| usage.as_str() != Some("sig"))
            || member("key_ops").is_some_and(|ops| {
                !ops.as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("verify")))
            })
        {
            return false;
        }

        // A key that isn't what it says, or holds a coordinate that isn't
        // base64url, is no key at all.
        match algorithm {
            "RS256" => self.verify_rsa(jwk, false),
            "PS256" => self.verify_rsa(jwk, true),
            "ES256" => self.verify_ec(jwk),
            _ => self.verify_ed25519(jwk),
        }
        .unwrap_or(false)
    }

    fn verify_rsa(&self, jwk: &Map<String, Value>, pss: bool) -> Option<bool> {
        use rsa::signature::Verifier;

        if jwk.get("kty")?.as_str()? != "RSA" {
            return Some(false);
        }

        let n = decode(jwk.get("n")?.as_str()?).ok()?;
        let e = decode(jwk.get("e")?.as_str()?).ok()?;

        if !valid_rsa_key(&n, &e) {
            return Some(false);
        }

        let n = rsa::BoxedUint::from_be_slice_vartime(&n);
        let e = rsa::BoxedUint::from_be_slice_vartime(&e);
        let key =
            rsa::PublicKey::new_with_size_limits(n, e, SHORTEST_RSA_KEY..=LONGEST_RSA_KEY).ok()?;

        Some(if pss {
            let signature = rsa::pss::Signature::try_from(self.signature.as_slice()).ok()?;

            rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_auto_salt_len(key)
                .verify(self.signed.as_bytes(), &signature)
                .is_ok()
        } else {
            let signature = rsa::pkcs1v15::Signature::try_from(self.signature.as_slice()).ok()?;

            rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
                .verify(self.signed.as_bytes(), &signature)
                .is_ok()
        })
    }

    fn verify_ec(&self, jwk: &Map<String, Value>) -> Option<bool> {
        use p256::ecdsa::signature::Verifier;

        if jwk.get("kty")?.as_str()? != "EC" || jwk.get("crv")?.as_str()? != "P-256" {
            return Some(false);
        }

        let x = decode(jwk.get("x")?.as_str()?).ok()?;
        let y = decode(jwk.get("y")?.as_str()?).ok()?;

        if x.len() != 32 || y.len() != 32 || self.signature.len() != 64 {
            return Some(false);
        }

        let mut point = vec![0x04];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);

        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()?;
        // Neither half may be zero, which no signature is.
        let signature = p256::ecdsa::Signature::from_slice(&self.signature).ok()?;

        Some(key.verify(self.signed.as_bytes(), &signature).is_ok())
    }

    fn verify_ed25519(&self, jwk: &Map<String, Value>) -> Option<bool> {
        if jwk.get("kty")?.as_str()? != "OKP" || jwk.get("crv")?.as_str()? != "Ed25519" {
            return Some(false);
        }

        let x: [u8; 32] = decode(jwk.get("x")?.as_str()?).ok()?.try_into().ok()?;
        let signature: [u8; 64] = self.signature.clone().try_into().ok()?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&x).ok()?;

        Some(
            key.verify_strict(
                self.signed.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .is_ok(),
        )
    }
}

/// web-auth/cose-lib's `RsaKeyValidator`: a modulus that's odd and between
/// the shortest and longest lengths, and an exponent that's odd, at least 3
/// and smaller than the modulus.
fn valid_rsa_key(n: &[u8], e: &[u8]) -> bool {
    let n = strip(n);
    let e = strip(e);
    let bits = |value: &[u8]| {
        value.first().map_or(0, |first| {
            (value.len() - 1) * 8 + (8 - first.leading_zeros() as usize)
        })
    };

    let (Some(n_last), Some(e_last)) = (n.last(), e.last()) else {
        return false;
    };

    (SHORTEST_RSA_KEY..=LONGEST_RSA_KEY).contains(&bits(n))
        && n_last & 1 == 1
        && e_last & 1 == 1
        && !(e.len() == 1 && e[0] < 3)
        && (e.len() < n.len() || (e.len() == n.len() && e < n))
        && e.len() <= 256
}

fn strip(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len());

    &value[start..]
}

fn object(segment: &str) -> Result<Map<String, Value>, &'static str> {
    let bytes = decode(segment)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| "It does not hold JSON.")?;

    if depth(&value) > DEEPEST {
        return Err("It does not hold JSON.");
    }

    match value {
        Value::Object(object) => Ok(object),
        _ => Err("It does not hold a JSON object."),
    }
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(fields) => 1 + fields.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn decode(value: &str) -> Result<Vec<u8>, &'static str> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "It is not base64url.")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Tokens openssl signed with a 2048-bit and a 1024-bit RSA key, and
    /// the keys' public halves.
    fn rsa() -> Value {
        serde_json::from_str(include_str!("testdata/rsa.json")).unwrap()
    }

    fn jwk(value: &Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn with(mut key: Map<String, Value>, name: &str, value: Value) -> Map<String, Value> {
        key.insert(name.to_owned(), value);
        key
    }

    fn signed(algorithm: &str, sign: impl Fn(&[u8]) -> Vec<u8>) -> SignedToken {
        let header = URL_SAFE_NO_PAD.encode(json!({ "alg": algorithm }).to_string());
        let claims = URL_SAFE_NO_PAD.encode(r#"{"sub":"taylor"}"#);
        let signature = sign(format!("{header}.{claims}").as_bytes());

        SignedToken::parse(&format!(
            "{header}.{claims}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        ))
        .unwrap()
    }

    #[test]
    fn rs256_and_ps256_are_checked_with_the_rsa_key() {
        let vectors = rsa();
        let key = jwk(&vectors["jwk2048"]);
        let rs256 = SignedToken::parse(vectors["rs256"].as_str().unwrap()).unwrap();
        let ps256 = SignedToken::parse(vectors["ps256"].as_str().unwrap()).unwrap();

        assert!(rs256.signed_by(&key));
        assert!(ps256.signed_by(&key));
        assert!(rs256.signed_by(&with(key.clone(), "key_ops", json!(["verify"]))));

        // A key that says it's for something else, or another algorithm.
        assert!(!rs256.signed_by(&with(key.clone(), "use", json!("enc"))));
        assert!(!rs256.signed_by(&with(key.clone(), "alg", json!("PS256"))));
        assert!(!rs256.signed_by(&with(key.clone(), "key_ops", json!(["sign"]))));
        assert!(!rs256.signed_by(&with(key.clone(), "key_ops", json!("verify"))));
        assert!(!rs256.signed_by(&with(key.clone(), "kty", json!("EC"))));
    }

    #[test]
    fn a_changed_rsa_token_isnt_signed_by_its_key() {
        let vectors = rsa();
        let token = vectors["rs256"].as_str().unwrap();
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let (header, _) = signed.split_once('.').unwrap();
        let other = URL_SAFE_NO_PAD.encode(r#"{"sub":"someone-else"}"#);

        let changed = SignedToken::parse(&format!("{header}.{other}.{signature}")).unwrap();

        assert!(!changed.signed_by(&jwk(&vectors["jwk2048"])));
    }

    #[test]
    fn an_rsa_key_shorter_than_2048_bits_signs_nothing() {
        let vectors = rsa();
        let token = SignedToken::parse(vectors["rs256_1024"].as_str().unwrap()).unwrap();

        assert!(!token.signed_by(&jwk(&vectors["jwk1024"])));
    }

    #[test]
    fn es256_is_checked_with_a_p256_key() {
        use p256::ecdsa::signature::Signer;

        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let public = jwk(&json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        }));
        let sign = |message: &[u8]| {
            let signature: p256::ecdsa::Signature = key.sign(message);
            signature.to_bytes().to_vec()
        };

        assert!(signed("ES256", sign).signed_by(&public));
        assert!(!signed("ES256", sign).signed_by(&with(public.clone(), "crv", json!("P-384"))));
        // An algorithm the key isn't for, and a signature of no length.
        assert!(!signed("RS256", sign).signed_by(&public));
        assert!(!signed("ES256", |_| Vec::new()).signed_by(&public));
        assert!(!signed("ES256", |_| vec![0; 64]).signed_by(&public));
    }

    #[test]
    fn eddsa_is_checked_with_an_ed25519_key() {
        use ed25519_dalek::Signer as _;

        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let public = jwk(&json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        }));
        let sign = |message: &[u8]| key.sign(message).to_bytes().to_vec();

        assert!(signed("EdDSA", sign).signed_by(&public));
        assert!(signed("Ed25519", sign).signed_by(&public));
        assert!(!signed("EdDSA", sign).signed_by(&with(public.clone(), "crv", json!("X25519"))));
    }

    #[test]
    fn symmetric_and_unsigned_algorithms_are_never_taken() {
        let any = jwk(&json!({ "kty": "oct", "k": "c2VjcmV0" }));

        for algorithm in ["none", "HS256", "RS384", "ES512"] {
            assert!(
                !signed(algorithm, |_| b"x".to_vec()).signed_by(&any),
                "{algorithm}"
            );
        }
    }

    #[test]
    fn only_a_compact_jws_with_json_objects_parses() {
        assert!(SignedToken::parse("a.b").is_err());
        assert!(SignedToken::parse("a.b.c.d").is_err());
        assert!(SignedToken::parse("a=.b.c").is_err());

        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#);
        let list = URL_SAFE_NO_PAD.encode("[1]");
        assert_eq!(
            SignedToken::parse(&format!("{header}.{list}.")).unwrap_err(),
            "It does not hold a JSON object."
        );

        let claims = URL_SAFE_NO_PAD.encode("{}");
        assert!(SignedToken::parse(&format!("{header}.{claims}.")).is_ok());
    }

    #[test]
    fn critical_header_parameters_are_refused() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","crit":["exp"]}"#);
        let claims = URL_SAFE_NO_PAD.encode("{}");

        assert_eq!(
            SignedToken::parse(&format!("{header}.{claims}.")).unwrap_err(),
            "It names critical header parameters."
        );
    }

    #[test]
    fn a_token_longer_than_64_kib_is_refused() {
        assert_eq!(
            SignedToken::parse(&"a".repeat(LONGEST + 1)).unwrap_err(),
            "It is longer than 64 KiB."
        );
    }

    #[test]
    fn json_nested_deeper_than_php_reads_is_refused() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#);
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(40), "]".repeat(40));

        assert!(
            SignedToken::parse(&format!("{header}.{}.", URL_SAFE_NO_PAD.encode(deep))).is_err()
        );
    }

    #[test]
    fn rsa_keys_are_held_to_cose_libs_rules() {
        let modulus = |bytes: usize| {
            let mut n = vec![0xff; bytes];
            n[bytes - 1] = 0x01;
            n
        };

        assert!(valid_rsa_key(&modulus(256), &[0x01, 0x00, 0x01]));
        // 1024 bits is too short, and an even modulus or exponent is no key.
        assert!(!valid_rsa_key(&modulus(128), &[0x01, 0x00, 0x01]));
        let mut even = modulus(256);
        even[255] = 0x02;
        assert!(!valid_rsa_key(&even, &[0x01, 0x00, 0x01]));
        assert!(!valid_rsa_key(&modulus(256), &[0x01, 0x00, 0x00]));
        assert!(!valid_rsa_key(&modulus(256), &[0x01]));
        assert!(!valid_rsa_key(&modulus(256), &[]));
    }
}
