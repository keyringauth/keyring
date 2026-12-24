//! Recovery codes, as the PHP package's `RecoveryCodes` factor keeps them:
//! single-use codes stored as keyed hashes in the authenticator's secret (a
//! JSON list, encrypted with the application key like any secret), never
//! in plain text.
//!
//! A keyed hash is quick to work out, so it's only enough for a code too
//! long to guess, and a code is only accepted in one of two forms that are:
//! Keyring's own, 26 base32 characters (128 bits) in either case, or
//! Fortify's, 20 letters and digits whose case counts.

use laravel::crypt::Encrypter;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::authenticators::{self, Authenticator};
use crate::sessions::keyed_hash;

/// Where a set keeps when one of its codes was last used, so the app can
/// ask the user to make a new set: the PHP package's `USED_AT`.
pub(crate) const USED_AT: &str = "code_used_at";

/// The purpose the codes' keyed hashes are made for.
const PURPOSE: &str = "recovery-codes";

/// How many codes a set has, unless the application says otherwise.
const COUNT: usize = 8;

/// A new set of recovery codes: the codes to show the user once, and the
/// secret to store for them, which the caller encrypts as it stores it.
#[derive(Clone)]
#[non_exhaustive]
pub struct RecoveryCodes {
    pub codes: Vec<String>,
    pub secret: String,
}

// By hand, so the codes never reach a log through `{:?}`.
impl std::fmt::Debug for RecoveryCodes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryCodes")
            .field("codes", &"[redacted]")
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl RecoveryCodes {
    /// Eight codes of 128 random bits each, as OWASP ASVS 5.0.0 (11.5.1)
    /// asks of anything that mustn't be guessed: 26 lowercase base32
    /// characters in groups of four with the last two on their own, as
    /// `xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xx`. The secret holds their keyed
    /// hashes, made with the encrypter's current key.
    pub fn generate(encrypter: &Encrypter) -> laravel::Result<Self> {
        Self::generate_count(COUNT, encrypter)
    }

    /// A set of `count` codes, as [`generate`](Self::generate) makes them:
    /// the PHP package's `new RecoveryCodes(count: ...)`, as
    /// `KeyringConfig::factors.recovery_codes` sets it.
    pub fn generate_count(count: usize, encrypter: &Encrypter) -> laravel::Result<Self> {
        let mut codes = Vec::with_capacity(count);

        for _ in 0..count {
            let mut bytes = [0_u8; 16];
            getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;

            let encoded = base32_lower(&bytes);
            let groups: Vec<&str> = encoded
                .as_bytes()
                .chunks(4)
                .map(|chunk| std::str::from_utf8(chunk).expect("base32 is ASCII"))
                .collect();

            codes.push(groups.join("-"));
        }

        let key = encrypter
            .keys()
            .next()
            .ok_or_else(|| laravel::Error::msg("the application has no key"))?;
        let hashes: Vec<String> = codes
            .iter()
            .map(|code| {
                keyed_hash(
                    key,
                    PURPOSE,
                    &canonical(code).expect("a new code is canonical"),
                )
            })
            .collect();

        Ok(Self {
            secret: serde_json::to_string(&hashes)?,
            codes,
        })
    }
}

/// The secret for a set of codes made elsewhere, such as Fortify's, as the
/// PHP package's `RecoveryCodes::secretFor()`: their keyed hashes, made
/// with the encrypter's current key. `None` when a code isn't in a form
/// Keyring keeps ([`accepts`]), as one too easy to guess to keep as a
/// keyed hash.
pub(crate) fn secret_for(
    codes: &[String],
    encrypter: &Encrypter,
) -> laravel::Result<Option<String>> {
    let key = encrypter
        .keys()
        .next()
        .ok_or_else(|| laravel::Error::msg("the application has no key"))?;
    let Some(hashes) = codes
        .iter()
        .map(|code| canonical(code).map(|code| keyed_hash(key, PURPOSE, &code)))
        .collect::<Option<Vec<String>>>()
    else {
        return Ok(None);
    };

    Ok(Some(serde_json::to_string(&hashes)?))
}

/// Whether a code is in a form Keyring keeps and accepts, as the PHP
/// package's `RecoveryCodes::accepts()`.
pub(crate) fn accepts(code: &str) -> bool {
    canonical(code).is_some()
}

/// The code as it's hashed, without the spaces and dashes it's shown or
/// typed with, or `None` when it's in neither form Keyring keeps. Its own
/// codes read the same in either case; an imported one is left as typed,
/// since lowercased it has about 102 bits rather than 119.
fn canonical(code: &str) -> Option<String> {
    let code = super::normalise_code(code);
    let all = |allowed: fn(u8) -> bool| code.bytes().all(allowed);

    if code.len() == 26 && all(|byte| byte.is_ascii_alphabetic() || (b'2'..=b'7').contains(&byte)) {
        Some(code.to_ascii_lowercase())
    } else if code.len() == 20 && all(|byte| byte.is_ascii_alphanumeric()) {
        Some(code)
    } else {
        None
    }
}

/// Check a code against the set, and spend it if it's there, so it can't
/// be used again. Its hash is made with every application key, the current
/// one first, so codes made before the key was rotated still work. Returns
/// how many codes are left once it's spent, or `None` when it isn't one.
pub(crate) async fn verify(
    authenticator: &Authenticator,
    code: &str,
    encrypter: &Encrypter,
) -> laravel::Result<Option<usize>> {
    let Some(code) = canonical(code) else {
        return Ok(None);
    };
    let candidates: Vec<String> = encrypter
        .keys()
        .map(|key| keyed_hash(key, PURPOSE, &code))
        .collect();
    let matches = |stored: &String| {
        candidates
            .iter()
            .any(|candidate| bool::from(stored.as_bytes().ct_eq(candidate.as_bytes())))
    };

    // Checked first against what was loaded, so a wrong code costs no
    // write, then again on the locked row, which another request may have
    // spent it from since.
    if !authenticator.hashes().iter().any(matches) {
        return Ok(None);
    }

    let mut remaining = 0;

    let used = authenticators::consume(authenticator, |mut stored| {
        let mut hashes: Vec<String> = serde_json::from_str(stored.secret.as_deref()?).ok()?;
        let index = hashes.iter().position(matches)?;
        hashes.remove(index);
        remaining = hashes.len();

        // Kept on the set until a new one takes its place.
        stored
            .meta
            .insert(USED_AT.to_owned(), json!(super::unix_now()));
        stored.secret = Some(Value::from(hashes).to_string());

        Some(stored)
    })
    .await?;

    Ok(used.then_some(remaining))
}

/// RFC 4648 base32 in lowercase, without padding.
fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

    let mut encoded = String::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);

    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;

        while bits >= 5 {
            bits -= 5;
            encoded.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }

    if bits > 0 {
        encoded.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }

    encoded
}

#[cfg(test)]
mod tests {
    use laravel::crypt::Cipher;

    use super::*;

    fn encrypter() -> Encrypter {
        Encrypter::new("0123456789abcdef0123456789abcdef", Cipher::Aes256Cbc).unwrap()
    }

    #[test]
    fn a_set_is_eight_codes_of_26_base32_characters_in_groups_of_four() {
        let set = RecoveryCodes::generate(&encrypter()).unwrap();

        assert_eq!(set.codes.len(), 8);
        for code in &set.codes {
            assert_eq!(code.len(), 32, "{code}");
            assert_eq!(
                code.split('-').map(str::len).collect::<Vec<_>>(),
                [4, 4, 4, 4, 4, 4, 2]
            );
            assert!(canonical(code).is_some());
        }

        let hashes: Vec<String> = serde_json::from_str(&set.secret).unwrap();
        assert_eq!(hashes.len(), 8);
        assert!(!set.secret.contains(&set.codes[0]));
    }

    #[test]
    fn codes_are_the_php_packages_keyed_hash_of_the_canonical_form() {
        let key = encrypter();
        let key = key.keys().next().unwrap();

        // hash_hmac('sha256', 'aaaaaaaaaaaaaaaaaaaaaaaaaa', hash_hkdf('sha256', $key, 32, 'keyring:recovery-codes'))
        assert_eq!(
            keyed_hash(
                key,
                PURPOSE,
                &canonical("AAAA AAAA-AAAA-AAAA-AAAA-AAAA-AA").unwrap()
            ),
            "9dd5fde81e29e233d7c2a68998854cc1757142604c2854cd8acfdf62cd03de6b"
        );
    }

    #[test]
    fn only_keyrings_and_fortifys_forms_are_codes() {
        assert_eq!(
            canonical("ABCD-efgh-2345-6723-4567-abcd-ef").as_deref(),
            Some("abcdefgh234567234567abcdef")
        );
        assert_eq!(
            canonical("Fortify1234567890abc").as_deref(),
            Some("Fortify1234567890abc")
        );
        assert_eq!(canonical("short"), None);
        assert_eq!(canonical("abcd-efgh-2345-6789-abcd-efgh-ab"), None);
    }
}
