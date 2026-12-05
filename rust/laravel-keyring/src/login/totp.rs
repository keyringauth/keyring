//! Time-based one-time passwords from an authenticator app (RFC 6238), as
//! the PHP package's `Totp` factor checks them.
//!
//! The RFC is a few lines over HMAC, which the crate already builds, so it's
//! done here rather than with `totp-rs`: that crate checks a code against
//! the system clock and only says whether it matched, where Keyring needs
//! Laravel for Rust's clock (which tests and the contract app move) and the
//! step the code was made for, which is what stops it being used twice.
//!
//! The last step used is kept in the authenticator's `meta`, as
//! `last_timestep`, and the digest the app makes codes with as `algorithm`
//! (SHA-1 when there's none, as for an authenticator set up before there
//! was a choice). The secret is base32, encrypted with the application key.

use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

use super::authenticators::{self, Authenticator};

/// The meta key the last step used is kept under.
const LAST_TIMESTEP: &str = "last_timestep";

/// The most 30 second steps either side of now a code may be from. A
/// window of 1 takes the step before and after as well, as RFC 6238 allows
/// for delay and a clock that's a little off; 0 takes only this step's, as
/// OWASP ASVS 5.0.0 (6.5.5) asks.
pub(crate) const MAX_WINDOW: u8 = 1;

/// Refuse a `factors.totp.window` wider than [`MAX_WINDOW`], at startup: a
/// wider one keeps every code working for minutes.
pub(crate) fn check_window(window: u8) -> laravel::Result<()> {
    if window > MAX_WINDOW {
        return Err(laravel::Error::msg(format!(
            "KeyringConfig::factors.totp.window is {window}. Keyring accepts 0 (a code works for its own 30 seconds, \
             as requirement 6.5.5 of OWASP ASVS 5.0.0 asks) or 1 (one step either side, for clocks that are a \
             little off): a wider one keeps every code working for minutes."
        )));
    }

    Ok(())
}

const DIGITS: u32 = 6;
const PERIOD: i64 = 30;

/// The digests RFC 6238 lets a code be made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    /// The digest an authenticator's codes are made with, or `None` when
    /// it's one RFC 6238 doesn't have: then no code matches.
    pub(crate) fn of(meta: &Map<String, Value>) -> Option<Self> {
        match meta.get("algorithm") {
            None | Some(Value::Null) => Some(Self::Sha1),
            Some(Value::String(algorithm)) => Self::named(algorithm),
            Some(_) => None,
        }
    }

    /// The digest by its name, as the PHP package's `Totp::known()` reads
    /// one: `None` for any other.
    pub(crate) fn named(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// The 30 second step `seconds` since the epoch falls in.
pub(crate) fn timestep(seconds: i64) -> i64 {
    seconds.div_euclid(PERIOD)
}

/// The code for a step: RFC 4226's dynamic truncation of the HMAC of the
/// step's big-endian count, six digits.
pub(crate) fn code_at(secret: &[u8], algorithm: Algorithm, step: i64) -> String {
    let counter = step.to_be_bytes();
    let digest = match algorithm {
        Algorithm::Sha1 => hmac::<Hmac<Sha1>>(secret, &counter),
        Algorithm::Sha256 => hmac::<Hmac<Sha256>>(secret, &counter),
        Algorithm::Sha512 => hmac::<Hmac<Sha512>>(secret, &counter),
    };

    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);

    format!(
        "{:0width$}",
        binary % 10_u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

fn hmac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(message);

    mac.finalize().into_bytes().to_vec()
}

/// The step `code` was made for, if it's a right code for the secret from
/// within `window` steps of `now` and later than `after`, as
/// Google2FA's `verifyKeyNewer()` finds it. The oldest such step wins.
pub(crate) fn matching_step(
    secret: &[u8],
    algorithm: Algorithm,
    code: &str,
    now: i64,
    window: u8,
    after: i64,
) -> Option<i64> {
    if code.len() != DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    let window = i64::from(window.min(MAX_WINDOW));
    let mut found = None;

    // Every step is worked out, matching or not, so how long it takes
    // doesn't say which step a code was for.
    for step in (now - window).max(after.saturating_add(1))..=now + window {
        let candidate = code_at(secret, algorithm, step);

        if bool::from(candidate.as_bytes().ct_eq(code.as_bytes())) && found.is_none() {
            found = Some(step);
        }
    }

    found
}

/// RFC 4648 base32, as authenticator apps take a secret: any case, with
/// or without padding and spaces. `None` for anything that isn't.
pub(crate) fn base32_decode(encoded: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);

    for character in encoded.trim_end_matches('=').bytes() {
        if character == b' ' {
            continue;
        }

        let value = match character.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return None,
        };

        buffer = (buffer << 5) | u32::from(value);
        bits += 5;

        if bits >= 8 {
            bits -= 8;
            bytes.push(((buffer >> bits) & 0xff) as u8);
        }
    }

    Some(bytes)
}

/// The fewest bytes a secret may decode to: 16 base32 characters, the least
/// Google2FA takes, which is 80 bits.
const MIN_SECRET_BYTES: usize = 10;

/// The key an authenticator's base32 secret stands for, or `None` when it
/// has characters base32 doesn't, or is too short to be one: an empty or
/// short key would let codes be worked out by anyone, so nothing matches it.
fn key(encoded: &str) -> Option<Vec<u8>> {
    base32_decode(encoded).filter(|key| key.len() >= MIN_SECRET_BYTES)
}

/// The step a code from an app being set up was made for, with the secret
/// and the digest it was shown, if it's a right one, as the PHP package's
/// `Totp::confirmEnrollment()` checks it. Strips the spaces and dashes
/// users paste codes with.
pub(crate) fn enrollment_step(
    secret: &str,
    algorithm: Algorithm,
    code: &str,
    window: u8,
) -> Option<i64> {
    let secret = key(secret)?;
    let code = super::normalise_code(code);

    matching_step(
        &secret,
        algorithm,
        &code,
        timestep(super::unix_now()),
        window,
        0,
    )
}

/// A new secret for an app: 20 random bytes as 32 characters of base32,
/// as Google2FA's `generateSecretKey(32)` makes one.
pub(crate) fn new_secret() -> laravel::Result<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    let mut bytes = [0_u8; 20];
    getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;

    let mut encoded = String::with_capacity(32);
    let (mut buffer, mut bits) = (0_u32, 0_u32);

    for byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;

        while bits >= 5 {
            bits -= 5;
            encoded.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }

    Ok(encoded)
}

/// Check a code against the authenticator, and use up its step if it's
/// right, so the same code can't be used again, from this browser or any
/// other. Strips the spaces and dashes users paste codes with.
pub(crate) async fn verify(
    authenticator: &Authenticator,
    code: &str,
    window: u8,
) -> laravel::Result<bool> {
    let code = super::normalise_code(code);
    let now = timestep(super::unix_now());
    let found = |secret: Option<&str>, meta: &Map<String, Value>| {
        let secret = key(secret?)?;
        let algorithm = Algorithm::of(meta)?;

        matching_step(&secret, algorithm, &code, now, window, last_step(meta))
    };

    // Checked first against what was loaded, so a wrong code costs no
    // write, then again on the locked row, which may have moved on since.
    if found(authenticator.secret.as_deref(), &authenticator.meta).is_none() {
        return Ok(false);
    }

    authenticators::consume(authenticator, |mut stored| {
        let step = found(stored.secret.as_deref(), &stored.meta)?;
        stored.meta.insert(LAST_TIMESTEP.to_owned(), json!(step));

        Some(stored)
    })
    .await
}

/// The last step used. PHP may have stored it as a number or a string.
fn last_step(meta: &Map<String, Value>) -> i64 {
    match meta.get(LAST_TIMESTEP) {
        Some(Value::Number(step)) => step.as_i64().unwrap_or(i64::MAX),
        Some(Value::String(step)) => step.parse().unwrap_or(i64::MAX),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238, appendix B: the test secrets for each digest, and the
    // eight-digit codes' last six.
    const SHA1: &[u8] = b"12345678901234567890";
    const SHA256: &[u8] = b"12345678901234567890123456789012";
    const SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn codes_are_rfc_6238s() {
        for (seconds, sha1, sha256, sha512) in [
            (59, "287082", "119246", "693936"),
            (1_111_111_109, "081804", "084774", "091201"),
            (1_234_567_890, "005924", "819424", "441116"),
            (20_000_000_000, "353130", "737706", "863826"),
        ] {
            let step = timestep(seconds);

            assert_eq!(code_at(SHA1, Algorithm::Sha1, step), sha1);
            assert_eq!(code_at(SHA256, Algorithm::Sha256, step), sha256);
            assert_eq!(code_at(SHA512, Algorithm::Sha512, step), sha512);
        }
    }

    #[test]
    fn a_code_matches_within_the_window_and_after_the_last_step_used() {
        let now = timestep(1_234_567_890);
        let code = |step| code_at(SHA1, Algorithm::Sha1, step);

        for offset in -1..=1 {
            assert_eq!(
                matching_step(SHA1, Algorithm::Sha1, &code(now + offset), now, 1, 0),
                Some(now + offset)
            );
        }
        for offset in [-2, 2] {
            assert_eq!(
                matching_step(SHA1, Algorithm::Sha1, &code(now + offset), now, 1, 0),
                None
            );
        }

        assert_eq!(
            matching_step(SHA1, Algorithm::Sha1, &code(now - 1), now, 0, 0),
            None
        );
        assert_eq!(
            matching_step(SHA1, Algorithm::Sha1, &code(now), now, 1, now),
            None
        );
        assert_eq!(
            matching_step(SHA1, Algorithm::Sha1, &code(now + 1), now, 1, now),
            Some(now + 1)
        );
    }

    #[test]
    fn only_six_digits_are_a_code() {
        let now = timestep(59);

        for code in ["28708", "2870822", "28708a", " 287082", ""] {
            assert_eq!(
                matching_step(SHA1, Algorithm::Sha1, code, now, 1, 0),
                None,
                "[{code}]"
            );
        }
    }

    #[test]
    fn base32_decodes_in_any_case_with_or_without_padding() {
        assert_eq!(base32_decode("MZXW6YTBOI").as_deref(), Some(&b"foobar"[..]));
        assert_eq!(
            base32_decode("mzxw6ytboi======").as_deref(),
            Some(&b"foobar"[..])
        );
        assert_eq!(
            base32_decode("MZXW 6YTB OI").as_deref(),
            Some(&b"foobar"[..])
        );
        assert_eq!(base32_decode("MZXW1"), None);
    }

    #[test]
    fn a_secret_is_16_base32_characters_at_the_least() {
        assert_eq!(key("GEZDGNBVGY3TQOJQ").as_deref(), Some(&b"1234567890"[..]));
        assert_eq!(
            key("gezd gnbv gy3t qojq").as_deref(),
            Some(&b"1234567890"[..])
        );

        // Empty, short, and not base32 at all: no key, so no code matches.
        for secret in [
            "",
            "A",
            "=",
            "====",
            "GEZDGNBVGY3TQOJ",
            "GEZDGNBVGY3TQO1Q",
            "GEZDGNBV-Y3TQOJQ",
        ] {
            assert_eq!(key(secret), None, "[{secret}]");
        }
    }

    #[test]
    fn a_window_wider_than_one_is_refused() {
        assert!(check_window(0).is_ok());
        assert!(check_window(1).is_ok());
        assert!(check_window(2).is_err());
    }

    #[test]
    fn the_digest_comes_from_the_meta_and_defaults_to_sha1() {
        let meta = |value: Value| value.as_object().cloned().unwrap();

        assert_eq!(Algorithm::of(&Map::new()), Some(Algorithm::Sha1));
        assert_eq!(
            Algorithm::of(&meta(json!({ "algorithm": "sha512" }))),
            Some(Algorithm::Sha512)
        );
        assert_eq!(Algorithm::of(&meta(json!({ "algorithm": "md5" }))), None);
    }

    #[test]
    fn the_last_step_reads_as_php_stored_it() {
        let meta = |value: Value| value.as_object().cloned().unwrap();

        assert_eq!(last_step(&Map::new()), 0);
        assert_eq!(last_step(&meta(json!({ "last_timestep": 42 }))), 42);
        assert_eq!(last_step(&meta(json!({ "last_timestep": "42" }))), 42);
    }
}
