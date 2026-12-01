//! Passwords as Keyring hashes and checks them, the parts of the PHP
//! package's `PasswordRules` that aren't the application's rules: Unicode's
//! NFC form, and bcrypt's limits.

use unicode_normalization::UnicodeNormalization;

use crate::actions::Input;

/// A password in Unicode's NFC form, as NIST SP 800-63B-4 recommends (Sec.
/// 3.1.1.2): the same "é" is one code point from one keyboard and two from
/// another, and without this the two wouldn't match. The PHP package's
/// `PasswordRules::normalize()`.
pub(crate) fn normalize(password: &str) -> String {
    password.nfc().collect()
}

/// Form input with its password fields normalised, for an action that
/// validates and saves one, as the PHP package's `normalizeInput()`: the
/// rules then measure what will be hashed.
pub(crate) fn normalize_input(input: &mut Input) {
    for key in ["password", "password_confirmation", "current_password"] {
        if let Some(serde_json::Value::String(value)) = input.get_mut(key) {
            *value = normalize(value);
        }
    }
}

/// What to check against a stored hash, as the PHP package's
/// `forVerifying()`: normalised, and for a bcrypt hash (which reads only 72
/// bytes and stops at a NUL) a password longer or with a NUL is swapped for
/// a random one, a wrong password in every way, so it never passes on its
/// start alone.
pub(crate) fn for_verifying(password: &str, hash: Option<&str>) -> String {
    let password = normalize(password);

    if hash.is_none_or(|hash| hash.starts_with("$2"))
        && (password.len() > laravel::hash::MAX_PASSWORD_BYTES || password.contains('\0'))
    {
        return laravel::str::random(32);
    }

    password
}

/// Why bcrypt can't take a new password, as the PHP package's
/// `PasswordRules::hashable()`: a longer one is refused rather than cut
/// short, and it can't hash a NUL.
pub(crate) fn unhashable(password: &str) -> Option<&'static str> {
    if password.contains('\0') {
        Some("The password can't contain a null character.")
    } else if password.len() > laravel::hash::MAX_PASSWORD_BYTES {
        Some(
            "The password is too long. It can take up 72 bytes: that's 72 plain letters, \
            digits and symbols, and fewer with accented letters, other alphabets or emoji.",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_compared_in_nfc() {
        assert_eq!(normalize("e\u{301}"), "\u{e9}");
    }

    #[test]
    fn a_password_bcrypt_would_cut_short_never_matches_on_its_start() {
        let long = "a".repeat(80);

        assert_ne!(for_verifying(&long, Some("$2y$12$x")), long);
        assert_ne!(for_verifying("a\0b", Some("$2y$12$x")), "a\0b");
        assert_eq!(for_verifying("e\u{301}", Some("$2y$12$x")), "\u{e9}");
        assert!(unhashable(&long).is_some());
        assert!(unhashable("fine").is_none());
    }
}
