//! More WebAuthn factors that only come second, each under a key of its own,
//! as the PHP package's `WebAuthn::securityKeys()->as('backup-key')`:
//! [`KeyringConfig::webauthn.keys`](crate::config::WebAuthn::keys). Their
//! keys are known across the process once the provider registers them, as
//! a code factor's are, so [`Factor::from_key`] can tell one from a factor
//! it doesn't know wherever only the key is kept.

use std::collections::BTreeSet;
use std::sync::{LazyLock, PoisonError, RwLock};

use super::Factor;
use crate::config::KeyringConfig;

static KEYS: LazyLock<RwLock<BTreeSet<String>>> = LazyLock::new(|| RwLock::new(BTreeSet::new()));

/// Whether a WebAuthn factor with this key is registered in the process.
pub(crate) fn is_registered(key: &str) -> bool {
    KEYS.read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(key)
}

/// Refuse a key a route can't name, or that's one of Keyring's own or
/// another factor of the application's.
fn validate(key: &str) -> laravel::Result<()> {
    if key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(laravel::Error::msg(format!(
            "Keyring: a WebAuthn factor's key is lowercase letters, digits and dashes, as a route \
             names it, which [{key}] isn't."
        )));
    }

    if !matches!(Factor::from_key(key), Factor::Key(_) | Factor::Other(_)) || key == "challenge" {
        return Err(laravel::Error::msg(format!(
            "Keyring: the WebAuthn factor [{key}] in KeyringConfig::webauthn.keys has the key of \
             one of Keyring's own factors or routes, or of another factor of the application's. \
             Give it a key of its own."
        )));
    }

    Ok(())
}

/// Know the configured keys for the process, once each is checked: one
/// that's refused is left out, and [`check_settings`] stops the application
/// booting with the reason.
pub(crate) fn register(config: &KeyringConfig) {
    for factor in &config.webauthn.keys {
        if validate(&factor.key).is_ok() {
            KEYS.write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(factor.key.clone());
        }
    }
}

/// Check every configured key as the application boots.
pub(crate) fn check_settings(config: &KeyringConfig) -> laravel::Result<()> {
    for (at, factor) in config.webauthn.keys.iter().enumerate() {
        validate(&factor.key)?;

        if config.webauthn.keys[..at]
            .iter()
            .any(|other| other.key == factor.key)
        {
            return Err(laravel::Error::msg(format!(
                "Keyring: the WebAuthn factor [{}] is in KeyringConfig::webauthn.keys twice.",
                factor.key
            )));
        }
    }

    Ok(())
}
