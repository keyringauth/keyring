//! More WebAuthn factors, each under a key of its own: security keys that
//! only come second ([`KeyringConfig::webauthn.keys`](crate::config::WebAuthn::keys),
//! as `WebAuthn::securityKeys()->as('backup-key')`) and passkeys that can
//! sign in alone ([`KeyringConfig::webauthn.passkeys`](crate::config::WebAuthn::passkeys),
//! as `WebAuthn::passkeys()->as('staff-passkey')`). Their keys are known
//! across the process once the provider registers them, as a code factor's
//! are, so [`Factor::from_key`] can tell one from a factor it doesn't know
//! wherever only the key is kept.

use std::collections::BTreeMap;
use std::sync::{LazyLock, PoisonError, RwLock};

use super::Factor;
use crate::config::KeyringConfig;

/// Registered custom WebAuthn factor keys -> whether the factor is a
/// standalone passkey (`true`) or a second-factor-only security key (`false`).
static KEYS: LazyLock<RwLock<BTreeMap<String, bool>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Whether a WebAuthn factor with this key is registered in the process.
pub(crate) fn is_registered(key: &str) -> bool {
    KEYS.read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(key)
}

/// Whether a registered custom WebAuthn factor is a standalone passkey
/// (`webauthn.passkeys`) rather than a security key (`webauthn.keys`).
pub(crate) fn is_passkey(key: &str) -> bool {
    KEYS.read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(key)
        .copied()
        .unwrap_or(false)
}

/// Refuse a key a route can't name, or that's one of Keyring's own or
/// another factor of the application's.
fn validate(key: &str, setting: &str) -> laravel::Result<()> {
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
            "Keyring: the WebAuthn factor [{key}] in KeyringConfig::webauthn.{setting} has the \
             key of one of Keyring's own factors or routes, or of another factor of the \
             application's. Give it a key of its own."
        )));
    }

    Ok(())
}

/// Know the configured keys for the process, once each is checked: one
/// that's refused is left out, and [`check_settings`] stops the application
/// booting with the reason.
pub(crate) fn register(config: &KeyringConfig) {
    let entries = config
        .webauthn
        .keys
        .iter()
        .map(|factor| (&factor.key, false, "keys"))
        .chain(
            config
                .webauthn
                .passkeys
                .iter()
                .map(|factor| (&factor.key, true, "passkeys")),
        );

    let valid: Vec<(String, bool)> = entries
        .filter(|&(key, _, setting)| validate(key, setting).is_ok())
        .map(|(key, passkey, _)| (key.clone(), passkey))
        .collect();

    let mut map = KEYS.write().unwrap_or_else(PoisonError::into_inner);
    for (key, passkey) in valid {
        map.entry(key).or_insert(passkey);
    }
}

/// Check every configured key as the application boots.
pub(crate) fn check_settings(config: &KeyringConfig) -> laravel::Result<()> {
    let entries: Vec<(&str, bool, &str)> = config
        .webauthn
        .keys
        .iter()
        .map(|factor| (factor.key.as_str(), false, "keys"))
        .chain(
            config
                .webauthn
                .passkeys
                .iter()
                .map(|factor| (factor.key.as_str(), true, "passkeys")),
        )
        .collect();

    for (at, &(key, passkey, setting)) in entries.iter().enumerate() {
        validate(key, setting)?;

        if entries[..at].iter().any(|&(other, _, _)| other == key) {
            return Err(laravel::Error::msg(format!(
                "Keyring: the WebAuthn factor [{key}] is listed twice across \
                 KeyringConfig::webauthn.keys and KeyringConfig::webauthn.passkeys."
            )));
        }

        if let Some(&existing) = KEYS.read().unwrap_or_else(PoisonError::into_inner).get(key)
            && existing != passkey
        {
            return Err(laravel::Error::msg(format!(
                "Keyring: the WebAuthn factor [{key}] was already registered in this process \
                 with a different profile kind (passkey vs security key). Give it a key of its own."
            )));
        }
    }

    Ok(())
}
