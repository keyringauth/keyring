//! Temporary sign-in locks placed by risk actions, as the PHP package's
//! `RiskLocks`: kept in the cache, and lifted by a password reset, so a lock
//! can't be used to keep the owner out for good.

use std::time::Duration;

use laravel::cache;
use sha1::{Digest, Sha1};

use crate::account::Account;

/// Refuse the account's sign ins for this long.
pub(crate) async fn lock(account: &Account, seconds: u64) -> laravel::Result<()> {
    cache::put(&key(account), true, Duration::from_secs(seconds)).await
}

/// Whether the account is under a lock.
pub(crate) async fn locked(account: &Account) -> laravel::Result<bool> {
    cache::has(&key(account)).await
}

/// Lift the account's lock, if it has one.
pub(crate) async fn lift(account: &Account) -> laravel::Result<()> {
    cache::forget(&key(account)).await.map(|_| ())
}

/// By the user's type as well as the ID, as the PHP package keys it: two
/// user models can have the same IDs. Hashed, so it stays short.
fn key(account: &Account) -> String {
    format!(
        "keyring:risk-lock:{}",
        hex::encode(Sha1::digest(format!("{}|{}", account.kind, account.id)))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_the_php_packages() {
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        // sha1('App\Models\User|7'), as PHP makes it.
        assert_eq!(
            key(&account),
            "keyring:risk-lock:d8fab8715298cd6ae9306d07a6b40a7a1168d077"
        );
    }
}
