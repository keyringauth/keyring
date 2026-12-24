//! Password reset tokens, kept as Laravel's `DatabaseTokenRepository` keeps
//! them, in a new Laravel app's `password_reset_tokens` table: one row per
//! address, the token's bcrypt hash and when it was made. So a link either
//! side sends works on the other.
//!
//! Laravel for Rust's own `Passwords` keeps its tokens in the cache, as keyed
//! hashes, which the PHP side can't read, so this is Keyring's own.

use hmac::{Hmac, KeyInit, Mac};
use laravel::db;
use sha2::Sha256;

use crate::config::KeyringConfig;
use crate::time;

/// A time `ago` before `now`, as the table stores it.
fn before(
    now: laravel::time::Timestamp,
    ago: std::time::Duration,
) -> laravel::time::civil::DateTime {
    let seconds = i64::try_from(ago.as_secs()).unwrap_or(i64::MAX);

    time::stored(
        laravel::time::Timestamp::from_second(now.as_second().saturating_sub(seconds))
            .unwrap_or(now),
    )
}

/// Whether a link was sent to the address within `passwords.throttle` of
/// `now`, as Laravel's `recentlyCreatedToken()`: another isn't sent until
/// then.
pub(crate) async fn recently_created_at(
    email: &str,
    config: &KeyringConfig,
    now: laravel::time::Timestamp,
) -> laravel::Result<bool> {
    let since = before(now, config.passwords.throttle);

    Ok(db::query!(
        "SELECT email FROM password_reset_tokens WHERE email = {email} AND created_at > {since}"
    )
    .select_one()
    .await?
    .is_some())
}

/// Make a token for the address at `now`, in place of any it had, and return
/// it, as Laravel's `create()`: 64 hex characters, an HMAC-SHA256 of 40
/// random ones with the application key, kept as its bcrypt hash.
pub(crate) async fn create_at(
    email: &str,
    key: &[u8],
    now: laravel::time::Timestamp,
) -> laravel::Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(laravel::str::random(40).as_bytes());
    let token = hex::encode(mac.finalize().into_bytes());

    let hash = laravel::hash::make(&token).await?;
    let (hash, now) = (hash.as_str(), time::stored(now));

    forget(email).await?;
    db::query!(
        "INSERT INTO password_reset_tokens (email, token, created_at) VALUES ({email}, {hash}, {now})"
    )
    .insert()
    .await?;

    Ok(token)
}

/// Whether `token` is the address's, and younger than `passwords.expire`,
/// as Laravel's `exists()`.
pub(crate) async fn exists(
    email: &str,
    token: &str,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let since = before(laravel::now().timestamp(), config.passwords.expire);

    let row = db::query!(
        "SELECT token FROM password_reset_tokens WHERE email = {email} AND created_at >= {since}"
    )
    .select_one()
    .await?;

    let Some(hash) = row.and_then(|row| row.try_get::<String>("token").ok()) else {
        return Ok(false);
    };

    Ok(laravel::hash::check(token, &hash).await)
}

/// Forget the address's token: it was used, or the password it was for
/// has changed.
pub(crate) async fn forget(email: &str) -> laravel::Result<()> {
    db::query!("DELETE FROM password_reset_tokens WHERE email = {email}")
        .delete()
        .await?;

    Ok(())
}
