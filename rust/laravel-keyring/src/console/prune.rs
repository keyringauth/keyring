//! `keyring:prune`, the PHP package's `PruneCommand`.

use std::time::Duration;

use laravel::console::{Console, clap};
use laravel::db;
use laravel::time::civil::DateTime;

use super::{SUCCESS, config};
use crate::config::KeyringConfig;

/// How long a lifted password hold is kept, for the password it was placed
/// over to still count as the old one: the PHP package's
/// `PasswordHold::KEEP_LIFTED_FOR`, 365 days.
const KEEP_LIFTED_FOR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// How long an email change that ended is kept: the PHP package's
/// `email_changes.keep_ended_for`, 30 days.
///
/// Email changes aren't ported yet, so `keyring_pending_changes` is only
/// there once the PHP package's migration has made it (a shared database)
/// or the port adds it. Hook for that port: read the setting from its
/// config here once it has one.
const KEEP_ENDED_CHANGES_FOR: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Forget what Keyring keeps once its time is up, as the PHP package's
/// `PruneCommand` does with `model:prune`: devices, email changes, security
/// log entries, sign-in changes, ended sessions and lifted password holds.
#[derive(clap::Parser)]
#[command(
    name = "keyring:prune",
    about = "Forget old devices, email changes, security events, sign-in changes, lifted password holds and ended sessions"
)]
pub struct Prune;

#[laravel::console::command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let config = config();

        pruned(
            console,
            "keyring_devices",
            crate::devices::prune(&config).await?,
        );

        // Only where the table is, until email changes are ported.
        if db::default_connection()?
            .schema()
            .has_table("keyring_pending_changes")
            .await?
        {
            pruned(console, "keyring_pending_changes", pending_changes().await?);
        }

        pruned(console, "keyring_events", security_log(&config).await?);
        pruned(
            console,
            "keyring_sign_in_changes",
            sign_in_changes(&config).await?,
        );

        console.info(format!(
            "Pruned {} ended sessions.",
            crate::announce::prune().await?
        ));

        pruned(console, "keyring_password_holds", password_holds().await?);

        Ok(SUCCESS)
    }
}

/// Say how many rows went from a table, as `model:prune` says it of a model.
fn pruned(console: &mut Console, table: &str, count: u64) {
    if count == 0 {
        console.info(format!("No prunable [{table}] records found."));
    } else {
        console.info(format!("Pruned {count} [{table}] records."));
    }
}

/// The time `kept` before now, as a timestamp column stores it.
fn ago(kept: Duration) -> laravel::Result<DateTime> {
    Ok(crate::time::stored(
        laravel::now()
            .timestamp()
            .checked_sub(kept)
            .map_err(|error| laravel::Error::msg(error.to_string()))?,
    ))
}

/// Security log entries older than `security_log.keep_for`, as the PHP
/// package's `SecurityEvent::prunable()`.
async fn security_log(config: &KeyringConfig) -> laravel::Result<u64> {
    let before = ago(config.security_log.keep_for)?;

    db::query!("DELETE FROM keyring_events WHERE created_at < {before}")
        .delete()
        .await
}

/// Sign-in changes that no longer freeze anything: neither an
/// authenticator change nor a first password inside
/// `authenticator_changes.established_after`, as the PHP package's
/// `SignInChange::prunable()`.
async fn sign_in_changes(config: &KeyringConfig) -> laravel::Result<u64> {
    let before = ago(config.authenticator_changes.established_after)?;

    db::query!(
        "DELETE FROM keyring_sign_in_changes
        WHERE (changed_at IS NULL OR changed_at < {before})
            AND (password_set_at IS NULL OR password_set_at < {before})"
    )
    .delete()
    .await
}

/// Password holds lifted over a year ago, as the PHP package's
/// `PasswordHold::prunable()`. A hold still in force is never pruned.
async fn password_holds() -> laravel::Result<u64> {
    let before = ago(KEEP_LIFTED_FOR)?;

    db::query!("DELETE FROM keyring_password_holds WHERE lifted_at < {before}")
        .delete()
        .await
}

/// Email changes that ended (expired, cancelled, reverted, or past the time
/// to undo them) over a month ago, as the PHP package's
/// `PendingChange::prunable()`. They hold both addresses, encrypted.
async fn pending_changes() -> laravel::Result<u64> {
    let before = ago(KEEP_ENDED_CHANGES_FOR)?;

    db::query!(
        "DELETE FROM keyring_pending_changes
        WHERE (applied_at IS NULL AND expires_at < {before})
            OR revertable_until < {before}
            OR cancelled_at < {before}
            OR reverted_at < {before}"
    )
    .delete()
    .await
}
