//! Keyring's console commands, the PHP package's `Keyring\Console`, which
//! [`KeyringServiceProvider`](crate::KeyringServiceProvider) registers:
//!
//! - `keyring:prune` ([`Prune`]) deletes what's past its time.
//! - `keyring:sweep` ([`Sweep`]) ends sessions that timed out with no
//!   request to end them, and announces again those whose announcement was
//!   lost.
//! - `keyring:sign-out` ([`SignOut`]) signs one user out everywhere, or
//!   everyone with `--all`.
//! - `keyring:import` ([`Import`]) copies Fortify's two-factor columns into
//!   Keyring's authenticators.
//! - `keyring:install` ([`Install`]) checks what an application needs and
//!   says what to set.
//!
//! The provider schedules `keyring:prune` every day at `prune_at`, and
//! `keyring:sweep` every `sessions.sweep_every` once that's set, through
//! Laravel for Rust's scheduler, so they run wherever `schedule:run` does.
//!
//! Each answers with the PHP command's exit codes: `0` when it worked, `1`
//! when it didn't, and `2` for arguments that don't go together.

mod import;
mod install;
mod prune;
mod sign_out;
mod sweep;

pub use self::import::Import;
pub use self::install::Install;
pub use self::prune::Prune;
pub use self::sign_out::SignOut;
pub use self::sweep::Sweep;
pub(crate) use self::sweep::{cron, every as sweep_every, lock_for, problem as sweep_problem};

/// The exit code of a command that worked.
const SUCCESS: u8 = 0;
/// The exit code of a command that didn't.
const FAILURE: u8 = 1;
/// The exit code of a command given arguments that don't go together.
const INVALID: u8 = 2;

/// Whether the default cache store is one this process keeps to itself,
/// whose locks don't keep another process (a web server's) out.
fn cache_is_process_local() -> bool {
    use laravel::config::cache::StoreConfig;

    let cache = &laravel::config().cache;

    matches!(
        cache.stores.get(&cache.default),
        Some(StoreConfig::Memory | StoreConfig::Discard)
    )
}

/// Keyring's settings, as the application has them.
fn config() -> crate::KeyringConfig {
    laravel::config().section::<crate::KeyringConfig>().clone()
}
