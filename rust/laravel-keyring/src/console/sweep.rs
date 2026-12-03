//! `keyring:sweep`, the PHP package's `SweepCommand`, and the sweep's
//! settings, read in one place as its `Sweep` reads them.

use std::time::Duration;

use laravel::console::{Console, clap};

use super::{SUCCESS, config};
use crate::config::KeyringConfig;
use crate::sessions::Idle;

/// The most one run ends, and announces again, unless `sweep_limit` says.
const LIMIT: usize = 1000;

/// The most `sessions.sweep_limit` may be.
const MAX_LIMIT: usize = 10_000;

/// The longest `sessions.sweep_every` may be, in minutes, well inside the
/// day a lost announcement is tried for.
const LONGEST: u64 = 720;

/// End the sessions that timed out with no request to end them, and
/// announce again those whose announcement was lost, so every session that
/// ends is announced at least once.
#[derive(clap::Parser)]
#[command(
    name = "keyring:sweep",
    about = "End timed-out sessions and announce any ended session that was never announced"
)]
pub struct Sweep;

#[laravel::console::command]
impl Sweep {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let config = config();

        if let Some(problem) = problem(&config) {
            console.warn(problem);
        }

        // Only the database driver can find what timed out; any other
        // announces each session as it ends.
        if !matches!(
            crate::registry::current()?,
            crate::registry::Registry::Database(_)
        ) {
            console.info(format!(
                "The [{}] session registry driver has nothing to sweep. Its sessions are announced as they end.",
                config.sessions.driver
            ));

            return Ok(SUCCESS);
        }

        let limit = limit(&config);
        let swept = crate::announce::sweep(limit, Idle::of(&config)).await?;

        console.info(format!(
            "Ended {} timed-out sessions, and announced {} ended sessions again.",
            swept.ended, swept.announced_again
        ));

        if swept.more {
            console.warn(format!(
                "More are left than one run may take ({limit} of each). The next run carries on."
            ));
        }

        Ok(SUCCESS)
    }
}

/// Minutes between sweeps, or `None` when the sweep is off: unset, or zero.
/// Under a minute is a minute, and longer than [`LONGEST`] is [`LONGEST`].
pub(crate) fn every(config: &KeyringConfig) -> Option<u64> {
    let every = config.sessions.sweep_every?;

    (!every.is_zero()).then(|| (every.as_secs() / 60).clamp(1, LONGEST))
}

/// What's wrong with `sessions.sweep_every`, if anything.
pub(crate) fn problem(config: &KeyringConfig) -> Option<&'static str> {
    match config.sessions.sweep_every {
        Some(every) if every.is_zero() => {
            Some("Keyring's sessions.sweep_every is zero, so the sweep is off.")
        }
        Some(every) if every > Duration::from_secs(LONGEST * 60) => Some(
            "Keyring's sessions.sweep_every is longer than 12 hours, so the sweep runs every 12 hours: a revocation it misses for a day is given up on.",
        ),
        _ => None,
    }
}

/// How long the scheduler may hold the sweep's "already running" lock
/// before it counts as left behind by a server that died: twice the
/// interval, at least ten minutes, at most six hours.
pub(crate) fn lock_for(minutes: u64) -> Duration {
    Duration::from_secs((2 * minutes).clamp(10, 360) * 60)
}

/// The schedule for a sweep every so many minutes. A step that doesn't
/// divide the hour or the day runs at the steps that fit in it.
pub(crate) fn cron(minutes: u64) -> String {
    if minutes < 60 {
        format!("*/{minutes} * * * *")
    } else {
        format!("0 */{} * * *", minutes / 60)
    }
}

/// The most one run ends, and the most it announces again: each.
fn limit(config: &KeyringConfig) -> usize {
    match config.sessions.sweep_limit {
        0 => LIMIT,
        limit => limit.min(MAX_LIMIT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_so_often(every: Option<Duration>) -> KeyringConfig {
        let mut config = KeyringConfig::default();
        config.sessions.sweep_every = every;
        config
    }

    #[test]
    fn the_sweep_runs_every_minute_to_every_twelve_hours() {
        let minutes = |seconds| every(&every_so_often(Some(Duration::from_secs(seconds))));

        assert_eq!(every(&every_so_often(None)), None);
        assert_eq!(minutes(0), None);
        assert_eq!(minutes(10), Some(1));
        assert_eq!(minutes(5 * 60), Some(5));
        assert_eq!(minutes(2 * 60 * 60), Some(120));
        assert_eq!(minutes(24 * 60 * 60), Some(720));
    }

    #[test]
    fn a_sweep_every_that_cant_work_is_said() {
        assert_eq!(problem(&every_so_often(None)), None);
        assert_eq!(
            problem(&every_so_often(Some(Duration::from_secs(300)))),
            None
        );
        assert!(problem(&every_so_often(Some(Duration::ZERO))).is_some());
        assert!(problem(&every_so_often(Some(Duration::from_secs(13 * 60 * 60)))).is_some());
    }

    #[test]
    fn the_schedule_and_its_lock_are_the_php_packages() {
        assert_eq!(cron(5), "*/5 * * * *");
        assert_eq!(cron(120), "0 */2 * * *");
        assert_eq!(lock_for(1), Duration::from_secs(10 * 60));
        assert_eq!(lock_for(60), Duration::from_secs(120 * 60));
        assert_eq!(lock_for(720), Duration::from_secs(360 * 60));
    }

    #[test]
    fn the_limit_is_kept_within_bounds() {
        let mut config = KeyringConfig::default();
        assert_eq!(limit(&config), 1000);

        config.sessions.sweep_limit = 0;
        assert_eq!(limit(&config), 1000);

        config.sessions.sweep_limit = 50_000;
        assert_eq!(limit(&config), 10_000);
    }
}
