//! Refused sign ins take at least a fixed time, so an attacker can't tell
//! from the timing whether the account exists or which check refused them.

use std::time::{Duration, Instant};

/// Started when a request begins to check a sign in. A refusal waits out the
/// rest of the box before answering; a success answers at once, as the PHP
/// package does, since the user then knows the account exists anyway.
#[derive(Debug, Clone, Copy)]
pub struct Timebox {
    started: Instant,
    length: Duration,
}

impl Timebox {
    pub fn start(length: Duration) -> Self {
        Self {
            started: Instant::now(),
            length,
        }
    }

    /// What's left of the box at `now`. Zero once it has passed: a check that
    /// took longer than the box isn't hidden, so keep the box longer than one
    /// password hash takes.
    pub fn remaining_at(&self, now: Instant) -> Duration {
        self.length
            .saturating_sub(now.saturating_duration_since(self.started))
    }

    /// Wait out the rest of the box.
    pub async fn wait(self) {
        // A test may have refusals answer at once (see
        // `testing::instant_timebox`).
        #[cfg(feature = "testing")]
        if crate::testing::timebox::instant().await {
            return;
        }

        let remaining = self.remaining_at(Instant::now());

        if !remaining.is_zero() {
            tokio::time::sleep(remaining).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whats_left_counts_down_from_the_start() {
        let timebox = Timebox::start(Duration::from_millis(500));

        assert_eq!(
            timebox.remaining_at(timebox.started),
            Duration::from_millis(500)
        );
        assert_eq!(
            timebox.remaining_at(timebox.started + Duration::from_millis(200)),
            Duration::from_millis(300)
        );
    }

    #[test]
    fn nothing_is_left_once_the_box_has_passed() {
        let timebox = Timebox::start(Duration::from_millis(500));

        assert_eq!(
            timebox.remaining_at(timebox.started + Duration::from_secs(2)),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn waiting_takes_the_rest_of_the_box() {
        let timebox = Timebox::start(Duration::from_millis(50));
        timebox.wait().await;

        assert!(timebox.started.elapsed() >= Duration::from_millis(50));
    }
}
