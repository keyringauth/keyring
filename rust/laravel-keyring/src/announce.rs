//! The registry's announcement of every session that ends, as the PHP
//! package's `AnnouncingSessionRegistry` and the database driver's notes
//! (`SweepsSessions`) keep it: a [`RegisteredSessionEnded`] for each record
//! a revocation ends, an [`EveryoneSignedOut`] when every user is signed
//! out at once, and the notes in `keyring_sessions` (`announced_at`,
//! `end_reason`, `announce_attempts`, `announce_after`) that let
//! `keyring:sweep` announce again any whose announcement was lost. With the
//! sweep running (`sessions.sweep_every`), every session that ends is
//! announced at least once; without it, one whose listener failed stays
//! unannounced.
//!
//! A record that was replaced is left out: its session carried on on the
//! record that replaced it, and is announced when that one ends. A listener
//! that fails is reported, and stops neither the rest of the announcements
//! nor whatever was revoking; the record is tried again by the sweep,
//! later each time ([`retry_after`]), for a day.
//!
//! Announcements go out as soon as [`revoked`] is called, so it mustn't be
//! called inside a `db::transaction`: a rollback would leave announced a
//! session that never ended, and listeners would run while the transaction
//! holds its rows. Nothing in the crate revokes inside one; laravel-rust
//! has no public way to ask whether one is open, so this can't be asserted.
//!
//! What the sweep reads is read from the database that was written to, as
//! the PHP package's `useWritePdo()`: a replica that lags would hand back
//! what was just ended or announced.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Mutex;

use laravel::crypt::Encrypter;
use laravel::db;

use crate::events::{EveryoneSignedOut, RegisteredSessionEnded};
use crate::login::unix_now;
use crate::sessions::{EndReason, Idle};

/// What `end_reason` holds for the records a sign-out of everyone ended,
/// which [`EveryoneSignedOut`] announces all at once rather than one by
/// one. The PHP package's `DatabaseSessionRegistry::EVERYONE`.
pub(crate) const EVERYONE: &str = "everyone_signed_out";

/// How long a revoked record goes unannounced before the sweep announces it
/// again: one still being announced isn't doubled. `Sweep::GRACE`.
pub(crate) const GRACE: i64 = 300;

/// How long after its revocation the sweep keeps trying to announce a
/// record. After that pruning may forget it. `Sweep::GIVE_UP_AFTER`.
pub(crate) const GIVE_UP_AFTER: i64 = 86_400;

/// How many records one statement names, as the PHP package's `CHUNK`.
const CHUNK: usize = 500;

/// How many announcements go out between notes of which went out.
const NOTE_EVERY: usize = 500;

/// Seconds to wait before trying a failed announcement again, after its
/// `attempts`-th try: [`GRACE`], then doubling, until the day is out, as
/// the PHP package's `Sweep::retryAfter()`.
pub(crate) fn retry_after(attempts: i64) -> i64 {
    let doublings = u32::try_from((attempts - 1).clamp(0, 20)).unwrap_or(20);

    GIVE_UP_AFTER.min(GRACE.saturating_mul(2_i64.pow(doublings)))
}

/// A record that ended, with what its announcement says.
#[derive(Debug, Clone, db::FromRow)]
pub(crate) struct Ended {
    pub id: String,
    pub origin: Option<String>,
    pub user_id: String,
    pub user_type: String,
    pub guard: String,
    pub device_id: Option<String>,
    pub revoked_at: Option<i64>,
    pub replaced_by: Option<String>,
    pub end_reason: Option<String>,
}

/// A record a call just ended: which, why and when, as the call ended it,
/// so its announcement says what the call did rather than what the row
/// says by the time it's read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Revoked {
    pub id: String,
    pub reason: EndReason,
    pub at: i64,
}

impl Revoked {
    pub fn new(id: impl Into<String>, reason: EndReason, at: i64) -> Self {
        Self {
            id: id.into(),
            reason,
            at,
        }
    }
}

tokio::task_local! {
    /// The records ended while the owner's lock is held, announced once it
    /// has gone, so no listener runs under it: one that ends a session of
    /// the same owner would otherwise wait on the lock its own caller holds.
    static HELD: Mutex<Vec<Revoked>>;
}

/// Run `change`, holding back the announcements of what it ends until it's
/// done, and return them with its output.
pub(crate) fn holding_back<T>(
    change: impl Future<Output = T>,
) -> impl Future<Output = (T, Vec<Revoked>)> {
    HELD.scope(Mutex::new(Vec::new()), async move {
        let output = change.await;
        let held = HELD.with(|held| std::mem::take(&mut *lock(held)));

        (output, held)
    })
}

fn lock(held: &Mutex<Vec<Revoked>>) -> std::sync::MutexGuard<'_, Vec<Revoked>> {
    held.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Announce the records a call just ended: straight away, or once the
/// owner's lock has gone when it's held. Never fails: a record whose
/// announcement fails is noted for the sweep. Boxed, so the futures of
/// everything that ends a session stay small. Never inside a
/// `db::transaction` (see the module's docs).
pub(crate) fn revoked(revoked: Vec<Revoked>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        if revoked.is_empty() {
            return;
        }

        if HELD
            .try_with(|held| lock(held).extend(revoked.iter().cloned()))
            .is_ok()
        {
            return;
        }

        let ids: Vec<String> = revoked.iter().map(|one| one.id.clone()).collect();

        match load(&ids).await {
            Ok(rows) => announce_all(as_revoked(rows, &revoked)).await,
            Err(error) => {
                laravel::report(error);
                note(Vec::new(), ids).await;
            }
        }
    })
}

/// The loaded rows, each with why and when it ended as the call that ended
/// it says. A row that isn't ended by now is left out: nothing in the crate
/// reopens one, but a table someone else writes to might.
fn as_revoked(rows: Vec<Ended>, revoked: &[Revoked]) -> Vec<Ended> {
    rows.into_iter()
        .filter(|row| row.revoked_at.is_some())
        .filter_map(|mut row| {
            let call = revoked.iter().find(|one| one.id == row.id)?;
            row.end_reason = Some(call.reason.as_str().to_owned());
            row.revoked_at = Some(call.at);
            Some(row)
        })
        .collect()
}

/// The records with these IDs, as their announcements need them.
async fn load(ids: &[String]) -> laravel::Result<Vec<Ended>> {
    let mut ended = Vec::with_capacity(ids.len());

    for chunk in ids.chunks(CHUNK) {
        ended.extend(
            db::query!(
                "SELECT id, origin, user_id, user_type, guard, device_id, revoked_at, replaced_by,
                    end_reason
                FROM keyring_sessions WHERE id IN ({...chunk})"
            )
            .use_write_connection()
            .select_as::<Ended>()
            .await?,
        );
    }

    Ok(ended)
}

/// Announce each record that ended but was not replaced, and note which
/// went out, a chunk at a time, so a run that's killed part way, or a
/// listener that dies on one record, doesn't leave every one before it to
/// be announced again.
pub(crate) async fn announce_all(ended: Vec<Ended>) {
    let ended: Vec<Ended> = ended
        .into_iter()
        .filter(|one| one.replaced_by.is_none())
        .collect();

    if ended.is_empty() {
        return;
    }

    let encrypter = match Encrypter::from_config(&laravel::config().app) {
        Ok(encrypter) => encrypter,
        Err(error) => {
            laravel::report(laravel::Error::from(error));
            note(Vec::new(), ended.into_iter().map(|one| one.id).collect()).await;

            return;
        }
    };

    for chunk in ended.chunks(NOTE_EVERY) {
        let (mut announced, mut failed) = (Vec::new(), Vec::new());

        for one in chunk {
            if dispatch(event(one, &encrypter)).await {
                announced.push(one.id.clone());
            } else {
                failed.push(one.id.clone());
            }
        }

        note(announced, failed).await;
    }
}

/// The record's announcement, with its handles as the sessions list gives
/// them, and why it ended: plain `revoked` for a record revoked before the
/// reason was kept.
fn event(ended: &Ended, encrypter: &Encrypter) -> RegisteredSessionEnded {
    let handles = crate::sessions::handles(encrypter, ended.origin.as_deref().unwrap_or(&ended.id));

    RegisteredSessionEnded {
        handle: handles.first().cloned().unwrap_or_default(),
        handles,
        user_id: ended.user_id.clone(),
        user_type: ended.user_type.clone(),
        guard: ended.guard.clone(),
        device_id: ended.device_id.clone(),
        ended_at: ended.revoked_at.unwrap_or_else(unix_now),
        reason: ended
            .end_reason
            .clone()
            .filter(|reason| reason != EVERYONE)
            .unwrap_or_else(|| EndReason::Revoked.as_str().to_owned()),
    }
}

/// Dispatch an announcement. Returns whether every listener took it: one
/// that failed is reported, and the announcement is tried again later.
async fn dispatch<E: Send + Sync + 'static>(event: E) -> bool {
    match crate::events::dispatch(event).await {
        Ok(()) => true,
        Err(error) => {
            laravel::report(error);
            false
        }
    }
}

/// Note which records were announced, and count a failed try against the
/// rest. A write that fails is reported, and changes nothing else.
async fn note(announced: Vec<String>, failed: Vec<String>) {
    if let Err(error) = noted(&announced, &failed, unix_now()).await {
        laravel::report(error);
    }
}

async fn noted(announced: &[String], failed: &[String], at: i64) -> laravel::Result<()> {
    for chunk in announced.chunks(CHUNK) {
        db::query!("UPDATE keyring_sessions SET announced_at = {at} WHERE id IN ({...chunk})")
            .update()
            .await?;
    }

    for chunk in failed.chunks(CHUNK) {
        count_failure(chunk, at).await?;
    }

    Ok(())
}

/// Count a failed try against each record, and put its next one off by how
/// many tries it has had. Most tries first, so none is counted twice.
async fn count_failure(ids: &[String], at: i64) -> laravel::Result<()> {
    let mut tries: Vec<i64> = db::query!(
        "SELECT DISTINCT announce_attempts FROM keyring_sessions WHERE id IN ({...ids})"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<i64>("announce_attempts"))
    .collect::<laravel::Result<_>>()?;
    tries.sort_unstable_by(|a, b| b.cmp(a));

    for attempts in tries {
        // The column holds up to 255, and the wait stops growing long
        // before that.
        let next = (attempts + 1).min(255);
        let after = at.saturating_add(retry_after(next));

        db::query!(
            "UPDATE keyring_sessions SET announce_attempts = {next}, announce_after = {after}
            WHERE id IN ({...ids}) AND announce_attempts = {attempts}"
        )
        .update()
        .await?;
    }

    Ok(())
}

/// Sign every user out of every session, as the PHP package's
/// `revokeEveryone()`: a thousand records at a time, found and then ended by
/// ID, until none are left, those that started after this did left alone.
/// Each is marked to be announced by the one [`EveryoneSignedOut`], which
/// goes out whether or not every round worked, as a sign-out of everyone
/// that failed part way still ended some.
pub(crate) async fn revoke_everyone() -> laravel::Result<()> {
    let from = unix_now();
    let revoked = everyone(from).await;

    let at = unix_now();
    let announced = dispatch(EveryoneSignedOut { at }).await;

    if let Err(error) = everyone_announced(from, at, announced, unix_now()).await {
        laravel::report(error);
    }

    revoked
}

async fn everyone(now: i64) -> laravel::Result<()> {
    let reason = EVERYONE;

    loop {
        let ids: Vec<String> = db::query!(
            "SELECT id FROM keyring_sessions
            WHERE revoked_at IS NULL AND authenticated_at <= {now} AND expires_at > {now}
            ORDER BY id LIMIT 1000"
        )
        .use_write_connection()
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("id"))
        .collect::<laravel::Result<_>>()?;

        if ids.is_empty() {
            return Ok(());
        }

        for chunk in ids.chunks(CHUNK) {
            db::query!(
                "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {reason}
                WHERE id IN ({...chunk}) AND revoked_at IS NULL"
            )
            .update()
            .await?;
        }
    }
}

/// The moments everyone was signed out at, between `from` and `until`,
/// whose [`EveryoneSignedOut`] never went out and that are due a try at
/// `now`, latest first.
async fn everyone_unannounced(from: i64, until: i64, now: i64) -> laravel::Result<Vec<i64>> {
    let reason = EVERYONE;

    db::query!(
        "SELECT DISTINCT revoked_at FROM keyring_sessions
        WHERE end_reason = {reason} AND announced_at IS NULL
            AND revoked_at > {from} AND revoked_at <= {until}
            AND (announce_after IS NULL OR announce_after <= {now})
        ORDER BY revoked_at DESC"
    )
    .use_write_connection()
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<i64>("revoked_at"))
    .collect()
}

/// Note how the [`EveryoneSignedOut`] for the sign-out made between `from`
/// and `until` went: announced, which settles every one up to `until`
/// (each ended sessions that signed in before its moment, and this one's is
/// later), or to be tried again later. A thousand records at a time.
async fn everyone_announced(
    from: i64,
    until: i64,
    announced: bool,
    at: i64,
) -> laravel::Result<()> {
    let reason = EVERYONE;
    // Without the lower bound when it went out, which settles the earlier
    // ones too.
    let since = if announced { i64::MIN } else { from };
    let mut after = String::new();

    loop {
        let ids: Vec<String> = db::query!(
            "SELECT id FROM keyring_sessions
            WHERE end_reason = {reason} AND announced_at IS NULL
                AND revoked_at <= {until} AND revoked_at >= {since} AND id > {after}
            ORDER BY id LIMIT 1000"
        )
        .use_write_connection()
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<String>("id"))
        .collect::<laravel::Result<_>>()?;

        let Some(last) = ids.last().cloned() else {
            return Ok(());
        };

        if announced {
            for chunk in ids.chunks(CHUNK) {
                db::query!(
                    "UPDATE keyring_sessions SET announced_at = {at} WHERE id IN ({...chunk})"
                )
                .update()
                .await?;
            }
        } else {
            for chunk in ids.chunks(CHUNK) {
                count_failure(chunk, at).await?;
            }
        }

        after = last;
    }
}

/// Up to `limit` records revoked after `from` and up to `until` whose
/// announcement never went out, and that are due a try at `now`, oldest
/// first, and whether more are left. One a sign-out of everyone ended is
/// left to its [`EveryoneSignedOut`].
async fn unannounced(
    from: i64,
    until: i64,
    now: i64,
    limit: usize,
) -> laravel::Result<(Vec<Ended>, bool)> {
    let reason = EVERYONE;
    let asked = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);

    let mut found = db::query!(
        "SELECT id, origin, user_id, user_type, guard, device_id, revoked_at, replaced_by,
            end_reason
        FROM keyring_sessions
        WHERE announced_at IS NULL AND revoked_at > {from} AND revoked_at <= {until}
            AND replaced_by IS NULL AND (end_reason IS NULL OR end_reason != {reason})
            AND (announce_after IS NULL OR announce_after <= {now})
        ORDER BY revoked_at, id LIMIT {asked}"
    )
    .use_write_connection()
    .select_as::<Ended>()
    .await?;

    let more = found.len() > limit;
    found.truncate(limit);

    Ok((found, more))
}

/// What one run of the sweep did, as the PHP package's `SweepResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Swept {
    /// How many timed-out sessions it ended.
    pub ended: usize,
    /// How many ended sessions it announced again.
    pub announced_again: usize,
    /// Whether it left some for the next run.
    pub more: bool,
}

/// Announce again up to `limit` sessions whose announcement was lost, then
/// end and announce up to `limit` that have timed out with no request to
/// end them, as the PHP package's `AnnouncingSessionRegistry::sweep()`.
/// Lost announcements go first, with an allowance of their own. Those
/// revoked in the last few minutes ([`GRACE`]) may still be being
/// announced, and are left for the next run; those revoked over a day ago
/// ([`GIVE_UP_AFTER`]) are given up on.
pub(crate) async fn sweep(limit: usize, idle: Idle) -> laravel::Result<Swept> {
    let now = unix_now();

    // A sign-out of everyone whose event was lost goes again, as itself:
    // the latest, whose moment covers those before it. Its next try is put
    // off before this one, as if it failed, so a listener that dies on it
    // holds up the rest of the sweep once, not every run.
    let latest = everyone_unannounced(now - GIVE_UP_AFTER, now - GRACE, now)
        .await?
        .first()
        .copied();

    if let Some(at) = latest {
        if let Err(error) = everyone_announced(at, at, false, unix_now()).await {
            laravel::report(error);
        }

        if dispatch(EveryoneSignedOut { at }).await
            && let Err(error) = everyone_announced(at, at, true, unix_now()).await
        {
            laravel::report(error);
        }
    }

    let (again, more_again) = unannounced(now - GIVE_UP_AFTER, now - GRACE, now, limit).await?;
    let announced_again = again.len();
    announce_all(again).await;

    // A fresh moment: announcing may have taken a while. What it ended is
    // announced whether or not it got through them all.
    let mut ended = Vec::new();
    let more_ended = timed_out(unix_now(), idle, limit, &mut ended).await;
    let count = ended.len();
    revoked(ended).await;

    Ok(Swept {
        ended: count,
        announced_again,
        more: more_again || more_ended?,
    })
}

/// End up to `limit` records the session middleware would end on their next
/// request, those that timed out longest ago first: past their expiry, or
/// unused for longer than `idle` allows. Each is ended only if it still has
/// timed out as it's written, so a request that used it a moment ago wins.
/// Adds the records this call ended to `ended` as it goes, so a failure
/// part way still leaves them to be announced, and returns whether more
/// are left.
///
/// One statement a record, as each says whether it ended that record:
/// laravel-rust has no `RETURNING` on every database, and a statement for
/// many records couldn't say which of them this call ended.
async fn timed_out(
    now: i64,
    idle: Idle,
    limit: usize,
    ended: &mut Vec<Revoked>,
) -> laravel::Result<bool> {
    let asked = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);

    // When each timed out, by ID.
    let mut due: HashMap<String, i64> = HashMap::new();

    for row in db::query!(
        "SELECT id, expires_at FROM keyring_sessions
        WHERE revoked_at IS NULL AND replaced_by IS NULL AND expires_at <= {now}
        ORDER BY expires_at LIMIT {asked}"
    )
    .use_write_connection()
    .select()
    .await?
    {
        due.insert(row.try_get("id")?, row.try_get("expires_at")?);
    }

    for remembered in [false, true] {
        let limit_for = idle.limit(remembered);
        let before = now.saturating_sub(limit_for);

        for row in db::query!(
            "SELECT id, last_activity_at FROM keyring_sessions
            WHERE revoked_at IS NULL AND replaced_by IS NULL AND remembered = {remembered}
                AND last_activity_at < {before}
            ORDER BY last_activity_at LIMIT {asked}"
        )
        .use_write_connection()
        .select()
        .await?
        {
            let at = row
                .try_get::<i64>("last_activity_at")?
                .saturating_add(limit_for)
                .saturating_add(1);
            let entry = due.entry(row.try_get("id")?).or_insert(at);
            *entry = (*entry).min(at);
        }
    }

    let more = due.len() > limit;
    let mut due: Vec<(String, i64)> = due.into_iter().collect();
    due.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    due.truncate(limit);

    let (expired, idled) = (EndReason::Expired.as_str(), EndReason::Idle.as_str());
    let (plain, kept) = (
        now.saturating_sub(idle.limit(false)),
        now.saturating_sub(idle.limit(true)),
    );
    let (yes, no) = (true, false);

    for (id, _) in due {
        #[cfg(test)]
        faults::check()?;

        let by_expiry = db::query!(
            "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {expired}
            WHERE id = {id} AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at <= {now}"
        )
        .update()
        .await?;

        if by_expiry > 0 {
            ended.push(Revoked::new(id, EndReason::Expired, now));
            continue;
        }

        let by_idling = db::query!(
            "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {idled}
            WHERE id = {id} AND revoked_at IS NULL AND replaced_by IS NULL
                AND ((remembered = {yes} AND last_activity_at < {kept})
                    OR (remembered = {no} AND last_activity_at < {plain}))"
        )
        .update()
        .await?;

        if by_idling > 0 {
            ended.push(Revoked::new(id, EndReason::Idle, now));
        }
    }

    Ok(more)
}

/// Forget the records nothing is left to announce for, as the PHP
/// package's database driver prunes once the sweep's migration has run,
/// whether or not a sweep is scheduled: a replaced one once it expires, a
/// revoked one once it's announced or the sweep has given up on it. A
/// record "remember me" moved a session to stays until it expires, ended or
/// not, so a used cookie turning up again is still found. One that ended
/// for timing out stays as long as it would have unended, a day past its
/// expiry, so a browser that comes back is told it timed out; and one never
/// ended goes a day past its expiry, so the table can't grow without end
/// when no sweep runs. Returns how many went.
pub(crate) async fn prune() -> laravel::Result<u64> {
    let now = unix_now();
    let give_up = now - GIVE_UP_AFTER;
    let (idle, expired) = (EndReason::Idle.as_str(), EndReason::Expired.as_str());

    db::query!(
        "DELETE FROM keyring_sessions
        WHERE (replaced_by IS NOT NULL AND expires_at <= {now})
            OR (revoked_at IS NOT NULL AND replaced_by IS NULL
                AND (announced_at IS NOT NULL OR revoked_at <= {give_up})
                AND (origin IS NULL OR expires_at <= {now})
                AND (end_reason IS NULL OR end_reason NOT IN ({idle}, {expired})
                    OR expires_at <= {give_up}))
            OR (revoked_at IS NULL AND expires_at <= {give_up})"
    )
    .delete()
    .await
}

/// A failure a test can have the next statement that ends a session meet,
/// to see what was ended before it is still announced.
#[cfg(test)]
pub(crate) mod faults {
    use std::sync::atomic::{AtomicUsize, Ordering};

    tokio::task_local! {
        /// How many more ends go through before one fails.
        pub(crate) static FAIL_AFTER: AtomicUsize;
    }

    /// Fail here once the allowance is used up.
    pub(crate) fn check() -> laravel::Result<()> {
        let failing = FAIL_AFTER
            .try_with(|left| {
                left.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_err()
            })
            .unwrap_or(false);

        if failing {
            return Err(laravel::Error::msg("the database went away"));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_announcement_waits_longer_each_time_until_the_day_is_out() {
        assert_eq!(retry_after(0), 300);
        assert_eq!(retry_after(1), 300);
        assert_eq!(retry_after(2), 600);
        assert_eq!(retry_after(3), 1200);
        assert_eq!(retry_after(9), 76_800);
        assert_eq!(retry_after(10), 86_400);
        assert_eq!(retry_after(255), 86_400);
    }
}
