package keyring

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/event"
)

// The sweep's settings, as the PHP package's Sweep has them: keyring:sweep
// ends the sessions that timed out with no request to end them, and
// announces again those whose announcement was lost, so every session that
// ends is announced at least once while it runs (Sessions.SweepEvery).
const (
	// defaultSweepLimit is how many records one run ends, and how many it
	// announces again, unless Sessions.SweepLimit says.
	defaultSweepLimit = 1000
	// maxSweepLimit is the most Sessions.SweepLimit may be.
	maxSweepLimit = 10_000
	// sweepGrace is how long a revoked record goes unannounced before the
	// sweep announces it again, in seconds: one still being announced isn't
	// doubled.
	sweepGrace int64 = 300
	// sweepGiveUpAfter is how long after its revocation the sweep keeps
	// trying to announce a record, in seconds. After that pruning may
	// forget it.
	sweepGiveUpAfter int64 = 86_400
	// longestSweep is the longest Sessions.SweepEvery may be, in minutes,
	// well inside sweepGiveUpAfter.
	longestSweep int64 = 720
	// sweepChunk is how many records one statement names, as the PHP
	// package's CHUNK.
	sweepChunk = 500
	// everyoneSignedOut is what end_reason holds for the records a sign
	// out of everyone ended, which EveryoneSignedOut announces all at
	// once rather than one by one: the PHP package's
	// DatabaseSessionRegistry::EVERYONE.
	everyoneSignedOut = "everyone_signed_out"
)

// EveryoneSignedOut is dispatched once every user's sessions ended at once
// (keyring:sign-out --all), as the PHP package's event: each session that
// signed in up to At, a Unix timestamp. There's no RegisteredSessionEnded
// for each of them. At is a cut-off on when sessions signed in, not "now":
// one whose first dispatch was lost is sent again by keyring:sweep, up to a
// day later.
type EveryoneSignedOut struct {
	At int64
}

// sweepMinutes is how many minutes apart Sessions.SweepEvery runs the
// sweep, or 0 when it's off: under a minute is a minute, and longer than
// longestSweep is longestSweep, as the PHP package's Sweep::every().
func sweepMinutes(cfg Config) int64 {
	if cfg.Sessions.SweepEvery <= 0 {
		return 0
	}

	return min(longestSweep, max(1, int64(cfg.Sessions.SweepEvery/time.Minute)))
}

// sweepProblem is what's wrong with Sessions.SweepEvery, if anything, as
// the PHP package's Sweep::problem() says it. Zero is the PHP package's
// null, off, and a negative one Register refuses.
func sweepProblem(cfg Config) string {
	if cfg.Sessions.SweepEvery > time.Duration(longestSweep)*time.Minute {
		return "Keyring's Sessions.SweepEvery is longer than 12 hours, so the sweep runs every 12 hours: a revocation it misses for a day is given up on."
	}

	return ""
}

// sweepLockFor is how long the scheduler may hold the sweep's "already
// running" lock before it counts as left behind by a server that died:
// twice the interval, at least ten minutes, at most six hours, so a crash
// costs a few runs and never the day the sweep keeps trying for, as the
// PHP package's Sweep::lockFor().
func sweepLockFor(minutes int64) time.Duration {
	return time.Duration(min(360, max(10, 2*minutes))) * time.Minute
}

// sweepCron is the schedule for a sweep every so many minutes, as the PHP
// package's Sweep::cron(). A step that doesn't divide the hour or the day
// runs at the steps that fit in it.
func sweepCron(minutes int64) string {
	if minutes < 60 {
		return fmt.Sprintf("*/%d * * * *", minutes)
	}

	return fmt.Sprintf("0 */%d * * *", minutes/60)
}

// sweepLimitOf is the most one run ends, and the most it announces again,
// each, as the PHP package's Sweep::limit().
func sweepLimitOf(cfg Config) int {
	if cfg.Sessions.SweepLimit <= 0 {
		return defaultSweepLimit
	}

	return min(maxSweepLimit, cfg.Sessions.SweepLimit)
}

// swept is what one run of the sweep did, as the PHP package's
// SweepResult.
type swept struct {
	// ended is how many timed-out sessions it ended.
	ended int
	// announcedAgain is how many ended sessions it announced again.
	announcedAgain int
	// more is whether it left some for the next run.
	more bool
}

// sweep announces again up to limit sessions whose announcement was lost,
// then ends and announces up to limit that have timed out with no request
// to end them, as the PHP package's AnnouncingSessionRegistry::sweep().
// Lost announcements go first, with an allowance of their own: they're
// what stands between a session that ended and an application still
// signed in on it. Those revoked in the last few minutes (sweepGrace) may
// still be being announced, and are left for the next run; those revoked
// over a day ago (sweepGiveUpAfter) are given up on. What it ended is
// announced whether or not it got through them all.
func sweep(ctx context.Context, limit int, idle idleLimits) (swept, error) {
	now := unixNow(ctx)

	// A sign out of everyone whose event was lost goes again, as itself:
	// the latest, whose moment covers those before it, and settles them
	// when it goes out. Its next try is put off before this one, as if it
	// failed, so a listener that dies on it holds up the rest of the sweep
	// once, not every run.
	moments, err := everyoneUnannounced(ctx, now-sweepGiveUpAfter, now-sweepGrace, now)
	if err != nil {
		return swept{}, err
	}
	if len(moments) > 0 {
		at := moments[0]
		reportErr(ctx, everyoneAnnounced(ctx, at, at, false, unixNow(ctx)))
		if dispatchReported(ctx, EveryoneSignedOut{At: at}) {
			reportErr(ctx, everyoneAnnounced(ctx, at, at, true, unixNow(ctx)))
		}
	}

	again, moreAgain, err := unannounced(ctx, now-sweepGiveUpAfter, now-sweepGrace, now, limit)
	if err != nil {
		return swept{}, err
	}
	announce(ctx, again)

	// A fresh moment: announcing may have taken a while.
	var ended []endedRecord
	moreEnded, err := endTimedOut(ctx, unixNow(ctx), idle, limit, &ended)
	announce(ctx, ended)

	return swept{ended: len(ended), announcedAgain: len(again), more: moreAgain || moreEnded}, err
}

// reportErr reports err, if there is one.
func reportErr(ctx context.Context, err error) {
	if err != nil {
		laravel.Report(ctx, err)
	}
}

// dispatchReported dispatches e and says whether every listener took it.
// One that failed is reported, and the announcement is tried again later.
func dispatchReported(ctx context.Context, e any) bool {
	if err := event.Dispatch(ctx, e); err != nil {
		laravel.Report(ctx, err)

		return false
	}

	return true
}

// unannounced are up to limit records revoked after from and up to until
// whose announcement never went out, and that are due a try at now, oldest
// first, and whether more are left, as the PHP package's unannounced().
// One a sign out of everyone ended is left to its EveryoneSignedOut. A
// record revoked before the reason was kept is announced as plain
// revoked.
func unannounced(ctx context.Context, from, until, now int64, limit int) ([]endedRecord, bool, error) {
	type row struct {
		ID        string  `db:"id"`
		RevokedAt int64   `db:"revoked_at"`
		EndReason *string `db:"end_reason"`
	}
	rows, err := db.Select[row](ctx, `select id, revoked_at, end_reason from keyring_sessions
		where announced_at is null and revoked_at > ? and revoked_at <= ? and replaced_by is null
			and (end_reason is null or end_reason != ?) and (announce_after is null or announce_after <= ?)
		order by revoked_at, id limit ?`,
		from, until, everyoneSignedOut, now, limit+1)
	if err != nil {
		return nil, false, err
	}

	more := len(rows) > limit
	var found []endedRecord
	for _, one := range rows[:min(len(rows), limit)] {
		reason := reasonRevoked
		if one.EndReason != nil && *one.EndReason != "" {
			reason = endReason(*one.EndReason)
		}
		found = append(found, endedRecord{id: one.ID, reason: reason, at: one.RevokedAt})
	}

	return found, more, nil
}

// sweepingRecord runs before the sweep ends each record it found timed
// out, for a test to fail it part way.
var sweepingRecord = func(context.Context) error { return nil }

// endTimedOut ends up to limit records the session middleware would end on
// their next request, those that timed out longest ago first: past their
// expiry (expired), or unused for longer than idle allows (idle), as the
// PHP package's DatabaseSessionRegistry::sweep(). Each is ended only if it
// still has timed out as it's written, so a request that used it a moment
// ago wins, one statement a record, as each says whether it ended that
// record. It adds what it ended to ended as it goes, so a failure part way
// still leaves them to be announced, and returns whether more are left.
func endTimedOut(ctx context.Context, now int64, idle idleLimits, limit int, ended *[]endedRecord) (bool, error) {
	type due struct {
		ID string `db:"id"`
		At int64  `db:"at"`
	}

	// When each timed out, by ID.
	when := map[string]int64{}
	expired, err := db.Select[due](ctx, `select id, expires_at as at from keyring_sessions
		where revoked_at is null and replaced_by is null and expires_at <= ?
		order by expires_at limit ?`, now, limit+1)
	if err != nil {
		return false, err
	}
	for _, one := range expired {
		when[one.ID] = one.At
	}
	for _, remembered := range []bool{false, true} {
		limitFor := idle.limit(remembered)
		if limitFor <= 0 {
			continue
		}
		idled, err := db.Select[due](ctx, `select id, last_activity_at as at from keyring_sessions
			where revoked_at is null and replaced_by is null and remembered = ? and last_activity_at < ?
			order by last_activity_at limit ?`, remembered, now-limitFor, limit+1)
		if err != nil {
			return false, err
		}
		for _, one := range idled {
			at := one.At + limitFor + 1
			if earlier, found := when[one.ID]; !found || at < earlier {
				when[one.ID] = at
			}
		}
	}

	order := make([]due, 0, len(when))
	for id, at := range when {
		order = append(order, due{ID: id, At: at})
	}
	slices.SortFunc(order, func(a, b due) int {
		return cmp.Or(cmp.Compare(a.At, b.At), cmp.Compare(a.ID, b.ID))
	})
	more := len(order) > limit
	order = order[:min(len(order), limit)]

	for _, one := range order {
		if err := sweepingRecord(ctx); err != nil {
			return more, err
		}

		result, err := db.Exec(ctx, `update keyring_sessions set revoked_at = ?, end_reason = ?
			where id = ? and revoked_at is null and replaced_by is null and expires_at <= ?`,
			now, string(reasonExpired), one.ID, now)
		if err != nil {
			return more, err
		}
		if rows, err := result.RowsAffected(); err != nil {
			return more, err
		} else if rows > 0 {
			*ended = append(*ended, endedRecord{id: one.ID, reason: reasonExpired, at: now})

			continue
		}

		idledOut, ok := idledOutClause(idle, now)
		if !ok {
			continue
		}
		result, err = db.Exec(ctx, `update keyring_sessions set revoked_at = ?, end_reason = ?
			where id = ? and revoked_at is null and replaced_by is null and (`+idledOut.sql+`)`,
			append([]any{now, string(reasonIdle), one.ID}, idledOut.args...)...)
		if err != nil {
			return more, err
		}
		if rows, err := result.RowsAffected(); err != nil {
			return more, err
		} else if rows > 0 {
			*ended = append(*ended, endedRecord{id: one.ID, reason: reasonIdle, at: now})
		}
	}

	return more, nil
}

// clause is a part of a where clause, with its bindings.
type clause struct {
	sql  string
	args []any
}

// idledOutClause is what a record that has gone unused for longer than it
// may matches, or false when neither kind of session has an idle limit:
// strictly more seconds than its kind's limit since it was last used, as
// the PHP package's idledOut().
func idledOutClause(idle idleLimits, now int64) (clause, bool) {
	var found clause
	for _, remembered := range []bool{false, true} {
		limit := idle.limit(remembered)
		if limit <= 0 {
			continue
		}
		if found.sql != "" {
			found.sql += " or "
		}
		found.sql += "(remembered = ? and last_activity_at < ?)"
		found.args = append(found.args, remembered, now-limit)
	}

	return found, found.sql != ""
}

// signOutEveryone signs every user out of every session, as the PHP
// package's revokeEveryone(): a thousand records at a time, found and then
// ended by ID, until none are left, those that started after this did left
// alone. Each is marked to be announced by the one EveryoneSignedOut, which
// goes out whether or not every round worked, as a sign out of everyone
// that failed part way still ended some. Its moment is taken once the
// rounds are done, so it covers every session they ended.
func signOutEveryone(ctx context.Context) error {
	from := unixNow(ctx)
	revoked := endEveryone(ctx, from)

	at := unixNow(ctx)
	announced := dispatchReported(ctx, EveryoneSignedOut{At: at})
	reportErr(ctx, everyoneAnnounced(ctx, from, at, announced, unixNow(ctx)))

	return revoked
}

// endEveryone ends every record that signed in up to now and is still
// open, a thousand at a time, marked for EveryoneSignedOut. A record
// "remember me" carried on from is ended with the rest, as the PHP
// package's are, which is what keeps the rounds coming until the record
// it moved to is found. Rows are written one chunk of IDs at a time, never
// a range, so a sign in or a move isn't held up.
func endEveryone(ctx context.Context, now int64) error {
	for {
		ids, err := db.Table("keyring_sessions").
			WhereNull("revoked_at").
			Where("authenticated_at", "<=", now).
			Where("expires_at", ">", now).
			OrderBy("id").
			Limit(1000).
			Pluck[string](ctx, "id")
		if err != nil || len(ids) == 0 {
			return err
		}

		for chunk := range slices.Chunk(ids, sweepChunk) {
			if _, err := db.Table("keyring_sessions").WhereIn("id", chunk).WhereNull("revoked_at").
				Update(ctx, db.Values{"revoked_at": now, "end_reason": everyoneSignedOut}); err != nil {
				return err
			}
		}
	}
}

// everyoneUnannounced are the moments everyone was signed out at, after
// from and up to until, whose EveryoneSignedOut never went out and that are
// due a try at now, latest first.
func everyoneUnannounced(ctx context.Context, from, until, now int64) ([]int64, error) {
	type moment struct {
		At int64 `db:"revoked_at"`
	}
	moments, err := db.Select[moment](ctx, `select distinct revoked_at from keyring_sessions
		where end_reason = ? and announced_at is null and revoked_at > ? and revoked_at <= ?
			and (announce_after is null or announce_after <= ?)
		order by revoked_at desc`, everyoneSignedOut, from, until, now)

	var at []int64
	for _, one := range moments {
		at = append(at, one.At)
	}

	return at, err
}

// everyoneAnnounced notes how the EveryoneSignedOut for the sign out made
// between from and until went, as the PHP package's everyoneAnnounced().
// One that went out settles every sign out of everyone up to until,
// earlier ones that were lost included: each ended sessions that signed in
// before its moment, and this one's is later. One that didn't is tried
// again later, as one record is. A thousand records at a time.
func everyoneAnnounced(ctx context.Context, from, until int64, announced bool, at int64) error {
	for after := ""; ; {
		records := db.Table("keyring_sessions").
			Where("end_reason", "=", everyoneSignedOut).
			WhereNull("announced_at").
			Where("revoked_at", "<=", until).
			Where("id", ">", after)
		if !announced {
			records = records.Where("revoked_at", ">=", from)
		}
		ids, err := records.OrderBy("id").Limit(1000).Pluck[string](ctx, "id")
		if err != nil || len(ids) == 0 {
			return err
		}

		for chunk := range slices.Chunk(ids, sweepChunk) {
			if announced {
				_, err = db.Table("keyring_sessions").WhereIn("id", chunk).Update(ctx, db.Values{"announced_at": at})
			} else {
				err = countAnnounceFailure(ctx, chunk, at)
			}
			if err != nil {
				return err
			}
		}
		after = ids[len(ids)-1]
	}
}

// countAnnounceFailure counts a failed try against each record, and puts
// its next one off by how many tries it has had (announceRetryAfter). Most
// tries first, so none is counted twice.
func countAnnounceFailure(ctx context.Context, ids []string, at int64) error {
	tries, err := db.Table("keyring_sessions").WhereIn("id", ids).Distinct().
		OrderByDesc("announce_attempts").Pluck[int64](ctx, "announce_attempts")
	if err != nil {
		return err
	}

	for _, attempts := range tries {
		next := attempts + 1
		if _, err := db.Table("keyring_sessions").WhereIn("id", ids).Where("announce_attempts", "=", attempts).
			Update(ctx, db.Values{"announce_attempts": next, "announce_after": at + announceRetryAfter(next)}); err != nil {
			return err
		}
	}

	return nil
}

// pruneSessions deletes the records nothing is left to announce for, as
// of now, as the PHP package's database driver prunes once the sweep's
// columns are there, whether or not a sweep is scheduled: a replaced one
// once it expires, a revoked one once it's announced or the sweep has given
// up on it. A record "remember me" moved a session to (one with an origin)
// stays until it expires, ended or not, so a used cookie turning up again
// is still found. One that ended for timing out stays as long as it would
// have unended, a day past its expiry, so a browser that comes back is told
// it timed out; and one never ended goes a day past its expiry, so the
// table can't grow without end when no sweep runs. It returns how many
// went.
func pruneSessions(ctx context.Context, now int64) (int64, error) {
	giveUp := now - sweepGiveUpAfter

	result, err := db.Exec(ctx, `delete from keyring_sessions
		where (replaced_by is not null and expires_at <= ?)
			or (revoked_at is not null and replaced_by is null
				and (announced_at is not null or revoked_at <= ?)
				and (origin is null or expires_at <= ?)
				and (end_reason is null or end_reason not in (?, ?) or expires_at <= ?))
			or (revoked_at is null and expires_at <= ?)`,
		now, giveUp, now, string(reasonIdle), string(reasonExpired), giveUp, giveUp)
	if err != nil {
		return 0, err
	}

	return result.RowsAffected()
}
