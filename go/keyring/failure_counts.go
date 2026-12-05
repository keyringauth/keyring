package keyring

import (
	"context"
	"errors"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"
)

// failureCount is the failures in a row behind a consecutive limit, in the
// keyring_failure_counts table, as the PHP package's FailureCounts keeps
// them. Every change is one statement that checks as it writes, so two
// requests can't both take the last failure the cap allows, and nothing
// holds a lock while a password is checked.
//
// A browser the account has signed in from counts in known_failures and is
// refused by known_locked_at, everyone else in failures and locked_at. The
// statements pick the columns with known as a value rather than building
// the SQL, so each kind of browser runs the same ones.
type failureCount struct {
	// owner is whose authenticator it is, when owned. When the name typed
	// found nobody the statements look for a row that can't exist, so they
	// cost what a real one's do.
	owner account
	owned bool
	// factor is the factor's key.
	factor string
	// authenticator is the authenticator's ID, or the factor's key for one
	// with no row of its own, like the password.
	authenticator string
	// cap is how many failures in a row are allowed from anywhere, or 0 for
	// no cap.
	cap int64
	// share is how many of them the attempt's kind of browser may make, or
	// 0 for no limit of its own.
	share int64
	// known is whether the attempt comes from a browser the account has
	// signed in from.
	known bool
	// row is the row as it stood when the attempt was checked, if there was
	// one.
	row *failureRow
	// reserved is whether the attempt was counted before its proof was
	// looked at.
	reserved bool
}

// failureRow is what a check reads of a row.
type failureRow struct {
	Failures      int64 `db:"failures"`
	KnownFailures int64 `db:"known_failures"`
	// Locked is whether the attempt's kind of browser is refused.
	Locked int64 `db:"locked"`
}

// ownerColumns are the owner columns to match: a type no row has for
// nobody.
func (f *failureCount) ownerColumns() (string, int64) {
	if !f.owned {
		return "", 0
	}

	return f.owner.kind, f.owner.id
}

// knownFlag is known as the statements take it, 1 or 0, so it binds the
// same on every database.
func (f *failureCount) knownFlag() int64 {
	if f.known {
		return 1
	}

	return 0
}

// limits are the cap and the share as the statements take them, with 0
// for none. A statement checks against one only when it's above 0, rather
// than binding the largest int64 for none, which PostgreSQL won't take
// against an integer column.
func (f *failureCount) limits() (int64, int64) {
	return max(f.cap, 0), max(f.share, 0)
}

// failuresSoFar is the failures in a row the attempt's kind of browser had
// made when it was checked.
func (f *failureCount) failuresSoFar() int64 {
	switch {
	case f.row == nil:
		return 0
	case f.known:
		return f.row.KnownFailures
	}

	return f.row.Failures
}

// refuses reports whether the password is refused, and keeps the row it
// read, which says what there is to add to or to clear.
func (f *failureCount) refuses(ctx context.Context) (bool, error) {
	kind, id := f.ownerColumns()
	known := f.knownFlag()

	row, err := db.SelectOne[failureRow](ctx, `select failures, known_failures,
			case when ? = 1 and known_locked_at is not null then 1
				when ? = 0 and locked_at is not null then 1
				else 0 end as locked
		from keyring_failure_counts
		where authenticatable_type = ? and authenticatable_id = ? and authenticator = ?`,
		known, known, kind, id, f.authenticator)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		f.row = nil

		return false, nil
	}
	if err != nil {
		return false, err
	}
	f.row = &row

	return row.Locked == 1 || f.cap > 0 && (row.Failures+row.KnownFailures >= f.cap || f.share > 0 && f.failuresSoFar() >= f.share), nil
}

// reserve counts the attempt before its password is looked at, and reports
// whether it may go ahead. With no failures on record there's nothing to
// write: an ordinary sign in costs one read, and is counted if it fails.
func (f *failureCount) reserve(ctx context.Context) (bool, error) {
	if f.failuresSoFar() == 0 {
		return true, nil
	}

	reserved, err := f.increment(ctx)
	if err != nil {
		return false, err
	}
	if f.reserved = reserved; reserved {
		return true, nil
	}

	// Nothing to add to: it's refused by now, or a success has cleared the
	// row since it was read.
	exists, err := f.exists(ctx)
	if err != nil || exists {
		return false, err
	}
	f.row = nil

	return true, nil
}

// failed counts a failed attempt if it wasn't counted going in, then marks
// the password refused if that used up the cap, or hold says to. It reports
// whether this failure marked it.
func (f *failureCount) failed(ctx context.Context, hold bool) (bool, error) {
	if !f.reserved {
		if err := f.count(ctx); err != nil {
			return false, err
		}
	}

	kind, id := f.ownerColumns()
	known, now := f.knownFlag(), storedNow(ctx)
	limit, share := f.limits()
	holding := int64(0)
	if hold {
		holding = 1
	}

	marked, err := db.Exec(ctx, `update keyring_failure_counts
		set locked_at = case when ? = 0 then ? else locked_at end,
			known_locked_at = case when ? = 1 then ? else known_locked_at end,
			updated_at = ?
		where authenticatable_type = ? and authenticatable_id = ? and authenticator = ?
			and (case when ? = 1 then known_locked_at else locked_at end) is null
			and (? = 1 or ? > 0 and failures + known_failures >= ?
				or ? > 0 and (case when ? = 1 then known_failures else failures end) >= ?)`,
		known, now, known, now, now, kind, id, f.authenticator, known, holding, limit, limit, share, known, share)
	if err != nil {
		return false, err
	}
	rows, err := marked.RowsAffected()

	return rows > 0, err
}

// succeeded clears what the attempt's own kind of browser had failed: the
// owner signing in mustn't hand whoever is guessing elsewhere their guesses
// back. The whole row goes when nothing else is on it, so the table only
// holds authenticators someone is failing at.
func (f *failureCount) succeeded(ctx context.Context) error {
	if f.failuresSoFar() == 0 {
		return nil
	}

	kind, id := f.ownerColumns()
	known := f.knownFlag()

	deleted, err := db.Exec(ctx, `delete from keyring_failure_counts
		where authenticatable_type = ? and authenticatable_id = ? and authenticator = ?
			and (case when ? = 1 then failures else known_failures end) = 0
			and locked_at is null and known_locked_at is null`,
		kind, id, f.authenticator, known)
	if err != nil {
		return err
	}
	if rows, err := deleted.RowsAffected(); err != nil || rows > 0 {
		return err
	}

	_, err = db.Exec(ctx, `update keyring_failure_counts
		set failures = case when ? = 1 then failures else 0 end,
			known_failures = case when ? = 1 then 0 else known_failures end,
			updated_at = ?
		where authenticatable_type = ? and authenticatable_id = ? and authenticator = ?`,
		known, known, storedNow(ctx), kind, id, f.authenticator)

	return err
}

// release gives back a count taken for an attempt that neither failed nor
// succeeded.
func (f *failureCount) release(ctx context.Context) error {
	if !f.reserved {
		return nil
	}

	kind, id := f.ownerColumns()
	known := f.knownFlag()

	_, err := db.Exec(ctx, `update keyring_failure_counts
		set failures = failures - (case when ? = 1 then 0 else 1 end),
			known_failures = known_failures - (case when ? = 1 then 1 else 0 end)
		where authenticatable_type = ? and authenticatable_id = ? and authenticator = ?
			and (case when ? = 1 then known_failures else failures end) > 0`,
		known, known, kind, id, f.authenticator, known)
	if err == nil {
		f.reserved = false
	}

	return err
}

// count counts a failure that wasn't counted going in. The first of a run
// starts the row, and of two at once the second finds the first's and adds
// to it. Nobody's name has no row to start.
func (f *failureCount) count(ctx context.Context) error {
	if !f.owned || f.row != nil {
		_, err := f.increment(ctx)

		return err
	}

	failures, knownFailures := int64(1), int64(0)
	if f.known {
		failures, knownFailures = 0, 1
	}
	now := storedNow(ctx)

	err := db.Table("keyring_failure_counts").Insert(ctx, db.Values{
		"id":                   strings.ToLower(str.ULID()),
		"authenticatable_type": f.owner.kind,
		"authenticatable_id":   f.owner.id,
		"factor":               f.factor,
		"authenticator":        f.authenticator,
		"failures":             failures,
		"known_failures":       knownFailures,
		"created_at":           now,
		"updated_at":           now,
	})
	if db.IsUniqueViolation(err) {
		_, err = f.increment(ctx)
	}

	return err
}

// increment adds a failure, if there's one left to make.
func (f *failureCount) increment(ctx context.Context) (bool, error) {
	kind, id := f.ownerColumns()
	known := f.knownFlag()
	limit, share := f.limits()

	updated, err := db.Exec(ctx, `update keyring_failure_counts
		set failures = failures + (case when ? = 1 then 0 else 1 end),
			known_failures = known_failures + (case when ? = 1 then 1 else 0 end),
			updated_at = ?
		where authenticatable_type = ? and authenticatable_id = ? and authenticator = ?
			and (case when ? = 1 then known_locked_at else locked_at end) is null
			and (? = 0 or failures + known_failures < ?)
			and (? = 0 or (case when ? = 1 then known_failures else failures end) < ?)`,
		known, known, storedNow(ctx), kind, id, f.authenticator, known, limit, limit, share, known, share)
	if err != nil {
		return false, err
	}
	rows, err := updated.RowsAffected()

	return rows > 0, err
}

func (f *failureCount) exists(ctx context.Context) (bool, error) {
	kind, id := f.ownerColumns()

	return db.Table("keyring_failure_counts").
		Where("authenticatable_type", "=", kind).
		Where("authenticatable_id", "=", id).
		Where("authenticator", "=", f.authenticator).
		Exists(ctx)
}

// forgetFailures deletes the account's failures in a row on the factors
// given.
func forgetFailures(ctx context.Context, owner account, factors ...string) error {
	_, err := db.Table("keyring_failure_counts").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereIn("factor", factors).
		Delete(ctx)

	return err
}

// storedNow is the time as Keyring writes it to a timestamp column: whole
// seconds, as PHP's Y-m-d H:i:s keeps it, in UTC.
func storedNow(ctx context.Context) time.Time {
	return date.Now(ctx).UTC().Truncate(time.Second)
}
