package keyring

import (
	"context"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

// Counting the security log's entries, as the PHP package's
// SecurityLog::count() and accountsFrom(), which the risk signals read:
// how often something happened to an account lately, and how many
// accounts it happened to from one address. A count that fails is
// reported and counts nothing, as the PHP package's safely() has it, so a
// signal never fails a sign in over the log.

// CountEntries is how many entries of a type the user had in the last
// within, as the PHP package's SecurityLog::count(). With since, another
// type, only those after the user's last entry of that one count: the
// failures since they last signed in, say.
func (k *Keyring[U]) CountEntries(ctx context.Context, user *U, entryType string, within time.Duration, since string) int {
	return countEntries(ctx, accountOf(k.config, user), entryType, within, since)
}

// AccountsFrom is how many accounts had entries of a type in the last
// within from the address Keyring records for the request, leaving out
// except's own (nil for none), as the PHP package's
// SecurityLog::accountsFrom(). Entries that name nobody can't be told
// apart, so together they count as one. With no recorded address there's
// nothing to match, and it's 0.
func (k *Keyring[U]) AccountsFrom(r *web.Request, entryType string, within time.Duration, except *U) int {
	var owner *account
	if except != nil {
		found := accountOf(k.config, except)
		owner = &found
	}

	return accountsFrom(r, k.recordedIP(r), entryType, within, owner)
}

func countEntries(ctx context.Context, owner account, entryType string, within time.Duration, since string) int {
	from := storedNow(ctx).Add(-within)

	return safely(ctx, func() (int64, error) {
		// IDs are ULIDs, so a later entry has a greater one, also when both
		// were written within the same second.
		var last *string
		if since != "" {
			found, err := db.SelectOne[*string](ctx, `select max(id) from keyring_events
				where authenticatable_type = ? and authenticatable_id = ? and type = ?`, owner.kind, owner.id, since)
			if err != nil {
				return 0, err
			}
			last = found
		}

		if last != nil {
			return db.SelectOne[int64](ctx, `select count(*) from keyring_events
				where authenticatable_type = ? and authenticatable_id = ? and type = ? and created_at >= ? and id > ?`,
				owner.kind, owner.id, entryType, from, *last)
		}

		return db.SelectOne[int64](ctx, `select count(*) from keyring_events
			where authenticatable_type = ? and authenticatable_id = ? and type = ? and created_at >= ?`,
			owner.kind, owner.id, entryType, from)
	})
}

func accountsFrom(ctx context.Context, ip *string, entryType string, within time.Duration, except *account) int {
	if ip == nil {
		return 0
	}
	from := storedNow(ctx).Add(-within)

	return safely(ctx, func() (int64, error) {
		if except == nil {
			return db.SelectOne[int64](ctx, `select count(*) from (
				select distinct authenticatable_type, authenticatable_id from keyring_events
				where type = ? and ip = ? and created_at >= ?
			) accounts`, entryType, *ip, from)
		}

		// Spelled out for entries with no user: NOT on a comparison with
		// NULL is NULL, which would leave them out too.
		return db.SelectOne[int64](ctx, `select count(*) from (
			select distinct authenticatable_type, authenticatable_id from keyring_events
			where type = ? and ip = ? and created_at >= ?
				and (authenticatable_id is null or authenticatable_type <> ? or authenticatable_id <> ?)
		) accounts`, entryType, *ip, from, except.kind, except.id)
	})
}

// safely is a count, or 0 with the failure reported.
func safely(ctx context.Context, count func() (int64, error)) int {
	counted, err := count()
	if err != nil {
		laravel.Report(ctx, err)

		return 0
	}

	return int(counted)
}
