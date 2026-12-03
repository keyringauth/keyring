package keyring

import (
	"context"
	"time"

	"go.laravel.com/db"
)

// tablePruner deletes what one table keeps once its time is up.
type tablePruner struct {
	table string
	prune func(ctx context.Context, cfg Config) (int64, error)
}

// tablePruners are what keyring:prune deletes before ended sessions, in
// the order the PHP package's PruneCommand has model:prune take them:
// devices, email changes, security log entries and sign-in changes. Ended
// sessions follow (pruneSessions), then lifted password holds, last
// (holdsPruner), as the PHP package prunes them.
var tablePruners = []tablePruner{
	{"keyring_devices", pruneDevices},
	{"keyring_pending_changes", prunePendingChanges},
	{"keyring_events", pruneSecurityLog},
	{"keyring_sign_in_changes", pruneSignInChanges},
}

// holdsPruner is pruning's last table.
var holdsPruner = tablePruner{"keyring_password_holds", prunePasswordHolds}

// ago is the time d before now, as a timestamp column keeps it.
func ago(ctx context.Context, d time.Duration) time.Time {
	return storedNow(ctx).Add(-d)
}

// pruneDevices deletes the devices signed out longer than
// Devices.KeepRevokedFor ago, and those nobody has signed in from for
// Devices.KeepUnseenFor, as the PHP package's Device::prunable().
func pruneDevices(ctx context.Context, cfg Config) (int64, error) {
	return db.Table("keyring_devices").
		Where("revoked_at", "<", ago(ctx, cfg.Devices.KeepRevokedFor)).
		OrWhere("last_seen_at", "<", ago(ctx, cfg.Devices.KeepUnseenFor)).
		Delete(ctx)
}

// prunePendingChanges deletes the email changes that ended (expired
// unconfirmed, cancelled, undone, or past the time to undo them) longer
// than EmailChanges.KeepEndedFor ago, as the PHP package's
// PendingChange::prunable(). They hold both addresses, encrypted.
func prunePendingChanges(ctx context.Context, cfg Config) (int64, error) {
	before := ago(ctx, cfg.EmailChanges.KeepEndedFor)

	return db.Table("keyring_pending_changes").
		WhereGroup(func(q *db.Query) *db.Query {
			return q.WhereNull("applied_at").Where("expires_at", "<", before)
		}).
		OrWhere("revertable_until", "<", before).
		OrWhere("cancelled_at", "<", before).
		OrWhere("reverted_at", "<", before).
		Delete(ctx)
}

// pruneSecurityLog deletes the security log's entries older than
// SecurityLog.KeepFor, as the PHP package's SecurityEvent::prunable().
func pruneSecurityLog(ctx context.Context, cfg Config) (int64, error) {
	return db.Table("keyring_events").Where("created_at", "<", ago(ctx, cfg.SecurityLog.KeepFor)).Delete(ctx)
}

// pruneSignInChanges deletes the sign-in changes that no longer hold
// anything back: neither a sign-in method nor a first password changed
// inside EstablishedAfter, as the PHP package's SignInChange::prunable().
func pruneSignInChanges(ctx context.Context, cfg Config) (int64, error) {
	before := ago(ctx, cfg.EstablishedAfter)

	return db.Table("keyring_sign_in_changes").
		WhereGroup(func(q *db.Query) *db.Query {
			return q.WhereNull("changed_at").OrWhere("changed_at", "<", before)
		}).
		WhereGroup(func(q *db.Query) *db.Query {
			return q.WhereNull("password_set_at").OrWhere("password_set_at", "<", before)
		}).
		Delete(ctx)
}

// prunePasswordHolds deletes the password holds lifted longer than a year
// ago, as the PHP package's PasswordHold::prunable(): until then, the
// password a hold was placed over still counts as the old one. A hold in
// force is never pruned.
func prunePasswordHolds(ctx context.Context, _ Config) (int64, error) {
	return db.Table("keyring_password_holds").Where("lifted_at", "<", ago(ctx, keepLiftedFor)).Delete(ctx)
}
