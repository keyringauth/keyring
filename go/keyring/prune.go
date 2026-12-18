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

// How long keyring:prune keeps what it prunes, unless the settings say,
// as the PHP package's config has them.
const (
	// defaultKeepSecurityLogFor is SecurityLog.KeepFor's.
	defaultKeepSecurityLogFor = 180 * 24 * time.Hour
	// defaultKeepRevokedFor is Devices.KeepRevokedFor's.
	defaultKeepRevokedFor = 30 * 24 * time.Hour
	// defaultKeepUnseenFor is Devices.KeepUnseenFor's.
	defaultKeepUnseenFor = 365 * 24 * time.Hour
	// defaultKeepEndedFor is EmailChanges.KeepEndedFor's.
	defaultKeepEndedFor = 30 * 24 * time.Hour
)

// keptFor is how long a keep-for setting keeps rows: the default when it's
// zero, as a Config that sets the struct it's in whole leaves it, so a
// forgotten setting doesn't delete the whole table. Go can't tell zero from
// unset, and the PHP package's config has the default unless it's changed.
func keptFor(setting, fallback time.Duration) time.Duration {
	if setting <= 0 {
		return fallback
	}

	return setting
}

// ago is the time d before now, as a timestamp column keeps it.
func ago(ctx context.Context, d time.Duration) time.Time {
	return storedNow(ctx).Add(-d)
}

// pruneDevices deletes the devices signed out longer than
// Devices.KeepRevokedFor ago, and those nobody has signed in from for
// Devices.KeepUnseenFor, as the PHP package's Device::prunable().
func pruneDevices(ctx context.Context, cfg Config) (int64, error) {
	return db.Table("keyring_devices").
		Where("revoked_at", "<", ago(ctx, keptFor(cfg.Devices.KeepRevokedFor, defaultKeepRevokedFor))).
		OrWhere("last_seen_at", "<", ago(ctx, keptFor(cfg.Devices.KeepUnseenFor, defaultKeepUnseenFor))).
		Delete(ctx)
}

// prunePendingChanges deletes the email changes that ended (expired
// unconfirmed, cancelled, undone, or past the time to undo them) longer
// than EmailChanges.KeepEndedFor ago, as the PHP package's
// PendingChange::prunable(). They hold both addresses, encrypted.
func prunePendingChanges(ctx context.Context, cfg Config) (int64, error) {
	before := ago(ctx, keptFor(cfg.EmailChanges.KeepEndedFor, defaultKeepEndedFor))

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
	return db.Table("keyring_events").Where("created_at", "<", ago(ctx, keptFor(cfg.SecurityLog.KeepFor, defaultKeepSecurityLogFor))).Delete(ctx)
}

// pruneSignInChanges deletes the sign-in changes that no longer hold
// anything back and no email change from before them can still be undone,
// as the PHP package's SignInChange::prunable().
func pruneSignInChanges(ctx context.Context, cfg Config) (int64, error) {
	before := ago(ctx, cfg.EstablishedAfter)
	undoable := ago(ctx, cfg.EmailChanges.ConfirmableFor+cfg.EmailChanges.RevertableFor)
	changedBefore := before
	if undoable.Before(changedBefore) {
		changedBefore = undoable
	}

	return db.Table("keyring_sign_in_changes").
		WhereGroup(func(q *db.Query) *db.Query {
			return q.WhereNull("changed_at").OrWhere("changed_at", "<", changedBefore)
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
