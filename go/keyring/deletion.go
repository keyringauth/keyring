package keyring

import (
	"context"
	"errors"

	"go.laravel.com/db"
	"go.laravel.com/model"
)

// Tidying up after a deleted user, as the PHP package's HasKeyring trait
// does on Eloquent's deleted event and the Rust crate's user_deleted() /
// user_soft_deleted() do: ending sessions with account_deleted, forgetting
// password reset links, and for a permanent delete removing the user's
// rows from Keyring's tables.
//
// Register listens to model.Deleted[U] so model.Delete(ctx, user) cleans
// up automatically once the delete commits. Applications that delete users
// directly (with db.Table or model.Destroy) call UserDeleted, and
// applications that soft-delete users call UserSoftDeleted.

// ownedTables are the Keyring tables that keep rows by
// (authenticatable_type, authenticatable_id), deleted on permanent user
// deletion in the PHP package's order.
var ownedTables = []string{
	"keyring_authenticators",
	"keyring_devices",
	"keyring_pending_changes",
	"keyring_failure_counts",
	"keyring_events",
	"keyring_password_holds",
	"keyring_sign_in_changes",
}

// userModelDeleted listens to model.Deleted[U] so model.Delete(ctx, user)
// automatically cleans up after the user once the delete commits.
func (k *Keyring[U]) userModelDeleted(ctx context.Context, e model.Deleted[U]) error {
	return k.UserDeleted(ctx, &e.Model)
}

// UserSoftDeleted signs a soft-deleted user out everywhere, as the PHP
// package's HasKeyring trait does when a model that soft deletes is
// deleted. Call it once the user's deleted_at is set.
//
// Every session of theirs ends, announced with the reason
// "account_deleted" ([RegisteredSessionEnded]), their remember token is
// changed so no "remember me" cookie brings one back, their devices stop
// being trusted, an email change waiting for confirmation is cancelled,
// and their password reset links stop working. Their sign-in methods,
// devices and security log are kept, in case they're restored. A user
// deleted for good goes through [Keyring.UserDeleted] instead.
//
// It takes the lock on the user's sessions, as signing out everywhere
// does, so don't call it from code Keyring runs under that lock, such as a
// password action or SavesEmails.
//
// Every step is attempted whatever fails first, and all failures are
// joined in the returned error so calling it again finishes what was left.
func (k *Keyring[U]) UserSoftDeleted(ctx context.Context, user *U) error {
	if user == nil {
		return errNoUser
	}

	forgotten := k.forgetResetLinks(ctx, user)
	_, signedOut := k.signOutEverywhere(ctx, user, "", reasonAccountDeleted)

	return errors.Join(signedOut, forgotten)
}

// UserDeleted forgets everything Keyring keeps for a user deleted for
// good, as the PHP package's HasKeyring trait does when a model is deleted
// (or force deleted). Call it once the user's row is gone (Keyring also
// calls it automatically on model.Deleted[U] when you delete a user with
// model.Delete).
//
// Every session of theirs ends, announced with the reason
// "account_deleted" ([RegisteredSessionEnded]), and their password reset
// links stop working. Then their sign-in methods
// (keyring_authenticators), devices, pending changes, failure counts,
// security log entries (which hold the IP addresses and browsers they
// used), password holds and sign-in changes are deleted, so a passkey can
// be registered again on a new account. Removing provider links queues
// revocation of the refresh tokens they kept. A user who was only soft
// deleted goes through [Keyring.UserSoftDeleted] instead.
//
// It takes the lock on the user's sessions while ending them, so don't
// call it from code Keyring runs under that lock.
//
// Every step is attempted whatever fails first, and all failures are
// joined in the returned error, so calling it again is idempotent and
// finishes what was left.
func (k *Keyring[U]) UserDeleted(ctx context.Context, user *U) error {
	if user == nil {
		return errNoUser
	}

	owner := accountOf(k.config, user)

	forgotten := k.forgetResetLinks(ctx, user)
	_, revoked := revokeOthers(ctx, owner, "", reasonAccountDeleted, unixNow(ctx))
	deleted := forgetEverything(ctx, owner)

	return errors.Join(forgotten, revoked, deleted)
}

// forgetEverything deletes owner's rows from each of Keyring's tables that
// keeps rows by owner, attempting every table whatever fails and joining
// all errors.
func forgetEverything(ctx context.Context, owner account) error {
	var errs []error
	for _, table := range ownedTables {
		rows := db.Table(table).
			Where("authenticatable_type", "=", owner.kind).
			Where("authenticatable_id", "=", owner.id)
		var err error
		if table == "keyring_authenticators" {
			_, err = deleteAuthenticatorRows(ctx, rows)
		} else {
			_, err = rows.Delete(ctx)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
