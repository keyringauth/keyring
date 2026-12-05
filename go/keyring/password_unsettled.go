package keyring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/event"
)

// A password the application's action may still save after Keyring has
// looked (stoppedEarly). Keyring takes away what a saved password would
// there and then, but someone who still knew the old password could sign
// in with it before the late write lands, and link an identity provider,
// start an email change or trust a device. So the account is marked with a
// fingerprint of the hash it had, and the next time Keyring loads the user
// and finds another hash, it takes all of that away once more.
//
// The mark is kept in the cache, beside the lock on the user it's settled
// under, rather than in a table: a late write lands within seconds, so an
// hour covers it many times over, and a store that drops it early only
// loses the second pass, as the first one has run. A table would be a
// migration the PHP package, which has no deadline, would have to carry.

// unsettledFor is how long a mark waits for the password to change.
const unsettledFor = time.Hour

// unsettledVia is which flow's action may still save.
type unsettledVia string

const (
	viaReset  unsettledVia = "reset"
	viaChange unsettledVia = "change"
)

// reason is why the sessions a settled mark ends end.
func (v unsettledVia) reason() endReason {
	if v == viaReset {
		return reasonPasswordReset
	}

	return reasonPasswordChanged
}

// unsettledMark is what the cache keeps: the fingerprint of the hash the
// password had, and which flow's it was.
type unsettledMark struct {
	Before string       `json:"before"`
	Via    unsettledVia `json:"via"`
}

// markUnsettled marks the account: its password, before until now, may
// still change.
func markUnsettled(ctx context.Context, owner account, before string, via unsettledVia) error {
	return cache.Put(ctx, unsettledKey(owner), unsettledMark{Before: hashFingerprint(before), Via: via}, unsettledFor)
}

// settleUnsettled, once the password of a marked account has changed,
// takes away again what whoever knew the old one may have started since:
// every session ends, with the remember token, a reset's identity
// providers are unlinked, and the reset links, an email change and the
// devices' trust go. It returns which flow's it was, when it did. Only the
// stored hash decides it, read under the lock on the user, and the mark
// goes before anything is taken, so it happens once.
func (k *Keyring[U]) settleUnsettled(ctx context.Context, user *U) (unsettledVia, error) {
	owner := accountOf(k.config, user)
	mark, found, err := cache.Get[unsettledMark](ctx, unsettledKey(owner))
	if err != nil || !found || hashFingerprint(passwordOf(user)) == mark.Before {
		return "", err
	}

	var via unsettledVia
	var saved *U
	err = holding(ctx, owner, func(ctx context.Context, _ *[]endedRecord) error {
		mark, found, err := cache.Get[unsettledMark](ctx, unsettledKey(owner))
		if err != nil || !found {
			return err
		}
		stored, err := k.findUser(ctx, owner.id)
		if err != nil || stored == nil || hashFingerprint(passwordOf(stored)) == mark.Before {
			return err
		}
		if err := cache.Forget(ctx, unsettledKey(owner)); err != nil {
			return err
		}
		via, saved = mark.Via, stored

		// This request's session ends too: it may be one signed in with the
		// old password.
		var failures firstFailure
		if via == viaReset {
			failures.note(ctx, k.unlinkIdentityProviders(ctx, stored))
		}
		failures.note(ctx, k.takeFromOldPassword(ctx, "", stored, true, via.reason()))
		if via == viaReset {
			failures.note(ctx, k.unlinkIdentityProviders(ctx, stored))
		}
		if failures.err != nil {
			laravel.Report(ctx, failures.err)
		}

		return nil
	})
	if err != nil || via == "" {
		return "", err
	}

	// The password did change: said as the flow that changed it would
	// have, so its email, log entry and the application's listeners run,
	// once.
	if via == viaReset {
		err = event.Dispatch(ctx, PasswordReset[U]{User: saved})
	} else {
		err = event.Dispatch(ctx, PasswordChanged[U]{User: saved})
	}

	return via, err
}

// settleRecordsUser settles the mark of the user of the record, a session
// the guard let go of, as it does once the password changed: so a marked
// account is settled even when the only request to come is one of a
// session signed in with the old one. A failure is reported.
func (k *Keyring[U]) settleRecordsUser(ctx context.Context, recorded string) {
	settled := func() error {
		record, err := findSession(ctx, recorded)
		if err != nil || record == nil {
			return err
		}
		user, err := k.users.Find(ctx, record.UserID)
		if err != nil || user == nil || !record.belongsTo(accountOf(k.config, user)) {
			return err
		}
		_, err = k.settleUnsettled(ctx, user)

		return err
	}
	if err := settled(); err != nil {
		laravel.Report(ctx, err)
	}
}

// hashFingerprint is what a mark keeps of a hash, so the cache never holds
// one.
func hashFingerprint(hash string) string {
	sum := sha256.Sum256([]byte(hash))

	return hex.EncodeToString(sum[:])
}

// unsettledKey is the account's mark's key: by the user's type as well as
// the ID, and hashed, so it stays short.
func unsettledKey(owner account) string {
	return "keyring:password-unsettled:" + hashFingerprint(owner.key())
}
