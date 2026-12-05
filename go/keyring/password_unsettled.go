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
// under, rather than in a table: a table would be a migration the PHP
// package, which has no deadline, would have to carry, and a store that
// drops a mark early only loses the second pass, as the first one has run.
// It lasts as long as a session can (Sessions.Absolute, an hour at
// least), so a session signed in with the old password before the late
// write landed can't outlive it. It's looked at whenever Keyring loads the
// user: on each of their requests, a session of theirs the guard let go
// of, a sign in, a reset and a reset link asked for. Like the lock on the
// user, it trusts the cache: give each application its own store, or its
// own prefix.

// unsettledFor is how long a mark waits for the password to change.
func unsettledFor(cfg Config) time.Duration {
	return max(cfg.Sessions.Absolute, time.Hour)
}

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
// password had, which flow's it was, and for a reset the fingerprint of
// the address its link went to.
type unsettledMark struct {
	Before string       `json:"before"`
	Via    unsettledVia `json:"via"`
	Proven string       `json:"proven,omitempty"`
	// ExpiresAt is when it goes, as a Unix time: kept as it was first
	// set, whatever is added to it later.
	ExpiresAt int64 `json:"expires_at"`
}

// heldMark is the account's mark, unless it has run out: a store that
// keeps it longer than it was meant to last doesn't make it last.
func heldMark(ctx context.Context, owner account) (unsettledMark, bool, error) {
	mark, found, err := cache.Get[unsettledMark](ctx, unsettledKey(owner))

	return mark, found && mark.ExpiresAt > unixNow(ctx), err
}

// keep stores the mark until it was first meant to go.
func (m unsettledMark) keep(ctx context.Context, owner account) error {
	left := m.ExpiresAt - unixNow(ctx)
	if left <= 0 {
		return cache.Forget(ctx, unsettledKey(owner))
	}

	return cache.Put(ctx, unsettledKey(owner), m, time.Duration(left)*time.Second)
}

// notProven is the address a settled reset proves when the account's has
// changed since its link was sent: none, as no address is this.
const notProven = "\x00"

// markUnsettled marks the account: its password, before until now, may
// still change. A reset's proven is the address its link went to. Run
// under the lock on the user, it adds to a mark the account has: the
// oldest hash stays, so a write of either action still counts, the later
// expiry while no write has landed and the first one once one has, and a
// reset's stays a reset, so its identity providers still go. A change after it means the
// reset's link no longer proves the address.
func (k *Keyring[U]) markUnsettled(ctx context.Context, owner account, before string, via unsettledVia, proven string) error {
	mark := unsettledMark{Before: hashFingerprint(before), Via: via, ExpiresAt: unixNow(ctx) + int64(unsettledFor(k.config)/time.Second)}
	if via == viaReset {
		mark.Proven = hashFingerprint(proven)
	}
	held, found, err := heldMark(ctx, owner)
	if err != nil {
		return err
	}
	if found {
		// A mark whose hash is still the password's is one this stop
		// renews, as nothing has landed since: it lasts from now. One a
		// write has landed on since keeps its expiry.
		if held.Before != mark.Before {
			mark.ExpiresAt = held.ExpiresAt
		}
		mark.ExpiresAt, mark.Before = max(mark.ExpiresAt, held.ExpiresAt), held.Before
		if held.Via == viaReset {
			mark.Via = viaReset
		}
	}

	return mark.keep(ctx, owner)
}

// settledBy points the account's mark, if it has one, at the hash a reset
// or change that went through just saved, under the lock on the user: it
// took away all a saved password does, so only a late write of the action
// stopped before it, which would replace that hash, still counts, and
// nothing proves an address any more. After a reset that went through,
// that write is said as a change, and the identity providers linked since
// stay. A change that went through doesn't take a reset's place: it
// unlinks nothing, so a reset's late write still does.
func (k *Keyring[U]) settledBy(ctx context.Context, owner account, saved string, by unsettledVia) error {
	mark, found, err := heldMark(ctx, owner)
	if err != nil || !found {
		return err
	}
	mark.Before, mark.Proven = hashFingerprint(saved), ""
	if by == viaReset {
		mark.Via = viaChange
	}

	return mark.keep(ctx, owner)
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
	mark, found, err := heldMark(ctx, owner)
	if err != nil || !found || hashFingerprint(passwordOf(user)) == mark.Before {
		return "", err
	}

	var settled unsettledMark
	var saved *U
	err = holding(ctx, owner, func(ctx context.Context, _ *[]endedRecord) error {
		mark, found, err := heldMark(ctx, owner)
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
		settled, saved = mark, stored

		// This request's session ends too: it may be one signed in with the
		// old password.
		via := mark.Via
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
	if err != nil || saved == nil {
		return "", err
	}

	// The password did change: said as the flow that changed it would
	// have, so its email, log entry and the application's listeners run,
	// once. A reset proves the address its link went to, and only while
	// the account still has it: otherwise nothing is verified, and the
	// email goes only to an address that already was.
	if settled.Via == viaReset {
		proven := notProven
		if settled.Proven == hashFingerprint(emailOf(saved)) {
			proven = emailOf(saved)
		}
		err = event.Dispatch(ctx, PasswordReset[U]{User: saved, proven: proven})
	} else {
		err = event.Dispatch(ctx, PasswordChanged[U]{User: saved})
	}

	return settled.Via, err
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
