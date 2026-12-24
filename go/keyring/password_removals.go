package keyring

import (
	"context"
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Removing a password, as the PHP package's PasswordChanges::remove() and
// forceRemove(): for someone who signs in another way, with a passkey, an
// identity provider or an emailed code. The user removes theirs with
// DELETE /user/password, typing it again, only while what's left can still
// sign in and meet the policy, and never while the account's sign-in
// methods are frozen. The application removes one whatever those say with
// [Keyring.ForceRemovePassword]. Either way the column is saved empty
// under the user's lock, the date of a first password is forgotten, the
// devices stop being trusted and the freeze starts over when the account
// counted on it; then what a change does follows (email changes cancelled,
// reset links forgotten, a hold lifted, sessions signed out), and
// PasswordRemoved writes the security log and emails the user.

func init() {
	statusMessages["password-removed"] = "Your password has been removed."
}

// removePassword answers DELETE /user/password, as the PHP package's
// PasswordController::destroy(): a 404 for a user with no password (or
// who may not have one), then the fields checked, then the password typed
// again, refused as a wrong proof as PUT /user/password refuses it.
//
// Every other session ends, as a new password ends them: Laravel for Go's
// guard signs a fingerprint of the password hash into every session, so
// sign_out_others false only leaves out the rest of signing out
// everywhere, such as a new remember token. This one carries on, signed in
// again under the empty hash, on a new ID and record.
func (k *Keyring[U]) removePassword(r *web.Request) *web.Response {
	user := auth.User[U](r)
	if !k.hasPassword(r, user) {
		return web.Abort(http.StatusNotFound)
	}

	normalizePasswords(r)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	takesCurrent := u.takesCurrentPassword()

	var errs validation.Errors
	signOutOthers := true
	if value, present := input["sign_out_others"]; present {
		chosen, ok := booleanRule(value)
		if !ok {
			errs = append(errs, validation.FieldError{Field: "sign_out_others", Messages: []string{"The sign out others field must be true or false."}})
		}
		signOutOthers = chosen || !ok
	}
	current := ""
	if takesCurrent {
		switch typed := input["current_password"].(type) {
		case nil:
			errs = append(errs, validation.FieldError{Field: "current_password", Messages: []string{"The current password field is required."}})
		case string:
			if typed == "" {
				errs = append(errs, validation.FieldError{Field: "current_password", Messages: []string{"The current password field is required."}})
			}
			current = typed
		default:
			errs = append(errs, validation.FieldError{Field: "current_password", Messages: []string{"The current password field must be a string."}})
		}
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}

	if takesCurrent {
		hashed := passwordOf(user)
		if !hash.Check(forVerifying(current, hashed), hashed) {
			return web.Fail(refusedBecause(ReasonInvalidProof, "current_password", wrongCurrentMessage))
		}
	}

	proved, err := k.proves(r, user, input, "remove", "password", nil)
	if err != nil {
		return web.Fail(err)
	}

	if err := k.removeFrom(r, user, signOutOthers, proved); err != nil {
		return k.refusedRemoval(r, user, err)
	}

	return statusAnswer(r, "password-removed")
}

// passwordKept is a removal the rules refused, as the PHP package's
// PasswordRemovalRefusal: why (frozen or last_factor), and the refusal to
// answer with.
type passwordKept struct {
	reason string
	err    error
}

func (e *passwordKept) Error() string {
	return e.err.Error()
}

func (e *passwordKept) Unwrap() error {
	return e.err
}

// refusedRemoval answers a removal that was refused: one refused for the
// freeze as the PHP package's SignInChangesFrozen answers it for the
// password, a 422 on password with the freeze and nothing that could skip
// it, as nothing skips it for the password; anything else as it is.
func (k *Keyring[U]) refusedRemoval(r *web.Request, user *U, err error) *web.Response {
	frozen, ok := errors.AsType[*frozenError](err)
	if !ok {
		return web.Fail(err)
	}
	message := frozen.Error()
	if !wantsJSON(r) {
		return web.Fail(invalidOn("password", message))
	}

	skip := []string{}
	if frozen.provable {
		skip, err = k.skipFactors(r, user)
		if err != nil {
			return web.Fail(err)
		}
	}

	return web.JSON(ordered{
		{"message", message},
		{"errors", ordered{{"password", []string{message}}}},
		{"frozen", ordered{{"reason", frozen.freeze.Reason}, {"until", iso8601(frozen.freeze.Until)}, {"skip", skip}}},
	}).WithStatus(http.StatusUnprocessableEntity)
}

// removeFrom removes the signed-in user's password, as the PHP package's
// PasswordChanges::remove(), under the lock on their sessions and row,
// only while this session is still signed in and over the password they
// typed: a change or reset that finished meanwhile is refused as a wrong
// proof. An established password isn't removed while the account is
// frozen, and none is removed when what's left couldn't sign in, or meet a
// policy that isn't only for those who have what it asks; either refusal
// dispatches PasswordRemovalRefused once the lock is let go.
func (k *Keyring[U]) removeFrom(r *web.Request, user *U, signOutOthers, proved bool) error {
	owner := accountOf(k.config, user)
	checked := passwordOf(user)

	var saved *U
	err := changing(r, owner, func(ctx context.Context) error {
		if err := k.stillSignedIn(ctx, r, owner); err != nil {
			return err
		}
		stored, err := k.findUser(ctx, owner.id)
		if err != nil {
			return err
		}
		if stored == nil {
			return auth.ErrUnauthenticated
		}
		if passwordOf(stored) != checked || !k.hasPassword(ctx, stored) {
			return refusedBecause(ReasonInvalidProof, "current_password", wrongCurrentMessage)
		}

		destructive, err := k.ensurePasswordMayGo(ctx, stored, proved)
		if err != nil {
			return err
		}

		saved, err = k.erasePassword(ctx, owner, stored, destructive)

		return err
	})
	if kept, ok := errors.AsType[*passwordKept](err); ok {
		// Out here, once the lock's transaction is over: a log entry
		// written inside it would be rolled back with it.
		return errors.Join(event.Dispatch(r, PasswordRemovalRefused[U]{User: user, Reason: kept.reason}), kept.err)
	}
	if err != nil {
		return err
	}

	var failures firstFailure
	failures.note(r, k.afterRemoval(r, saved, checked))
	if signOutOthers {
		_, err := k.signOutEverywhere(r, saved, recordOf(r), reasonPasswordRemoved)
		failures.note(r, err)
	} else {
		_, err := revokeOthers(r, owner, recordOf(r), reasonPasswordRemoved, unixNow(r))
		failures.note(r, err)
	}
	failures.note(r, k.carryOnAs(r, saved))
	if failures.err != nil {
		return failures.err
	}

	return event.Dispatch(r, PasswordRemoved[U]{User: saved})
}

// ensurePasswordMayGo refuses removing the user's password, as the PHP
// package's AuthenticatorChanges::ensurePasswordMayGo(), and reports
// whether the account counted on it: an established password, which can't
// go while the account is frozen. What's left has to start a sign in, and
// meet the policy for a sign in Keyring knows nothing of unless it only
// asks those who have what it asks for. No freeze skip lets the password
// through.
func (k *Keyring[U]) ensurePasswordMayGo(ctx context.Context, user *U, proved bool) (bool, error) {
	owner := accountOf(k.config, user)
	u, err := loadKeyring(ctx, k.config, owner, true)
	if err != nil {
		return false, err
	}
	passwords := u.of("password")
	if len(passwords) == 0 {
		return false, nil
	}
	left := u.withoutPassword()

	destructive, err := k.ensureMayLose(ctx, owner, u, passwords, false, proved, func() bool {
		return u.wouldRestOnNew(left, false)
	})
	if frozen, ok := errors.AsType[*frozenError](err); ok {
		return false, &passwordKept{reason: "frozen", err: frozen}
	}
	if err != nil {
		return false, err
	}

	asked := k.ask(ctx, user, unknownAttempt())
	if !left.canSignIn() || !asked.IfEnrolled && !left.canMeet(asked) {
		return false, &passwordKept{reason: "last_factor", err: invalidOn("password", lastFactorMessage)}
	}

	return destructive, nil
}

// erasePassword saves the user's password empty through Keyring's users,
// as the PHP package's erase(), with the date of a first one forgotten,
// the devices it trusted distrusted, and the freeze started over when the
// account counted on it (destructive), and returns the user as stored
// now. Laravel for Go's users save a hash as text, so no password is an
// empty one, which Keyring reads as none, as the PHP package does.
func (k *Keyring[U]) erasePassword(ctx context.Context, owner account, user *U, destructive bool) (*U, error) {
	if err := k.users.UpdatePassword(changingProtected(ctx, passwordAttribute), user, ""); err != nil {
		return nil, err
	}
	if err := datePassword(ctx, owner, nil, false); err != nil {
		return nil, err
	}
	if err := k.distrustDevices(ctx, owner, nil); err != nil {
		return nil, err
	}
	if destructive {
		if err := recordChange(ctx, owner); err != nil {
			return nil, err
		}
	}

	saved, err := k.findUser(ctx, owner.id)
	if err != nil || saved == nil {
		return user, err
	}

	return saved, nil
}

// afterRemoval is what follows a password removed, each step tried
// whatever happened to the one before, the first failure returned and the
// rest reported, as the PHP package's afterRemoval(): email changes
// waiting for confirmation are cancelled, reset links forgotten, and a
// hold lifted, keeping before, the hash it had, so it's refused if it's
// set again.
func (k *Keyring[U]) afterRemoval(ctx context.Context, saved *U, before string) error {
	owner := accountOf(k.config, saved)
	var failures firstFailure

	failures.note(ctx, cancelEmailChanges(ctx, k.config, owner))
	failures.note(ctx, liftHold(ctx, owner, before))

	return failures.err
}

// ForceRemovePassword removes the user's password whatever the policy, the
// freeze and the rule that something must be left to sign in with would
// say, as the PHP package's PasswordChanges::forceRemove(): for your own
// code, such as a support tool, or moving a user or a group to signing in
// without one. It reports whether there was one to remove.
//
// Everything else goes as when the user removes theirs, and every session
// of the user is signed out (password_removed), not only those that signed
// in with the password: Keyring doesn't keep which proofs a session signed
// in with, and a password taken away because it can't be trusted
// shouldn't leave a session it got anyone. PasswordRemoved is dispatched
// once all of that worked, which writes the security log and emails the
// user.
//
// The password stays gone until it's set again, with a reset or PUT
// /user/password. To keep a user from setting one, refuse them with
// [Keyring.AllowPasswordsWhen].
func (k *Keyring[U]) ForceRemovePassword(ctx context.Context, user *U) (bool, error) {
	owner := accountOf(k.config, user)

	var saved *U
	before := ""
	err := changing(ctx, owner, func(ctx context.Context) error {
		stored, err := k.findUser(ctx, owner.id)
		if err != nil || stored == nil {
			return err
		}
		before = passwordOf(stored)
		if before == "" {
			return nil
		}

		// A password the account didn't count on (none while the
		// application doesn't let them have one) starts no freeze.
		destructive := false
		if k.AllowsPassword(ctx, stored) {
			u, err := loadKeyring(ctx, k.config, owner, true)
			if err != nil {
				return err
			}
			passwords := u.of("password")
			destructive = len(passwords) > 0 && u.countsOn(passwords[0])
		}

		saved, err = k.erasePassword(ctx, owner, stored, destructive)

		return err
	})
	if err != nil || saved == nil {
		return false, err
	}

	var failures firstFailure
	failures.note(ctx, k.afterRemoval(ctx, saved, before))
	_, signedOut := k.signOutEverywhere(ctx, saved, "", reasonPasswordRemoved)
	failures.note(ctx, signedOut)
	if failures.err != nil {
		return true, failures.err
	}

	return true, event.Dispatch(ctx, PasswordRemoved[U]{User: saved})
}
