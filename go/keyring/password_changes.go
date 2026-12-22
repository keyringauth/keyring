package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// What always happens around a new password, whatever the application's
// action does to validate and save it, as the PHP package's
// PasswordChanges: whoever knew the old one shouldn't keep what they did
// with it. Outstanding reset links stop working, a hold waiting for a new
// password is lifted, devices stop being trusted, the account's sign-in
// limits start over, and other sessions are signed out.

// UpdatesUserPasswords is the application's password change, as the PHP
// package's UpdatesUserPasswords, given to Keyring with
// [Keyring.UpdatePasswordsWith] for [Features.UpdatePasswords].
type UpdatesUserPasswords[U any] interface {
	// Update validates and saves a new password the signed-in user chose:
	// input is the request's input, its password fields in Unicode's NFC
	// form. Check the password with [Keyring.PasswordRules] for user (its
	// Check takes the map), and return the validation error for one it
	// refuses. Keyring has checked their current password already, when
	// they have one, holds the user's row while this runs (user is the row
	// as it is now), and afterwards ends their other sessions, even when
	// they asked to stay signed in elsewhere (auth.Session would sign those
	// out for the new password anyway). It must save a new password or
	// fail: returning with the password as it was is an error. ctx runs out
	// a little before the lock Keyring holds does; a password rule's breach
	// check fits its wait to it.
	Update(ctx context.Context, user *U, input map[string]any) error
}

// ResetsUserPasswords is the application's password reset, as the PHP
// package's ResetsUserPasswords, given to Keyring with
// [Keyring.ResetPasswordsWith] for [Features.ResetPasswords].
type ResetsUserPasswords[U any] interface {
	// Reset validates and saves a new password from a reset link: input is
	// the request's input, its password fields in Unicode's NFC form.
	// Keyring has accepted the link's token already, and afterwards signs
	// out every session and clears the account's sign-in limits. Check the
	// password with [Keyring.PasswordRules] for user, as Update does. ctx
	// runs out a little before the lock Keyring holds does, as Update's.
	Reset(ctx context.Context, user *U, input map[string]any) error
}

// UpdatePasswordsWith has Keyring change passwords with updater, the
// application's password change, which [Features.UpdatePasswords] needs.
func (k *Keyring[U]) UpdatePasswordsWith(updater UpdatesUserPasswords[U]) *Keyring[U] {
	k.updater = updater

	return k
}

// ResetPasswordsWith has Keyring reset passwords with resetter, the
// application's password reset, which [Features.ResetPasswords] needs.
func (k *Keyring[U]) ResetPasswordsWith(resetter ResetsUserPasswords[U]) *Keyring[U] {
	k.resetter = resetter

	return k
}

// The messages a password change or reset is refused with, as the PHP
// package's lang/en/keyring.php and Laravel's validation.current_password
// have them.
const (
	passwordUnchangedMessage = "That is your current password. Choose another."
	passwordHeldMessage      = "You can't go back to that password. Choose another."
	wrongCurrentMessage      = "The password is incorrect."
)

// errPasswordNotSaved is returned when the application's action returned
// without saving a new password, which nothing after it would be true of,
// as the PHP package's LogicException.
var errPasswordNotSaved = errors.New("keyring: the password action returned without saving a new password. Return a validation error to refuse it")

// changePassword answers PUT /user/password, as the PHP package's
// PasswordController: the application's [UpdatesUserPasswords] saves the
// new password, once Keyring has checked the current one itself, when the
// user has one, so that doesn't rest on what the action checks: a fresh
// verification can be a passkey, and a session left open on a shared
// computer has one too. Users who only sign in with passkeys have no
// password to type.
//
// A user held until they chose a new password carries on to where they
// were going when the hold stopped them, as the redirect (a page visit is
// sent there). A change they chose leaves them where they are, and drops
// whatever an earlier hold saved.
func (k *Keyring[U]) changePassword(r *web.Request) *web.Response {
	user := auth.User[U](r)
	// Someone the application lets have no password
	// (Keyring.AllowPasswordsWhen) can't set one.
	if !k.AllowsPassword(r, user) {
		return web.Abort(http.StatusNotFound)
	}
	normalizePasswords(r)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	// Keyring's own fields; the rest of the request is the action's.
	var errs validation.Errors
	signOutOthers := true
	if value, present := input["sign_out_others"]; present {
		chosen, ok := booleanRule(value)
		if !ok {
			errs = append(errs, validation.FieldError{Field: "sign_out_others", Messages: []string{"The sign out others field must be true or false."}})
		}
		signOutOthers = chosen || !ok
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	takesCurrent := k.hasPassword(r, user) && u.takesCurrentPassword()

	var current *string
	wrongCurrent := false
	if takesCurrent {
		hashed := passwordOf(user)
		switch typed := input["current_password"].(type) {
		case nil:
			errs = append(errs, validation.FieldError{Field: "current_password", Messages: []string{"The current password field is required."}})
		case string:
			switch {
			case typed == "":
				errs = append(errs, validation.FieldError{Field: "current_password", Messages: []string{"The current password field is required."}})
			case !hash.Check(forVerifying(typed, hashed), hashed):
				wrongCurrent = true
			default:
				current = &typed
			}
		default:
			errs = append(errs, validation.FieldError{Field: "current_password", Messages: []string{"The current password field must be a string."}})
		}
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}
	// A wrong one is a wrong proof, as a wrong password to add a sign-in
	// method is, so its JSON says why.
	if wrongCurrent {
		return web.Fail(refusedBecause(ReasonInvalidProof, "current_password", wrongCurrentMessage))
	}

	// Asked before the change, which lifts the hold.
	held, err := k.RequiresPasswordChange(r, user)
	if err != nil {
		return web.Fail(err)
	}

	var chosen *string
	if typed, ok := input["password"].(string); ok {
		chosen = &typed
	}
	if err := k.changeTo(r, user, input, current, chosen, signOutOthers); err != nil {
		return web.Fail(err)
	}

	carryOn, err := k.pullDetour(r, user, passwordChangeDetour)
	if err != nil {
		return web.Fail(err)
	}
	if !held {
		carryOn = ""
	}

	return statusAnswerTo(r, "password-updated", carryOn)
}

// booleanRule reads a value as Laravel's boolean rule takes it: true,
// false, 1, 0, "1" and "0". ok is false for anything else.
func booleanRule(value any) (chosen, ok bool) {
	switch value := value.(type) {
	case bool:
		return value, true
	case float64:
		return value == 1, value == 0 || value == 1
	case json.Number:
		return value.String() == "1", value.String() == "0" || value.String() == "1"
	case int:
		return value == 1, value == 0 || value == 1
	case int64:
		return value == 1, value == 0 || value == 1
	case string:
		return value == "1", value == "0" || value == "1"
	}

	return false, false
}

// statusAnswerTo is statusAnswer going on to redirect, when there's one,
// as the PHP package's StatusResponse with a redirect: JSON names it, and
// the Keyring page it is, and a browser is sent there rather than back.
func statusAnswerTo(r *web.Request, status, redirect string) *web.Response {
	return statusResponse(r, status, nil, redirect)
}

// changeTo saves the new password the signed-in user chose, through the
// application's action, as the PHP package's PasswordChanges::change().
// current is the password they proved, when they have one; chosen the
// one they sent, when it's text.
//
// The current password again, one bcrypt can't take, and one a hold was
// placed over are refused before the action runs: a new hash of the same
// password would sign out every session for nothing. The save goes ahead
// under the lock on the user's sessions and their row, only while this
// session's record is still active and over the password the user was
// loaded with, the one current was checked against: a reset or another
// change that finished since stored a different one, and this is refused.
//
// Once the password has changed, what follows it happens even when
// something fails part way (changedOver), and PasswordChanged is only
// dispatched when all of it worked. An action that saved and then failed
// still has what follows the save done, before its failure is returned.
// What was saved is read under the hold, as the last thing done there, and
// the action runs with a deadline before the owner's lock lapses
// (underOwnerLock). One stopped there, or by the client going away, may
// still save after Keyring has looked (stoppedEarly): the change fails,
// and the reset links, an email change, the devices' trust and the other
// sessions go as they would after a change. What follows the action runs
// on a context the client going away doesn't cancel (detached).
func (k *Keyring[U]) changeTo(r *web.Request, user *U, input map[string]any, current, chosen *string, signOutOthers bool) error {
	owner := accountOf(k.config, user)
	checked := passwordOf(user)
	held, err := heldPassword(r, owner)
	if err != nil {
		return err
	}

	if chosen != nil && unhashable(*chosen) != "" {
		return k.everyRuleBroken(r, user, input)
	}

	unchanged := false
	if checked != "" && chosen != nil {
		if current != nil && normalizePassword(*chosen) == normalizePassword(*current) {
			unchanged = true
		} else {
			unchanged = matches(*chosen, checked)
		}
	}
	if unchanged {
		return invalidOn("password", passwordUnchangedMessage)
	}
	if chosen != nil && matches(*chosen, held) {
		return invalidOn("password", passwordHeldMessage)
	}

	idle := idleOf(k.config)
	// Whether the action ran, and returned without an error: only then can
	// a password stored since be its write, rather than one a reset or
	// another change saved meanwhile.
	acted, wrote := false, false
	// Whether the action was stopped early (stoppedEarly).
	stopped := false
	// Whether the write rolls back with the user's row lock when it fails:
	// on PostgreSQL and MySQL, not SQLite.
	transactional := false
	// The user as loaded before the action, and as read back last of all
	// under the hold, or why they couldn't be.
	var stored, latest *U
	var unreadable error
	isLost := false
	written := holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		taken := time.Now()

		err := holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			changingPassword(ctx)
			var err error
			if stored, err = k.findUser(ctx, owner.id); err != nil {
				return err
			}
			if stored == nil {
				return auth.ErrUnauthenticated
			}

			// A session that has ended since this request began, as a
			// reset signs every session out, changes nothing.
			if id := recordOf(r); id != "" {
				record, err := findSession(ctx, id)
				if err != nil {
					return err
				}
				now := unixNow(ctx)
				if record == nil || record.RevokedAt != nil || record.ReplacedBy != nil || record.ExpiresAt <= now || record.idledOut(now, idle) || !record.belongsTo(owner) {
					return auth.ErrUnauthenticated
				}
			}

			if passwordOf(stored) != checked {
				return refusedBecause(ReasonInvalidProof, "current_password", wrongCurrentMessage)
			}
			// One that the account counted on is gone when replaced without
			// proving it: what was new beside it mustn't become what the
			// account began with.
			if current == nil && checked != "" {
				u, err := loadKeyring(ctx, k.config, owner, k.hasPassword(ctx, stored))
				if err != nil {
					return err
				}
				isLost = u.takesCurrentPassword()
			}
			transactional = holdsUserRow(ctx)

			// The action may change the password, a protected attribute,
			// and nothing else that is (Keyring.GuardChanges).
			acted = true
			acting, cancel := underOwnerLock(ctx, taken)
			failed := k.updater.Update(changingProtected(acting, passwordAttribute), stored, input)
			stopped = stoppedEarly(acting, failed)
			cancel()
			wrote = failed == nil
			ctx, cancelSettle := detached(ctx)
			defer cancelSettle()
			// Stopped early, it may still save: the next time Keyring loads
			// the user, it looks again (settleUnsettled).
			if stopped {
				if err := k.markUnsettled(ctx, owner, checked, viaChange, ""); err != nil {
					laravel.Report(ctx, err)
				}
			}

			// Read back last of all, under the hold, so what follows a save
			// doesn't rest on a read once it's gone. One that fails doesn't
			// fail the write with it: the password is taken as saved once
			// the action returned (unreadable).
			latest, unreadable = k.findUser(ctx, owner.id)

			// One that went through settles a reset or change stopped
			// before it (settledBy).
			if wrote && unreadable == nil && latest != nil && passwordOf(latest) != checked {
				if err := k.settledBy(ctx, owner, passwordOf(latest), viaChange); err != nil {
					laravel.Report(ctx, err)
				}
			}

			// Under the same hold as the password, so the two go together:
			// a password set without typing the one before it isn't
			// established until it's had a while. Dated whenever one was
			// saved, the action failing after its write too.
			if current == nil && (unreadable == nil && latest != nil && passwordOf(latest) != checked || unreadable != nil && wrote) {
				now := storedNow(ctx)
				if err := datePassword(ctx, owner, &now, isLost); failed == nil {
					failed = err
				} else if err != nil {
					// The action's failure is the one returned, as PHP's
					// rescue() reports this one.
					laravel.Report(ctx, err)
				}
			}

			return failed
		})

		// A password a change stopped early may still set without typing
		// the one before it is dated as one that was, still under the lock
		// on the user but after the transaction its failure rolls back.
		if stopped && current == nil {
			ctx, cancel := detached(ctx)
			defer cancel()
			now := storedNow(ctx)
			if err := datePassword(ctx, owner, &now, isLost); err != nil {
				laravel.Report(ctx, err)
			}
		}

		return err
	})

	// Whether the password changed: the action's write stands (it didn't
	// roll back with the row lock), and stored something other than the
	// password the change started from, or the one they proved. A write
	// that can't be read back counts once the action returned, as the PHP
	// package's savedOver() takes it.
	saved, changed := latest, false
	if acted && (written == nil || !transactional) {
		switch {
		case unreadable != nil:
			saved, changed = stored, wrote
		case latest != nil:
			after := passwordOf(latest)
			changed = after != checked && (current == nil || !matches(*current, after))
		}
	}

	if written == nil {
		written = unreadable
	} else if unreadable != nil {
		laravel.Report(r, unreadable)
	}
	if written != nil {
		// Said once what follows has run.
		if stopped {
			defer func() {
				ctx, cancel := detached(r)
				defer cancel()
				if also := event.Dispatch(ctx, PasswordOutcomeUnknown[U]{User: stored, Via: string(viaChange)}); also != nil {
					laravel.Report(ctx, also)
				}
			}()
		}

		// An action that saved and then failed, as something run after its
		// write can: whoever knew the old password doesn't keep what they
		// did with it, and this session carries on under the new one.
		switch {
		case changed:
			if also := k.changedOver(r, saved, checked, signOutOthers); also != nil {
				laravel.Report(r, also)
			}
		case stopped:
			// One stopped early may still save after this looked: what
			// whoever knew the old password started with it ends now. The
			// hold, the sign-in limits and this session's sign-in stay as
			// they are: only a password known to have changed moves them
			// on.
			ctx, cancel := detached(r)
			defer cancel()
			if also := k.takeFromOldPassword(ctx, recordOf(r), stored, signOutOthers, reasonPasswordChanged); also != nil {
				laravel.Report(ctx, also)
			}
		}

		return written
	}
	if saved == nil {
		return auth.ErrUnauthenticated
	}

	after := passwordOf(saved)
	if after == checked {
		return errPasswordNotSaved
	}

	// Caught above, unless the action saved something other than the
	// password it was sent: the password this session holds is gone either
	// way, so it carries on under the new hash before it's refused.
	if checked != "" && current != nil && matches(*current, after) {
		if err := k.carryOnAs(r, saved); err != nil {
			return err
		}

		return invalidOn("password", passwordUnchangedMessage)
	}

	if err := k.changedOver(r, saved, checked, signOutOthers); err != nil {
		return err
	}

	return event.Dispatch(r, PasswordChanged[U]{User: saved})
}

// changingPassword runs in changeTo once the user's sessions and row are
// held, before the stored user is looked at, for a test to change
// something meanwhile.
var changingPassword = func(context.Context) {}

// changedOver is what follows a new password from a change, each step
// tried whatever happened to the one before, returning the first failure
// and reporting the rest, as the PHP package's change() does: the reset
// links it could have asked for are forgotten, a hold is lifted (keeping
// before, the hash it had), every device stops being trusted, the
// account's sign-in limits start over, the other sessions end
// (password_changed), and this one carries on under the new password, on
// a new ID and record (carryOnAs).
//
// With signOutOthers the rest of signing out everywhere happens too, a new
// remember token among it. Without it the other sessions still end:
// auth.Session signs out every session that signed in under another
// password, so their records end with them now, as the Rust crate ends
// them, rather than staying listed until each comes back. An email change
// waiting for confirmation is cancelled first, as whoever knew the old
// password may have asked for it.
func (k *Keyring[U]) changedOver(r *web.Request, saved *U, before string, signOutOthers bool) error {
	owner := accountOf(k.config, saved)
	ctx, cancel := detached(r)
	defer cancel()
	var failures firstFailure

	failures.note(ctx, k.takeFromOldPassword(ctx, recordOf(r), saved, signOutOthers, reasonPasswordChanged))
	failures.note(ctx, liftHold(ctx, owner, before))
	failures.note(ctx, k.ClearAccount(ctx, saved))
	failures.note(ctx, k.carryOnAs(r, saved))

	return failures.err
}

// takeFromOldPassword ends what whoever knew the old password started with
// it: an email change waiting for confirmation, the devices it trusted, and
// the other sessions it signed in, all but current, each tried whatever
// happened to the one before. Outstanding reset links keep working: they go
// with the address, so whoever knows the password can't keep the owner from
// using one by changing it.
func (k *Keyring[U]) takeFromOldPassword(ctx context.Context, current string, user *U, signOutOthers bool, reason endReason) error {
	owner := accountOf(k.config, user)
	var failures firstFailure

	failures.note(ctx, cancelEmailChanges(ctx, k.config, owner))
	failures.note(ctx, k.distrustDevices(ctx, owner, nil))

	if signOutOthers {
		_, err := k.signOutEverywhere(ctx, user, current, reason)
		failures.note(ctx, err)
	} else {
		_, err := revokeOthers(ctx, owner, current, reason, unixNow(ctx))
		failures.note(ctx, err)
	}

	return failures.err
}

// TakesCurrentPassword reports whether changing or removing user's password
// asks for their current password: true when the user has a password that the
// account counts on (as the PHP package's UserKeyring::takesCurrentPassword()).
func (k *Keyring[U]) TakesCurrentPassword(ctx context.Context, user *U) (bool, error) {
	if !k.hasPassword(ctx, user) {
		return false, nil
	}
	u, err := loadKeyring(ctx, k.config, accountOf(k.config, user), true)
	if err != nil {
		return false, err
	}

	return u.takesCurrentPassword(), nil
}

// ForceSetPassword sets a new password for user without checking the
// previous one, as a support tool does through the PHP package's
// PasswordChanges::change($user, $save, null): validates that the password is
// non-empty, not unchanged, and not held, saves it under the user's lock,
// dates it as unestablished, records a sign-in change when the account counted
// on the previous password, cancels pending email changes, lifts any hold,
// distrusts devices, clears account throttle, signs out every session, and
// dispatches PasswordChanged.
func (k *Keyring[U]) ForceSetPassword(ctx context.Context, user *U, password string) error {
	owner := accountOf(k.config, user)
	normalized := normalizePassword(password)
	if normalized == "" {
		return invalidOn("password", "The password field is required.")
	}
	held, err := heldPassword(ctx, owner)
	if err != nil {
		return err
	}
	if matches(normalized, held) {
		return invalidOn("password", passwordHeldMessage)
	}

	hashed, err := hash.Make(ctx, normalized)
	if err != nil {
		return err
	}

	var saved *U
	before := ""
	err = changing(ctx, owner, func(ctx context.Context) error {
		stored, err := k.findUser(ctx, owner.id)
		if err != nil {
			return err
		}
		if stored == nil {
			return auth.ErrUnauthenticated
		}
		before = passwordOf(stored)
		if before != "" && matches(normalized, before) {
			return invalidOn("password", passwordUnchangedMessage)
		}
		isLost := false
		if before != "" {
			u, err := loadKeyring(ctx, k.config, owner, k.hasPassword(ctx, stored))
			if err != nil {
				return err
			}
			isLost = u.takesCurrentPassword()
		}

		if err := k.users.UpdatePassword(changingProtected(ctx, passwordAttribute), stored, hashed); err != nil {
			return err
		}
		now := storedNow(ctx)
		if err := datePassword(ctx, owner, &now, isLost); err != nil {
			return err
		}
		saved, err = k.findUser(ctx, owner.id)
		if err != nil || saved == nil {
			saved = stored
		}

		return err
	})
	if err != nil {
		return err
	}

	var failures firstFailure
	failures.note(ctx, k.takeFromOldPassword(ctx, "", saved, true, reasonPasswordChanged))
	failures.note(ctx, liftHold(ctx, owner, before))
	failures.note(ctx, k.ClearAccount(ctx, saved))
	if failures.err != nil {
		return failures.err
	}

	return event.Dispatch(ctx, PasswordChanged[U]{User: saved})
}

// carryOnAs keeps this session signed in under the user's new password:
// auth.Session signs a fingerprint of the password's hash into the
// session, and signs out one whose fingerprint is of another, so it signs
// the user in again (auth.Login, which gives the session a new ID, the one
// the browser sent remembered as replaced first). Then the session moves
// to a new record (rotateSession), so a copy of its cookie doesn't stay
// signed in on the record the sign-out kept.
//
// The guard's cookie of a browser that's remembered holds the old
// password's fingerprint (and, the others signed out, the old remember
// token), so it's given a new one (rememberedHere), as the PHP package's
// Sessions::renewRecaller() does.
func (k *Keyring[U]) carryOnAs(r *web.Request, saved *U) error {
	if err := checkIdentifier(saved); err != nil {
		return err
	}
	fresh := k.rememberedHere(r, saved)
	if fresh != nil {
		saved = fresh
	}
	replaceSession(r)
	if err := inOwnLogin(r, func() error { return auth.Login(r, saved, fresh != nil) }); err != nil {
		return err
	}

	return k.rotateSession(r, saved)
}

// firstFailure keeps the first failure of several steps that each run
// whatever the ones before did, and reports the rest, as the PHP
// package's eachThenThrow().
type firstFailure struct {
	err error
}

func (f *firstFailure) note(ctx context.Context, err error) {
	switch {
	case err == nil:
	case f.err == nil:
		f.err = err
	default:
		laravel.Report(ctx, err)
	}
}

// everyRuleBroken refuses a new password bcrypt can't take before the
// action runs, with every rule of the user's PasswordRules it breaks, as
// the PHP package's action would answer it, rather than bcrypt's message
// alone. Laravel for Go's bcrypt refuses to hash it, so the action couldn't
// save it anyway.
func (k *Keyring[U]) everyRuleBroken(ctx context.Context, user *U, input map[string]any) error {
	rules, err := k.PasswordRules(ctx, user)
	if err != nil {
		return err
	}
	if _, err := rules.Check(ctx, input); err != nil {
		return err
	}

	return invalidOn("password", unhashable(stringField(input, "password")))
}

// matches reports whether the password is the one the hash was made from,
// in NFC, as the PHP package's PasswordChanges::matches(). An empty hash,
// or one bcrypt won't check, matches nothing.
func matches(password, hashed string) bool {
	return hashed != "" && hash.Check(forVerifying(password, hashed), hashed)
}

// findUser loads the user by ID through Keyring's users, or nil when
// they're gone.
func (k *Keyring[U]) findUser(ctx context.Context, id int64) (*U, error) {
	return k.users.Find(ctx, strconv.FormatInt(id, 10))
}

// datePassword notes when a password was set without proving the one before
// it, which isn't established until it's had EstablishedAfter, or forgets
// it (nil) once a reset proves whoever chose it has the address, in
// keyring_sign_in_changes, as the PHP package's
// PasswordChanges::datePassword(). When isLost is true, changed_at is also
// set to *at.
func datePassword(ctx context.Context, owner account, at *time.Time, isLost bool) error {
	now := storedNow(ctx)
	if at == nil {
		_, err := signInChangesOf(owner).Update(ctx, db.Values{"password_set_at": nil, "updated_at": now})

		return err
	}

	exists, err := signInChangesOf(owner).Exists(ctx)
	if err != nil {
		return err
	}
	if exists {
		values := db.Values{"password_set_at": *at, "updated_at": now}
		if isLost {
			values["changed_at"] = *at
		}
		_, err := signInChangesOf(owner).Update(ctx, values)

		return err
	}

	values := db.Values{
		"id":                   newULID(),
		"authenticatable_type": owner.kind,
		"authenticatable_id":   owner.id,
		"password_set_at":      *at,
		"created_at":           now,
		"updated_at":           now,
	}
	if isLost {
		values["changed_at"] = *at
	}

	return db.Table("keyring_sign_in_changes").Insert(ctx, values)
}

// signInChangesOf is a query for the owner's keyring_sign_in_changes row.
func signInChangesOf(owner account) *db.Query {
	return db.Table("keyring_sign_in_changes").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id)
}

// removeAfterReset removes every link to an identity provider and every
// authenticator that goes with a password reset (userKeyring.goesWithReset),
// one by one, dispatching AuthenticatorRemoved for each, as the PHP
// package's PasswordChanges::removeAfterReset().
func (k *Keyring[U]) removeAfterReset(ctx context.Context, user *U) error {
	owner := accountOf(k.config, user)
	u, err := loadKeyring(ctx, k.config, owner, k.hasPassword(ctx, user))
	if err != nil {
		return err
	}
	goes := u.goesWithReset(k.config.Passwords.ResetLinkFor)
	goIDs := make([]string, 0, len(goes))
	for _, a := range goes {
		if !a.virtual {
			goIDs = append(goIDs, a.ID)
		}
	}

	type row struct {
		ID     string `db:"id"`
		Factor string `db:"factor"`
		Name   string `db:"name"`
	}
	allRows, err := db.Table("keyring_authenticators").
		Select("id", "factor", "name").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		OrderBy("id").
		Get[row](ctx)
	if err != nil {
		return err
	}

	for _, found := range allRows {
		if found.Factor != "sso" && !slices.Contains(goIDs, found.ID) {
			continue
		}
		removed, err := db.Table("keyring_authenticators").Where("id", "=", found.ID).Delete(ctx)
		if err != nil {
			return err
		}
		_, err = db.Table("keyring_failure_counts").
			Where("authenticatable_type", "=", owner.kind).
			Where("authenticatable_id", "=", owner.id).
			Where("authenticator", "=", found.ID).
			Delete(ctx)
		if err != nil {
			return err
		}
		if removed > 0 {
			if err := event.Dispatch(ctx, AuthenticatorRemoved[U]{User: user, ID: found.ID, Factor: found.Factor, Name: found.Name}); err != nil {
				return err
			}
		}
	}

	return nil
}

// newULID is a new lowercase ULID, as the PHP package's models' HasUlids
// makes their IDs.
func newULID() string {
	return strings.ToLower(str.ULID())
}
