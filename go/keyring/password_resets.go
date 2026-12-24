package keyring

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// Forgotten passwords, as the PHP package's PasswordResetController: the
// same answer for every address, links built from the link root, no sign
// in, and every session signed out afterwards. A reset also clears the
// account's sign-in limits, so a lock can't keep the owner out for good.
//
// The links are kept as Laravel's DatabaseTokenRepository keeps them, in a
// new Laravel application's password_reset_tokens table: one row per
// address, the token's bcrypt hash and when it was made. So a link either
// side sends works on the other. Laravel for Go's own password resets keep
// their tokens in the cache, keyed their own way, which the PHP side can't
// read.

// invalidResetToken is Laravel's passwords.token, which every refused
// reset is answered with.
const invalidResetToken = "This password reset token is invalid."

// showForgotPassword answers GET /forgot-password with the page that asks
// for a link, and a status flashed before as its message.
func (k *Keyring[U]) showForgotPassword(r *web.Request) *web.Response {
	return k.render(r, "forgot-password", map[string]any{"status": statusMessageOf(r)})
}

// sendResetLink answers POST /forgot-password: the address is emailed a
// link if it has an account, off the request's goroutine (r.Background),
// never waited on for the answer, so how long it takes doesn't say whether
// it does. Every address gets the same answer.
func (k *Keyring[U]) sendResetLink(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	email, refused := emailField(r, input, k.config.Email, 255)
	if refused != nil {
		return web.Fail(&web.InputError{Fields: validation.Errors{*refused}})
	}
	address := normalizeUsername(email)

	r.Background(func(ctx context.Context) error { return k.mailResetLink(ctx, address) })

	return statusAnswer(r, "reset-link-sent")
}

// mailResetLink emails the account with the address a reset link, as
// Laravel's PasswordBroker::sendResetLink(): nothing for an address nobody
// has, or one sent a link within Passwords.ResetThrottle. The link
// replaces any the address had.
func (k *Keyring[U]) mailResetLink(ctx context.Context, email string) error {
	user, err := k.findByAddress(ctx, email)
	if err != nil || user == nil {
		return err
	}
	// Someone who may not have a password is sent nothing: a reset would
	// unlink their identity providers, which may be their only way in.
	if !k.AllowsPassword(ctx, user) {
		return nil
	}
	// A reset or change stopped early may have saved since.
	if _, err := k.settleUnsettled(ctx, user); err != nil {
		laravel.Report(ctx, err)
	}

	// As the account stores it, as Laravel's broker keys a link by it.
	address := emailOf(user)
	recent, err := recentResetLink(ctx, address, k.config.Passwords.ResetThrottle)
	if err != nil || recent {
		return err
	}

	token, err := createResetToken(ctx, address)
	if err != nil {
		return err
	}

	if err := k.sendAccountMail(ctx, user, recipientOf(user), AccountEmail{
		Type:    "reset_password",
		URL:     k.resetLink(ctx, token, address),
		Token:   token,
		Minutes: int(k.config.Passwords.ResetLinkFor / time.Minute),
	}); err != nil {
		return err
	}

	return event.Dispatch(ctx, auth.PasswordResetLinkSent[U]{User: *user})
}

// resetLink is the reset page's link, as the PHP package builds Laravel's
// ResetPassword link: the page's path with the token, by its route's name
// wherever the application placed Keyring's routes, and the address in the
// query under Config.Email, after the link root.
func (k *Keyring[U]) resetLink(ctx context.Context, token, address string) string {
	path := k.config.Prefix + "/reset-password/" + url.PathEscape(token)
	if routed, err := urls.Route(ctx, "password.reset", "token", token); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	return k.linkRoot(ctx) + path + "?" + url.Values{k.config.Email: {address}}.Encode()
}

// showResetPassword answers GET /reset-password/{token}, the page the
// emailed link opens, with what it posts back.
func (k *Keyring[U]) showResetPassword(r *web.Request) *web.Response {
	return k.render(r, "reset-password", map[string]any{
		"token": r.PathValue("token"),
		"email": laravelTrimmed(r.URL.Query().Get(k.config.Email)),
	})
}

// resetPassword answers POST /reset-password: a new password with a link's
// token, saved by the application's [ResetsUserPasswords].
//
// The action checks the password rules, which depend on the account
// (shorter with a second factor), and only once the token has been
// accepted: checking them first would tell anyone whether an address has
// an account, and a second factor. Every refusal is held for the timebox,
// so how long it takes doesn't say which addresses have a link
// outstanding, and every one is answered as a bad token, LinkRefused
// saying so: an address nobody has too, where Laravel would say there's
// no user with it.
func (k *Keyring[U]) resetPassword(r *web.Request) *web.Response {
	normalizePasswords(r)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	var errs validation.Errors
	if err := requiredString(input, "token"); err != nil {
		errs = append(errs, fieldErrorsOf(err)...)
	}
	email, refused := emailField(r, input, k.config.Email, 0)
	if refused != nil {
		errs = append(errs, *refused)
	}
	if err := requiredString(input, "password"); err != nil {
		errs = append(errs, fieldErrorsOf(err)...)
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}
	token, password := stringField(input, "token"), stringField(input, "password")

	box := k.startTimebox(r)
	saved, err := k.resetByAddress(r, normalizeUsername(email), token, input, password)
	if err != nil {
		box.wait()

		return web.Fail(err)
	}
	if saved == nil {
		box.wait()
		if err := event.Dispatch(r, LinkRefused[U]{Link: "password_reset", Reason: "token"}); err != nil {
			return web.Fail(err)
		}

		return web.Fail(invalidOn(k.config.Email, invalidResetToken))
	}

	return statusAnswerTo(r, "password-reset", k.loginURL(r))
}

// resetByAddress resets the password of the account with the address,
// returning the user as saved, or nil when the link is refused: nobody has
// the address, or the token isn't the address's, or has run out.
func (k *Keyring[U]) resetByAddress(ctx context.Context, email, token string, input map[string]any, password string) (*U, error) {
	user, err := k.findByAddress(ctx, email)
	if err != nil || user == nil {
		return nil, err
	}

	return k.resetWith(ctx, user, token, input, password)
}

// resetWith resets the user's password with a link's token, as the PHP
// package's PasswordChanges::reset() inside Laravel's broker: the user
// proved they own the address, and the application's action sets the new
// password. It returns the user as saved, or nil when the token is
// refused, as it is for a user who may not have a password
// ([Keyring.AllowPasswordsWhen]): the reset would unlink their identity
// providers.
//
// The token is checked, the action run and the link used up under the
// lock on the user's sessions and their row (holdingUserRow), as a change
// is, so of two resets sent with one link only one goes through, and an
// email change (Keyring's own, the PHP side's, or the application's own
// that locks the row) waits for it. A password bcrypt can't take is refused once the
// token is accepted, with every rule it breaks. Then every session is
// signed out, the links to identity providers are removed (they stand in
// for the password), and the account's sign-in limits are cleared. A
// second factor stays: a reset only proves the address. A first password
// dated as set from a session (datePassword) isn't any more: whoever chose
// this one proved the address. A risk lock is lifted too, so one can't keep
// the owner out for good.
//
// password is the one they sent. When it's the one the account already
// had, or the one a hold was placed over, the reset goes through like any
// other, so the form doesn't tell a link's holder that a guess was right,
// but the hold stays, or is put back in force: the password it's waiting
// to see the back of is still the password.
//
// The user was found by the address before the lock was taken, so the
// address is looked at again under it: an account whose address has
// changed since is refused like a bad token, as the link went to the
// address it had, and finishing it would prove (and, where registration
// hides who has an account, verify) one the link was never sent to. One
// the action itself changes, or that changes once the locks have gone,
// can't be refused that way, as the password is saved by then: the link
// is used up and every session signed out all the same, but the reset
// proves nothing about the address. It isn't dated as established, and
// PasswordReset carries the address the link went to, which
// verifiedByReset verifies only while the account still has it, read
// under the row lock again. An email change that doesn't lock the row
// (one of the application's own) and lands between that read and the
// verification is still possible; holdingUserRow only narrows it.
//
// The action runs with a deadline before the lock lapses (underOwnerLock).
// The stored hash is read under the lock too, as the last thing done
// there, so what follows a save doesn't rest on a read once the lock has
// gone. An action that fails rolls its write back with the row lock where
// there is one (PostgreSQL, MySQL); where there isn't (SQLite) a write
// that landed stands, and whoever knew the old password is signed out and
// unlinked whatever failed after it, before the failure is returned. A
// password that can't be read back counts as saved once the action
// returned, and not before, as the PHP package's savedOver() with
// unreadable: $wrote. An action stopped at its deadline, or by the client
// going away, may still save after Keyring has looked (stoppedEarly), so
// the link is used up and whoever knew the old password signed out and
// unlinked as though it had, and the reset fails. What follows the action
// runs on a context the client going away doesn't cancel (detached).
func (k *Keyring[U]) resetWith(ctx context.Context, user *U, token string, input map[string]any, password string) (*U, error) {
	owner := accountOf(k.config, user)
	named := emailOf(user)

	// One stopped early before this may have landed since.
	if _, err := k.settleUnsettled(ctx, user); err != nil {
		return nil, err
	}

	var accepted, transactional, stopped bool
	var before, held, address string
	var unreadable error
	var saved *U
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		taken := time.Now()

		err := holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			stored, err := k.findUser(ctx, owner.id)
			if err != nil || stored == nil {
				return err
			}
			address = emailOf(stored)
			if address != named || !k.AllowsPassword(ctx, stored) {
				return nil
			}

			valid, err := resetTokenValid(ctx, address, token, k.config.Passwords.ResetLinkFor)
			if err != nil || !valid {
				return err
			}
			if unhashable(password) != "" {
				return k.everyRuleBroken(ctx, stored, input)
			}
			if err := k.ensureLongEnoughAlone(ctx, stored, password); err != nil {
				return err
			}

			transactional = holdsUserRow(ctx)
			accepted = true
			before = passwordOf(stored)
			if held, err = heldPassword(ctx, owner); err != nil {
				return err
			}

			// The action may change the password, a protected attribute,
			// and nothing else that is (Keyring.GuardChanges).
			acting, cancel := underOwnerLock(ctx, taken)
			wrote := k.resetter.Reset(changingProtected(acting, passwordAttribute), stored, input)
			stopped = stoppedEarly(acting, wrote)
			cancel()
			if stopped {
				// What it began may still land: settled below, outside
				// this transaction, whose rollback would put the link back.
				return wrote
			}

			ctx, cancelSettle := detached(ctx)
			defer cancelSettle()

			// The link is used up once the password is saved, whatever
			// followed, unless the failure rolls the save back with it.
			after, err := k.findUser(ctx, owner.id)
			switch {
			case err != nil:
				if wrote != nil {
					// Nothing counts as saved, and the action's failure is
					// the one returned, as PHP's rescue() reports this.
					laravel.Report(ctx, err)

					return wrote
				}
				saved, unreadable = stored, err
			case after != nil && passwordOf(after) != before:
				saved = after
				// One that went through settles a reset or change stopped
				// before it (settledBy).
				if wrote == nil {
					if err := k.settledBy(ctx, owner, passwordOf(after), viaReset); err != nil {
						laravel.Report(ctx, err)
					}
				}
			default:
				return wrote
			}

			if err := forgetResetToken(ctx, address); err != nil {
				if wrote != nil {
					laravel.Report(ctx, err)
				}

				return cmp.Or(wrote, err)
			}

			return wrote
		})

		// An action stopped early may still save, so its link is used up
		// while the lock is still held, whatever the request's context
		// says by now.
		// It's marked, so the next time Keyring loads the user it looks
		// again (settleUnsettled).
		if stopped {
			settle, cancel := detached(ctx)
			defer cancel()
			if forgot := forgetResetToken(settle, address); forgot != nil {
				laravel.Report(settle, forgot)
			}
			if err := k.markUnsettled(settle, owner, before, viaReset, address); err != nil {
				laravel.Report(settle, err)
			}
		}

		return err
	})

	// What follows runs even once the client has gone away.
	ctx, cancel := detached(ctx)
	defer cancel()

	// A failure rolls the save back where the row lock's transaction
	// holds it.
	if err != nil && transactional {
		saved = nil
	}
	if err == nil {
		err = unreadable
	}
	if err != nil {
		// Whoever knew the old password is signed out and unlinked once
		// the write has landed, whatever failed after it, or once it may
		// still land. The hold stays: only a password known to have
		// changed lifts it.
		if saved == nil && stopped {
			saved = user
		}
		if saved != nil {
			if also := k.signOutAfterReset(ctx, saved); also != nil {
				laravel.Report(ctx, also)
			}
		}
		if stopped {
			if also := event.Dispatch(ctx, PasswordOutcomeUnknown[U]{User: user, Via: string(viaReset)}); also != nil {
				laravel.Report(ctx, also)
			}
		}

		return nil, err
	}
	if !accepted {
		return nil, nil
	}
	if saved == nil {
		return nil, errPasswordNotSaved
	}

	heldOver := matches(password, held)
	same := heldOver || matches(password, before)
	// The held password is no new one, even over none: a removal lifts the
	// hold, and a reset back to it after one puts it back.
	changed := !heldOver && (before == "" || !same)

	// Whoever chose it proved the address: it's the owner's, and
	// established, whoever set the one before it, unless the account has
	// another address by now. Only noted: an account left with the date
	// stays not established, the safer of the two.
	if emailOf(saved) == named {
		if err := datePassword(ctx, owner, nil, false); err != nil {
			laravel.Report(ctx, err)
		}
	}

	var failures firstFailure
	switch {
	case changed:
		failures.note(ctx, liftHold(ctx, owner, before))
	case heldOver:
		failures.note(ctx, k.restoreHold(ctx, saved))
	}
	failures.note(ctx, k.signOutAfterReset(ctx, saved))
	// A risk lock is lifted, as the PHP package's reset unlocks it, so a
	// lock can't keep the owner out for good.
	failures.note(ctx, k.liftRiskLock(ctx, owner))
	failures.note(ctx, k.ClearAccount(ctx, saved))
	if failures.err != nil {
		return nil, failures.err
	}

	if err := event.Dispatch(ctx, PasswordReset[U]{User: saved, proven: named}); err != nil {
		return nil, err
	}

	return saved, nil
}

// ensureLongEnoughAlone refuses a password chosen at a reset that is too
// short to stand alone when the reset takes away the user's new second
// factors and leaves no possession factor, as the PHP package's
// PasswordChanges::ensureLongEnoughAlone().
func (k *Keyring[U]) ensureLongEnoughAlone(ctx context.Context, user *U, password string) error {
	u, err := loadKeyring(ctx, k.config, accountOf(k.config, user), k.hasPassword(ctx, user))
	if err != nil {
		return err
	}
	goes := u.goesWithReset(k.config.Passwords.ResetLinkFor)
	if len(goes) > 0 && len(u.without(goes...).possessions()) == 0 {
		if minLen := k.config.Passwords.MinWithoutMFA; utf8.RuneCountInString(normalizePassword(password)) < minLen {
			return invalidOn("password", fmt.Sprintf("The password field must be at least %d characters.", minLen))
		}
	}

	return nil
}

// signOutAfterReset is what a reset takes away once the password is saved,
// as the PHP package's signOutAfterReset(): the links to identity providers
// and new factors (removeAfterReset), then every session (password_reset),
// then removeAfterReset once more for any added while the first look ran.
func (k *Keyring[U]) signOutAfterReset(ctx context.Context, saved *U) error {
	var failures firstFailure
	failures.note(ctx, k.removeAfterReset(ctx, saved))
	_, err := k.signOutEverywhere(ctx, saved, "", reasonPasswordReset)
	failures.note(ctx, err)
	failures.note(ctx, k.removeAfterReset(ctx, saved))

	return failures.err
}

// forgetResetLinks forgets the reset links sent to the user's address, as
// the PHP package's ResetTokens::forget(), so a link sitting in a mailbox
// doesn't outlive the password it was for. Without Features.ResetPasswords
// there's nothing to forget, and no reason to touch the table, though
// Keyring's migrations create password_reset_tokens where it's missing
// either way.
func (k *Keyring[U]) forgetResetLinks(ctx context.Context, user *U) error {
	if !k.config.Features.ResetPasswords {
		return nil
	}

	return forgetResetToken(ctx, emailOf(user))
}

// findByAddress finds the account with the address, as Laravel's broker
// asks the user provider by its keyring.email credential: through
// Keyring's users' FindForLogin when they sign in by their address
// (Config.Username is Config.Email), through FindByEmail when Config.Email
// is "email", and otherwise by the user model's table's Config.Email column,
// then Find, so the users still decide who is there.
func (k *Keyring[U]) findByAddress(ctx context.Context, email string) (*U, error) {
	if email == "" {
		return nil, nil
	}
	if k.config.Username == k.config.Email {
		return k.users.FindForLogin(ctx, email)
	}
	if k.config.Email == "email" {
		return k.users.FindByEmail(ctx, email)
	}

	id, err := model.Query[U]().Where(k.config.Email, "=", email).Value[int64](ctx, "id")
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return k.users.Find(ctx, strconv.FormatInt(id, 10))
}

// emailField is the address a form sent under field, or the field's
// error, as Laravel's required|string|email rules (and max, when max is
// above zero, counted in characters) take it: a missing one is refused as
// required alone, and anything else with every rule it breaks. The
// messages name the field as Laravel's do (attributeLabel).
func emailField(ctx context.Context, input map[string]any, field string, max int) (string, *validation.FieldError) {
	label := attributeLabel(field)
	invalid := "The " + label + " field must be a valid email address."
	switch value := input[field].(type) {
	case nil:
	case string:
		if laravelTrimmed(value) == "" {
			break
		}
		email := stringField(input, field)
		var messages []string
		if rule.Email.Validate(ctx, validation.Field{Path: field, Value: email, Present: true}) != nil {
			messages = append(messages, invalid)
		}
		if max > 0 && utf8.RuneCountInString(email) > max {
			messages = append(messages, "The "+label+" field must not be greater than "+strconv.Itoa(max)+" characters.")
		}
		if messages != nil {
			return "", &validation.FieldError{Field: field, Messages: messages}
		}

		return email, nil
	default:
		return "", &validation.FieldError{Field: field, Messages: []string{"The " + label + " field must be a string.", invalid}}
	}

	return "", &validation.FieldError{Field: field, Messages: []string{"The " + label + " field is required."}}
}

// fieldErrorsOf is the field errors of a validation error from
// requiredString.
func fieldErrorsOf(err error) validation.Errors {
	if invalid, ok := errors.AsType[*web.InputError](err); ok {
		return invalid.Fields
	}

	return nil
}

// recentResetLink reports whether a link was sent to the address within
// throttle, as Laravel's recentlyCreatedToken(): another isn't sent until
// then.
func recentResetLink(ctx context.Context, address string, throttle time.Duration) (bool, error) {
	if throttle <= 0 {
		return false, nil
	}

	return db.Table("password_reset_tokens").
		Where("email", "=", address).
		Where("created_at", ">", storedNow(ctx).Add(-throttle)).
		Exists(ctx)
}

// createResetToken makes a token for the address, in place of any it had,
// and returns it, as Laravel's DatabaseTokenRepository::create(): 64 hex
// characters, an HMAC-SHA256 of 40 random ones with the application key,
// kept as its bcrypt hash with when it was made.
func createResetToken(ctx context.Context, address string) (string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, encrypter.Keys()[0])
	mac.Write([]byte(str.Random(40)))
	token := hex.EncodeToString(mac.Sum(nil))

	hashed, err := hash.Make(ctx, token)
	if err != nil {
		return "", err
	}

	if err := forgetResetToken(ctx, address); err != nil {
		return "", err
	}
	err = db.Table("password_reset_tokens").Insert(ctx, db.Values{"email": address, "token": hashed, "created_at": storedNow(ctx)})

	return token, err
}

// resetTokenValid reports whether token is the address's, and younger than
// expire, as Laravel's DatabaseTokenRepository::exists().
func resetTokenValid(ctx context.Context, address, token string, expire time.Duration) (bool, error) {
	hashed, err := db.Table("password_reset_tokens").
		Where("email", "=", address).
		Where("created_at", ">=", storedNow(ctx).Add(-expire)).
		Value[string](ctx, "token")
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	return hash.Check(token, hashed), nil
}

// forgetResetToken forgets the address's token: it was used, or the
// password it was for has changed.
func forgetResetToken(ctx context.Context, address string) error {
	_, err := db.Table("password_reset_tokens").Where("email", "=", address).Delete(ctx)

	return err
}
