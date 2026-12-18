package keyring_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Changing the password while signed in (PUT /user/password), through an
// action like the PHP package's UpdateUserPassword stub.

// fresh is the new password the tests choose.
const fresh = "saffron kettle orbit meadow"

// passwordAction is the tests' password change and reset, as the PHP
// package's stubs: Keyring's rules for the user, then the new hash. Each
// field changes it for one test.
type passwordAction struct {
	// saving, when set, is the password saved in place of the one sent.
	saving func(input map[string]any) string
	// skip returns without saving anything.
	skip bool
	// then is returned once the password is saved, as something that
	// fails after the write would.
	then error
	// before runs first.
	before func(ctx context.Context)
	// after runs once the password is saved.
	after func(ctx context.Context)
}

func (a passwordAction) save(ctx context.Context, u *user, input map[string]any) error {
	if a.before != nil {
		a.before(ctx)
	}
	if a.skip {
		return nil
	}

	chosen := ""
	if a.saving != nil {
		chosen = a.saving(input)
	} else {
		rules, err := keyring.From[user](ctx).PasswordRules(ctx, u)
		if err != nil {
			return err
		}
		if chosen, err = rules.Check(ctx, input); err != nil {
			return err
		}
	}

	hashed, err := hash.Make(ctx, chosen)
	if err != nil {
		return err
	}
	now := date.Now(ctx).UTC().Truncate(time.Second)
	if _, err := db.Table("users").Where("id", "=", u.ID).Update(ctx, db.Values{"password": hashed, "updated_at": now}); err != nil {
		return err
	}
	if a.after != nil {
		a.after(ctx)
	}

	return a.then
}

func (a passwordAction) Update(ctx context.Context, u *user, input map[string]any) error {
	return a.save(ctx, u, input)
}

func (a passwordAction) Reset(ctx context.Context, u *user, input map[string]any) error {
	return a.save(ctx, u, input)
}

// passwords is Keyring with password resets and changes on, through the
// action.
func passwords(action passwordAction, configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.UpdatePasswords = true
	}}, configure...)...).ResetPasswordsWith(action).UpdatePasswordsWith(action)
}

// changing is the form for a change from the current password to another.
func changing(current, chosen string) map[string]any {
	return map[string]any{"current_password": current, "password": chosen, "password_confirmation": chosen}
}

// passwordHash is the stored hash of the user with the address.
func passwordHash(t testing.TB, client *laraveltest.Client, email string) string {
	t.Helper()

	hashed, err := db.Table("users").Where("email", "=", email).Value[*string](client.Context(), "password")
	if err != nil {
		t.Fatal(err)
	}
	if hashed == nil {
		return ""
	}

	return *hashed
}

// metaOf is an entry's meta, or "".
func metaOf(row eventRow) string {
	if row.Meta == nil {
		return ""
	}

	return *row.Meta
}

func TestAChangeSavesTheNewPasswordAndSignsEveryOtherSessionOut(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, passwords(passwordAction{}), announcements(&announced))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	before := recordOn(t, client, "Browser 1")
	copied := copyOf(t, client, here.GetJSON("/user/sessions").Cookie(sessionCookie(client)), "Browser 1")

	here.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertExactJSON(map[string]any{
		"status":  "password-updated",
		"message": "Your password has been changed.",
	})

	// This browser carries on, on a new session and record; a copy of its
	// cookie is out, and so is every other browser.
	if !signedIn(t, here) {
		t.Fatal("the browser that changed it was signed out")
	}
	moved := false
	for _, row := range sessionRows(t, client) {
		moved = moved || row.Origin != nil && *row.Origin == before && row.RevokedAt == nil
	}
	if !moved {
		t.Error("the session stayed on its record")
	}
	if signedIn(t, copied) {
		t.Error("a copy of the session's cookie is still signed in")
	}
	assertSignedOut(t, elsewhere.GetJSON("/user/sessions"))

	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertUnprocessable()
	signIn(browser(client, "Browser 4"), "taylor@example.test", fresh).AssertOK()

	changed := loggedOf(t, client, "password_changed")
	if len(changed) != 1 || changed[0].Severity != "notice" || changed[0].Meta != nil || changed[0].DeviceID != nil {
		t.Errorf("the log has %+v, want password_changed, a notice with no meta", changed)
	}
	reasons := map[string]int{}
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil {
			reasons[*row.EndReason]++
		}
	}
	if reasons["password_changed"] != 1 {
		t.Errorf("the sessions ended for %v, want the other browser's for password_changed", reasons)
	}

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 || sent[0].Subject != "Your password was changed" || !strings.HasPrefix(sent[0].Text, "The password for your account was just changed.") {
		t.Errorf("the user was sent %v, want the password_changed notice", sent)
	}
}

func TestTheCurrentPasswordAgainIsRefusedBeforeAnythingChanges(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	createUser(t, client, "taylor@example.test")
	before := passwordHash(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")

	here.PutJSON("/user/password", changing(password, password)).
		AssertJSONPath("errors.password", []any{"That is your current password. Choose another."})

	if passwordHash(t, client, "taylor@example.test") != before {
		t.Error("the password was saved again")
	}
	if !signedIn(t, here) || !signedIn(t, elsewhere) {
		t.Error("a password that didn't change signed a browser out")
	}
}

func TestANewPasswordBcryptWouldCutShortIsRefusedWithEveryRuleItBreaks(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{saving: func(input map[string]any) string { return input["password"].(string) }}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	// Not the action's to catch: its rules here are none at all.
	here.PutJSON("/user/password", changing(password, strings.Repeat("x", 130))).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{
			"The password field must not be greater than 128 characters.",
			"The password is too long. It can take up 72 bytes: that's 72 plain letters, digits and symbols, and fewer with accented letters, other alphabets or emoji.",
		})
}

func TestPasswordsAreChangedAndComparedInNFC(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	// "é" as one code point, then as "e" and a combining accent.
	here.PutJSON("/user/password", changing(password, "café au lait please now")).AssertOK()

	signIn(browser(client, "Browser 2"), "taylor@example.test", "café au lait please now").AssertOK()
}

func TestTheOtherSessionsEndAsPasswordChangedEvenWhenAskedToStay(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	token := rememberTokenOf(t, client, "taylor@example.test")

	form := changing(password, fresh)
	form["sign_out_others"] = false
	here.PutJSON("/user/password", form).AssertOK()

	var reasons []string
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil && *row.EndReason != "replaced" {
			reasons = append(reasons, *row.EndReason)
		}
	}
	if len(reasons) != 1 || reasons[0] != "password_changed" {
		t.Errorf("the sessions ended for %v, want the other browser's for password_changed", reasons)
	}
	if !signedIn(t, here) || signedIn(t, elsewhere) {
		t.Error("the change didn't leave this browser alone signed in")
	}
	// The rest of signing out everywhere waits for sign_out_others.
	if rememberTokenOf(t, client, "taylor@example.test") != token {
		t.Error("the remember token changed")
	}
}

func TestSignOutOthersIsTakenAsLaravelsBooleanRuleTakesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	for _, refused := range []any{"perhaps", "true", 2, nil, []any{true}} {
		form := changing(password, fresh)
		form["sign_out_others"] = refused
		here.PutJSON("/user/password", form).
			AssertUnprocessable().
			AssertJSONPath("errors.sign_out_others", []any{"The sign out others field must be true or false."})
	}

	form := changing(password, fresh)
	form["sign_out_others"] = "0"
	here.PutJSON("/user/password", form).AssertOK()
}

func TestTheCurrentPasswordIsAskedForAndChecked(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	for name, form := range map[string]map[string]any{
		"missing":       {"password": fresh, "password_confirmation": fresh},
		"empty":         changing("", fresh),
		"not text":      {"current_password": 12, "password": fresh, "password_confirmation": fresh},
		"wrong":         changing(wrong, fresh),
		"too long":      changing(password+strings.Repeat(" ", 60), fresh),
		"with a NUL in": changing(password+"\x00", fresh),
	} {
		want := map[string]string{
			"missing": "The current password field is required.", "empty": "The current password field is required.",
			"not text": "The current password field must be a string.",
		}[name]
		// A wrong one is a wrong proof, as a wrong password to add a
		// sign-in method is; field validation says nothing of why.
		res := here.PutJSON("/user/password", form).AssertUnprocessable()
		if want == "" {
			res.AssertJSONPath("errors.current_password", []any{"The password is incorrect."}).AssertJSONPath("reason", "invalid_proof")

			continue
		}
		res.AssertJSONPath("errors.current_password", []any{want}).AssertJSONMissingPath("reason")
	}

	if !signedIn(t, here) {
		t.Error("a refused change signed the browser out")
	}
}

func TestAnAccountWithoutAPasswordSetsItsFirstWithoutOneAndItsDatedUntilAReset(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}), webRoutes(func(route *routing.Router) {
		route.Post("/test/sign-in", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err == nil {
				err = keyring.SignInProvingForTest(r, found, r.URL.Query().Get("totp"))
			}
			if err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")
	b.PostJSON("/test/sign-in?totp="+app, nil).AssertNoContent()

	b.PutJSON("/user/password", map[string]any{"password": fresh, "password_confirmation": fresh}).AssertOK()

	setAt := passwordSetAt(t, client)
	if setAt == nil || *setAt != client.Now().UTC().Format(time.DateTime) {
		t.Fatalf("password_set_at is %v, want now: whoever holds the session could have chosen it", setAt)
	}
	if keyring.PasswordEstablishedForTest(client.Context(), keyring.From[user](client.Context()), id) {
		t.Error("a first password set from a session counts as established")
	}

	// A reset proves the address, and with it whoever chose the password.
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, password)).AssertOK()
	if setAt := passwordSetAt(t, client); setAt != nil {
		t.Errorf("password_set_at is %s after a reset", *setAt)
	}
	if !keyring.PasswordEstablishedForTest(client.Context(), keyring.From[user](client.Context()), id) {
		t.Error("the password isn't established after a reset")
	}
}

// passwordSetAt is the one keyring_sign_in_changes row's password_set_at.
func passwordSetAt(t testing.TB, client *laraveltest.Client) *string {
	t.Helper()

	at, err := db.SelectOne[*string](client.Context(), "select cast(password_set_at as "+textCast(client.Context())+") from keyring_sign_in_changes")
	if err != nil {
		t.Fatal(err)
	}
	if at != nil {
		trimmed := strings.TrimSuffix(strings.Replace(*at, "T", " ", 1), "Z")
		trimmed, _, _ = strings.Cut(trimmed, "+")
		at = &trimmed
	}

	return at
}

// rememberTokenOf is the user's remember token, or "".
func rememberTokenOf(t testing.TB, client *laraveltest.Client, email string) string {
	t.Helper()

	token, err := db.Table("users").Where("email", "=", email).Value[*string](client.Context(), "remember_token")
	if err != nil {
		t.Fatal(err)
	}
	if token == nil {
		return ""
	}

	return *token
}

func TestAChangeIsRefusedOnceTheSessionHasEndedOrThePasswordChangedMeanwhile(t *testing.T) {
	for _, name := range []string{"the session ended", "the password changed"} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, passwords(passwordAction{}))
			createUser(t, client, "taylor@example.test")
			here := signedInBrowser(t, client, "Browser 1")
			record := recordOn(t, client, "Browser 1")
			storeResetLink(t, client, "taylor@example.test", resetToken, 0)

			keyring.OnChangingPasswordForTest(t.Cleanup, func(ctx context.Context) {
				if name == "the session ended" {
					if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(ctx, db.Values{"revoked_at": 1, "end_reason": "password_reset"}); err != nil {
						t.Error(err)
					}

					return
				}
				hashed, err := hash.Make(ctx, "someone else's choice entirely")
				if err != nil {
					t.Error(err)
				}
				if _, err := db.Table("users").Update(ctx, db.Values{"password": hashed}); err != nil {
					t.Error(err)
				}
			})

			res := here.PutJSON("/user/password", changing(password, fresh))
			if name == "the session ended" {
				res.AssertUnauthorized()
			} else {
				res.AssertUnprocessable().AssertJSONPath("errors.current_password", []any{"The password is incorrect."}).AssertJSONPath("reason", "invalid_proof")
			}
			if matchesStored(t, client, fresh) {
				t.Error("the change was saved")
			}
			// Nor taken for this change's write: what follows one isn't done.
			if rows := resetRows(t, client); len(rows) != 1 {
				t.Error("a refused change forgot the reset links")
			}
		})
	}
}

// matchesStored reports whether taylor@example.test's stored password is
// this one.
func matchesStored(t testing.TB, client *laraveltest.Client, chosen string) bool {
	t.Helper()

	return hash.Check(chosen, passwordHash(t, client, "taylor@example.test"))
}

func TestAnActionThatFailsAfterSavingStillSignsTheOthersOut(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{then: errors.New("an observer failed")}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	// On PostgreSQL and MySQL the write rolls back with the transaction that holds
	// the user's row, so nothing changed and nobody is signed out. SQLite
	// has no row lock, and the write stands.
	if db.From(client.Context()).Dialect() != db.SQLite {
		if matchesStored(t, client, fresh) || !signedIn(t, elsewhere) || !signedIn(t, here) {
			t.Error("a change that rolled back still changed something")
		}

		return
	}
	if !matchesStored(t, client, fresh) {
		t.Fatal("the action didn't save")
	}
	// Whoever knew the old password keeps nothing it did with it, and this
	// browser carries on under the new one.
	if signedIn(t, elsewhere) {
		t.Error("the other browser is still signed in")
	}
	if !signedIn(t, here) {
		t.Error("this browser was signed out")
	}
	if count, _ := db.Table("password_reset_tokens").Count(client.Context()); count != 1 {
		t.Error("the reset link didn't outlive the password change")
	}
	if len(loggedOf(t, client, "password_changed")) != 0 {
		t.Error("a change that failed was logged as done")
	}
}

func TestAnActionThatReturnsWithoutSavingIsAnError(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{skip: true}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	if !signedIn(t, here) || !signedIn(t, elsewhere) {
		t.Error("nothing changed, but a browser was signed out")
	}
}

func TestAnActionThatSavesTheCurrentPasswordAgainLeavesThisBrowserSignedIn(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{saving: func(input map[string]any) string { return input["current_password"].(string) }}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	here.PutJSON("/user/password", changing(password, fresh)).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{"That is your current password. Choose another."})

	// The hash changed, which auth.Session signs every session out for,
	// but this one carries on under it.
	if !signedIn(t, here) {
		t.Error("the browser was signed out")
	}
}

func TestAChangeForgetsResetLinksDistrustsDevicesAndClearsTheSignInLimits(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, withDevices, tight))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	trustEveryDevice(t, client)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	for range 3 {
		signIn(browser(client, "Browser 3"), "taylor@example.test", wrong).AssertUnprocessable()
	}

	here.PutJSON("/user/password", changing(password, fresh)).AssertOK()

	if trusted := trustedDevices(t, client); len(trusted) != 0 {
		t.Errorf("devices %v are still trusted, this browser's among them", trusted)
	}
	if count, _ := db.Table("password_reset_tokens").Count(client.Context()); count != 1 {
		t.Error("the reset link didn't outlive the password change")
	}
	if failures, _ := failureCounts(t, client); failures > 0 {
		t.Errorf("the account still has %d failures in a row", failures)
	}
}

func TestAChangeNeedsAFreshVerificationAndCountsAgainstTheSessionChangesLimit(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) { cfg.Limits.SessionChanges = 2 }))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	here.PutJSON("/user/password", changing(wrong, fresh)).AssertUnprocessable().AssertHeader("X-Ratelimit-Remaining", "1")
	here.PutJSON("/user/password", changing(wrong, fresh)).AssertUnprocessable()
	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(429)
	limited := loggedOf(t, client, "rate_limited")
	if len(limited) != 1 || !strings.Contains(metaOf(limited[0]), `"limiter":"keyring-session-changes"`) {
		t.Errorf("the log has %+v, want the keyring-session-changes limiter's refusal", limited)
	}

	client.Travel(16 * time.Minute)
	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(423).AssertJSONPath("page", "confirm")
	browser(client, "Guest").PutJSON("/user/password", changing(password, fresh)).AssertUnauthorized()
}

func TestTheFlowsAreOnlyThereOnceTurnedOnAndNeedTheirActions(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	browser(client, "Guest").GetJSON("/forgot-password").AssertNotFound()
	browser(client, "Guest").GetJSON("/login").AssertJSONPath("props.canResetPassword", false)
	b.PutJSON("/user/password", changing(password, fresh)).AssertNotFound()

	for name, k := range map[string]*keyring.Keyring[user]{
		"ResetsUserPasswords":  quick(func(cfg *keyring.Config) { cfg.Features.ResetPasswords = true }),
		"UpdatesUserPasswords": quick(func(cfg *keyring.Config) { cfg.Features.UpdatePasswords = true }),
		"ResetLinkFor": quick(func(cfg *keyring.Config) {
			cfg.Features.ResetPasswords = true
			cfg.Passwords.ResetLinkFor = 0
		}).ResetPasswordsWith(passwordAction{}),
	} {
		_, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("Register said %v, want it to ask for %s", err, name)
		}
	}
}

func TestABrowserAChangeSignedOutIsToldItsSessionEndedWhenItComesBack(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	here.PutJSON("/user/password", changing(password, fresh)).AssertOK()

	// auth.Session lets it go for the password it signed in under, before
	// Keyring looks: the record had ended, which is said as the PHP
	// package says it.
	assertSignedOut(t, elsewhere.GetJSON("/user/sessions"))

	ended := loggedOf(t, client, "session_ended")
	if len(ended) != 1 || metaOf(ended[0]) != `{"reason":"revoked"}` {
		t.Errorf("the log has %+v, want session_ended for revoked", ended)
	}
}

// unreadableUsers find users as auth.ModelUsers does, but fail the next
// Find once armed, as reading back what an action saved can.
type unreadableUsers struct {
	auth.ModelUsers[user]
	armed *atomic.Bool
}

func (u unreadableUsers) Find(ctx context.Context, id string) (*user, error) {
	if u.armed.CompareAndSwap(true, false) {
		return nil, errors.New("the database went away")
	}

	return u.ModelUsers.Find(ctx, id)
}

// A password saved and then not read back still counts as saved, as the
// PHP package's savedOver() takes one: whoever knew the old one is signed
// out, and the change fails without saying it was done.
func TestAChangeSavedButNotReadBackStillSignsTheOthersOut(t *testing.T) {
	parallel(t)

	armed := &atomic.Bool{}
	client := newApp(t, passwords(passwordAction{after: func(context.Context) { armed.Store(true) }}).
		FindUsersWith(unreadableUsers{armed: armed}))
	events := eventtest.New(client, eventtest.Only(keyring.PasswordChanged[user]{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	elsewhere := recordOn(t, client, "Browser 2")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	if !matchesStored(t, client, fresh) {
		t.Fatal("the action didn't save")
	}
	if reason := endReasonOf(t, client, elsewhere); reason != "password_changed" {
		t.Errorf("the other browser's session ended for %q, want password_changed", reason)
	}
	if rows := resetRows(t, client); len(rows) != 1 {
		t.Error("the reset link didn't outlive the password change")
	}
	events.AssertNotDispatched[keyring.PasswordChanged[user]]()
}

// signingInWithoutAPassword is a route that signs taylor@example.test in
// as Keyring does, proving an established app, for an account with no
// password to type.
func signingInWithoutAPassword(route *routing.Router) {
	route.Post("/test/sign-in", func(r *web.Request) *web.Response {
		found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
		if err == nil {
			err = keyring.SignInProvingForTest(r, found, r.URL.Query().Get("totp"))
		}
		if err != nil {
			return web.Fail(err)
		}

		return web.NoContent()
	})
}

// On SQLite a first password an action saved before failing stands, so it's
// dated like any other set from a session. On PostgreSQL it rolls back with
// the user's row lock, and so does the date.
func TestAFirstPasswordSavedByAnActionThatThenFailsIsDated(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{then: errors.New("an observer failed")}), webRoutes(signingInWithoutAPassword))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")
	b.PostJSON("/test/sign-in?totp="+app, nil).AssertNoContent()

	b.PutJSON("/user/password", map[string]any{"password": fresh, "password_confirmation": fresh}).AssertStatus(500)

	saved := matchesStored(t, client, fresh)
	if db.From(client.Context()).Dialect() != db.SQLite {
		if saved {
			t.Error("a change that rolled back was saved")
		}

		return
	}
	if !saved {
		t.Fatal("the action didn't save")
	}
	if setAt := passwordSetAt(t, client); setAt == nil || *setAt != client.Now().UTC().Format(time.DateTime) {
		t.Errorf("password_set_at is %v, want now: whoever holds the session could have chosen it", setAt)
	}
}

// The application's action runs with a deadline before the lock on the
// user's sessions lapses, so a breach check that hangs can't carry it on
// after another change or reset got in.
func TestTheActionsRunWithADeadlineBeforeTheLockLapses(t *testing.T) {
	var left []time.Duration
	client := newApp(t, passwords(passwordAction{before: func(ctx context.Context) {
		deadline, ok := ctx.Deadline()
		if !ok {
			left = append(left, -1)

			return
		}
		left = append(left, time.Until(deadline))
	}}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, password)).AssertOK()

	if len(left) != 2 {
		t.Fatalf("the actions ran %d times", len(left))
	}
	for _, until := range left {
		if until <= 0 || until > 8*time.Second {
			t.Errorf("the action had %s left, want under the 10 second lock less its leeway", until)
		}
	}
}

// A browser remembered when it changed the password isn't brought back by
// "remember me" once its session is lost, as with the PHP package, where
// the guard's cookie holds the old password's hash (and, signing the others
// out, the old remember token): the change signed it in again without it.
func TestAChangeLeavesTheChangingBrowserToSignInAgainOnceItsSessionIsLost(t *testing.T) {
	parallel(t)

	for _, others := range []bool{true, false} {
		t.Run(strconv.FormatBool(others), func(t *testing.T) {
			client := newApp(t, passwords(passwordAction{}))
			createUser(t, client, "taylor@example.test")
			b := browser(client, "Browser 1")
			signedInAt := rememberMe(t, b)

			form := changing(password, fresh)
			form["sign_out_others"] = others
			changed := b.PutJSON("/user/password", form).AssertOK()
			if !signedIn(t, b) {
				t.Fatal("the browser that changed it was signed out")
			}

			if signedIn(t, lostSession(t, client, heldAfter(signedInAt, changed), "Browser 1")) {
				t.Error("remember me brought the browser back after the change")
			}
		})
	}
}

// Whatever follows the save is done even when a step of it fails, and
// PasswordChanged isn't dispatched: here pending email changes can't be
// cancelled.
func TestAStepAfterTheSaveFailingLeavesTheRestDoneAndTheChangeUnannounced(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, withDevices), withDDL)
	events := eventtest.New(client, eventtest.Only(keyring.PasswordChanged[user]{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	trustEveryDevice(t, client)
	if err := schema.Drop(client.Context(), "keyring_pending_changes"); err != nil {
		t.Fatal(err)
	}

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	if !matchesStored(t, client, fresh) {
		t.Fatal("the action didn't save")
	}
	if signedIn(t, elsewhere) {
		t.Error("the other browser is still signed in")
	}
	if !signedIn(t, here) {
		t.Error("this browser didn't carry on under the new password")
	}
	if trusted := trustedDevices(t, client); len(trusted) != 0 {
		t.Errorf("devices %v are still trusted", trusted)
	}
	events.AssertNotDispatched[keyring.PasswordChanged[user]]()
	if len(loggedOf(t, client, "password_changed")) != 0 {
		t.Error("a change that failed was logged as done")
	}
}

// On the cookie driver a copy of the session is the whole session: a copy
// taken before the change is signed out, and the browser that changed it
// isn't.
func TestAStaleCookieDriverCopyIsSignedOutByAChange(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	copied := copyOf(t, client, here.GetJSON("/user/sessions").Cookie(sessionCookie(client)), "Browser 1")

	here.PutJSON("/user/password", changing(password, fresh)).AssertOK()

	if signedIn(t, copied) {
		t.Error("a copy of the session from before the change is still signed in")
	}
	if !signedIn(t, here) {
		t.Error("the browser that changed it was signed out")
	}
}

func TestAChangeWaitsForTheSessionLock(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	client := newApp(t, passwords(passwordAction{}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/user/sessions").AssertOK()))

	assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.PutJSON("/user/password", changing(password, fresh)) })
	if matchesStored(t, client, fresh) {
		t.Error("the change was saved without the session lock")
	}
}

// A reset and a change at once take turns under the lock on the user's
// sessions: the change that comes second finds the password the reset
// stored, or its session signed out by it, and saves nothing over it.
func TestAResetAndAChangeAtOnceTakeTurns(t *testing.T) {
	inAction, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client := newApp(t, passwords(passwordAction{before: func(context.Context) {
		once.Do(func() {
			close(inAction)
			<-release
		})
	}}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	reset, change := make(chan int, 1), make(chan int, 1)
	go func() {
		reset <- browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "the reset's own passphrase")).Status
	}()
	select {
	case <-inAction:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the reset never reached its action")
	}
	go func() {
		change <- here.PutJSON("/user/password", changing(password, fresh)).Status
	}()
	time.Sleep(200 * time.Millisecond)
	close(release)

	if a, b := <-reset, <-change; a != 200 || b != 401 && b != 422 {
		t.Errorf("the reset and the change answered %d and %d, want 200, and 401 or 422", a, b)
	}
	if !matchesStored(t, client, "the reset's own passphrase") {
		t.Error("the change saved over the reset")
	}
}
