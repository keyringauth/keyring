package keyring_test

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// A password reset's or change's action stopped early: at its deadline, a
// little before the lock on the user lapses, or by the client going away.
// A write it began can still land after Keyring has looked (a driver gives
// up on a statement without waiting for the server), or after the
// transaction holding the user's row rolled back (a write made outside
// it), so the reset or change takes away what a saved password would,
// wherever it ran, and fails.

// lateAction waits until its context ends and fails, and the write it
// began lands only once land is closed, after Keyring has answered, as a
// statement the driver gave up on, or one made outside the transaction
// holding the user's row, can. With
// hangUp, it ends the request's context itself first, as a client going
// away does. With armed, Keyring's next read of the user fails.
type lateAction struct {
	land   chan struct{}
	hangUp *context.CancelFunc
	armed  *atomic.Bool
	// once, when set, makes only the first call late: the ones after save
	// the password they were sent at once, as a retry that goes through.
	once *atomic.Bool
}

func (a lateAction) save(ctx context.Context, u *user, input map[string]any) error {
	if a.once != nil && a.once.Swap(true) {
		return passwordAction{saving: func(input map[string]any) string { return input["password"].(string) }}.save(ctx, u, input)
	}
	hashed, err := hash.Make(ctx, fresh)
	if err != nil {
		return err
	}
	go func() {
		<-a.land
		// Outside the transaction holding the user's row, where there is
		// one, which has rolled back by now.
		ctx := db.Outside(context.WithoutCancel(ctx))
		_, _ = db.Table("users").Where("id", "=", u.ID).Update(ctx, db.Values{"password": hashed, "updated_at": date.Now(ctx).UTC()})
	}()
	if a.hangUp != nil {
		(*a.hangUp)()
	}
	<-ctx.Done()
	if a.armed != nil {
		a.armed.Store(true)
	}

	return ctx.Err()
}

func (a lateAction) Reset(ctx context.Context, u *user, input map[string]any) error {
	return a.save(ctx, u, input)
}

func (a lateAction) Update(ctx context.Context, u *user, input map[string]any) error {
	return a.save(ctx, u, input)
}

// lateApp is Keyring whose password actions land their write late, with a
// deadline short enough for a test.
func lateApp(t *testing.T, action lateAction, configure ...func(cfg *keyring.Config)) *laraveltest.Client {
	t.Helper()

	keyring := quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.UpdatePasswords = true
	}}, configure...)...).ResetPasswordsWith(action).UpdatePasswordsWith(action)
	if action.armed != nil {
		keyring = keyring.FindUsersWith(unreadableUsers{armed: action.armed})
	}
	client := newApp(t, keyring)
	deadlineForTest(t)

	return client
}

func deadlineForTest(t *testing.T) {
	keyring.ActionDeadlineForTest(t.Cleanup, 300*time.Millisecond)
}

// landLate lets the late write land, and waits until it has.
func landLate(t *testing.T, client *laraveltest.Client, land chan struct{}) {
	t.Helper()

	close(land)
	for range 250 {
		if matchesStored(t, client, fresh) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the late write didn't land")
}

// linkIdentityProvider links the user at an identity provider.
func linkIdentityProvider(t *testing.T, client *laraveltest.Client, id int64) {
	t.Helper()

	now := client.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": "01kmlinkgithub000000000000", "factor": "sso", "name": "GitHub",
		"authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"confirmed_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
}

// assertSignedOutAfterReset checks what a reset that may have saved takes
// away: the earlier session, the identity provider's link and the reset
// link, without saying the reset was done.
func assertSignedOutAfterReset(t *testing.T, client *laraveltest.Client, earlier *laraveltest.Client) {
	t.Helper()

	if signedIn(t, earlier) {
		t.Error("a session from before the reset is still signed in")
	}
	if ended := endedFor(t, client, "password_reset"); ended != 1 {
		t.Errorf("%d sessions ended for password_reset, want 1", ended)
	}
	if linked, _ := db.Table("keyring_authenticators").Where("factor", "=", "sso").Count(client.Context()); linked != 0 {
		t.Error("the identity provider is still linked")
	}
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the link outlived a reset that may have saved")
	}
}

// endedFor counts the session records that ended for reason.
func endedFor(t *testing.T, client *laraveltest.Client, reason string) int {
	t.Helper()

	count, err := db.Table("keyring_sessions").Where("end_reason", "=", reason).Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return count
}

func TestAResetStoppedAtItsDeadlineSignsOutAsOneThatSaved(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land})
	id := createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	linkIdentityProvider(t, client, id)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
	landLate(t, client, land)

	assertSignedOutAfterReset(t, client, earlier)
}

// Keyring doesn't need to read the user back to know the outcome is
// unknown, so a read that fails changes nothing.
func TestAResetStoppedAtItsDeadlineWhoseReadBackFailsStillSignsOut(t *testing.T) {
	land, armed := make(chan struct{}), &atomic.Bool{}
	client := lateApp(t, lateAction{land: land, armed: armed})
	id := createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	linkIdentityProvider(t, client, id)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
	landLate(t, client, land)
	if !armed.Swap(false) {
		t.Error("the reset read the user back to decide")
	}

	assertSignedOutAfterReset(t, client, earlier)
}

// A client that goes away mid-reset cancels the request's context, which
// stops the action as the deadline does, and doesn't cut short what
// follows.
func TestAResetWhoseClientGoesAwaySignsOutAsOneThatSaved(t *testing.T) {
	land := make(chan struct{})
	var hangUp context.CancelFunc
	client := lateApp(t, lateAction{land: land, hangUp: &hangUp})
	id := createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	linkIdentityProvider(t, client, id)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	leaving := browser(client, "Browser 2").WithContext(func(ctx context.Context) context.Context {
		ctx, hangUp = context.WithCancel(ctx)

		return ctx
	})
	leaving.PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh))
	landLate(t, client, land)

	assertSignedOutAfterReset(t, client, earlier)
}

func TestAChangeStoppedAtItsDeadlineEndsWhatTheOldPasswordStarted(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land})
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)
	landLate(t, client, land)

	if signedIn(t, elsewhere) {
		t.Error("the other browser is still signed in")
	}
	// Both: once the write has landed, the next request looks again, and
	// ends this one too, which it can't tell from one signed in with the
	// old password (settleUnsettled).
	if ended := endedFor(t, client, "password_changed"); ended != 2 {
		t.Errorf("%d sessions ended for password_changed, want 2", ended)
	}
	if rows := resetRows(t, client); len(rows) != 1 {
		t.Error("the reset link didn't outlive the password change")
	}
}

// Where the transaction holding the user's row takes the action's write
// (PostgreSQL), it rolls back, but a write made outside it may not have:
// the outcome is unknown there too, and the password the user had stays.
func TestAResetStoppedAtItsDeadlineUnderTheUsersRowLockStillSignsOut(t *testing.T) {
	client := newApp(t, passwords(passwordAction{
		after: func(ctx context.Context) { <-ctx.Done() },
		then:  context.DeadlineExceeded,
	}))
	deadlineForTest(t)
	id := createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	linkIdentityProvider(t, client, id)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	if db.From(client.Context()).Dialect() != db.SQLite && matchesStored(t, client, fresh) {
		t.Error("the write didn't roll back with the user's row lock")
	}
	assertSignedOutAfterReset(t, client, earlier)
}

// Signed out at the deadline, whoever knew the old password can sign in
// with it again until the late write lands. What they start meanwhile goes
// on the first request once it has, theirs included.
func TestWhatTheOldPasswordStartsAfterAResetStoppedEarlyGoesOnceTheWriteLands(t *testing.T) {
	land := make(chan struct{})
	action := lateAction{land: land}
	client, _ := changingEmails(t, quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.EmailChanges = true
		cfg.Features.ManageAuthenticators = true
	}).ResetPasswordsWith(action).ValidateEmailChangesWith(emailAction{}))
	deadlineForTest(t)
	id := createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	late := signedInBrowser(t, client, "Browser 2")
	askFor(t, late, "intruder@example.test")
	linkIdentityProvider(t, client, id)
	now := client.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_devices").Insert(client.Context(), db.Values{
		"id": "01kbz0000000000000000000aa", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"token_hash": strings.Repeat("a", 64), "first_seen_at": now, "last_seen_at": now,
		"trusted_until": now.Add(24 * time.Hour), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	landLate(t, client, land)
	if signedIn(t, late) {
		t.Error("the session signed in with the old password is still signed in")
	}

	if linked, _ := db.Table("keyring_authenticators").Where("factor", "=", "sso").Count(client.Context()); linked != 0 {
		t.Error("the identity provider linked meanwhile is still linked")
	}
	for _, change := range changeRows(t, client) {
		if change.CancelledAt == nil {
			t.Error("the email change started meanwhile is still waiting")
		}
	}
	if trusted, _ := db.Table("keyring_devices").WhereNotNull("trusted_until").Exists(client.Context()); trusted {
		t.Error("the device trusted meanwhile is still trusted")
	}
	if open, _ := db.Table("keyring_sessions").WhereNull("revoked_at").Count(client.Context()); open != 0 {
		t.Errorf("%d sessions are still open", open)
	}
}

// A reset or change stopped early is said as one whose outcome is unknown:
// logged as password_outcome_unknown and emailed. Once the password turns
// out to have changed, it's said as a reset, once.
func TestAResetStoppedEarlyIsSaidAsUnknownAndThenAsAResetOnceItLands(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land})
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	unknown := loggedOf(t, client, "password_outcome_unknown")
	if len(unknown) != 1 || metaOf(unknown[0]) != `{"via":"reset"}` {
		t.Errorf("the log has %+v", unknown)
	}
	if subjects := subjectsTo(fake, "taylor@example.test"); !slices.Equal(subjects, []string{"Your password may have been changed"}) {
		t.Errorf("the user was sent %v", subjects)
	}
	if len(loggedOf(t, client, "password_reset")) != 0 {
		t.Error("a reset whose outcome is unknown was logged as done")
	}

	late := signedInBrowser(t, client, "Browser 2")
	landLate(t, client, land)
	signedIn(t, late)
	signedInWith(t, client, "Browser 3", fresh)

	if reset := loggedOf(t, client, "password_reset"); len(reset) != 1 {
		t.Errorf("the reset that landed was logged %d times, want once", len(reset))
	}
	if subjects := subjectsTo(fake, "taylor@example.test"); !slices.Equal(subjects, []string{"Your password may have been changed", "Your password was changed"}) {
		t.Errorf("the user was sent %v", subjects)
	}
}

// signedInWith signs a new browser in with the password, and checks it's
// signed in.
func signedInWith(t *testing.T, client *laraveltest.Client, agent, chosen string) {
	t.Helper()

	b := browser(client, agent)
	signIn(b, "taylor@example.test", chosen).AssertOK()
	if !signedIn(t, b) {
		t.Errorf("%s isn't signed in", agent)
	}
}

// A reset stopped early proves the address its link went to only while
// the account still has it: one the account moved to since, unproven, is
// neither verified nor told, once the late write lands.
func TestAResetStoppedEarlyDoesntProveAnAddressTheAccountMovedToSince(t *testing.T) {
	land := make(chan struct{})
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.Registration = true
		cfg.Features.EmailVerification = true
	}).ResetPasswordsWith(lateAction{land: land}).CreateUsersWith(registrar{}))
	deadlineForTest(t)
	fake := mailtest.New(client)
	events := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	landLate(t, client, land)
	if _, err := db.Table("users").Where("email", "=", "taylor@example.test").Update(client.Context(), db.Values{"email": "victim@example.test"}); err != nil {
		t.Fatal(err)
	}
	// Asking for a reset link loads the user.
	browser(client, "Browser 3").PostJSON("/forgot-password", map[string]any{"email": "victim@example.test"}).AssertOK()
	for range 250 {
		if len(loggedOf(t, client, "password_reset")) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if len(loggedOf(t, client, "password_reset")) != 1 {
		t.Fatal("the reset that landed wasn't said")
	}
	events.AssertDispatchedTimes[keyring.Verified[user]](0)
	if verifiedAt(t, client, "victim@example.test") != nil {
		t.Error("an address the reset's link never went to was verified")
	}
	if slices.Contains(subjectsTo(fake, "victim@example.test"), "Your password was changed") {
		t.Error("an address nobody proved was told as though the link went there")
	}
}

// A change stopped after a reset was stopped doesn't make the account's
// mark a change's: the reset's identity providers still go.
func TestAChangeStoppedAfterAResetWasKeepsTheResetsSecondPass(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land})
	id := createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	b := signedInBrowser(t, client, "Browser 2")
	b.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)
	linkIdentityProvider(t, client, id)
	landLate(t, client, land)
	signedIn(t, b)

	if linked, _ := db.Table("keyring_authenticators").Where("factor", "=", "sso").Count(client.Context()); linked != 0 {
		t.Error("the identity provider is still linked")
	}
}

// A change that goes through after one was stopped takes away all a saved
// password does: the next request doesn't do it again, nor say it again.
// A late write of the stopped one still does.
func TestARetryThatGoesThroughSettlesTheStoppedChangeUnlessItsWriteLandsLate(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land, once: &atomic.Bool{}})
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)
	retried := "a second choice of password"
	here.PutJSON("/user/password", changing(password, retried)).AssertOK()
	ended := endedFor(t, client, "password_changed")

	if !signedIn(t, here) {
		t.Fatal("the retry's own session was signed out")
	}
	if now := endedFor(t, client, "password_changed"); now != ended {
		t.Errorf("%d more sessions ended after the retry", now-ended)
	}
	if subjects := subjectsTo(fake, "taylor@example.test"); !slices.Equal(subjects, []string{"Your password may have been changed", "Your password was changed"}) {
		t.Errorf("the user was sent %v", subjects)
	}

	landLate(t, client, land)
	if signedIn(t, here) {
		t.Error("the stopped change's late write didn't sign the session out")
	}
	if subjects := subjectsTo(fake, "taylor@example.test"); len(subjects) != 3 {
		t.Errorf("the user was sent %v", subjects)
	}
}

func TestAChangeWhoseClientGoesAwayEndsWhatTheOldPasswordStarted(t *testing.T) {
	land := make(chan struct{})
	var hangUp context.CancelFunc
	client := lateApp(t, lateAction{land: land, hangUp: &hangUp})
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	here.WithContext(func(ctx context.Context) context.Context {
		ctx, hangUp = context.WithCancel(ctx)

		return ctx
	}).PutJSON("/user/password", changing(password, fresh))

	if ended := endedFor(t, client, "password_changed"); ended != 1 {
		t.Errorf("%d sessions ended for password_changed, want 1", ended)
	}
	if rows := resetRows(t, client); len(rows) != 1 {
		t.Error("the reset link didn't outlive the password change")
	}
	if len(loggedOf(t, client, "password_outcome_unknown")) != 1 {
		t.Error("the change whose client went away wasn't said as unknown")
	}
	if signedIn(t, elsewhere) {
		t.Error("the other browser is still signed in")
	}
}

// Signed out at the deadline, whoever knew the old password can sign in
// with it again until a stopped change's late write lands. Their session's
// next request, which the guard lets go of, takes what they started away.
func TestWhatTheOldPasswordStartsAfterAChangeStoppedEarlyGoesOnceTheWriteLands(t *testing.T) {
	land := make(chan struct{})
	client, _ := changingEmails(t, quick(func(cfg *keyring.Config) {
		cfg.Features.UpdatePasswords = true
		cfg.Features.EmailChanges = true
		cfg.Features.ManageAuthenticators = true
	}).UpdatePasswordsWith(lateAction{land: land}).ValidateEmailChangesWith(emailAction{}))
	deadlineForTest(t)
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	late := signedInBrowser(t, client, "Browser 2")
	askFor(t, late, "intruder@example.test")
	now := client.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_devices").Insert(client.Context(), db.Values{
		"id": "01kbz0000000000000000000ab", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"token_hash": strings.Repeat("b", 64), "first_seen_at": now, "last_seen_at": now,
		"trusted_until": now.Add(24 * time.Hour), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	landLate(t, client, land)
	if signedIn(t, late) {
		t.Error("the session signed in with the old password is still signed in")
	}

	for _, change := range changeRows(t, client) {
		if change.CancelledAt == nil {
			t.Error("the email change started meanwhile is still waiting")
		}
	}
	if trusted, _ := db.Table("keyring_devices").WhereNotNull("trusted_until").Exists(client.Context()); trusted {
		t.Error("the device trusted meanwhile is still trusted")
	}
	if open, _ := db.Table("keyring_sessions").WhereNull("revoked_at").Count(client.Context()); open != 0 {
		t.Errorf("%d sessions are still open", open)
	}
	if changed := loggedOf(t, client, "password_changed"); len(changed) != 1 {
		t.Errorf("the change that landed was logged %d times, want once", len(changed))
	}
}

// Settling a mark ends every session of the user, one the user is being
// impersonated in too: that browser goes back to the impersonator, with
// nothing left parked. The impersonation starts once the late write has
// landed, so only settling the mark ends it.
func TestSettlingSendsAnImpersonatorBack(t *testing.T) {
	land := make(chan struct{})
	client := impersonatingApp(t, impersonation(&gate{}).ResetPasswordsWith(lateAction{land: land}))
	deadlineForTest(t)
	taylor := createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Taylor's browser").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
	landLate(t, client, land)

	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	app := addTotp(t, client, admin, 30)
	b := browser(client, "Admin's browser")
	b.PostJSON("/admin-in?totp="+app, map[string]any{}).AssertNoContent()
	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()

	assertBack(t, b.GetJSON("/user/sessions"))
	b.GetJSON("/banner").AssertJSONPath("active", false)
	if len(loggedOf(t, client, "password_reset")) != 1 {
		t.Error("the mark wasn't settled")
	}
	if ended := metaOfType(t, client, taylor, "impersonation_ended"); len(ended) != 1 || ended[0]["returned"] != true {
		t.Errorf("the user's log has %v", ended)
	}
}

// A second change stopped on the same password renews the account's mark:
// nothing has landed since, so it lasts from the later stop.
func TestAStopOnTheSamePasswordRenewsTheMark(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land})
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1").PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	client.Travel(20 * 24 * time.Hour)
	signedInBrowser(t, client, "Browser 2").PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	// Past the first stop's 30 days, Sessions.Absolute, not the second's.
	client.Travel(15 * 24 * time.Hour)
	landLate(t, client, land)
	signedInWith(t, client, "Browser 3", fresh)

	if changed := loggedOf(t, client, "password_changed"); len(changed) != 1 {
		t.Errorf("%d password_changed entries, want the late write's", len(changed))
	}
}

// A change that goes through after one was stopped moves the mark on
// without making it last any longer: once it has run out, a late write
// doesn't run a second pass.
func TestARetryThatGoesThroughKeepsTheMarksFirstExpiry(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land, once: &atomic.Bool{}})
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1").PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	client.Travel(20 * 24 * time.Hour)
	retried := "a second choice of password"
	signedInBrowser(t, client, "Browser 2").PutJSON("/user/password", changing(password, retried)).AssertOK()

	// Past the first stop's 30 days, Sessions.Absolute.
	client.Travel(15 * 24 * time.Hour)
	landLate(t, client, land)
	signedInWith(t, client, "Browser 3", fresh)

	if changed := loggedOf(t, client, "password_changed"); len(changed) != 1 {
		t.Errorf("%d password_changed entries, want the retry's alone", len(changed))
	}
}

// A reset that goes through after one was stopped took away all a saved
// password does: a late write of the stopped one after it is said as a
// change, which proves no address, and leaves the identity providers
// linked since.
func TestALateWriteAfterAResetThatWentThroughIsSaidAsAChange(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land, once: &atomic.Bool{}})
	id := createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "a second choice of password")).AssertOK()
	after := browser(client, "Browser 3")
	signIn(after, "taylor@example.test", "a second choice of password").AssertOK()
	linkIdentityProvider(t, client, id)

	landLate(t, client, land)
	signedIn(t, after)

	if reset := loggedOf(t, client, "password_reset"); len(reset) != 1 {
		t.Errorf("%d password_reset entries, want the one that went through", len(reset))
	}
	if changed := loggedOf(t, client, "password_changed"); len(changed) != 1 {
		t.Errorf("%d password_changed entries, want the late write's", len(changed))
	}
	if linked, _ := db.Table("keyring_authenticators").Where("factor", "=", "sso").Count(client.Context()); linked != 1 {
		t.Error("the identity provider linked after the reset that went through was unlinked")
	}
}

// A change stopped after a reset was stopped means the reset's link no
// longer proves the address: once a write lands, the reset's email goes
// only to an address that was already verified.
func TestAChangeStoppedAfterAResetWasLeavesTheAddressUnproven(t *testing.T) {
	land := make(chan struct{})
	client := lateApp(t, lateAction{land: land}, func(cfg *keyring.Config) { cfg.Features.EmailVerification = true })
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email_verified_at": nil}); err != nil {
		t.Fatal(err)
	}
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
	signedInBrowser(t, client, "Browser 2").PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	landLate(t, client, land)
	signedInWith(t, client, "Browser 3", fresh)

	if reset := loggedOf(t, client, "password_reset"); len(reset) != 1 {
		t.Fatalf("%d password_reset entries, want the late write's", len(reset))
	}
	if slices.Contains(subjectsTo(fake, "taylor@example.test"), "Your password was changed") {
		t.Error("an address the change left unproven was told as though the reset's link proved it")
	}
}

// A change that goes through doesn't take a stopped reset's place: once
// the reset's late write lands, the identity providers linked since go.
func TestAChangeThatGoesThroughKeepsAStoppedResetsSecondPass(t *testing.T) {
	land := make(chan struct{})
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.UpdatePasswords = true
	}).ResetPasswordsWith(lateAction{land: land}).UpdatePasswordsWith(passwordAction{saving: func(input map[string]any) string { return input["password"].(string) }}))
	deadlineForTest(t)
	id := createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	here := signedInBrowser(t, client, "Browser 2")
	here.PutJSON("/user/password", changing(password, "a second choice of password")).AssertOK()
	linkIdentityProvider(t, client, id)

	landLate(t, client, land)
	signedIn(t, here)

	if linked, _ := db.Table("keyring_authenticators").Where("factor", "=", "sso").Count(client.Context()); linked != 0 {
		t.Error("the identity provider linked since the reset was stopped is still linked")
	}
}

// A first password a change stopped early may still set is dated as one
// set from a session: it isn't established until it's had a while.
func TestAFirstPasswordAChangeStoppedEarlyMayStillSetIsDated(t *testing.T) {
	land := make(chan struct{})
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.UpdatePasswords = true
	}).UpdatePasswordsWith(lateAction{land: land}), webRoutes(signingInWithoutAPassword))
	deadlineForTest(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")
	b.PostJSON("/test/sign-in?totp="+app, nil).AssertNoContent()

	b.PutJSON("/user/password", map[string]any{"password": fresh, "password_confirmation": fresh}).AssertStatus(500)
	landLate(t, client, land)

	set, err := db.Table("keyring_sign_in_changes").Where("authenticatable_id", "=", id).Value[*string](client.Context(), "password_set_at")
	if err != nil || set == nil {
		t.Errorf("the password the late write set isn't dated (%v)", err)
	}
}
