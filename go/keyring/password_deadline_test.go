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
}

func (a lateAction) save(ctx context.Context, u *user) error {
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

func (a lateAction) Reset(ctx context.Context, u *user, _ map[string]any) error {
	return a.save(ctx, u)
}

func (a lateAction) Update(ctx context.Context, u *user, _ map[string]any) error {
	return a.save(ctx, u)
}

// lateApp is Keyring whose password actions land their write late, with a
// deadline short enough for a test.
func lateApp(t *testing.T, action lateAction) *laraveltest.Client {
	t.Helper()

	keyring := quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.UpdatePasswords = true
	}).ResetPasswordsWith(action).UpdatePasswordsWith(action)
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
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the reset link outlived a change that may have saved")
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

	if db.From(client.Context()).Dialect() == db.Postgres && matchesStored(t, client, fresh) {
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
