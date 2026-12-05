package keyring_test

import (
	"context"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

// A password reset's or change's action stopped at its deadline, a little
// before the lock on the user lapses. Where the transaction holding the
// user's row takes the action's write (PostgreSQL), it rolls back with the
// failure. Where there's none (SQLite, or a user table Keyring can't find),
// a write the action began can still land once Keyring has looked, so the
// reset or change takes away what a saved password would.

// lateAction waits out its deadline and fails, and the write it began
// lands only once land is closed, after Keyring has answered: as a
// statement the driver gave up on and the server still ran can.
type lateAction struct{ land chan struct{} }

func (a lateAction) save(ctx context.Context, u *user) error {
	hashed, err := hash.Make(ctx, fresh)
	if err != nil {
		return err
	}
	go func() {
		<-a.land
		ctx := context.WithoutCancel(ctx)
		_, _ = db.Table("users").Where("id", "=", u.ID).Update(ctx, db.Values{"password": hashed, "updated_at": date.Now(ctx).UTC()})
	}()
	<-ctx.Done()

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
func lateApp(t *testing.T) (*laraveltest.Client, chan struct{}) {
	t.Helper()

	land := make(chan struct{})
	action := lateAction{land: land}
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.ResetPasswords = true
		cfg.Features.UpdatePasswords = true
	}).ResetPasswordsWith(action).UpdatePasswordsWith(action))
	if db.From(client.Context()).Dialect() == db.Postgres {
		t.Skip("the user's row lock holds the action's write there: see the tests that it rolls back")
	}
	keyring.ActionDeadlineForTest(t.Cleanup, 300*time.Millisecond)

	return client, land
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

func TestAResetStoppedAtItsDeadlineSignsOutAsOneThatSaved(t *testing.T) {
	client, land := lateApp(t)
	id := createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	now := client.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": "01kmlinkgithub000000000000", "factor": "sso", "name": "GitHub",
		"authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"confirmed_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
	landLate(t, client, land)

	if signedIn(t, earlier) {
		t.Error("a session from before the reset is still signed in")
	}
	if linked, _ := db.Table("keyring_authenticators").Where("factor", "=", "sso").Count(client.Context()); linked != 0 {
		t.Error("the identity provider is still linked")
	}
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the link outlived a reset that may have saved")
	}
	if len(loggedOf(t, client, "password_reset")) != 0 {
		t.Error("a reset whose outcome is unknown was logged as done")
	}
}

func TestAChangeStoppedAtItsDeadlineEndsWhatTheOldPasswordStarted(t *testing.T) {
	client, land := lateApp(t)
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)
	landLate(t, client, land)

	if signedIn(t, elsewhere) {
		t.Error("the other browser is still signed in")
	}
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the reset link outlived a change that may have saved")
	}
	if len(loggedOf(t, client, "password_changed")) != 0 {
		t.Error("a change whose outcome is unknown was logged as done")
	}
}

// stalledApp is Keyring whose password actions save, then wait out their
// deadline and fail, on PostgreSQL, where the transaction holding the
// user's row takes the write.
func stalledApp(t *testing.T) *laraveltest.Client {
	t.Helper()

	client := newApp(t, passwords(passwordAction{
		after: func(ctx context.Context) { <-ctx.Done() },
		then:  context.DeadlineExceeded,
	}))
	if db.From(client.Context()).Dialect() != db.Postgres {
		t.Skip("only PostgreSQL holds the user's row: see the tests for a write that lands late")
	}
	keyring.ActionDeadlineForTest(t.Cleanup, 300*time.Millisecond)

	return client
}

func TestAResetStoppedAtItsDeadlineUnderTheUsersRowLockChangesNothing(t *testing.T) {
	client := stalledApp(t)
	createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	if matchesStored(t, client, fresh) || !signedIn(t, earlier) || len(resetRows(t, client)) != 1 {
		t.Error("a reset that rolled back still changed something")
	}
}

func TestAChangeStoppedAtItsDeadlineUnderTheUsersRowLockChangesNothing(t *testing.T) {
	client := stalledApp(t)
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	here.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	if matchesStored(t, client, fresh) || !signedIn(t, here) || !signedIn(t, elsewhere) || len(resetRows(t, client)) != 1 {
		t.Error("a change that rolled back still changed something")
	}
}
