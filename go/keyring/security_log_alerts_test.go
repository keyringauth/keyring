package keyring_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"
	"go.laravel.com/str"

	keyring "keyringauth.com/go"
)

// logEntry writes an entry on the user's account straight to the table, as
// the step that dispatches it would, logged at the time given. It returns
// the entry's ID.
func logEntry(t testing.TB, client *laraveltest.Client, id int64, entryType string, factor, ip *string, at time.Time) string {
	t.Helper()

	entry := strings.ToLower(str.ULID())
	err := db.Table("keyring_events").Insert(client.Context(), db.Values{
		"id": entry, "authenticatable_type": `App\Models\User`, "authenticatable_id": id, "type": entryType,
		"severity": string(keyring.SeverityOf(entryType)), "factor": factor, "ip": ip,
		"created_at": at.UTC().Truncate(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}

	return entry
}

// seenAt is when the entry was marked seen, as the table stores it, or nil.
func seenAt(t testing.TB, client *laraveltest.Client, entry string) *string {
	t.Helper()

	for _, row := range events(t, client) {
		if row.ID == entry {
			return row.SeenAt
		}
	}
	t.Fatalf("there's no entry %s", entry)

	return nil
}

func ptr(value string) *string {
	return &value
}

// stamp is a time as the alerts answer it.
func stamp(at time.Time) string {
	return at.UTC().Format("2006-01-02T15:04:05") + "+00:00"
}

func TestASignInOnABrowserTheAccountKnowsAsksOnceAboutWhatHappenedSince(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.Devices = true }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "abigail@example.test")
	b := browser(client, "Browser 1")

	// From before the account used this browser: whoever caused it could
	// be the one signing in on it.
	before := logEntry(t, client, id, "second_factor_failed", ptr("totp"), ptr("198.51.100.1"), client.Now().Add(-time.Hour))

	// A browser the account hasn't used asks about nothing, and leaves it
	// unseen.
	signIn(b, "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
	if seenAt(t, client, before) != nil {
		t.Error("a sign in on a new browser marked an alert seen")
	}
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	client.Travel(time.Minute)
	failed := client.Now()
	logEntry(t, client, id, "second_factor_failed", ptr("totp"), ptr("203.0.113.9"), failed)
	client.Travel(30 * time.Second)
	reported := client.Now()
	logEntry(t, client, id, "device_reported", nil, nil, reported)
	// Not alerts: another type, another account's, and one already seen.
	logEntry(t, client, id, "factor_failed", ptr("password"), ptr("203.0.113.9"), reported)
	logEntry(t, client, other, "second_factor_failed", ptr("totp"), ptr("203.0.113.9"), reported)
	shown := logEntry(t, client, id, "clone_suspected", nil, nil, reported)
	if _, err := db.Table("keyring_events").Where("id", "=", shown).Update(client.Context(), db.Values{"seen_at": reported}); err != nil {
		t.Fatal(err)
	}

	client.Travel(time.Minute)
	res := signIn(b, "taylor@example.test", password).AssertOK()

	// Newest first, in the PHP package's shape and key order.
	want := `"alerts":[{"type":"device_reported","factor":null,"at":"` + stamp(reported) + `","ip":null},` +
		`{"type":"second_factor_failed","factor":"totp","at":"` + stamp(failed) + `","ip":"203.0.113.9"}]`
	if !strings.Contains(res.Body, want) {
		t.Errorf("the sign in answered %s, want %s", res.Body, want)
	}

	// Flashed for the next page too.
	flashed, _ := res.Request.Session().Value[[]keyring.Alert]("keyring.alerts")
	if len(flashed) != 2 || flashed[0].Type != "device_reported" || flashed[1].Type != "second_factor_failed" {
		t.Errorf("the session holds %+v, want both alerts", flashed)
	}

	// Marked seen in whole seconds, as the PHP package writes them, and
	// stored as text on SQLite.
	now := client.Now().UTC().Format("2006-01-02 15:04:05")
	for _, row := range events(t, client) {
		answered := (row.Type == "second_factor_failed" || row.Type == "device_reported") &&
			*row.AuthenticatableID == id && row.ID != before
		switch {
		case answered && text(row.SeenAt) != now:
			t.Errorf("the %s entry was seen at %s, want %s", row.Type, text(row.SeenAt), now)
		case !answered && row.ID != shown && row.SeenAt != nil:
			t.Errorf("the %s entry (%s) was marked seen", row.Type, row.ID)
		}
		if answered && onSQLite() {
			if stored := storageTypes(t, client, row.ID)["seen_at"]; stored != "text" {
				t.Errorf("SQLite stores seen_at as %s, want text", stored)
			}
		}
	}

	// Asked once.
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	client.Travel(time.Minute)
	signIn(b, "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
	if seenAt(t, client, before) != nil {
		t.Error("an alert from before the browser was first used was marked seen")
	}
}

func TestAnAlertFromTheSecondTheBrowserWasFirstUsedIsntAskedAbout(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.Devices = true }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	// Logged within the second the device was made, so it could have been
	// this browser's.
	same := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, client.Now())

	client.Travel(time.Minute)
	signIn(b, "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
	if seenAt(t, client, same) != nil {
		t.Error("an alert from the second the browser was first used was marked seen")
	}
}

func TestANewBrowserAsksAboutNothingEvenFromAClockAhead(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.Devices = true }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	// Logged by a server whose clock runs ahead, so it's later than the
	// browser's first use: still not this browser's to see on its first.
	ahead := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, client.Now().Add(time.Hour))

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
	if seenAt(t, client, ahead) != nil {
		t.Error("a sign in on a new browser marked an alert seen")
	}
}

func TestWithoutDevicesEverySignInAsksAboutEveryUnseenAlert(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	at := client.Now().Add(-time.Hour)
	logEntry(t, client, id, "remember_me_reused", nil, ptr("203.0.113.9"), at)

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"),
		"alerts": []any{map[string]any{"type": "remember_me_reused", "factor": nil, "at": stamp(at), "ip": "203.0.113.9"}},
	})
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
}

func TestTheAlertTypesAreTheApplicationsToChoose(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.SecurityLog.Alerts = []string{"acme.suspicious"} }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	at := client.Now()
	logEntry(t, client, id, "acme.suspicious", nil, nil, at)
	ignored := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, at)

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"),
		"alerts": []any{map[string]any{"type": "acme.suspicious", "factor": nil, "at": stamp(at), "ip": nil}},
	})
	if seenAt(t, client, ignored) != nil {
		t.Error("an entry of a type that isn't an alert was marked seen")
	}
}

func TestNoAlertTypesAsksAboutNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.SecurityLog.Alerts = nil }))
	id := createUser(t, client, "taylor@example.test")
	entry := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, client.Now())

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
	if seenAt(t, client, entry) != nil {
		t.Error("an entry was marked seen with no alert types")
	}
}

func TestAnAlertAnotherSignInMarkedMeanwhileIsntShownTwice(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	k := keyring.From[user](client.Context())
	taken := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, client.Now().Add(-time.Minute))
	kept := logEntry(t, client, id, "device_reported", nil, nil, client.Now().Add(-2*time.Minute))

	// A sign in alongside marks one of them between this one reading and
	// marking them.
	keyring.OnAlertsReadForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("keyring_events").Where("id", "=", taken).Update(ctx, db.Values{"seen_at": client.Now()}); err != nil {
			t.Error(err)
		}
	})

	alerts := k.PullAlerts(client.Context(), &user{ID: id}, nil)

	if len(alerts) != 1 || alerts[0].ID != kept || alerts[0].SeenAt == nil {
		t.Errorf("PullAlerts returned %+v, want only the one it marked", alerts)
	}
}

func TestAnAlertLoggedBeforeSinceIsLeftUnseen(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	k := keyring.From[user](client.Context())
	since := client.Now().Add(-time.Hour)
	old := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, since)
	recent := logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, since.Add(time.Second))

	alerts := k.PullAlerts(client.Context(), &user{ID: id}, &since)

	if len(alerts) != 1 || alerts[0].ID != recent {
		t.Errorf("PullAlerts returned %+v, want the one logged after since", alerts)
	}
	if seenAt(t, client, old) != nil {
		t.Error("an alert logged before since was marked seen")
	}
}

func TestAlertsThatCantBeReadAreReportedAndStopNoSignIn(t *testing.T) {
	captureLog(t)
	client := newApp(t, quick(), withDDL)
	createUser(t, client, "taylor@example.test")
	if err := schema.Drop(client.Context(), "keyring_events"); err != nil {
		t.Fatal(err)
	}

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})
	client.AssertReported(keyring.ErrAlertsUnreadForTest)
}

func TestAlertsLoggedInTheSameSecondComeBackNewestFirst(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	k := keyring.From[user](client.Context())
	at := client.Now().Add(-time.Minute)

	// Entry IDs are ULIDs, which go by the millisecond they're made in. On
	// SQLite the rows tend to come back in ID order anyway, so run it with
	// KEYRING_TEST_DATABASE_URL for it to check the order.
	var logged []string
	for range 4 {
		logged = append(logged, logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, at))
		time.Sleep(2 * time.Millisecond)
	}

	alerts := k.PullAlerts(client.Context(), &user{ID: id}, nil)

	var got []string
	for _, alert := range alerts {
		got = append(got, alert.ID)
	}
	slices.Reverse(logged)
	if !slices.Equal(got, logged) {
		t.Errorf("PullAlerts returned %q, want %q, newest first", got, logged)
	}
}

func TestAFailedAlertsReadLeavesTheCallersTransactionUsable(t *testing.T) {
	captureLog(t)
	client := newApp(t, quick(), withDDL)
	createUser(t, client, "taylor@example.test")
	if err := schema.Drop(client.Context(), "keyring_events"); err != nil {
		t.Fatal(err)
	}
	k := keyring.From[user](client.Context())

	// Only PostgreSQL aborts a transaction at a failed statement, so on
	// SQLite this passes with or without the alerts' savepoint: run it with
	// KEYRING_TEST_DATABASE_URL for it to check anything.
	err := db.Transaction(client.Context(), func(ctx context.Context) error {
		if alerts := k.PullAlerts(ctx, &user{ID: 1}, nil); len(alerts) != 0 {
			t.Errorf("PullAlerts returned %+v from a table that isn't there", alerts)
		}

		// On PostgreSQL a failed statement aborts the transaction it's
		// in, unless it was in a savepoint of its own.
		_, err := db.Table("users").Count(ctx)

		return err
	})
	if err != nil {
		t.Errorf("the transaction couldn't carry on: %v", err)
	}
	client.AssertReported(keyring.ErrAlertsUnreadForTest)
}

func TestAPanicReadingAlertsIsReportedAndFindsNone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())

	// No user to read the ID of panics inside the read.
	alerts := k.PullAlerts(client.Context(), nil, nil)

	if len(alerts) != 0 {
		t.Errorf("PullAlerts returned %+v after a panic", alerts)
	}
	client.AssertReported(keyring.ErrAlertsUnreadForTest)
}

func TestTheAlertTypesAreThePHPPackagesByDefault(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	want := []string{"second_factor_failed", "device_reported", "email_change_reverted", "clone_suspected", "remember_me_reused", "session_contested"}

	if got := keyring.From[user](client.Context()).Config().SecurityLog.Alerts; !slices.Equal(got, want) {
		t.Errorf("the alert types are %q, want %q", got, want)
	}
}
