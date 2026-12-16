package keyring_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/log"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// eventRow is a keyring_events row as a test reads it: the times as the
// table stores them, and on SQLite how it stores each column.
type eventRow struct {
	ID                  string  `db:"id"`
	AuthenticatableType *string `db:"authenticatable_type"`
	AuthenticatableID   *int64  `db:"authenticatable_id"`
	Type                string  `db:"type"`
	Severity            string  `db:"severity"`
	Factor              *string `db:"factor"`
	DeviceID            *string `db:"device_id"`
	IP                  *string `db:"ip"`
	UserAgent           *string `db:"user_agent"`
	RequestID           *string `db:"request_id"`
	Meta                *string `db:"meta"`
	SeenAt              *string `db:"seen_at"`
	CreatedAt           string  `db:"created_at"`
}

// events are the keyring_events rows, oldest first.
func events(t testing.TB, client *laraveltest.Client) []eventRow {
	t.Helper()

	as := textCast(client.Context())
	rows, err := db.Select[eventRow](client.Context(), `select id, authenticatable_type, authenticatable_id, type, severity,
		factor, device_id, ip, user_agent, request_id, cast(meta as `+as+`) as meta, cast(seen_at as `+as+`) as seen_at,
		cast(created_at as `+as+`) as created_at from keyring_events order by id`)
	if err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		rows[i].Meta = compactJSON(client.Context(), rows[i].Meta)
	}

	return rows
}

// typesOf are the rows' types, in order.
func typesOf(rows []eventRow) []string {
	types := make([]string, 0, len(rows))
	for _, row := range rows {
		types = append(types, row.Type)
	}

	return types
}

func assertTypes(t testing.TB, rows []eventRow, want ...string) {
	t.Helper()

	if got := typesOf(rows); !slices.Equal(got, want) {
		t.Errorf("the log holds %q, want %q", got, want)
	}
}

func text(value *string) string {
	if value == nil {
		return "<nil>"
	}

	return *value
}

// onSQLite reports whether the tests run on SQLite, as newApp has them
// unless KEYRING_TEST_DATABASE_URL names another database.
func onSQLite() bool {
	return os.Getenv("KEYRING_TEST_DATABASE_URL") == ""
}

// storageTypes are how SQLite stores each column of the row with the ID.
func storageTypes(t testing.TB, client *laraveltest.Client, id string) map[string]string {
	t.Helper()

	type stored struct {
		AuthenticatableID string `db:"authenticatable_id"`
		Meta              string `db:"meta"`
		SeenAt            string `db:"seen_at"`
		CreatedAt         string `db:"created_at"`
		Severity          string `db:"severity"`
	}
	rows, err := db.Select[stored](client.Context(), `select typeof(authenticatable_id) as authenticatable_id, typeof(meta) as meta,
		typeof(seen_at) as seen_at, typeof(created_at) as created_at, typeof(severity) as severity from keyring_events where id = ?`, id)
	if err != nil || len(rows) != 1 {
		t.Fatalf("reading the row's storage types: %v", err)
	}

	return map[string]string{
		"authenticatable_id": rows[0].AuthenticatableID, "meta": rows[0].Meta, "seen_at": rows[0].SeenAt,
		"created_at": rows[0].CreatedAt, "severity": rows[0].Severity,
	}
}

// uuid is a UUID's text, as the PHP package's Str::uuid() makes them.
var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// logged are the lines written to slog's default logger while the test
// runs, which is where the security log goes without its table.
type logged struct {
	mu      sync.Mutex
	records []slog.Record
}

func (l *logged) Enabled(context.Context, slog.Level) bool { return true }

func (l *logged) Handle(_ context.Context, record slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.records = append(l.records, record.Clone())

	return nil
}

func (l *logged) WithAttrs([]slog.Attr) slog.Handler { return l }

func (l *logged) WithGroup(string) slog.Handler { return l }

// line is the first line logged with the message, with its attributes, a
// group's under the group's name and a dot.
func (l *logged) line(message string) (slog.Level, map[string]string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for _, record := range l.records {
		if record.Message != message {
			continue
		}
		attrs := map[string]string{}
		record.Attrs(func(attr slog.Attr) bool {
			flatten(attrs, "", attr)

			return true
		})

		return record.Level, attrs, true
	}

	return 0, nil, false
}

func flatten(attrs map[string]string, prefix string, attr slog.Attr) {
	if attr.Value.Kind() == slog.KindGroup {
		for _, inner := range attr.Value.Group() {
			flatten(attrs, prefix+attr.Key+".", inner)
		}

		return
	}
	attrs[prefix+attr.Key] = attr.Value.String()
}

func captureLog(t testing.TB) *logged {
	t.Helper()

	capture := &logged{}
	previous := slog.Default()
	slog.SetDefault(slog.New(capture))
	t.Cleanup(func() { slog.SetDefault(previous) })

	return capture
}

func TestASignInFromANewBrowserIsLoggedWithItsDevice(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.Devices = true }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	agent := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"

	signIn(browser(client, agent).WithIP("203.0.113.9"), "taylor@example.test", password).AssertOK()

	rows := events(t, client)
	assertTypes(t, rows, "signed_in", "new_device")
	device, err := db.Table("keyring_devices").Value[string](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	now := client.Now().UTC().Format("2006-01-02 15:04:05")
	for _, row := range rows {
		if text(row.AuthenticatableType) != `App\Models\User` || row.AuthenticatableID == nil || *row.AuthenticatableID != id {
			t.Errorf("the %s entry is %s's %v, want the user's", row.Type, text(row.AuthenticatableType), row.AuthenticatableID)
		}
		if text(row.DeviceID) != device || row.Factor != nil || text(row.IP) != "203.0.113.9" || text(row.UserAgent) != agent {
			t.Errorf("the %s entry has the device %s, the factor %s, the IP %s and the user agent %s", row.Type, text(row.DeviceID), text(row.Factor), text(row.IP), text(row.UserAgent))
		}
		if row.CreatedAt != now || row.SeenAt != nil {
			t.Errorf("the %s entry was written at %s and seen at %s, want %s and never", row.Type, row.CreatedAt, text(row.SeenAt), now)
		}
		if !regexp.MustCompile(`^[0-9a-hjkmnp-tv-z]{26}$`).MatchString(row.ID) {
			t.Errorf("the %s entry's ID is %q, want a lowercase ULID", row.Type, row.ID)
		}
	}
	if rows[0].Severity != "info" || text(rows[0].Meta) != `{"factors":["password"]}` {
		t.Errorf("the sign in is %s with %s", rows[0].Severity, text(rows[0].Meta))
	}
	if rows[1].Severity != "notice" || text(rows[1].Meta) != `{"device":"Firefox on Windows"}` {
		t.Errorf("the new device is %s with %s", rows[1].Severity, text(rows[1].Meta))
	}

	// One request wrote both, so they share its ID, a UUID Keyring made.
	if !uuid.MatchString(text(rows[0].RequestID)) || text(rows[1].RequestID) != text(rows[0].RequestID) {
		t.Errorf("the entries' request IDs are %s and %s, want one UUID", text(rows[0].RequestID), text(rows[1].RequestID))
	}

	// Stored as the PHP package stores them on SQLite: the ID an integer,
	// the details and the time text.
	if onSQLite() {
		want := map[string]string{"authenticatable_id": "integer", "meta": "text", "seen_at": "null", "created_at": "text", "severity": "text"}
		if got := storageTypes(t, client, rows[0].ID); !mapsEqual(got, want) {
			t.Errorf("SQLite stores the entry as %v, want %v", got, want)
		}
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}

	return true
}

func TestTheSameBrowserAgainIsNoNewDeviceAndSigningOutIsLogged(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.Devices = true }))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	signIn(b, "taylor@example.test", password).AssertOK()

	rows := events(t, client)
	assertTypes(t, rows, "signed_in", "new_device", "signed_out", "signed_in")
	if rows[2].Severity != "info" || rows[2].Meta != nil || rows[2].DeviceID != nil {
		t.Errorf("the sign out is %s with %s on %s", rows[2].Severity, text(rows[2].Meta), text(rows[2].DeviceID))
	}
	if text(rows[3].DeviceID) != text(rows[0].DeviceID) {
		t.Errorf("the second sign in is on %s, want the first's device %s", text(rows[3].DeviceID), text(rows[0].DeviceID))
	}
	if text(rows[2].RequestID) == text(rows[0].RequestID) || text(rows[3].RequestID) == text(rows[2].RequestID) {
		t.Error("entries from different requests share a request ID")
	}
}

func TestAWrongPasswordIsAFailedFactorOnTheAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", wrong).AssertStatus(422)

	rows := events(t, client)
	assertTypes(t, rows, "factor_failed")
	row := rows[0]
	if row.AuthenticatableID == nil || *row.AuthenticatableID != id || row.Severity != "warning" || text(row.Factor) != "password" || row.Meta != nil {
		t.Errorf("the failure is on %v, %s, for %s with %s", row.AuthenticatableID, row.Severity, text(row.Factor), text(row.Meta))
	}
}

func TestANameNobodyHasIsLoggedOnNobodyOnlySoManyTimesAnHour(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP, cfg.Limits.PerAccount = 0, 1000
		cfg.SecurityLog.Refusals = 3
	}))
	client.FreezeSecond()

	for range 5 {
		signIn(browser(client, "Browser 1"), "nobody@example.test", wrong).AssertStatus(422)
	}

	rows := events(t, client)
	assertTypes(t, rows, "factor_failed", "factor_failed", "factor_failed", "refusals_limited")
	for _, row := range rows {
		if row.AuthenticatableID != nil || row.AuthenticatableType != nil || row.IP == nil {
			t.Errorf("the %s entry is on %s %v from %s, want nobody's from the address", row.Type, text(row.AuthenticatableType), row.AuthenticatableID, text(row.IP))
		}
	}
	if rows[3].Severity != "warning" || text(rows[3].Meta) != `{"type":"factor_failed"}` {
		t.Errorf("the limit is %s with %s", rows[3].Severity, text(rows[3].Meta))
	}

	// Counted per address: another one's are written.
	signIn(browser(client, "Browser 2").WithIP("203.0.113.10"), "nobody@example.test", wrong).AssertStatus(422)
	// And an hour on, the address's are written again.
	client.Travel(time.Hour + time.Second)
	signIn(browser(client, "Browser 1"), "nobody@example.test", wrong).AssertStatus(422)

	assertTypes(t, events(t, client), "factor_failed", "factor_failed", "factor_failed", "refusals_limited", "factor_failed", "factor_failed")
}

func TestAnAccountWithoutAPasswordIsNobodyToAPassword(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 2
	}))
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}

	// Refused as wrong, and then, past the name's failures in a row, as
	// locked out.
	for range 4 {
		if status := signIn(browser(client, "Browser 1"), "taylor@example.test", "anything").Status; status != 422 && status != 429 {
			t.Fatalf("a sign in answered %d", status)
		}
	}

	// Refusals that name nobody, never entries on the account, so nobody
	// can fill its log or lock it through a password it doesn't have.
	rows := events(t, client)
	if len(rows) == 0 {
		t.Fatal("nothing was logged")
	}
	for _, row := range rows {
		if row.AuthenticatableID != nil || row.Type == "account_locked" {
			t.Errorf("the %s entry is on %v, want nobody", row.Type, row.AuthenticatableID)
		}
	}
}

func TestALockoutIsLoggedOnceForAsLongAsItLasts(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 5 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	for range 3 {
		signIn(b, "taylor@example.test", password).AssertStatus(429)
	}

	var locks []eventRow
	for _, row := range events(t, client) {
		if row.Type == "locked_out" {
			locks = append(locks, row)
		}
	}
	if len(locks) != 1 {
		t.Fatalf("the lockout was logged %d times, want once", len(locks))
	}
	if locks[0].AuthenticatableID != nil || text(locks[0].Factor) != "password" || locks[0].Severity != "warning" || text(locks[0].Meta) != `{"retry_after":60}` {
		t.Errorf("the lockout is on %v, for %s, %s, with %s", locks[0].AuthenticatableID, text(locks[0].Factor), locks[0].Severity, text(locks[0].Meta))
	}

	// Once its wait is over, the next lock is logged too.
	client.Travel(61 * time.Second)
	for range 5 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	signIn(b, "taylor@example.test", password).AssertStatus(429)

	count := 0
	for _, row := range events(t, client) {
		if row.Type == "locked_out" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("two locks were logged %d times, want twice", count)
	}
}

func TestFailuresInARowThatLockTheAccountSaySo(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 2
	}))
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	for range 2 {
		signIn(b, "taylor@example.test", password).AssertStatus(429)
	}

	rows := events(t, client)
	assertTypes(t, rows, "factor_failed", "factor_failed", "account_locked", "locked_out")
	if rows[2].AuthenticatableID == nil || *rows[2].AuthenticatableID != id || text(rows[2].Factor) != "password" || rows[2].Severity != "warning" {
		t.Errorf("the lock is on %v for %s, %s", rows[2].AuthenticatableID, text(rows[2].Factor), rows[2].Severity)
	}
	// Waiting won't end it, so it says so.
	if text(rows[3].Meta) != `{"retry_after":null}` {
		t.Errorf("the refusal says %s", text(rows[3].Meta))
	}
}

var errAListenerFailed = errors.New("a listener that fails")

func TestAFailureIsCountedAndItsLockLoggedWhateverAListenerDoes(t *testing.T) {
	parallel(t)

	failing := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(context.Context, keyring.FactorFailed[user]) error {
			return errAListenerFailed
		}))
	})
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 2
	}), failing)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", wrong).AssertStatus(500)
	signIn(b, "taylor@example.test", wrong).AssertStatus(500)

	// Two failures in a row used the cap up: the right password is
	// refused, and the lock was logged.
	signIn(b, "taylor@example.test", password).AssertStatus(429)
	if !slices.Contains(typesOf(events(t, client)), "account_locked") {
		t.Errorf("the log holds %q, want the account's lock in it", typesOf(events(t, client)))
	}
}

func TestTheRequestIDIsTheApplicationsOwnWhenItNamesOne(t *testing.T) {
	parallel(t)

	routes := webRoutes(func(route *routing.Router) {
		route.Post("/logged/{as}", func(r *web.Request) *web.Response {
			var ctx context.Context = r
			switch r.PathValue("as") {
			case "logged":
				ctx = log.With(r, "trace_id", "the-apps-own")
			case "hidden":
				ctx = log.WithHidden(r, "trace_id", 42)
			case "long":
				ctx = log.With(r, "trace_id", strings.Repeat("x", 70)+" ")
			}
			keyring.From[user](r).Record(ctx, keyring.Entry[user]{Type: "acme.exported"})

			return web.Text("ok")
		})
	})
	client := newApp(t, quick(), routes)

	for _, as := range []string{"logged", "hidden", "long", "keyrings"} {
		client.PostJSON("/logged/"+as, map[string]any{}).AssertOK()
	}

	rows := events(t, client)
	assertTypes(t, rows, "acme.exported", "acme.exported", "acme.exported", "acme.exported")
	if got := text(rows[0].RequestID); got != "the-apps-own" {
		t.Errorf("the app's ID is written as %s", got)
	}
	if got := text(rows[1].RequestID); got != "42" {
		t.Errorf("the app's hidden ID is written as %s", got)
	}
	if got := text(rows[2].RequestID); got != strings.Repeat("x", 64) {
		t.Errorf("a long ID is written as %s, want its first 64 characters", got)
	}
	if got := text(rows[3].RequestID); !uuid.MatchString(got) {
		t.Errorf("a request the app names none for is written as %s, want a UUID of Keyring's", got)
	}
	// An entry of the app's own is info unless it says otherwise.
	if rows[0].Severity != "info" {
		t.Errorf("the app's entry is %s, want info", rows[0].Severity)
	}
}

func TestWithoutAContextKeyThereAreNoRequestIDs(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.SecurityLog.ContextKey = "" }))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	if rows := events(t, client); len(rows) != 1 || rows[0].RequestID != nil {
		t.Errorf("the log holds %d entries, the first with the request ID %s, want one with none", len(rows), text(rows[0].RequestID))
	}
}

func TestAnEntryWrittenOutsideARequestHasNoAddressOrBrowser(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	taylor := &user{ID: id}

	event := keyring.From[user](client.Context()).Record(client.Context(), keyring.Entry[user]{
		Type: "acme.exported", User: taylor, Factor: strings.Repeat("f", 70), DeviceID: "a-device", Severity: keyring.SeverityNotice,
	})
	if event == nil {
		t.Fatal("Record kept nothing")
	}

	rows := events(t, client)
	if len(rows) != 1 || rows[0].ID != event.ID {
		t.Fatalf("the log holds %d entries, want the one Record returned", len(rows))
	}
	row := rows[0]
	if row.IP != nil || row.UserAgent != nil || !uuid.MatchString(text(row.RequestID)) {
		t.Errorf("the entry has the IP %s, the user agent %s and the request ID %s", text(row.IP), text(row.UserAgent), text(row.RequestID))
	}
	// Cut to the column, and at the severity it asked for.
	if text(row.Factor) != strings.Repeat("f", 64) || row.Severity != "notice" || text(row.DeviceID) != "a-device" {
		t.Errorf("the entry is for %s, %s, on %s", text(row.Factor), row.Severity, text(row.DeviceID))
	}
}

func TestDetailsAreKeptAsThePHPPackageWritesThem(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())

	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.details", Meta: keyring.Meta{
		{Key: "path", Value: "/user/sessions"},
		{Key: "name", Value: "Café 😀 <b>&"},
		{Key: "scrubbed", Value: "a\xffb"},
		{Key: "none", Value: []string{}},
		{Key: "nothing", Value: nil},
		{Key: "nested", Value: keyring.Meta{{Key: "count", Value: 2}, {Key: "on", Value: true}}},
		{Key: "empty", Value: keyring.Meta{}},
	}})
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.bare", Meta: keyring.Meta{}})

	rows := events(t, client)
	want := `{"path":"\/user\/sessions","name":"Caf\u00e9 \ud83d\ude00 <b>&","scrubbed":"a?b","none":[],"nothing":null,"nested":{"count":2,"on":true},"empty":[]}`
	if got := text(rows[0].Meta); !sameJSON(client.Context(), got, want) {
		t.Errorf("the details are kept as\n%s\nwant\n%s", got, want)
	}
	if rows[1].Meta != nil {
		t.Errorf("no details are kept as %s, want null", text(rows[1].Meta))
	}
}

func TestDetailsThatCantBeKeptAreLeftOffTheEntry(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	keyring.From[user](client.Context()).Record(client.Context(), keyring.Entry[user]{Type: "acme.details", Meta: keyring.Meta{{Key: "callback", Value: func() {}}}})

	rows := events(t, client)
	if len(rows) != 1 || rows[0].Meta != nil {
		t.Fatalf("the log holds %d entries, want the one without its details", len(rows))
	}
}

func TestLaterEntriesHaveGreaterIDs(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())

	var written []string
	for range 50 {
		written = append(written, k.Record(client.Context(), keyring.Entry[user]{Type: "acme.tick"}).ID)
	}

	if !slices.IsSorted(written) {
		t.Error("entries written within one millisecond don't sort in the order they were written")
	}
}

func TestWithoutTheTableEntriesGoToTheApplicationsLog(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.SecurityLog = false }))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1").WithIP("203.0.113.9"), "taylor@example.test", wrong).AssertStatus(422)

	if rows := events(t, client); len(rows) != 0 {
		t.Errorf("the table holds %d entries, want none", len(rows))
	}
	level, attrs, ok := capture.line("Keyring: factor_failed")
	if !ok {
		t.Fatal("the failure wasn't written to the application's log")
	}
	// All in a group of their own, so they don't clash with the keys the
	// framework's handler or the application add to the line.
	want := map[string]string{
		"keyring.severity": "warning", "keyring.at": client.Now().UTC().Format("2006-01-02T15:04:05+00:00"),
		"keyring.user": `App\Models\User:` + itoa(id), "keyring.factor": "password", "keyring.ip": "203.0.113.9",
		"keyring.user_agent": "Browser 1",
	}
	for key, value := range want {
		if attrs[key] != value {
			t.Errorf("the line's %s is %q, want %q", key, attrs[key], value)
		}
	}
	if level != slog.LevelWarn || !uuid.MatchString(attrs["keyring.request_id"]) {
		t.Errorf("the line is at %s with the request ID %q", level, attrs["keyring.request_id"])
	}
	if _, has := attrs["keyring.meta"]; has {
		t.Error("the line has details, but the entry has none")
	}
	for key := range attrs {
		if !strings.HasPrefix(key, "keyring.") {
			t.Errorf("the line has %s outside the keyring group", key)
		}
	}
}

func TestAnEntryTheTableWontTakeIsLoggedAndStopsNothing(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, quick(), withDDL)
	createUser(t, client, "taylor@example.test")
	if err := schema.Drop(client.Context(), "keyring_events"); err != nil {
		t.Fatal(err)
	}

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	if _, _, ok := capture.line("Keyring: signed_in"); !ok {
		t.Error("the sign in wasn't written to the application's log")
	}
}

func TestAFailedWriteLeavesTheCallersTransactionUsable(t *testing.T) {
	captureLog(t)
	client := newApp(t, quick(), withDDL)
	createUser(t, client, "taylor@example.test")
	if err := schema.Drop(client.Context(), "keyring_events"); err != nil {
		t.Fatal(err)
	}
	k := keyring.From[user](client.Context())

	// Only PostgreSQL aborts a transaction at a failed statement, so on
	// SQLite this passes with or without the log's savepoint: run it with
	// KEYRING_TEST_DATABASE_URL for it to check anything.
	err := db.Transaction(client.Context(), func(ctx context.Context) error {
		k.Record(ctx, keyring.Entry[user]{Type: "acme.first"})
		if _, err := k.RecordOrFail(ctx, keyring.Entry[user]{Type: "acme.second"}); err == nil {
			t.Error("RecordOrFail kept an entry the table can't take")
		}

		// On PostgreSQL a failed statement aborts the transaction it's
		// in, unless it was in a savepoint of its own.
		_, err := db.Table("users").Count(ctx)

		return err
	})
	if err != nil {
		t.Errorf("the transaction couldn't carry on: %v", err)
	}
}

func TestASessionKeyringEndsSaysWhy(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.Idle = time.Minute }),
		laraveltest.Env(map[string]string{"SESSION_LIFETIME": "100000"}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	client.Travel(2 * time.Minute)
	b.GetJSON("/user/sessions").AssertUnauthorized()

	rows := events(t, client)
	assertTypes(t, rows, "signed_in", "session_ended")
	if rows[1].AuthenticatableID == nil || *rows[1].AuthenticatableID != id || rows[1].Severity != "info" || text(rows[1].Meta) != `{"reason":"idle"}` {
		t.Errorf("the end is on %v, %s, with %s", rows[1].AuthenticatableID, rows[1].Severity, text(rows[1].Meta))
	}
}

// apiRoutes adds routes of the application's own to its API group, under
// /api.
func apiRoutes(routes func(route *routing.Router)) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.API = func(route *routing.Router, _ *config.Config) {
			routes(route)
		}
	})
}

func TestEveryRequestIsNotedOnTheApplicationsAPIRoutesToo(t *testing.T) {
	parallel(t)

	routes := apiRoutes(func(route *routing.Router) {
		route.Post("/exported", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			k.Record(r, keyring.Entry[user]{Type: "acme.first"})
			err := db.Transaction(r, func(ctx context.Context) error {
				k.Record(ctx, keyring.Entry[user]{Type: "acme.second"})

				return nil
			})
			if err != nil {
				return web.Fail(err)
			}
			k.RecordRefusal(r, keyring.Entry[user]{Type: "acme.refused"}, "", 0)

			return web.Text("ok")
		})
	})
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.SecurityLog.Refusals = 1 }), routes)
	first := client.NewBrowser().WithHeader("User-Agent", "Browser 1").WithIP("203.0.113.9")
	second := client.NewBrowser().WithHeader("User-Agent", "Browser 2").WithIP("203.0.113.10")

	first.PostJSON("/api/exported", map[string]any{}).AssertOK()
	first.PostJSON("/api/exported", map[string]any{}).AssertOK()
	second.PostJSON("/api/exported", map[string]any{}).AssertOK()

	rows := events(t, client)
	// The refusals that name nobody are counted per address: the second
	// address's is written though the first's are past the limit.
	assertTypes(t, rows, "acme.first", "acme.second", "acme.refused", "acme.first", "acme.second", "refusals_limited",
		"acme.first", "acme.second", "acme.refused")
	if len(rows) != 9 {
		t.FailNow()
	}
	for i, row := range rows {
		ip, agent := "203.0.113.9", "Browser 1"
		if i >= 6 {
			ip, agent = "203.0.113.10", "Browser 2"
		}
		// The one written in the request's transaction too.
		if text(row.IP) != ip || text(row.UserAgent) != agent {
			t.Errorf("the %s entry has the IP %s and the user agent %s, want %s and %s", row.Type, text(row.IP), text(row.UserAgent), ip, agent)
		}
		// One request's entries share its ID.
		if request := rows[i-i%3].RequestID; !uuid.MatchString(text(row.RequestID)) || text(row.RequestID) != text(request) {
			t.Errorf("the %s entry has the request ID %s, want its request's first entry's %s", row.Type, text(row.RequestID), text(request))
		}
	}
	if text(rows[0].RequestID) == text(rows[3].RequestID) {
		t.Error("two requests share a request ID")
	}
}

func TestKeyringsRoutesOutsideTheWebGroupAreNotedToo(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Routes = false
		cfg.Features.Devices = true
	})
	// Under /auth in a group of the application's own, outside the web
	// group, with the same middleware as it.
	var stack web.Stack
	bare := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			stack = slices.Clone(m.Web)
		}
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Prefix("/auth").Middleware(stack...).Group(k.Routes)
		}
	})
	client := newApp(t, k, bare)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").WithIP("203.0.113.9").
		PostJSON("/auth/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertOK()

	// One request wrote both, so they share its ID.
	rows := events(t, client)
	assertTypes(t, rows, "signed_in", "new_device")
	if len(rows) != 2 {
		t.FailNow()
	}
	if !uuid.MatchString(text(rows[0].RequestID)) || text(rows[1].RequestID) != text(rows[0].RequestID) {
		t.Errorf("the entries' request IDs are %s and %s, want one UUID", text(rows[0].RequestID), text(rows[1].RequestID))
	}
	for _, row := range rows {
		if text(row.IP) != "203.0.113.9" || text(row.UserAgent) != "Browser 1" {
			t.Errorf("the %s entry has the IP %s and the user agent %s", row.Type, text(row.IP), text(row.UserAgent))
		}
	}
}

func TestRefusalsAboutAnAccountAreCountedForThatAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.SecurityLog.Refusals = 2 }))
	taylor := &user{ID: createUser(t, client, "taylor@example.test")}
	abigail := &user{ID: createUser(t, client, "abigail@example.test")}
	k := keyring.From[user](client.Context())

	for range 4 {
		k.RecordRefusal(client.Context(), keyring.Entry[user]{Type: "access_refused", User: taylor}, "", 0)
	}
	// Another account's, and nobody's, have counts of their own.
	k.RecordRefusal(client.Context(), keyring.Entry[user]{Type: "access_refused", User: abigail}, "", 0)
	k.RecordRefusal(client.Context(), keyring.Entry[user]{Type: "access_refused"}, "", 0)

	rows := events(t, client)
	assertTypes(t, rows, "access_refused", "access_refused", "refusals_limited", "access_refused", "access_refused")
	if len(rows) != 5 {
		t.FailNow()
	}
	for i, want := range []*int64{&taylor.ID, &taylor.ID, &taylor.ID, &abigail.ID, nil} {
		got := rows[i].AuthenticatableID
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("the %s entry is on %v, want %v", rows[i].Type, got, want)
		}
	}
	if text(rows[2].Meta) != `{"type":"access_refused"}` {
		t.Errorf("the limit says %s", text(rows[2].Meta))
	}
}

// panicky is a context whose request, as the security log reads it,
// panics.
type panicky struct{ context.Context }

func (p panicky) Value(key any) any {
	if fmt.Sprintf("%T", key) == "keyring.visitorKey" {
		panic("the request can't be read")
	}

	return p.Context.Value(key)
}

func TestAPanicWritingTheLogIsReportedAndStopsNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())
	ctx := panicky{client.Context()}

	if event := k.Record(ctx, keyring.Entry[user]{Type: "acme.exported"}); event != nil {
		t.Error("Record returned an entry it couldn't write")
	}
	client.AssertReported(keyring.ErrLogPanickedForTest)
}

func TestAPanicCountingARefusalIsReportedAndStopsNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())
	ctx := panicky{client.Context()}

	// Counted against the request's address, which panics before the entry
	// is written.
	if event := k.RecordRefusal(ctx, keyring.Entry[user]{Type: "access_refused"}, "", 0); event != nil {
		t.Error("RecordRefusal returned an entry it couldn't write")
	}
	client.AssertReported(keyring.ErrLogPanickedForTest)
}

func TestRecordOrFailReturnsTheEntryItKept(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	taylor := &user{ID: createUser(t, client, "taylor@example.test")}

	event, err := keyring.From[user](client.Context()).RecordOrFail(client.Context(), keyring.Entry[user]{Type: "protection_bypassed", User: taylor})
	if err != nil || event == nil {
		t.Fatalf("RecordOrFail returned %v, %v", event, err)
	}

	rows := events(t, client)
	if len(rows) != 1 || rows[0].ID != event.ID || rows[0].Severity != "warning" || event.Severity != keyring.SeverityWarning {
		t.Errorf("the log holds %d entries, want the one RecordOrFail returned, at warning", len(rows))
	}
}

func TestRecordOrFailWithoutTheTableWritesToTheApplicationsLog(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.SecurityLog = false }))

	event, err := keyring.From[user](client.Context()).RecordOrFail(client.Context(), keyring.Entry[user]{Type: "protection_bypassed"})
	if err != nil || event != nil {
		t.Errorf("RecordOrFail returned %v, %v, want nothing", event, err)
	}
	if rows := events(t, client); len(rows) != 0 {
		t.Errorf("the table holds %d entries, want none", len(rows))
	}
	if _, _, ok := capture.line("Keyring: protection_bypassed"); !ok {
		t.Error("the entry wasn't written to the application's log")
	}
}

func TestTheApplicationsLogHasEachSeverityAtTheNearestLevel(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Features.SecurityLog = false }))
	k := keyring.From[user](client.Context())

	for _, severity := range []keyring.Severity{keyring.SeverityInfo, keyring.SeverityNotice, keyring.SeverityWarning, keyring.SeverityCritical} {
		k.Record(client.Context(), keyring.Entry[user]{Type: "acme." + string(severity), Severity: severity})
	}

	for severity, want := range map[string]slog.Level{"info": slog.LevelInfo, "notice": slog.LevelInfo, "warning": slog.LevelWarn, "critical": slog.LevelError} {
		level, attrs, ok := capture.line("Keyring: acme." + severity)
		if !ok {
			t.Errorf("the %s entry wasn't logged", severity)

			continue
		}
		if level != want || attrs["keyring.severity"] != severity {
			t.Errorf("the %s entry is logged at %s as %q, want %s", severity, level, attrs["keyring.severity"], want)
		}
	}
}

func TestASeverityThatIsntOneOfTheFourIsTheTypes(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	k := keyring.From[user](client.Context())

	k.Record(client.Context(), keyring.Entry[user]{Type: "factor_failed", Severity: "emergency"})
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.exported", Severity: keyring.Severity(strings.Repeat("x", 300))})
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.flagged", Severity: keyring.SeverityCritical})

	rows := events(t, client)
	assertTypes(t, rows, "factor_failed", "acme.exported", "acme.flagged")
	if len(rows) != 3 {
		t.FailNow()
	}
	for i, want := range []string{"warning", "info", "critical"} {
		if rows[i].Severity != want {
			t.Errorf("the %s entry is %s, want %s", rows[i].Type, rows[i].Severity, want)
		}
	}
}

func TestAFactorIsMadeValidBeforeItsCut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	keyring.From[user](client.Context()).Record(client.Context(), keyring.Entry[user]{Type: "acme.exported", Factor: "ab\xffcd"})

	if rows := events(t, client); len(rows) != 1 || text(rows[0].Factor) != "ab?cd" {
		t.Errorf("the factor is kept as %q, want %q", text(rows[0].Factor), "ab?cd")
	}
}

func TestAUserAgentOfZeroIsNone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "0"), "taylor@example.test", password).AssertOK()

	for _, row := range events(t, client) {
		if row.UserAgent != nil {
			t.Errorf("the %s entry has the user agent %q, want none", row.Type, *row.UserAgent)
		}
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].UserAgent != nil {
		t.Errorf("the session has the user agent %q, want none", text(rows[0].UserAgent))
	}
	if rows := deviceRows(t, client); len(rows) != 1 || rows[0].UserAgent != nil {
		t.Errorf("the device has the user agent %q, want none", text(rows[0].UserAgent))
	}
}

func TestAnApplicationListenerThatFailsDoesntKeepKeyringsEntryFromTheLog(t *testing.T) {
	parallel(t)

	failing := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners,
			laravel.ListenAtDispatch(func(context.Context, keyring.FactorFailed[user]) error { return errAListenerFailed }),
			laravel.ListenAtDispatch(func(context.Context, keyring.Authenticated[user]) error { return errAListenerFailed }),
		)
	})
	client := newApp(t, quick(), failing)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", wrong).AssertStatus(500)
	signIn(b, "taylor@example.test", password).AssertStatus(500)

	assertTypes(t, events(t, client), "factor_failed", "signed_in")
}

func TestASessionKeyringEndsSaysWhyForEveryReason(t *testing.T) {
	parallel(t)

	for _, test := range []struct {
		reason string
		end    func(t *testing.T, client *laraveltest.Client, record string)
	}{
		{"revoked", func(t *testing.T, client *laraveltest.Client, record string) {
			if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
				t.Fatal(err)
			}
		}},
		// Its record gone, it's revoked too.
		{"revoked", func(t *testing.T, client *laraveltest.Client, record string) {
			if _, err := db.Table("keyring_sessions").Where("id", "=", record).Delete(client.Context()); err != nil {
				t.Fatal(err)
			}
		}},
		{"expired", func(t *testing.T, client *laraveltest.Client, _ string) {
			client.Travel(46 * time.Minute)
		}},
		{"other_user", func(t *testing.T, client *laraveltest.Client, record string) {
			other := createUser(t, client, "other@example.test")
			if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"user_id": fmt.Sprint(other)}); err != nil {
				t.Fatal(err)
			}
		}},
		{"idle", func(t *testing.T, client *laraveltest.Client, _ string) {
			client.Travel(31 * time.Minute)
		}},
	} {
		t.Run(test.reason, func(t *testing.T) {
			client := newApp(t, quick(func(cfg *keyring.Config) {
				cfg.Sessions.Idle = 30 * time.Minute
				cfg.Sessions.Absolute = 70 * time.Minute
			}), laraveltest.Env(map[string]string{"SESSION_LIFETIME": "100000"}))
			client.FreezeSecond()
			id := createUser(t, client, "taylor@example.test")
			b := signedInBrowser(t, client, "Browser 1")
			// Kept from idling out before it expires.
			client.Travel(25 * time.Minute)
			b.GetJSON("/user/sessions").AssertOK()

			test.end(t, client, sessionRows(t, client)[0].ID)
			b.GetJSON("/user/sessions").AssertUnauthorized()

			rows := events(t, client)
			assertTypes(t, rows, "signed_in", "session_ended")
			if len(rows) != 2 {
				t.FailNow()
			}
			if rows[1].AuthenticatableID == nil || *rows[1].AuthenticatableID != id || rows[1].Severity != "info" || text(rows[1].Meta) != `{"reason":"`+test.reason+`"}` {
				t.Errorf("the end is on %v, %s, with %s", rows[1].AuthenticatableID, rows[1].Severity, text(rows[1].Meta))
			}
		})
	}
}

func TestTheAddressKeptIsTheClientIPTheApplicationWorksOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
		cfg.ClientIP = func(r *web.Request) string { return r.Header.Get("Fly-Client-IP") }
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1").WithHeader("Fly-Client-IP", "198.51.100.7"), "taylor@example.test", password).AssertOK()

	for _, row := range events(t, client) {
		if text(row.IP) != "198.51.100.7" {
			t.Errorf("the %s entry has the IP %s, want the client IP", row.Type, text(row.IP))
		}
	}
	for _, table := range []string{"keyring_sessions", "keyring_devices"} {
		ip, err := db.Table(table).Value[string](client.Context(), "ip")
		if err != nil {
			t.Fatal(err)
		}
		if ip != "198.51.100.7" {
			t.Errorf("%s keeps the IP %s, want the client IP", table, ip)
		}
	}
}
