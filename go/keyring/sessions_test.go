package keyring_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
)

// signedInBrowser is a browser signed in as taylor@example.test.
func signedInBrowser(t testing.TB, client *laraveltest.Client, agent string) *laraveltest.Client {
	t.Helper()

	b := browser(client, agent)
	signIn(b, "taylor@example.test", password).AssertOK()

	return b
}

// assertSignedOut checks the answer a browser whose session ended gets: a
// 401 naming the login page, with nothing the session cached left behind.
func assertSignedOut(t testing.TB, res *webtest.Response) {
	t.Helper()

	res.AssertUnauthorized().
		AssertExactJSON(map[string]any{
			"status":   "signed-out",
			"message":  "You've been signed out. Please sign in again.",
			"page":     "login",
			"redirect": site("/login"),
		}).
		AssertHeader("Clear-Site-Data", `"cache", "storage"`)
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func endReasonOf(t testing.TB, client *laraveltest.Client, id string) string {
	t.Helper()

	reason, err := db.Table("keyring_sessions").Where("id", "=", id).Value[*string](client.Context(), "end_reason")
	if err != nil {
		t.Fatal(err)
	}
	if reason == nil {
		return ""
	}

	return *reason
}

func TestAGuestAtASignedInRouteGetsA401NamingNoPage(t *testing.T) {
	client := newApp(t, quick())

	browser(client, "Browser 1").GetJSON("/user/sessions").
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	browser(client, "Browser 1").PostJSON("/logout", map[string]any{}).
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestARevokedSessionIsSignedOutAtOnceAndTheOthersStay(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(time.Second)
	other := signedInBrowser(t, client, "Browser 2")
	record := sessionRows(t, client)[0].ID

	if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if signedIn(t, b) {
		t.Error("the browser whose record was revoked is still signed in")
	}
	if !signedIn(t, other) {
		t.Error("another browser was signed out")
	}
}

func TestASessionUnusedForTheIdleLimitIsSignedOut(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = 10 * time.Minute
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	client.Travel(10*time.Minute + time.Second)

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "idle" {
		t.Errorf("the record ended as %q, want idle", reason)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestUsingASessionKeepsItFromIdlingOut(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = 10 * time.Minute
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	for range 3 {
		client.Travel(6 * time.Minute)
		b.GetJSON("/user/sessions").AssertOK()
	}

	if got, want := sessionRows(t, client)[0].LastActivityAt, client.Now().Unix(); got != want {
		t.Errorf("the record was last active at %d, want %d", got, want)
	}
}

func TestAnExpiredSessionIsSignedOut(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Absolute = time.Hour
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	for range 4 {
		client.Travel(15 * time.Minute)
		b.GetJSON("/user/sessions")
	}

	if reason := endReasonOf(t, client, record); reason != "expired" {
		t.Errorf("the record ended as %q, want expired", reason)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

func TestASessionWhoseRecordIsGoneIsSignedOutNotStartedOver(t *testing.T) {
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	if _, err := db.Table("keyring_sessions").Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if rows := sessionRows(t, client); len(rows) != 0 {
		t.Errorf("the session was started over on %d records", len(rows))
	}
}

func TestAnotherUsersRecordIsSignedOut(t *testing.T) {
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"user_id": "999"}); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "other_user" {
		t.Errorf("the record ended as %q, want other_user", reason)
	}
}

func TestAStaleRecordDoesntComeBack(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	copied := copyOf(t, client, b.GetJSON("/user/sessions").Cookie(sessionCookie(client)), "Browser 1")
	if !signedIn(t, copied) {
		t.Fatal("the copy of the cookie isn't signed in to begin with")
	}

	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	record := sessionRows(t, client)[0]

	// The copy of the cookie is signed out, and leaves the record as the
	// sign out ended it.
	client.Travel(time.Minute)
	copied.GetJSON("/user/sessions").AssertUnauthorized()
	if after := sessionRows(t, client)[0]; *after.RevokedAt != *record.RevokedAt || *after.EndReason != "logged_out" || after.LastActivityAt != record.LastActivityAt {
		t.Errorf("the ended record changed from %v to %v", record, after)
	}
}

func TestTheSessionsListShowsTheUsersOwnSessionsAlone(t *testing.T) {
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15")
	signIn(browser(client, "Browser 3"), "other@example.test", password).AssertOK()

	res := b.GetJSON("/user/sessions").AssertOK().AssertJSONCount("sessions", 2)
	sessions := res.JSON[map[string][]map[string]any]()["sessions"]
	current := 0
	for _, session := range sessions {
		if session["current"] == true {
			current++
			if session["name"] != nil {
				t.Errorf("a browser the user agent names neither of is named %v", session["name"])
			}
		} else if session["name"] != "Safari on macOS" {
			t.Errorf("the other session is named %v", session["name"])
		}
		if session["ip"] == nil {
			t.Error("a session keeps no IP address")
		}
	}
	if current != 1 {
		t.Errorf("%d sessions are current, want 1", current)
	}
}

func TestTheSessionLimitEndsTheOneUnusedLongest(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Max = 2
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	oldest := signedInBrowser(t, client, "Browser 1")
	client.Travel(time.Minute)
	newer := signedInBrowser(t, client, "Browser 2")
	client.Travel(time.Minute)
	// Used since, so it's no longer the one unused longest.
	oldest.GetJSON("/user/sessions").AssertOK()
	client.Travel(time.Minute)

	signedInBrowser(t, client, "Browser 3")

	if signedIn(t, newer) {
		t.Error("the session unused longest is still signed in")
	}
	if !signedIn(t, oldest) {
		t.Error("a session used since was signed out")
	}
	ended := 0
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil && *row.EndReason == "session_limit" {
			ended++
		}
	}
	if ended != 1 {
		t.Errorf("%d records ended for the session limit, want 1", ended)
	}
}

func TestTheApplicationsOwnSignOutEndsTheRecordAsLoggedOut(t *testing.T) {
	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/own-logout", func(r *web.Request) *web.Response {
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	b.PostJSON("/own-logout", map[string]any{}).AssertNoContent()

	if reason := endReasonOf(t, client, record); reason != "logged_out" {
		t.Errorf("the record ended as %q, want logged_out", reason)
	}
}

func TestSigningOutEndsTheRecordAndMovesTheBrowserToANewSession(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
			announced = append(announced, e)

			return nil
		}))
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")
	sent := b.GetJSON("/user/sessions").AssertOK()
	handle := sent.JSON[map[string][]map[string]any]()["sessions"]
	copied := copyOf(t, client, sent.Cookie(sessionCookie(client)), "Browser 1")
	if !signedIn(t, copied) {
		t.Fatal("the copy of the cookie isn't signed in to begin with")
	}

	res := b.PostJSON("/logout", map[string]any{})

	res.AssertNoContent().AssertHeader("Clear-Site-Data", `"cache", "storage"`)
	if res.Body != "" {
		t.Errorf("signing out answered %q, want no body", res.Body)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	if signedIn(t, copied) {
		t.Error("a copy of the browser's old cookies is still signed in")
	}
	if !signedIn(t, other) {
		t.Error("another browser was signed out")
	}

	var ended *sessionRow
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt != nil {
			ended = &row
		}
	}
	if ended == nil || *ended.EndReason != "logged_out" || ended.AnnouncedAt == nil || *ended.AnnouncedAt != client.Now().Unix() {
		t.Fatalf("the record is %v, want it ended as logged_out and announced", ended)
	}
	if len(announced) != 1 || announced[0].Reason != "logged_out" || announced[0].UserID != itoa(id) || len(announced[0].Handle) != 64 {
		t.Errorf("the sign out announced %v", announced)
	}
	found := false
	for _, session := range handle {
		found = found || session["id"] == announced[0].Handle
	}
	if !found {
		t.Error("the announcement names the session by another handle than the list's")
	}
}
