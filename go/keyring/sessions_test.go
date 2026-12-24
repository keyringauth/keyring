package keyring_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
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
	parallel(t)

	client := newApp(t, quick())

	browser(client, "Browser 1").GetJSON("/user/sessions").
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	browser(client, "Browser 1").PostJSON("/logout", map[string]any{}).
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestARevokedSessionIsSignedOutAtOnceAndTheOthersStay(t *testing.T) {
	parallel(t)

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

func TestAPageVisitSignedOutComesBackToThePageOnceSignedInAgain(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	if _, err := db.Table("keyring_sessions").Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}

	b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/user/sessions?page=2").
		AssertRedirect(site("/login")).
		AssertSessionHas("url.intended", site("/user/sessions?page=2"))

	signIn(b, "taylor@example.test", password).AssertOK().AssertJSONPath("redirect", site("/user/sessions?page=2"))
}

func TestASessionUnusedForTheIdleLimitIsSignedOut(t *testing.T) {
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "other@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"user_id": strconv.FormatInt(other, 10)}); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "other_user" {
		t.Errorf("the record ended as %q, want other_user", reason)
	}
}

func TestARecordThatMovedOnIsSignedOutAsReused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	// "Remember me" carried it on to another record, which is gone: this
	// browser isn't the one that did, and there's nothing left to end
	// where it went, so nothing is said of a reuse.
	if _, err := db.Table("keyring_sessions").Where("id", "=", record).Update(client.Context(), db.Values{"replaced_by": "another-record", "replaced_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "reused" {
		t.Errorf("the record ended as %q, want reused", reason)
	}
	if said := loggedOf(t, client, "remember_me_reused"); len(said) != 0 {
		t.Errorf("a reuse was said with nothing ended: %+v", said)
	}
	if signedIn(t, b) {
		t.Error("the browser on a record that moved on is still signed in")
	}
}

func TestAStaleRecordDoesntComeBack(t *testing.T) {
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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

// announcements collects the RegisteredSessionEnded events the application
// dispatches.
func announcements(announced *[]keyring.RegisteredSessionEnded) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.RegisteredSessionEnded) error {
			*announced = append(*announced, e)

			return nil
		}))
	})
}

func TestARecordTheGuardLetsGoOfEndsAndIsAnnounced(t *testing.T) {
	parallel(t)

	for name, change := range map[string]func(ctx context.Context, id int64) error{
		"a changed password": func(ctx context.Context, id int64) error {
			_, err := db.Table("users").Where("id", "=", id).Update(ctx, db.Values{"password": "$2y$04$someoneelsesnewpasswordhashxxxxxxxxxxxxxxxxxxxxxxxxxx"})

			return err
		},
		"a deleted user": func(ctx context.Context, id int64) error {
			_, err := db.Table("users").Where("id", "=", id).Delete(ctx)

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			var announced []keyring.RegisteredSessionEnded
			client := newApp(t, quick(), announcements(&announced))
			client.FreezeSecond()
			id := createUser(t, client, "taylor@example.test")
			b := signedInBrowser(t, client, "Browser 1")
			record := sessionRows(t, client)[0].ID

			if err := change(client.Context(), id); err != nil {
				t.Fatal(err)
			}

			assertSignedOut(t, b.GetJSON("/user/sessions"))
			row := sessionRows(t, client)[0]
			if row.ID != record || row.RevokedAt == nil || row.EndReason == nil || *row.EndReason != "logged_out" || row.AnnouncedAt == nil {
				t.Errorf("the record is %v, want it ended as logged_out and announced", row)
			}
			if len(announced) != 1 || announced[0].Reason != "logged_out" {
				t.Errorf("the guard letting go announced %v", announced)
			}
		})
	}
}

// rememberedBrowser is a browser signed in by the application's own
// auth.Login with "remember me", then holding only its remember cookie, as
// one whose session has gone would.
func rememberedBrowser(t testing.TB, client *laraveltest.Client) *laraveltest.Client {
	t.Helper()

	res := browser(client, "Browser 1").PostJSON("/own-remembered-sign-in", map[string]any{}).AssertNoContent()
	remembered := res.Cookie("remember_web")
	if remembered == nil {
		t.Fatal("the application's own sign in set no remember cookie")
	}

	return copyOf(t, client, remembered, "Browser 1")
}

// ownRememberedSignIn is a route signing taylor@example.test in with
// auth.Login and "remember me".
func ownRememberedSignIn(route *routing.Router) {
	route.Post("/own-remembered-sign-in", func(r *web.Request) *web.Response {
		found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
		if err != nil {
			return web.Fail(err)
		}
		if err := auth.Login(r, found, true); err != nil {
			return web.Fail(err)
		}

		return web.NoContent()
	})
}

func TestTheGuardsRememberCookieWithoutKeyringsIsSignedOutRatherThanRecordedAfresh(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(ownRememberedSignIn))
	createUser(t, client, "taylor@example.test")
	b := rememberedBrowser(t, client)

	assertSignedOut(t, b.GetJSON("/user/sessions"))
	if signedIn(t, b) {
		t.Error("the remember cookie signed the browser in")
	}
	if rows := sessionRows(t, client); len(rows) != 1 {
		t.Errorf("there are %d records, want the remembered sign in's alone", len(rows))
	}
}

// brokenRememberTokens finds users as auth.ModelUsers does, but can't save
// a remember token.
type brokenRememberTokens struct {
	auth.ModelUsers[user]
}

func (brokenRememberTokens) UpdateRememberToken(context.Context, *user, string) error {
	return errors.New("the users table can't be written")
}

func withBrokenRememberTokens() laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Users = append(options.Users, laravel.Users[user](brokenRememberTokens{}))
	})
}

// rememberUser gives the user a remember token, so signing in with
// "remember me" doesn't have to save one.
func rememberUser(t testing.TB, client *laraveltest.Client, id int64) {
	t.Helper()

	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"remember_token": "a-remember-token"}); err != nil {
		t.Fatal(err)
	}
}

func TestSigningOutEndsTheRecordAndTheSessionEvenWhenTheGuardFails(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withBrokenRememberTokens())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.PostJSON("/logout", map[string]any{}).AssertStatus(500)

	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].EndReason == nil || *rows[0].EndReason != "logged_out" {
		t.Fatalf("signing out left %v, want the record ended as logged_out", rows)
	}
	b.GetJSON("/user/sessions").AssertUnauthorized()
	if rows := sessionRows(t, client); len(rows) != 1 {
		t.Errorf("there are %d records, want the one that ended", len(rows))
	}
}

func TestARememberCookiesSignInIsSignedOutWithoutTheGuardsSignOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withBrokenRememberTokens(), webRoutes(ownRememberedSignIn))
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	b := rememberedBrowser(t, client)

	// The guard would fail to save a new remember token, but signing this
	// browser out alone doesn't ask it for one.
	res := b.GetJSON("/user/sessions")
	assertSignedOut(t, res)

	// The session it was signed in on is saved signed out, not taken up by
	// the next request as a sign in of its own.
	session := copyOf(t, client, res.Cookie(sessionCookie(client)), "Browser 1")
	session.GetJSON("/user/sessions").AssertUnauthorized()
	if rows := sessionRows(t, client); len(rows) != 1 {
		t.Errorf("there are %d records, want the remembered sign in's alone", len(rows))
	}
	if token := rememberToken(t, client, id); token != "a-remember-token" {
		t.Errorf("the remember token is %q, want it as it was", token)
	}
}

func TestSignInsAtOnceKeepTheAccountToTheSessionLimit(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Max = 2
		cfg.Limits.PerAccount, cfg.Limits.PerIP = 1000, 0
	}))
	createUser(t, client, "taylor@example.test")

	// Without the owner's lock, two sign ins each count the sessions
	// without the other's and end too many or too few. One burst loses
	// that race now and then rather than every time, and the next burst's
	// sign ins put the count right again, so it's checked after each of a
	// dozen small bursts (small, as the lock's waits are a quarter of a
	// second). Without the lock, about four runs in five fail on SQLite.
	const rounds, browsers = 12, 3
	for round := range rounds {
		var wg sync.WaitGroup
		statuses := make([]int, browsers)
		for i := range browsers {
			b := browser(client, "Browser "+itoa(int64(round*browsers+i)))
			wg.Go(func() {
				statuses[i] = signIn(b, "taylor@example.test", password).Status
			})
		}
		wg.Wait()

		for i, status := range statuses {
			if status != 200 {
				t.Fatalf("sign in %d of round %d answered %d", i, round, status)
			}
		}
		open := 0
		for _, row := range sessionRows(t, client) {
			if row.RevokedAt == nil {
				open++
			}
		}
		if open != 2 {
			t.Fatalf("%d sessions are open after round %d of %d sign ins at once, want the limit of 2", open, round, browsers)
		}
	}
}

func TestASessionThatIdledOutIsntListedFoundOrCountedThoughItsRecordIsOpen(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Sessions.Idle = 10 * time.Minute
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	idle := signedInBrowser(t, client, "Browser 1")
	handle := ownHandle(t, idle)
	b := signedInBrowser(t, client, "Browser 2")
	client.Travel(6 * time.Minute)
	b.GetJSON("/user/sessions").AssertOK()
	client.Travel(6 * time.Minute)
	if open := carriedOn(t, client); len(open) != 2 {
		t.Fatalf("the open records are %v, want both still open", open)
	}

	if listed := b.GetJSON("/user/sessions").AssertOK().JSON[map[string][]map[string]any]()["sessions"]; len(listed) != 1 || listed[0]["current"] != true {
		t.Errorf("the sessions are listed as %v, want this one alone", listed)
	}
	for _, device := range listedDevices(t, b) {
		if want := map[bool]float64{true: 1, false: 0}[device["current"] == true]; device["sessions"] != want {
			t.Errorf("device %v has %v sessions, want %v", device["id"], device["sessions"], want)
		}
	}
	b.DeleteJSON("/user/sessions/" + handle).AssertNotFound()
}

func TestASignInPastTheMaxEndsASessionThatIdledOutBeforeOneMoreRecentlyUsed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Max = 2
		cfg.Sessions.Idle = 10 * time.Minute
		cfg.Sessions.RememberIdle = time.Hour
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	rememberMe(t, browser(client, "Remembered"))
	client.Travel(5 * time.Minute)
	signedInBrowser(t, client, "Idle")
	remembered, idle := recordOn(t, client, "Remembered"), recordOn(t, client, "Idle")

	// The second was used more recently, but has gone unused past its
	// limit, where the remembered one hasn't.
	client.Travel(11 * time.Minute)
	signedInBrowser(t, client, "Browser 3")

	if reason := endReasonOf(t, client, idle); reason != "session_limit" {
		t.Errorf("the idle session ended for %q, want session_limit", reason)
	}
	if reason := endReasonOf(t, client, remembered); reason != "" {
		t.Errorf("the remembered session ended for %q, want it kept", reason)
	}
}
