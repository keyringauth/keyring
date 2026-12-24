package keyring_test

import (
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

func TestSigningOutEverywhereElseIsLimitedToSixAMinuteASession(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	// Each moves the session to a new record, and the count goes with it.
	for i := range 6 {
		res := b.DeleteJSON("/user/sessions").AssertOK()
		res.AssertHeader("X-RateLimit-Limit", "6").AssertHeader("X-RateLimit-Remaining", itoa(int64(5-i)))
	}

	refused := b.DeleteJSON("/user/sessions").AssertStatus(429).AssertExactJSON(map[string]any{"message": "Too Many Attempts.", "reason": "throttled"})
	refused.AssertHeader("Retry-After", "60").
		AssertHeader("X-RateLimit-Limit", "6").
		AssertHeader("X-RateLimit-Remaining", "0").
		AssertHeader("X-RateLimit-Reset", itoa(client.Now().Unix()+60))
	b.DeleteJSON("/user/sessions").AssertStatus(429)

	// Logged once for the wait, however often it refuses.
	limited := loggedOf(t, client, "rate_limited")
	if len(limited) != 1 || *limited[0].AuthenticatableID != id || limited[0].Severity != "warning" ||
		!sameJSON(client.Context(), text(limited[0].Meta), `{"limiter":"keyring-session-changes","route":"keyring.sessions.destroy-others","retry_after":60}`) {
		t.Errorf("the refusals were logged as %+v", limited)
	}
	if !signedIn(t, b) {
		t.Error("the refused browser was signed out")
	}

	client.Travel(time.Minute)
	b.DeleteJSON("/user/sessions").AssertOK()
}

func TestEachSessionHasItsOwnLimitUnderTheUsers(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.SessionChanges, cfg.Limits.SessionChangesPerUser = 2, 3
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	first.DeleteJSON("/user/sessions").AssertOK()
	first.DeleteJSON("/user/sessions").AssertOK()
	first.DeleteJSON("/user/sessions").AssertStatus(429)

	// Another session of the user's has its own two, but the user's three
	// between them run out first.
	second := signedInBrowser(t, client, "Browser 2")
	second.DeleteJSON("/user/sessions").AssertOK().AssertHeader("X-RateLimit-Remaining", "0")
	second.DeleteJSON("/user/sessions").AssertStatus(429).AssertHeader("X-RateLimit-Limit", "3")
}

func TestZeroIsNoLimitOnSessionChanges(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.SessionChanges, cfg.Limits.SessionChangesPerUser = 0, 0
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	for range 8 {
		b.DeleteJSON("/user/sessions").AssertOK().AssertHeaderMissing("X-RateLimit-Limit")
	}
}

// endAllRecords ends every record, as signing out everywhere from another
// process would, without the browsers knowing.
func endAllRecords(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	if _, err := db.Table("keyring_sessions").Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
}

func TestRequestsOnEndedRecordsShareOneCountForTheUser(t *testing.T) {
	parallel(t)

	// With auth.Session rather than AuthenticateSession, nothing signs a
	// browser out when its record ends, so its requests reach the limiter.
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Middleware, cfg.ChangesMiddleware = false, nil
		cfg.Limits.SessionChanges, cfg.Limits.SessionChangesPerUser = 2, 10
	}), webGroup(auth.Session[user]{}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	second := signedInBrowser(t, client, "Browser 2")
	endAllRecords(t, client)

	for range 2 {
		if res := first.DeleteJSON("/user/sessions"); res.Status == 429 {
			t.Fatal("the first browser was refused within its two")
		}
	}

	// Each ended record doesn't get two of its own: they share the user's
	// count for ended records, so they can't spend the owner's.
	second.DeleteJSON("/user/sessions").AssertStatus(429).AssertHeader("X-RateLimit-Limit", "2")
}

func TestEachUserHasTheirOwnCountForEndedRecords(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Middleware, cfg.ChangesMiddleware = false, nil
		cfg.Limits.SessionChanges, cfg.Limits.SessionChangesPerUser = 1, 10
	}), webGroup(auth.Session[user]{}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "abigail@example.test")
	taylor := signedInBrowser(t, client, "Browser 1")
	abigail := browser(client, "Browser 2")
	signIn(abigail, "abigail@example.test", password).AssertOK()
	endAllRecords(t, client)

	if res := taylor.DeleteJSON("/user/sessions"); res.Status == 429 {
		t.Fatal("taylor was refused within their one")
	}
	taylor.DeleteJSON("/user/sessions").AssertStatus(429)

	// Another user's requests count under a key of their own.
	if res := abigail.DeleteJSON("/user/sessions"); res.Status == 429 {
		t.Error("abigail was refused for taylor's requests")
	}
}

func TestARefusedRequestCountsAgainstNoLimit(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.SessionChanges, cfg.Limits.SessionChangesPerUser = 2, 3
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	first := signedInBrowser(t, client, "Browser 1")
	first.DeleteJSON("/user/sessions").AssertOK()
	first.DeleteJSON("/user/sessions").AssertOK()

	client.Travel(30 * time.Second)
	second := signedInBrowser(t, client, "Browser 2")
	second.DeleteJSON("/user/sessions").AssertOK()

	// The user's three are spent: refused, the second session's own count
	// stays at one.
	second.DeleteJSON("/user/sessions").AssertStatus(429).AssertHeader("X-RateLimit-Limit", "3")

	// Once the user's minute is up, the second session still has one of
	// its two, its own minute having started later. Counted on the refusal
	// too, it would have none.
	client.Travel(31 * time.Second)
	second.DeleteJSON("/user/sessions").AssertOK().AssertHeader("X-RateLimit-Limit", "2").AssertHeader("X-RateLimit-Remaining", "0")
}
