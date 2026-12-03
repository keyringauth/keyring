package keyring_test

import (
	"testing"
	"time"

	"github.com/keyringphp/keyring/go/keyring"
)

func TestSigningOutEverywhereElseIsLimitedToSixAMinuteASession(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	// Each moves the session to a new record, and the count goes with it.
	for i := range 6 {
		res := b.DeleteJSON("/user/sessions").AssertOK()
		res.AssertHeader("X-RateLimit-Limit", "6").AssertHeader("X-RateLimit-Remaining", itoa(int64(5-i)))
	}

	refused := b.DeleteJSON("/user/sessions").AssertStatus(429).AssertExactJSON(map[string]any{"message": "Too Many Attempts."})
	refused.AssertHeader("Retry-After", "60").
		AssertHeader("X-RateLimit-Limit", "6").
		AssertHeader("X-RateLimit-Remaining", "0").
		AssertHeader("X-RateLimit-Reset", itoa(client.Now().Unix()+60))
	b.DeleteJSON("/user/sessions").AssertStatus(429)

	// Logged once for the wait, however often it refuses.
	limited := loggedOf(t, client, "rate_limited")
	if len(limited) != 1 || *limited[0].AuthenticatableID != id || limited[0].Severity != "warning" ||
		text(limited[0].Meta) != `{"limiter":"keyring-session-changes","route":"keyring.sessions.destroy-others","retry_after":60}` {
		t.Errorf("the refusals were logged as %+v", limited)
	}
	if !signedIn(t, b) {
		t.Error("the refused browser was signed out")
	}

	client.Travel(time.Minute)
	b.DeleteJSON("/user/sessions").AssertOK()
}

func TestEachSessionHasItsOwnLimitUnderTheUsers(t *testing.T) {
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
