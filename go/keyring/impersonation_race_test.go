package keyring_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
	"go.laravel.com/session"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Requests that find an impersonation over after another of the browser's
// requests claimed its end, as the PHP package's "two requests ending it"
// tests have it.

// keptSessions keeps the sessions in store, for a test to look in.
func keptSessions(store session.Store) []laraveltest.Option {
	return []laraveltest.Option{
		laraveltest.Env(map[string]string{"SESSION_DRIVER": "kept"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.SessionStores = map[string]session.Store{"kept": store}
		}),
	}
}

// impersonatedHandle is the handle of the session the browser is on, an
// impersonated one.
func impersonatedHandle(t testing.TB, b *laraveltest.Client) string {
	t.Helper()

	for _, listed := range listedSessions(t, b) {
		if listed["current"] == true && listed["impersonated"] == true {
			return listed["id"].(string)
		}
	}
	t.Fatal("the browser isn't impersonating")

	return ""
}

// endClaimedElsewhere is the session ID the impersonating browser is on,
// once the impersonation is over and another request of its has claimed
// its end, holding claim (a Unix time, or anything else), or, given nil,
// ago seconds before now.
func endClaimedElsewhere(t testing.TB, client, b *laraveltest.Client, ago int64, claim any) string {
	t.Helper()

	sent := sessionIDAt(t, b.GetJSON("/user/sessions").AssertOK())
	handle := impersonatedHandle(t, b)
	client.Travel(61 * time.Minute)
	if claim == nil {
		claim = keyring.NowForTest(client.Context()) - ago
	}
	keyring.ClaimImpersonationEndForTest(client.Context(), handle, claim)

	return sent
}

// assertGivesNoCookies checks an answer gives the browser no session or
// XSRF-TOKEN cookie.
func assertGivesNoCookies(t testing.TB, client *laraveltest.Client, res *webtest.Response) {
	t.Helper()

	for _, name := range []string{sessionCookie(client), "XSRF-TOKEN"} {
		if set := res.Cookie(name); set != nil {
			t.Errorf("the answer set %v", set)
		}
	}
}

// The other request's answer may reach the browser after this one's, so
// this one gives it no cookies, and doesn't clear the cache, which
// Chromium waits on. It still ends the session it was sent with.
func TestARequestThatLostTheEndJustNowLeavesTheBrowsersSessionAndEndsItsOwn(t *testing.T) {
	parallel(t)

	store := session.NewMemoryStore(24 * time.Hour)
	client := impersonatingApp(t, impersonation(&gate{}), keptSessions(store)...)
	b, _ := started(t, client, false)
	sent := endClaimedElsewhere(t, client, b, 2, nil)

	res := b.GetJSON("/user/sessions")

	res.AssertUnauthorized().AssertJSONPath("status", "signed-out").AssertHeader("Clear-Site-Data", `"storage"`)
	assertGivesNoCookies(t, client, res)
	if payload, err := store.Read(client.Context(), sent); err != nil || payload != nil {
		t.Errorf("the store still has the session it was sent with (%v)", err)
	}
}

// Not a time a request could have claimed it at, or one long before this
// request was sent: signed out on a new session, as before.
func TestARequestThatLostTheEndIsSignedOutOnANewSessionWhenTheClaimIsntJustNow(t *testing.T) {
	parallel(t)

	for name, claim := range map[string]func(now int64) any{
		"the claim of an older version": func(int64) any { return true },
		"a word":                        func(int64) any { return "soon" },
		"a minute ahead of the clock":   func(now int64) any { return now + 60 },
		"half a minute before":          func(now int64) any { return now - 30 },
	} {
		t.Run(name, func(t *testing.T) {
			client := impersonatingApp(t, impersonation(&gate{}), keptSessions(session.NewMemoryStore(24*time.Hour))...)
			b, _ := started(t, client, false)
			endClaimedElsewhere(t, client, b, 0, claim(keyring.NowForTest(client.Context())+61*60))

			res := b.GetJSON("/user/sessions")

			assertSignedOut(t, res)
			if res.Cookie(sessionCookie(client)) == nil {
				t.Error("the answer gave the browser no new session")
			}
		})
	}
}

// Without Keyring's watch on the session, nothing would keep its cookies
// off the answer, so it clears the cache too, as before.
func TestARequestThatLostTheEndJustNowIsSignedOutAsBeforeWithOverlappingRequestsOff(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
		cfg.Sessions.OverlappingRequests = false
	}), keptSessions(session.NewMemoryStore(24*time.Hour))...)
	b, _ := started(t, client, false)
	endClaimedElsewhere(t, client, b, 2, nil)

	res := b.GetJSON("/user/sessions")

	assertSignedOut(t, res)
	if res.Cookie(sessionCookie(client)) == nil {
		t.Error("the answer gave the browser no new session")
	}
}

// A sign out signs out, whatever ended the impersonation on its way.
func TestASignOutSignsOutRatherThanGoingBackWhenTheImpersonationIsOverByThen(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}))
	b, p := started(t, client, false)
	client.Travel(61 * time.Minute)

	assertSignedOut(t, b.PostJSON("/logout", map[string]any{}))

	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %+v is still open", row)
		}
	}
	if ended := metaOfType(t, client, p.admin, "impersonation_ended"); len(ended) != 1 || ended[0]["reason"] != "signed_out" {
		t.Errorf("the admin's log has %v", ended)
	}
}

// Another request of the browser's ended it just before, and went back to
// the admin: the browser may keep that one's session cookie, so the
// session it went back to ends too.
func TestASignOutThatLostTheEndSignsOutTheSessionAnotherRequestWentBackTo(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	b, _ := started(t, client, false)
	copied := copyOf(t, client, b.GetJSON("/user/sessions").AssertOK().Cookie(sessionCookie(client)), "Admin's browser")
	client.Travel(61 * time.Minute)
	b.GetJSON("/user/sessions").AssertStatus(409)

	res := copied.PostJSON("/logout", map[string]any{})

	assertSignedOut(t, res)
	if signedIn(t, b) {
		t.Error("the session the other request went back to is still signed in")
	}
}

// A listed route signs out on any method but GET, HEAD and OPTIONS, as the
// PHP package's does: a page load, or a link from another site, goes back.
func TestASignOutRouteSignsOutOnAnyMethodButGetHeadAndOptions(t *testing.T) {
	parallel(t)

	for method, signsOut := range map[string]bool{
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
		"GET": false, "HEAD": false, "OPTIONS": false,
	} {
		t.Run(method, func(t *testing.T) {
			client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
				cfg.Impersonation.SignOutRoutes = []string{"own.sign-out-by-method"}
			}))
			b, _ := started(t, client, false)
			client.Travel(61 * time.Minute)

			req := httptest.NewRequest(method, "/own/sign-out-by-method", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			res := b.Do(req)

			want := http.StatusConflict
			if signsOut {
				want = http.StatusUnauthorized
			}
			res.AssertStatus(want)
			if signedIn(t, b) == signsOut {
				t.Errorf("signed in afterwards: %v", !signsOut)
			}
		})
	}
}

// A route of the application's own in Impersonation.SignOutRoutes signs
// out as Keyring's POST /logout does; one that isn't goes back.
func TestARouteOfTheApplicationsOwnInSignOutRoutesSignsOutRatherThanGoingBack(t *testing.T) {
	parallel(t)

	for name, c := range map[string]struct {
		routes   []string
		signsOut bool
	}{
		"listed":              {[]string{"own.sign-out"}, true},
		"listed by a pattern": {[]string{"own.*"}, true},
		"not listed":          {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
				cfg.Impersonation.SignOutRoutes = c.routes
			}))
			b, _ := started(t, client, false)
			client.Travel(61 * time.Minute)

			res := b.PostJSON("/own/sign-out", map[string]any{})

			if c.signsOut {
				assertSignedOut(t, res)
			} else {
				assertBack(t, res)
			}
			if signedIn(t, b) == c.signsOut {
				t.Errorf("signed in afterwards: %v", !c.signsOut)
			}
		})
	}
}
