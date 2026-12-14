package keyring_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// sentTogether sends a request twice at once from one browser, as a double
// click does: both are sent with the session the browser holds, and wait
// for its lock, which the test holds until both are on their way. It
// returns the answer that went first, the one that answered 200, and the
// other. The browser keeps the cookies each answer sets, in the order they
// arrive.
func sentTogether(t testing.TB, client *laraveltest.Client, id string, send func() *webtest.Response) (first, second *webtest.Response) {
	t.Helper()

	lock := cache.Lock("session:"+id, time.Minute)
	if held, err := lock.Acquire(client.Context()); err != nil || !held {
		t.Fatalf("the session lock couldn't be taken: %v", err)
	}

	answers := make(chan *webtest.Response, 2)
	for range 2 {
		go func() { answers <- send() }()
	}
	// Both on their way, and waiting for the lock.
	time.Sleep(300 * time.Millisecond)
	if _, err := lock.Release(client.Context()); err != nil {
		t.Fatal(err)
	}

	a, b := <-answers, <-answers
	if b.Status == 200 {
		a, b = b, a
	}
	a.AssertOK()

	return a, b
}

// assertKeptNoCookies checks an answer to a request sent with a replaced
// session gives the browser none of the cookies that would put it back in
// that session.
func assertKeptNoCookies(t testing.TB, client *laraveltest.Client, res *webtest.Response) {
	t.Helper()

	for _, name := range []string{sessionCookie(client), "XSRF-TOKEN", "remember_web", "remembered_session"} {
		if set := res.Cookie(name); set != nil {
			t.Errorf("the answer to the request sent alongside set the %s cookie", name)
		}
	}
}

// rememberToken is the user's remember token, or "" for none.
func rememberToken(t testing.TB, client *laraveltest.Client, id int64) string {
	t.Helper()

	row, err := db.SelectOne[struct {
		Token *string `db:"remember_token"`
	}](client.Context(), "select remember_token from users where id = ?", id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Token == nil {
		return ""
	}

	return *row.Token
}

// sessionDrivers runs test on a session store and on the cookie driver,
// which keeps the whole session in the browser.
func sessionDrivers(t *testing.T, test func(t *testing.T, driver laraveltest.Option)) {
	for _, driver := range []string{"memory", "cookie"} {
		t.Run(driver, func(t *testing.T) {
			test(t, laraveltest.Env(map[string]string{"SESSION_DRIVER": driver}))
		})
	}
}

func TestSigningInTwiceAtOnceSignsInOnce(t *testing.T) {
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	guest := sessionIDAt(t, b.GetJSON("/login").AssertOK())

	_, second := sentTogether(t, client, guest, func() *webtest.Response {
		return signIn(b, "taylor@example.test", password)
	})

	// The second found the guest session it came with gone, and with it
	// the token its form held, so it signs no one in: as in PHP, where its
	// CSRF token no longer matches. Without that it signs in a second time,
	// and the browser lands on that one, leaving the first's record open
	// with no one on it.
	assertCSRFMismatch(second)
	assertKeptNoCookies(t, client, second)
	if !signedIn(t, b) {
		t.Error("the browser was signed out")
	}
	if open := openRecords(t, client); len(open) != 1 {
		t.Errorf("the double click left %d sessions open, want 1", len(open))
	}
}

func TestConfirmingTwiceAtOnceKeepsTheSessionTheFirstMovedTo(t *testing.T) {
	sessionDrivers(t, func(t *testing.T, driver laraveltest.Option) {
		client := newApp(t, quick(), driver)
		id := createUser(t, client, "taylor@example.test")
		b := signedInBrowser(t, client, "Browser 1")
		before := sessionIDAt(t, b.GetJSON("/confirm").AssertOK())
		token := rememberToken(t, client, id)

		_, second := sentTogether(t, client, before, func() *webtest.Response {
			return b.PostJSON("/confirm/password", map[string]any{"password": password})
		})

		// The second came with the session the first moved to a new ID and
		// record: it leaves the browser on the new one. A session store had
		// destroyed its session, and its token with it. The cookie driver's
		// copy is whole, so it's signed out, as its record has moved on,
		// but only that copy: the user keeps their remember token, which
		// auth.Logout would replace.
		assertKeptNoCookies(t, client, second)
		if !signedIn(t, b) {
			t.Error("the browser was signed out")
		}
		if open := openRecords(t, client); len(open) != 1 {
			t.Errorf("the double click left %d sessions open, want 1", len(open))
		}
		if after := rememberToken(t, client, id); after != token {
			t.Error("the double click gave the user a new remember token, signing out their remembered browsers")
		}
		if contested := loggedOf(t, client, "session_contested"); len(contested) != 0 {
			t.Errorf("the double click was logged as a contest: %+v", contested)
		}
	})
}

func TestSigningOutEverywhereElseTwiceAtOnceOnTheCookieDriver(t *testing.T) {
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	doubleClick(t, client, func(res *webtest.Response) { res.AssertStatus(http.StatusUnauthorized) })
}

func TestARequestSentWithAReplacedIDLaterStartsOnAFreshSession(t *testing.T) {
	parallel(t)

	store := session.NewMemoryStore(time.Hour)
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "kept"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.SessionStores = map[string]session.Store{"kept": store}
		}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	opened := b.GetJSON("/login").AssertOK()
	guest := sessionIDAt(t, opened)
	stale := copyOf(t, client, opened.Cookie(sessionCookie(client)), "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()

	// Within a few seconds of the sign in's answer, it was sent alongside:
	// answered, but neither saved under the old ID again nor sent back.
	alongside := stale.GetJSON("/login").AssertOK()
	assertKeptNoCookies(t, client, alongside)
	if kept, err := store.Read(client.Context(), guest); err != nil || kept != nil {
		t.Errorf("the session was saved under the replaced ID again (%v)", err)
	}

	// Later, it's from a browser that never got the new cookie: a fresh
	// session, under a new ID.
	client.Travel(11 * time.Second)
	later := stale.GetJSON("/login").AssertOK()
	set := later.Cookie(sessionCookie(client))
	if set == nil || set.Value == guest {
		t.Errorf("the request sent later kept the replaced ID, want a fresh session")
	}
	if !signedIn(t, b) {
		t.Error("the browser that signed in was signed out")
	}
}

func TestARequestSentWhileTheSignInRunsCountsAsSentAlongsideHoweverLongItTakes(t *testing.T) {
	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	// An alert waiting, so the sign in reads it, and runs the hook.
	logEntry(t, client, id, "second_factor_failed", ptr("totp"), nil, client.Now())
	b := browser(client, "Browser 1")
	opened := b.GetJSON("/login").AssertOK()
	stale := copyOf(t, client, opened.Cookie(sessionCookie(client)), "Browser 1")

	var alongside *webtest.Response
	keyring.OnAlertsReadForTest(t.Cleanup, func(context.Context) {
		if alongside != nil {
			return
		}
		// The sign in has given the session a new ID, and is slow.
		client.Travel(30 * time.Second)
		alongside = stale.GetJSON("/login")
	})
	signIn(b, "taylor@example.test", password).AssertOK()

	if alongside == nil {
		t.Fatal("nothing was sent while the sign in ran")
	}
	alongside.AssertOK()
	assertKeptNoCookies(t, client, alongside)
}

func TestARequestSentAlongsideGivesTheBrowserNoCookieThatWouldUndoTheNewSession(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Get("/cookies", func(r *web.Request) *web.Response {
			return web.Text("cookies").
				WithCookie(cookie.New("remembered_session", "set", time.Hour)).
				WithCookie(cookie.New("remember_web", "set", time.Hour)).
				WithCookie(cookie.New("kept", "set", time.Hour))
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	opened := b.GetJSON("/login").AssertOK()
	stale := copyOf(t, client, opened.Cookie(sessionCookie(client)), "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()

	res := stale.GetJSON("/cookies").AssertOK()

	assertKeptNoCookies(t, client, res)
	if set := res.Cookie("kept"); set == nil || set.Value != "set" {
		t.Errorf("the route's own cookie was set as %+v, want it kept", set)
	}
}

func TestReplacedIDsAreKeptAsThePHPPackageKeepsThem(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/regenerate", func(r *web.Request) *web.Response {
			r.Session().Regenerate()

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	guest := sessionIDAt(t, b.GetJSON("/login").AssertOK())
	signedInAs := sessionIDAt(t, signIn(b, "taylor@example.test", password).AssertOK())
	b.PostJSON("/regenerate", nil).AssertNoContent()

	// Keyring's sign in, closed as its answer left, and the application's
	// own, remembered closed as its request ended: hashed, as PHP keys them.
	now := client.Now().Unix()
	for id, byKeyring := range map[string]bool{guest: true, signedInAs: false} {
		record := replacedRecordOf(t, client, id)
		if at, _ := record["at"].(float64); int64(at) < now-1 || int64(at) > now {
			t.Errorf("it was remembered at %v, want now", record["at"])
		}
		if record["keyring"] != byKeyring || record["open"] != false {
			t.Errorf("it was remembered as %v, want keyring %v and closed", record, byKeyring)
		}
		if nonce, _ := record["nonce"].(string); !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(nonce) {
			t.Errorf("its nonce is %q, want 16 hex characters", nonce)
		}
	}
}

// replacedRecordOf is what the cache keeps for a replaced session ID.
func replacedRecordOf(t testing.TB, client *laraveltest.Client, id string) map[string]any {
	t.Helper()

	sum := sha256.Sum256([]byte(id))
	record, found, err := cache.Get[map[string]any](client.Context(), "keyring:replaced-session:"+hex.EncodeToString(sum[:]))
	if err != nil || !found {
		t.Fatalf("the replaced ID isn't remembered (%v)", err)
	}

	return record
}

func TestEachWayKeyringReplacesASessionRemembersItAsKeyrings(t *testing.T) {
	parallel(t)

	ways := map[string]func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response){
		"signing in": func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response) {
			b := browser(client, "Browser 1")

			return b, func() *webtest.Response { return signIn(b, "taylor@example.test", password).AssertOK() }
		},
		"a sign in waiting for its second factor": func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response) {
			addTotp(t, client, id, 30)
			b := browser(client, "Browser 1")

			return b, func() *webtest.Response { return signIn(b, "taylor@example.test", password).AssertStatus(202) }
		},
		"half a confirm": func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response) {
			b, _ := atAAL2(t, client, id)
			client.Travel(stale)
			assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

			return b, func() *webtest.Response {
				return b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
			}
		},
		"a confirm": func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response) {
			b := signedInBrowser(t, client, "Browser 1")

			return b, func() *webtest.Response {
				return b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
			}
		},
		"signing out everywhere else": func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response) {
			b := signedInBrowser(t, client, "Browser 1")

			return b, func() *webtest.Response { return b.DeleteJSON("/user/sessions").AssertOK() }
		},
		"signing out": func(t *testing.T, client *laraveltest.Client, id int64) (*laraveltest.Client, func() *webtest.Response) {
			b := signedInBrowser(t, client, "Browser 1")

			return b, func() *webtest.Response { return b.PostJSON("/logout", nil) }
		},
	}

	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			client := steppingUp(t, quick())
			id := createUser(t, client, "taylor@example.test")
			b, replace := way(t, client, id)
			before := sessionIDAt(t, b.GetJSON("/confirm"))

			after := replace().Cookie(sessionCookie(client))
			if after == nil || after.Value == before {
				t.Fatal("the session kept its ID")
			}
			if record := replacedRecordOf(t, client, before); record["keyring"] != true {
				t.Errorf("the replaced ID was remembered as %v, want as Keyring's", record)
			}
		})
	}
}

func TestARememberCookieDoesntSignInARequestSentBeforeTheSessionGotANewID(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/remember-me", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := auth.Login(r, found, true); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	b.GetJSON("/login").AssertOK()
	remembered := b.PostJSON("/remember-me", nil).AssertNoContent()
	stale := copyOf(t, client, remembered.Cookie(sessionCookie(client)), "Browser 1")
	set := remembered.Cookie("remember_web")
	if set == nil {
		t.Fatal("the sign in set no remember cookie")
	}
	stale.SetCookie(set.Name, cookie.Encrypt(encrypterOf(t, client), set.Name, set.Value))
	token := rememberToken(t, client, id)

	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	// Sent alongside, its session is gone. The remember cookie would sign
	// it in on an ID of its own, which Keyring signs out again, giving the
	// user a new remember token.
	stale.GetJSON("/user/sessions").AssertUnauthorized()
	if after := rememberToken(t, client, id); after != token {
		t.Error("the request sent alongside gave the user a new remember token")
	}
	if ended := loggedOf(t, client, "session_ended"); len(ended) != 0 {
		t.Errorf("the request sent alongside ended a session: %+v", ended)
	}
	if !signedIn(t, b) {
		t.Error("the browser was signed out")
	}
}

// errReplacedDown is the failure of a cache store that can't keep replaced
// session IDs.
var errReplacedDown = errors.New("the cache is down")

// replacedDown is the memory store, but anything to do with a replaced
// session ID fails.
type replacedDown struct {
	*cache.MemoryStore
}

func (s replacedDown) Get(ctx context.Context, key string) ([]byte, error) {
	if strings.Contains(key, "replaced-session") {
		return nil, errReplacedDown
	}

	return s.MemoryStore.Get(ctx, key)
}

func (s replacedDown) Put(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if strings.Contains(key, "replaced-session") {
		return errReplacedDown
	}

	return s.MemoryStore.Put(ctx, key, value, ttl)
}

func (s replacedDown) CompareAndSwap(ctx context.Context, key string, old, value []byte, ttl time.Duration) (bool, error) {
	if strings.Contains(key, "replaced-session") {
		return false, errReplacedDown
	}

	return s.MemoryStore.CompareAndSwap(ctx, key, old, value, ttl)
}

func TestSessionsAreSavedAsLaravelForGoSavesThemWhileTheCacheIsDown(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = replacedDown{cache.NewMemoryStore()}
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	b.GetJSON("/login").AssertOK()

	signIn(b, "taylor@example.test", password).AssertOK()
	if !signedIn(t, b) {
		t.Error("the sign in didn't keep its session")
	}
	client.AssertReported(errReplacedDown)
}

func TestOverlappingRequestsOffLeavesStartSessionAsItIs(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.OverlappingRequests = false
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	before := sessionIDAt(t, b.GetJSON("/confirm").AssertOK())

	// The second saves the session it came with again, and sends its
	// cookie, which signs the browser out, as with Laravel for Go's own.
	_, second := sentTogether(t, client, before, func() *webtest.Response {
		return b.PostJSON("/confirm/password", map[string]any{"password": password})
	})
	second.AssertUnauthorized()
	if second.Cookie(sessionCookie(client)) == nil {
		t.Error("the second sent no session cookie")
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

// encrypterOf is the application's encrypter.
func encrypterOf(t testing.TB, client *laraveltest.Client) *crypt.Encrypter {
	t.Helper()

	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return encrypter
}
