package keyring_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/session"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
)

// ownStartSession replaces the web group's StartSession with one holding
// store, as Laravel Go's error for an unknown SESSION_DRIVER suggests for a
// store of the application's own, and counts the times errStoreUnwatched
// is reported.
func ownStartSession(store session.Store, reported *atomic.Int32) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Replace(middleware.StartSession{Store: store})
		}
		options.Errors.Report = func(_ context.Context, err error) {
			if errors.Is(err, keyring.ErrStoreUnwatchedForTest) {
				reported.Add(1)
			}
		}
	})
}

func TestAStartSessionOfTheApplicationsOwnKeepsTheSessionLockAndIsReported(t *testing.T) {
	for _, driver := range []string{"cookie", "memory"} {
		t.Run(driver, func(t *testing.T) {
			keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
			var reported atomic.Int32
			client := newApp(t, quick(), webRoutes(counting),
				laraveltest.Env(map[string]string{"SESSION_DRIVER": driver}),
				ownStartSession(session.NewMemoryStore(time.Hour), &reported))
			b := browser(client, "Browser 1")
			id := sessionIDAt(t, b.GetJSON("/count").AssertOK())
			b.GetJSON("/count").AssertOK()

			// Its cookie is the ID itself, whatever SESSION_DRIVER says: with
			// cookie, read as the cookie driver's payload, it gave no ID, and
			// the route ran without the lock.
			holdSessionLock(t, client, id)
			assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.PostJSON("/slow", nil) })

			// Keyring can't wrap its store, which is said once.
			if n := reported.Load(); n != 1 {
				t.Errorf("the store Keyring can't wrap was reported %d times, want once", n)
			}
		})
	}
}

func TestAStartSessionOfTheApplicationsOwnStillRemembersReplacedIDs(t *testing.T) {
	var reported atomic.Int32
	client := newApp(t, quick(),
		laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}),
		ownStartSession(session.NewMemoryStore(time.Hour), &reported))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	guest := sessionIDAt(t, b.GetJSON("/login").AssertOK())
	signIn(b, "taylor@example.test", password).AssertOK()

	if record := replacedRecordOf(t, client, guest); record["keyring"] != true {
		t.Errorf("the replaced ID was remembered as %v, want as Keyring's", record)
	}
}

func TestAStoreRegisteredByNameIsntReportedAsUnwrapped(t *testing.T) {
	var reported atomic.Int32
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "kept"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.SessionStores = map[string]session.Store{"kept": session.NewMemoryStore(time.Hour)}
			options.Errors.Report = func(_ context.Context, err error) {
				if errors.Is(err, keyring.ErrStoreUnwatchedForTest) {
					reported.Add(1)
				}
			}
		}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	b.GetJSON("/login").AssertOK()
	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON("/user/sessions").AssertOK()

	if n := reported.Load(); n != 0 {
		t.Errorf("a store registered by name was reported %d times as one Keyring can't wrap", n)
	}
}

func TestARouteThatBlocksTheSessionFailsOnACookieWithNoIDInIt(t *testing.T) {
	client := newApp(t, quick(), webRoutes(counting))
	b := browser(client, "Browser 1")
	b.SetCookie(sessionCookie(client), cookie.Encrypt(encrypterOf(t, client), sessionCookie(client), "not a session"))

	// StartSession gives it a new ID, but Keyring can't know a cookie it
	// can't read will get one, so it doesn't run the route unlocked.
	b.PostJSON("/slow", nil).AssertStatus(500)
	client.AssertReported(keyring.ErrNoSessionLockForTest)
}

// pausedBeforeAuthenticateSession holds a request for path in the web
// group, after its session started and just ahead of AuthenticateSession,
// until release is closed. It closes held as it holds it.
func pausedBeforeAuthenticateSession(path string, held chan<- struct{}, release <-chan struct{}) laraveltest.Option {
	var once sync.Once
	pause := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if r.URL.Path == path {
			once.Do(func() {
				close(held)
				<-release
			})
		}

		return next(r)
	})

	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			at := slices.IndexFunc(m.Web, func(mw web.Middleware) bool {
				_, authenticates := mw.(keyring.AuthenticateSession[user])

				return authenticates
			})
			m.Web = slices.Insert(m.Web, at, web.Middleware(pause))
		}
	})
}

func TestACopyThatStartedBeforeTheIDWasRememberedIsSignedOutAlone(t *testing.T) {
	sessionDrivers(t, func(t *testing.T, driver laraveltest.Option) {
		held, release := make(chan struct{}), make(chan struct{})
		client := newApp(t, quick(), driver, pausedBeforeAuthenticateSession("/user/sessions", held, release))
		id := createUser(t, client, "taylor@example.test")
		b := signedInBrowser(t, client, "Browser 1")
		b.GetJSON("/confirm").AssertOK()
		token := rememberToken(t, client, id)

		// Sent first, it started on the session before the confirm gave it a
		// new ID, and reaches AuthenticateSession after: its record has
		// moved on.
		copied := make(chan *webtest.Response, 1)
		go func() { copied <- b.GetJSON("/user/sessions") }()
		<-held
		b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
		close(release)
		alongside := <-copied

		// Only that copy is signed out: the user keeps their remember token,
		// which auth.Logout would replace, signing out their other
		// remembered browsers.
		alongside.AssertUnauthorized()
		assertKeptNoCookies(t, client, alongside)
		if after := rememberToken(t, client, id); after != token {
			t.Error("the copy gave the user a new remember token, signing out their remembered browsers")
		}
		if !signedIn(t, b) {
			t.Error("the browser was signed out")
		}
	})
}
