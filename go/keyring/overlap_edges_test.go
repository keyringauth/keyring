package keyring_test

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// ownStartSession replaces the web group's StartSession with one holding
// store, as Laravel for Go's error for an unknown SESSION_DRIVER suggests for a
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
	parallel(t)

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
	parallel(t)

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

func TestAnOrdinaryCookieSessionIsntReportedAsUnwrapped(t *testing.T) {
	parallel(t)

	var reported atomic.Int32
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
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
	b.GetJSON("/user/sessions").AssertOK()

	if n := reported.Load(); n != 0 {
		t.Errorf("an ordinary cookie session was reported %d times as one Keyring can't wrap", n)
	}
}

func TestARouteThatBlocksTheSessionFailsOnACookieWithNoIDInIt(t *testing.T) {
	parallel(t)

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
	return pausedNextToAuthenticateSession(path, 0, held, release)
}

// pausedAfterAuthenticateSession holds the first request to path just
// after AuthenticateSession has let it through, before its handler, until
// release is closed. It closes held as it holds it.
func pausedAfterAuthenticateSession(path string, held chan<- struct{}, release <-chan struct{}) laraveltest.Option {
	return pausedNextToAuthenticateSession(path, 1, held, release)
}

// pausedNextToAuthenticateSession holds the first request to path in the
// web group, offset places after where AuthenticateSession is (0 just
// ahead of it), until release is closed.
func pausedNextToAuthenticateSession(path string, offset int, held chan<- struct{}, release <-chan struct{}) laraveltest.Option {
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
			m.Web = slices.Insert(m.Web, at+offset, web.Middleware(pause))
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

// recordingStore is a session store that counts what it's asked to
// destroy, since a store that destroyed what it was asked would only lose
// sessions already gone.
type recordingStore struct {
	*session.MemoryStore
	destroyed, others atomic.Int32
}

func (s *recordingStore) Destroy(ctx context.Context, id string) error {
	s.destroyed.Add(1)

	return s.MemoryStore.Destroy(ctx, id)
}

func (s *recordingStore) DestroyOthers(context.Context, string, string) error {
	s.others.Add(1)

	return nil
}

// recording is an application whose sessions are in store, registered by
// name.
func recording(store *recordingStore, with ...laraveltest.Option) []laraveltest.Option {
	return append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"SESSION_DRIVER": "recording"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.SessionStores = map[string]session.Store{"recording": store}
		}),
	}, with...)
}

func TestACopySignedOutOnItsWayDestroysNothing(t *testing.T) {
	store := &recordingStore{MemoryStore: session.NewMemoryStore(time.Hour)}
	held, release := make(chan struct{}), make(chan struct{})
	client := newApp(t, quick(), recording(store, pausedBeforeAuthenticateSession("/user/sessions", held, release))...)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/confirm").AssertOK()

	copied := make(chan *webtest.Response, 1)
	go func() { copied <- b.GetJSON("/user/sessions") }()
	<-held
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
	store.destroyed.Store(0)
	close(release)

	// It invalidates the copy it signs out, which isn't saved: the store
	// isn't asked to destroy the session it came with either.
	(<-copied).AssertUnauthorized()
	if n := store.destroyed.Load(); n != 0 {
		t.Errorf("the copy destroyed %d sessions, want none", n)
	}
}

func TestARequestSentAlongsideDestroysNoOtherSessions(t *testing.T) {
	parallel(t)

	store := &recordingStore{MemoryStore: session.NewMemoryStore(time.Hour)}
	client := newApp(t, quick(), recording(store, webRoutes(func(route *routing.Router) {
		route.Get("/destroy-others", func(r *web.Request) *web.Response {
			r.Session().DestroyOtherSessions("1")

			return web.NoContent()
		})
	}))...)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	opened := b.GetJSON("/login").AssertOK()
	stale := copyOf(t, client, opened.Cookie(sessionCookie(client)), "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()

	// Sent alongside the sign in, it isn't saved, nor does it destroy the
	// user's other sessions, the one the sign in moved the browser to
	// among them.
	stale.GetJSON("/destroy-others").AssertNoContent()
	if n := store.others.Load(); n != 0 {
		t.Errorf("the request sent alongside destroyed the user's other sessions %d times", n)
	}
}

func TestARequestQueuedOnTheSessionLockCountsFromWhenItArrived(t *testing.T) {
	var client *laraveltest.Client
	var ran atomic.Int32
	// Each request to sign in after the first spends six seconds, so the
	// fourth starts its session twelve seconds after the first answered.
	slow := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if r.URL.Path == "/login" && r.Method == "POST" {
			if n := ran.Add(1); n == 2 || n == 3 {
				client.Travel(6 * time.Second)
			}
		}

		return next(r)
	})
	client = newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			at := slices.IndexFunc(m.Web, func(mw web.Middleware) bool {
				_, starts := mw.(middleware.StartSession)

				return starts
			})
			m.Web = slices.Insert(m.Web, at+1, web.Middleware(slow))
		}
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	guest := sessionIDAt(t, b.GetJSON("/login").AssertOK())

	// Four presses at once, queued on the session lock.
	lock := cache.Lock("session:"+guest, time.Minute)
	if held, err := lock.Acquire(client.Context()); err != nil || !held {
		t.Fatalf("the session lock couldn't be taken: %v", err)
	}
	answers := make(chan *webtest.Response, 4)
	for range 4 {
		go func() { answers <- signIn(b, "taylor@example.test", password) }()
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := lock.Release(client.Context()); err != nil {
		t.Fatal(err)
	}

	signedInOnce := 0
	for range 4 {
		res := <-answers
		if res.Status == 200 {
			signedInOnce++

			continue
		}
		// Each was sent before the sign in answered, however long it
		// waited for the lock: none starts a fresh session the browser
		// would be sent, signing it out.
		assertCSRFMismatch(res)
		assertKeptNoCookies(t, client, res)
	}
	if signedInOnce != 1 {
		t.Errorf("four presses signed in %d times, want once", signedInOnce)
	}
	if !signedIn(t, b) {
		t.Error("the browser was signed out")
	}
}

func TestASignOutFollowsTheSessionToTheRecordARequestAlongsideMovedItTo(t *testing.T) {
	sessionDrivers(t, func(t *testing.T, driver laraveltest.Option) {
		held, release := make(chan struct{}), make(chan struct{})
		client := newApp(t, quick(), driver, pausedAfterAuthenticateSession("/logout", held, release))
		createUser(t, client, "taylor@example.test")
		b := signedInBrowser(t, client, "Browser 1")

		// The sign out is let through on the record the session was on,
		// and a sign out everywhere else moves the session to a new one
		// before the sign out ends it.
		signedOut := make(chan *webtest.Response, 1)
		go func() { signedOut <- b.PostJSON("/logout", nil) }()
		<-held
		b.DeleteJSON("/user/sessions").AssertOK()
		moved := carriedOn(t, client)
		close(release)
		(<-signedOut).AssertNoContent()

		if signedIn(t, b) {
			t.Error("the browser is still signed in on the record the session moved to")
		}
		if len(moved) != 1 || endReasonOf(t, client, moved[0]) != "logged_out" {
			t.Errorf("the record the session moved to, %v, didn't end as logged_out", moved)
		}
	})
}

func TestAContestEndsTheRecordRememberMeCarriedOnFromTooAndAnnouncesOnlyWhereItWent(t *testing.T) {
	var announced []keyring.RegisteredSessionEnded
	held, release := make(chan struct{}), make(chan struct{})
	client := newApp(t, quick(), listening(&announced), pausedAfterAuthenticateSession("/confirm/password", held, release))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	cookies := heldAfter(rememberMe(t, b))
	original := sessionRows(t, client)[0].ID
	b.GetJSON("/confirm").AssertOK()

	// The confirm is let through on the record, and someone with the
	// remember cookies carries the session on from it before the confirm
	// moves it: the confirm finds it moved on without it.
	confirmed := make(chan *webtest.Response, 1)
	go func() { confirmed <- b.PostJSON("/confirm/password", map[string]any{"password": password}) }()
	<-held
	lostSession(t, client, cookies, "Somewhere else").GetJSON("/user/sessions").AssertOK()
	carried := carriedOn(t, client)
	close(release)
	<-confirmed

	if len(carried) != 1 || endReasonOf(t, client, carried[0]) != "contested" {
		t.Errorf("the record it was carried on to, %v, didn't end as contested", carried)
	}
	if reason := endReasonOf(t, client, original); reason != "contested" {
		t.Errorf("the record it was carried on from ended for %q, want contested", reason)
	}
	// The record it moved on from carried on where it went, so only that
	// one's end is announced.
	if len(announced) != 1 || announced[0].Reason != "contested" {
		t.Errorf("RegisteredSessionEnded was %+v, want it once, for the contest", announced)
	}
}

func TestASignOutLeavesTheRecordTheSessionMovedToAloneOnceItHasExpired(t *testing.T) {
	held, release := make(chan struct{}), make(chan struct{})
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.Absolute = time.Hour }), pausedAfterAuthenticateSession("/logout", held, release))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	// A sign out everywhere else moves the session to a new record while
	// the sign out waits, and the session's time is up before it carries
	// on: that record is over already, and isn't the sign out's to end.
	signedOut := make(chan *webtest.Response, 1)
	go func() { signedOut <- b.PostJSON("/logout", nil) }()
	<-held
	b.DeleteJSON("/user/sessions").AssertOK()
	moved := carriedOn(t, client)
	client.Travel(time.Hour + time.Second)
	close(release)
	(<-signedOut).AssertNoContent()

	if len(moved) != 1 || endReasonOf(t, client, moved[0]) != "" {
		t.Errorf("the record the session moved to, %v, was ended", moved)
	}
}

func TestAStartSessionOfTheApplicationsOwnKeepsARequestSentAlongsideFromUndoingTheSignIn(t *testing.T) {
	parallel(t)

	var reported atomic.Int32
	client := newApp(t, quick(),
		laraveltest.Env(map[string]string{"SESSION_DRIVER": "memory"}),
		ownStartSession(session.NewMemoryStore(time.Hour), &reported))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	opened := b.GetJSON("/login").AssertOK()
	stale := copyOf(t, client, opened.Cookie(sessionCookie(client)), "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()

	// Its session was destroyed on its way, and Keyring never saw the
	// store asked for it, but it's still the ID the browser sent,
	// remembered as replaced a moment ago: the answer mustn't give the
	// browser a new session and token in place of the signed-in one.
	res := stale.GetJSON("/login").AssertOK()

	assertKeptNoCookies(t, client, res)
}

func TestAPlainIDLeftFromAStoreIsntReportedOrRememberedOnceTheCookieDriverTakesOver(t *testing.T) {
	parallel(t)

	var reported atomic.Int32
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Errors.Report = func(_ context.Context, err error) {
				if errors.Is(err, keyring.ErrStoreUnwatchedForTest) {
					reported.Add(1)
				}
			}
		}))
	createUser(t, client, "taylor@example.test")

	// The application kept its sessions in a store before SESSION_DRIVER
	// became cookie: the browser's cookie is still a plain ID, which the
	// cookie driver gives a fresh session in place of, no store asked.
	left := session.NewID()
	b := browser(client, "Browser 1")
	b.SetCookie(sessionCookie(client), cookie.Encrypt(encrypterOf(t, client), sessionCookie(client), left))
	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON("/user/sessions").AssertOK()

	if n := reported.Load(); n != 0 {
		t.Errorf("the cookie driver was reported %d times as a store Keyring can't wrap", n)
	}
	sum := sha256.Sum256([]byte(left))
	if _, found, _ := cache.Get[map[string]any](client.Context(), "keyring:replaced-session:"+hex.EncodeToString(sum[:])); found {
		t.Error("the plain ID the cookie driver never used was remembered as replaced")
	}
}

func TestAContestedSessionIsntGivenAnotherRememberCookie(t *testing.T) {
	held, release := make(chan struct{}), make(chan struct{})
	client := newApp(t, quick(), pausedAfterAuthenticateSession("/user/sessions", held, release))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	cookies := heldAfter(rememberMe(t, b))

	// The sign out is let through on the record, and someone with the
	// remember cookies carries the session on from it first.
	answered := make(chan *webtest.Response, 1)
	go func() { answered <- b.DeleteJSON("/user/sessions") }()
	<-held
	lostSession(t, client, cookies, "Somewhere else").GetJSON("/confirm")
	if len(carriedOn(t, client)) != 1 {
		t.Error("the session wasn't carried on")
	}
	close(release)

	if set := (<-answered).Cookie("remember_web"); set != nil && set.MaxAge >= 0 {
		t.Errorf("the contested session was given %+v", set)
	}
}

// beginApp begins adding an authenticator app, and is its secret.
func beginApp(b *laraveltest.Client) string {
	res := b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertOK()

	return res.JSON[map[string]any]()["enrollment"].(map[string]any)["secret"].(string)
}

func TestAnEnrollmentBegunWhileASlowerRequestRunsCanStillBeConfirmed(t *testing.T) {
	for _, older := range []bool{false, true} {
		sessionDrivers(t, func(t *testing.T, driver laraveltest.Option) {
			held, release := make(chan struct{}), make(chan struct{})
			client := managingWith(t, []laraveltest.Option{driver, pausedAfterAuthenticateSession("/user/sessions", held, release)})
			createUser(t, client, "taylor@example.test")
			b := signedInBrowser(t, client, "Browser 1")
			if older {
				beginApp(b)
			}

			// Sent first, it saves the session as it was before the
			// enrollment, once the enrollment has been kept in it.
			slow := make(chan *webtest.Response, 1)
			go func() { slow <- b.GetJSON("/user/sessions") }()
			<-held
			secret := beginApp(b)
			close(release)
			(<-slow).AssertOK()

			confirm := map[string]any{"code": codeFor(t, client, secret, 0)}
			b.PostJSON("/user/authenticators/totp/confirm", confirm).AssertOK()
			b.PostJSON("/user/authenticators/totp/confirm", confirm).AssertUnprocessable()
		})
	}
}

// On the memory driver alone: with the cookie driver, an enrollment and a
// step-up together are more than a cookie holds.
func TestAReplacedEnrollmentASlowerRequestPutsBackCantBeConfirmed(t *testing.T) {
	held, release := make(chan struct{}), make(chan struct{})
	client := managingWith(t, []laraveltest.Option{pausedAfterAuthenticateSession("/user/sessions", held, release)})
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	first := beginApp(b)

	slow := make(chan *webtest.Response, 1)
	go func() { slow <- b.GetJSON("/user/sessions") }()
	<-held
	beginApp(b)
	close(release)
	(<-slow).AssertOK()

	// The step-up gives the session a new ID, and with it only what the
	// session itself holds: the first one.
	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, first, 0)}).
		AssertUnprocessable().AssertJSONPath("reason", "expired")
}

func TestTheNewestEnrollmentCountsWhenTheCacheHasAnOlderOne(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	sum := sha1.Sum([]byte(sessionIDAt(t, b.GetJSON("/user/sessions").AssertOK()) + "|totp"))
	key := "keyring:enrollment:" + hex.EncodeToString(sum[:])

	beginApp(b)
	older, ok, err := cache.Get[string](client.Context(), key)
	if err != nil || !ok {
		t.Fatalf("the cache has no enrollment: %v", err)
	}
	client.Travel(time.Second)
	secret := beginApp(b)

	// As a store that failed over to another one meanwhile has it.
	if err := cache.Put(client.Context(), key, older, time.Minute); err != nil {
		t.Fatal(err)
	}

	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()
}
