package keyring_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// sessionIDAt is the ID of the session a request was answered on.
func sessionIDAt(t testing.TB, res *webtest.Response) string {
	t.Helper()

	if res.Request == nil || !res.Request.HasSession() {
		t.Fatal("the request had no session")
	}

	return res.Request.Session().ID()
}

// holdSessionLock takes the lock on the session with this ID, as another
// request on it holds it, until the test ends.
func holdSessionLock(t testing.TB, client *laraveltest.Client, id string) {
	t.Helper()

	lock := cache.Lock(client.Context(), "session:"+id, time.Minute)
	held, err := lock.Acquire(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("the session lock is held already")
	}
	t.Cleanup(func() { _, _ = lock.Release(context.Background()) })
}

// assertWaitedForTheSessionLock checks a request waited for the session
// lock, then failed with a server error: not the 423 Laravel for Go answers its
// own lock timeout with, which a Keyring client reads as a step-up.
func assertWaitedForTheSessionLock(t testing.TB, send func() *webtest.Response) {
	t.Helper()

	started := time.Now()
	send().AssertStatus(500)
	if waited := time.Since(started); waited < 300*time.Millisecond {
		t.Errorf("it waited %s for the session lock, want 300ms", waited)
	}
}

func TestSigningInWaitsForTheSessionLock(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/login").AssertOK()))

	assertWaitedForTheSessionLock(t, func() *webtest.Response { return signIn(b, "taylor@example.test", password) })
}

func TestBothConfirmPagesWaitForTheSessionLock(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/user/sessions").AssertOK()))

	assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.GetJSON("/confirm") })
	assertWaitedForTheSessionLock(t, func() *webtest.Response {
		return b.PostJSON("/confirm/password", map[string]any{"password": password})
	})
}

// counting is a route that blocks the session and counts its requests in
// it, reading the count, waiting a little, then writing it back one up.
func counting(route *routing.Router) {
	route.Post("/count", func(r *web.Request) *web.Response {
		count, _ := r.Session().Value[string]("count")
		n, _ := strconv.Atoi(count)
		time.Sleep(100 * time.Millisecond)
		r.Session().Put("count", strconv.Itoa(n+1))

		return web.NoContent()
	}).Middleware(keyring.BlockSession{})
	route.Get("/count", func(r *web.Request) *web.Response {
		count, _ := r.Session().Value[string]("count")

		return web.Text(count)
	})
	route.Post("/slow", func(r *web.Request) *web.Response {
		time.Sleep(200 * time.Millisecond)

		return web.NoContent()
	}).Middleware(keyring.BlockSession{})
}

func TestTheSessionIsReadOnlyOnceTheLockIsTaken(t *testing.T) {
	client := newApp(t, quick(), webRoutes(counting))
	b := browser(client, "Browser 1")
	b.GetJSON("/count").AssertOK()

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { b.PostJSON("/count", nil).AssertNoContent() })
	}
	wg.Wait()

	// The second read the session once the first had saved it. With the
	// lock taken after the session started, both read none and wrote 1.
	if count := b.GetJSON("/count").AssertOK().Body; count != "2" {
		t.Errorf("the session counted %q requests, want 2", count)
	}
}

func TestTwoSessionsDontWaitForEachOthersLock(t *testing.T) {
	client := newApp(t, quick(), webRoutes(counting))
	first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
	first.GetJSON("/count").AssertOK()
	second.GetJSON("/count").AssertOK()

	started := time.Now()
	var wg sync.WaitGroup
	for _, b := range []*laraveltest.Client{first, second} {
		wg.Go(func() { b.PostJSON("/slow", nil).AssertNoContent() })
	}
	wg.Wait()

	if took := time.Since(started); took >= 400*time.Millisecond {
		t.Errorf("two sessions took %s between them, as if they took turns", took)
	}
}

func TestTheLockIsKeyedOnTheSessionIDWhicheverDriverKeepsIt(t *testing.T) {
	for _, driver := range []string{"memory", "cookie"} {
		t.Run(driver, func(t *testing.T) {
			keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
			client := newApp(t, quick(), webRoutes(counting), laraveltest.Env(map[string]string{"SESSION_DRIVER": driver}))
			b := browser(client, "Browser 1")
			holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/count").AssertOK()))

			assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.PostJSON("/slow", nil) })
		})
	}
}

// errReleaseFailed is the failure of failingRelease's store.
var errReleaseFailed = errors.New("the cache couldn't let go of the lock")

// failingRelease is the memory store, but letting go of a session lock
// fails.
type failingRelease struct {
	*cache.MemoryStore
}

func (s failingRelease) ReleaseLock(ctx context.Context, name, owner string) (bool, error) {
	if strings.Contains(name, "session:") {
		return false, errReleaseFailed
	}

	return s.MemoryStore.ReleaseLock(ctx, name, owner)
}

func TestARouteThatRanKeepsItsAnswerWhenTheSessionLockCantBeLetGo(t *testing.T) {
	var ran atomic.Bool
	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/blocking", func(r *web.Request) *web.Response {
			ran.Store(true)

			return web.Text("done")
		}).Middleware(keyring.BlockSession{})
	}), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = failingRelease{cache.NewMemoryStore()}
	}))
	b := browser(client, "Browser 1")
	b.GetJSON("/login").AssertOK()

	// What the route did is done, so its answer stands, and the failure is
	// reported.
	if answer := b.PostJSON("/blocking", nil).AssertOK().Body; answer != "done" {
		t.Errorf("the route answered %q, want its own answer", answer)
	}
	if !ran.Load() {
		t.Error("the route didn't run")
	}
	client.AssertReported(errReleaseFailed)
}

// errAnswerLost is the failure of lostLockAnswer's store.
var errAnswerLost = errors.New("the cache took the lock but lost its answer")

// cancelRequestKey carries the request's own cancel func, for
// lostLockAnswer to end the request with as it takes the session lock.
type cancelRequestKey struct{}

// lostLockAnswer is the memory store, but taking a session lock takes it
// and then fails, as modernc.org/sqlite reports context.Canceled for an
// insert that committed as the request's context ended. A request carrying
// a cancel func under cancelRequestKey is cancelled first, and the lock
// fails only when the store was handed the cancelled context. While failing
// is set, every try for a session lock fails, whether it took the lock or
// not.
type lostLockAnswer struct {
	*cache.MemoryStore
	failing *atomic.Bool
}

func (s lostLockAnswer) AcquireLock(ctx context.Context, name, owner string, ttl time.Duration) (bool, error) {
	if !strings.Contains(name, "session:") {
		return s.MemoryStore.AcquireLock(ctx, name, owner, ttl)
	}
	if cancel, cancels := ctx.Value(cancelRequestKey{}).(context.CancelFunc); cancels {
		cancel()
	}
	held, err := s.MemoryStore.AcquireLock(ctx, name, owner, ttl)
	if err != nil {
		return held, err
	}
	if s.failing != nil && s.failing.Load() {
		return held, errAnswerLost
	}

	return held, ctx.Err()
}

// blocking is a route that blocks the session and notes it ran.
func blocking(ran *atomic.Bool) func(route *routing.Router) {
	return func(route *routing.Router) {
		route.Post("/blocking", func(r *web.Request) *web.Response {
			ran.Store(true)

			return web.NoContent()
		}).Middleware(keyring.BlockSession{})
	}
}

// failing is a flag for lostLockAnswer, set or not.
func failing(set bool) *atomic.Bool {
	var flag atomic.Bool
	flag.Store(set)

	return &flag
}

func TestAClientThatGoesAwayAsTheSessionLockIsTakenDoesntLeaveItHeld(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	var ran atomic.Bool
	client := newApp(t, quick(), webRoutes(blocking(&ran)), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = lostLockAnswer{MemoryStore: cache.NewMemoryStore()}
	}))
	b := browser(client, "Browser 1")
	b.GetJSON("/login").AssertOK()

	// The browser goes away as its request takes the lock: the page it
	// asked from navigated away.
	b.WithContext(func(ctx context.Context) context.Context {
		ctx, cancel := context.WithCancel(ctx)

		return context.WithValue(ctx, cancelRequestKey{}, cancel)
	}).PostJSON("/blocking", nil)

	// Its next request takes the lock, rather than waiting out one nothing
	// will let go of and failing.
	b.PostJSON("/blocking", nil).AssertNoContent()
}

func TestASessionLockTheStoreFailedToConfirmIsLetGo(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	var ran atomic.Bool
	client := newApp(t, quick(), webRoutes(blocking(&ran)), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = lostLockAnswer{MemoryStore: cache.NewMemoryStore(), failing: failing(true)}
	}))
	b := browser(client, "Browser 1")
	id := sessionIDAt(t, b.GetJSON("/login").AssertOK())

	b.PostJSON("/blocking", nil).AssertStatus(500)
	if ran.Load() {
		t.Error("the route ran though the lock wasn't confirmed")
	}
	client.AssertReported(errAnswerLost)
	// The lock the store took is let go, so the session's next request
	// needn't wait for it to expire.
	if held, _ := cache.Lock(client.Context(), "session:"+id, time.Minute).IsLocked(client.Context()); held {
		t.Error("the session lock is still held")
	}
}

func TestAFailedTryLeavesAnotherRequestsSessionLockAlone(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	var ran atomic.Bool
	fails := failing(false)
	client := newApp(t, quick(), webRoutes(blocking(&ran)), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = lostLockAnswer{MemoryStore: cache.NewMemoryStore(), failing: fails}
	}))
	b := browser(client, "Browser 1")
	id := sessionIDAt(t, b.GetJSON("/login").AssertOK())
	holdSessionLock(t, client, id)
	fails.Store(true)

	b.PostJSON("/blocking", nil).AssertStatus(500)
	if ran.Load() {
		t.Error("the route ran alongside the request holding the lock")
	}
	// The failed try let go of its own lock only, which it never held.
	if held, _ := cache.Lock(client.Context(), "session:"+id, time.Minute).IsLocked(client.Context()); !held {
		t.Error("the other request's session lock was let go")
	}
}

func TestAClientThatGoesAwayWhileWaitingForTheSessionLockStopsWaiting(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 5*time.Second)
	var ran atomic.Bool
	client := newApp(t, quick(), webRoutes(blocking(&ran)))
	b := browser(client, "Browser 1")
	holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/login").AssertOK()))

	started := time.Now()
	b.WithContext(func(ctx context.Context) context.Context {
		ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		t.Cleanup(cancel)

		return ctx
	}).PostJSON("/blocking", nil)
	if waited := time.Since(started); waited >= 2*time.Second {
		t.Errorf("the request waited %s for the session lock once its client had gone", waited)
	}
	if ran.Load() {
		t.Error("the route ran for a client that had gone")
	}
}

func TestARouteThatBlocksTheSessionFailsWhereNothingTakesTheLock(t *testing.T) {
	var ran atomic.Bool
	client := newApp(t, quick(), apiRoutes(func(route *routing.Router) {
		route.Post("/blocking", func(r *web.Request) *web.Response {
			ran.Store(true)

			return web.NoContent()
		}).Middleware(keyring.BlockSession{})
	}))

	client.PostJSON("/api/blocking", nil).AssertStatus(500)
	if ran.Load() {
		t.Error("the route ran without the session lock")
	}
	client.AssertReported(keyring.ErrNoSessionLockForTest)
}

// failingOwnerRelease is the memory store, but letting go of the lock on a
// user's sessions reports a failure, though it lets go, so the next change
// needn't wait for it to expire.
type failingOwnerRelease struct {
	*cache.MemoryStore
}

func (s failingOwnerRelease) ReleaseLock(ctx context.Context, name, owner string) (bool, error) {
	if strings.Contains(name, "keyring:sessions:") {
		_, _ = s.MemoryStore.ReleaseLock(ctx, name, owner)

		return false, errReleaseFailed
	}

	return s.MemoryStore.ReleaseLock(ctx, name, owner)
}

func TestAChangeToTheUsersSessionsStandsWhenTheirLockCantBeLetGo(t *testing.T) {
	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = failingOwnerRelease{cache.NewMemoryStore()}
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// The sign in is done, and so is the confirm's move to a new record:
	// both answer as they would, and the failures are reported.
	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
	if !signedIn(t, b) {
		t.Error("the browser isn't signed in")
	}
	if open := carriedOn(t, client); len(open) != 1 {
		t.Errorf("the open records are %v, want the one the confirm moved the session to", open)
	}
	client.AssertReported(errReleaseFailed)
}

// lostOwnerLockAnswer is the memory store, but the first time it takes the
// lock on a user's sessions it fails after taking it, as lostLockAnswer
// does for the session lock.
type lostOwnerLockAnswer struct {
	*cache.MemoryStore
	lost *atomic.Bool
}

func (s lostOwnerLockAnswer) AcquireLock(ctx context.Context, name, owner string, ttl time.Duration) (bool, error) {
	held, err := s.MemoryStore.AcquireLock(ctx, name, owner, ttl)
	if err == nil && strings.Contains(name, "keyring:sessions:") && s.lost.CompareAndSwap(false, true) {
		return held, errAnswerLost
	}

	return held, err
}

func TestALockOnTheUsersSessionsTheStoreFailedToConfirmIsLetGo(t *testing.T) {
	keyring.WaitForOwnerForTest(t.Cleanup, 300*time.Millisecond)
	var lost atomic.Bool
	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = lostOwnerLockAnswer{MemoryStore: cache.NewMemoryStore(), lost: &lost}
	}))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertStatus(500)
	if !lost.Load() {
		t.Fatal("the sign in didn't take the lock on the user's sessions")
	}

	// The lock the store took is let go, so the next sign in needn't wait
	// for it to expire.
	started := time.Now()
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()
	if waited := time.Since(started); waited >= 300*time.Millisecond {
		t.Errorf("the next sign in waited %s for the lock on the user's sessions", waited)
	}
}
