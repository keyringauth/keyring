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

	"github.com/keyringphp/keyring/go/keyring"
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
// lock, then failed with a server error: not the 423 Laravel Go answers its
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
