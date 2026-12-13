package keyring_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

func TestSigningOutEverywhereElseTwiceAtOnceKeepsTheSessionTheFirstMovedTo(t *testing.T) {
	doubleClick(t, newApp(t, quick()), func(res *webtest.Response) { assertCSRFMismatch(res) })
}

// On PostgreSQL, RefreshDatabase's one transaction has the second click's
// queries wait for the first's, which hides the race, so it's run again
// with each request on a connection of its own.
func TestSigningOutEverywhereElseTwiceAtOnceOnPostgreSQL(t *testing.T) {
	client, _ := sharedApp(t, quick())
	doubleClick(t, client, func(res *webtest.Response) { assertCSRFMismatch(res) })
}

// doubleClick signs out everywhere else twice at once from one browser,
// whose second answer want checks.
func doubleClick(t *testing.T, client *laraveltest.Client, want func(*webtest.Response)) {
	t.Helper()

	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")

	// A double click: the second is sent while the first is signing the
	// others out, with the same session.
	second := make(chan *webtest.Response, 1)
	var clicked atomic.Bool
	keyring.OnRevokingFoundForTest(t.Cleanup, func(context.Context) {
		if clicked.Swap(true) {
			return
		}
		go func() { second <- b.DeleteJSON("/user/sessions") }()
		time.Sleep(300 * time.Millisecond)
	})

	b.DeleteJSON("/user/sessions").AssertOK()
	again := <-second

	// The second waited for the first to finish, then found the session it
	// came with moved to a new ID: it changes nothing, and its answer, which
	// arrives last, leaves the browser on the session the first moved to.
	// On a session store its session is gone, and the token its request
	// held with it (ValidateCSRFToken's 403, PHP's 419); the cookie
	// driver's copy is signed out, as its record has moved on. Without the lock it ends the record
	// the first moved the session to, as it still holds the old record's
	// ID; without Keyring's StartSession watch its answer sets the old
	// session's cookie again, signing the browser out and leaving that
	// record open with no one on it.
	want(again)
	assertKeptNoCookies(t, client, again)
	if !signedIn(t, b) {
		t.Error("the browser was signed out")
	}
	if signedIn(t, other) {
		t.Error("the other browser is still signed in")
	}
	if open := openRecords(t, client); len(open) != 1 {
		t.Errorf("the double click left %d sessions open, want the browser's alone", len(open))
	}
	if contested := loggedOf(t, client, "session_contested"); len(contested) != 0 {
		t.Errorf("the double click was logged as a contest: %+v", contested)
	}
}

func TestTheSessionLockKeepsRequestsWithOneSessionApart(t *testing.T) {
	var running, overlapped atomic.Int32
	slow := func(r *web.Request) *web.Response {
		if running.Add(1) > 1 {
			overlapped.Store(1)
		}
		time.Sleep(100 * time.Millisecond)
		running.Add(-1)

		return web.NoContent()
	}
	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/blocking", slow).Middleware(keyring.BlockSession{})
		route.Post("/free", slow)
	}))
	b := browser(client, "Browser 1")
	b.PostJSON("/free", nil).AssertNoContent()

	at := func(path string) bool {
		running.Store(0)
		overlapped.Store(0)
		done := make(chan struct{})
		for range 2 {
			go func() {
				b.PostJSON(path, nil).AssertNoContent()
				done <- struct{}{}
			}()
		}
		<-done
		<-done

		return overlapped.Load() == 1
	}

	if at("/blocking") {
		t.Error("two requests with one session ran at once on a route that blocks")
	}
	if !at("/free") {
		t.Error("two requests with one session took turns on a route that doesn't block")
	}
}
