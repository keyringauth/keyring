package keyring_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// failingStore is a session store that can't write while failing is set,
// as a database or Redis that went away would.
type failingStore struct {
	session.Store
	failing *atomic.Bool
}

func (s failingStore) Write(ctx context.Context, id string, payload []byte, write session.Write) error {
	if s.failing.Load() {
		return errors.New("the session store went away")
	}

	return s.Store.Write(ctx, id, payload, write)
}

// failingSessions keeps sessions in a store that can't write while failing
// is set.
func failingSessions(failing *atomic.Bool) []laraveltest.Option {
	return []laraveltest.Option{
		laraveltest.Env(map[string]string{"SESSION_DRIVER": "failing"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.SessionStores = map[string]session.Store{"failing": failingStore{session.NewMemoryStore(time.Hour), failing}}
		}),
	}
}

func TestASignInWhoseSessionCantBeSavedEndsItsRecord(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	var failing atomic.Bool
	client := newApp(t, quick(), append(failingSessions(&failing), announcements(&announced))...)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	failing.Store(true)
	signIn(b, "taylor@example.test", password).AssertStatus(500)
	failing.Store(false)

	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].RevokedAt == nil || orNil(rows[0].EndReason) != "revoked" || rows[0].AnnouncedAt == nil {
		t.Fatalf("the sign in's records are %+v, want its one ended as revoked and announced", rows)
	}
	if len(announced) != 1 || announced[0].Reason != "revoked" {
		t.Errorf("the failed sign in announced %+v", announced)
	}
	if signedIn(t, b) {
		t.Error("the browser is signed in")
	}
}

func TestASessionMovedByARequestWhoseSessionCantBeSavedEndsItsNewRecord(t *testing.T) {
	parallel(t)

	var failing atomic.Bool
	client := newApp(t, quick(), failingSessions(&failing)...)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")

	failing.Store(true)
	b.DeleteJSON("/user/sessions").AssertStatus(500)
	failing.Store(false)

	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Errorf("record %s is still open after the session moved to it couldn't be saved", row.ID)
		}
	}
}

// A request that fails once its session is saved leaves the browser on
// the record it moved to: Laravel for Go saves the session whatever the
// handler answered.
func TestASignInWhoseRequestFailsOnceItsSessionIsSavedKeepsItsRecord(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				res := next(r)
				if r.Method == "POST" && r.URL.Path == "/login" {
					return web.Fail(errors.New("the page broke"))
				}

				return res
			}))
		}
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertStatus(500)

	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].RevokedAt != nil {
		t.Errorf("the records are %+v, want the sign in's left open", rows)
	}
	if !signedIn(t, b) {
		t.Error("the browser isn't signed in")
	}
}

func TestARequestWhoseSessionCantBeSavedWithoutASignInEndsNothing(t *testing.T) {
	parallel(t)

	var failing atomic.Bool
	client := newApp(t, quick(), failingSessions(&failing)...)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	failing.Store(true)
	b.GetJSON("/user/sessions").AssertStatus(500)
	failing.Store(false)

	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].RevokedAt != nil {
		t.Errorf("the records are %+v, want the session's left open", rows)
	}
}

// signingInThen is a route at path that signs taylor@example.test in, as a
// sign in Keyring completes does, then answers with then.
func signingInThen(path string, then func(r *web.Request) *web.Response) laraveltest.Option {
	return webRoutes(func(route *routing.Router) {
		route.Get(path, func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, found); err != nil {
				return web.Fail(err)
			}

			return then(r)
		}).Middleware(keyring.BlockSession{})
	})
}

// A panic is answered as a 500 by the layer it happens in (Laravel for Go's
// Handler.Respond), so StartSession saves the session as for any 5xx: the
// browser stays on the record it signed in on. Once the session can't be
// saved, the record is ended, as for any other failure.
func TestASignInWhoseRequestPanicsIsTreatedAsAnyOther5xx(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	var failing atomic.Bool
	client := newApp(t, quick(), append(failingSessions(&failing), announcements(&announced),
		signingInThen("/sign-in-then-panic", func(*web.Request) *web.Response {
			panic("the page broke")
		}))...)
	createUser(t, client, "taylor@example.test")
	saved := browser(client, "Browser 1")

	saved.GetJSON("/sign-in-then-panic").AssertStatus(500)

	if open := openRecords(t, client); len(open) != 1 || !signedIn(t, saved) {
		t.Fatalf("after a panic whose session was saved %d records are open, want the browser on its one", len(open))
	}

	unsaved := browser(client, "Browser 2")
	failing.Store(true)
	unsaved.GetJSON("/sign-in-then-panic").AssertStatus(500)
	failing.Store(false)

	if rows, open := sessionRows(t, client), openRecords(t, client); len(rows) != 2 || len(open) != 1 {
		t.Errorf("the records are %+v, want the unsaved sign in's ended", rows)
	}
	if len(announced) != 1 || announced[0].Reason != "revoked" {
		t.Errorf("the panics announced %+v, want the unsaved sign in's record", announced)
	}
	if signedIn(t, unsaved) {
		t.Error("the browser whose session wasn't saved is signed in")
	}
}

// hangUpKey is where a test's request keeps what cancels its context, as
// a client hanging up does.
type hangUpKey struct{}

// A client that hung up has cancelled the request's context by the time
// its session fails to save: the record is ended all the same.
func TestAnUnsavedSignInEndsItsRecordThoughTheClientHungUp(t *testing.T) {
	parallel(t)

	var failing atomic.Bool
	client := newApp(t, quick(), append(failingSessions(&failing),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
				m.Global.Prepend(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
					ctx, cancel := context.WithCancel(r.Context())
					defer cancel()

					return next(r.WithContext(context.WithValue(ctx, hangUpKey{}, cancel)))
				}))
			}
		}),
		signingInThen("/sign-in-then-hang-up", func(r *web.Request) *web.Response {
			r.Value(hangUpKey{}).(context.CancelFunc)()

			return web.NoContent()
		}))...)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	failing.Store(true)
	b.GetJSON("/sign-in-then-hang-up").AssertStatus(500)
	failing.Store(false)

	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].RevokedAt == nil {
		t.Errorf("the sign in's records are %+v, want its one ended", rows)
	}
}
