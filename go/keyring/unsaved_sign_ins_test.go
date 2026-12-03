package keyring_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/session"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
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
// the record it moved to: Laravel Go saves the session whatever the
// handler answered.
func TestASignInWhoseRequestFailsOnceItsSessionIsSavedKeepsItsRecord(t *testing.T) {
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
