package keyringtest_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

// Setups that break one guarantee each, and the check that catches it.

// failsSaying fails the test unless the outcome failed with a message
// that says says.
func failsSaying(t *testing.T, name string, outcome keyringtest.Outcome, says string) {
	t.Helper()

	if outcome.Status != keyringtest.Failed || !strings.Contains(outcome.Message, says) {
		t.Errorf("%s: %+v, want it failed saying %q", name, outcome, says)
	}
}

// passes fails the test unless the outcome passed.
func passes(t *testing.T, name string, outcome keyringtest.Outcome) {
	t.Helper()

	if outcome.Status != keyringtest.Passed {
		t.Errorf("%s: %+v, want it passed", name, outcome)
	}
}

// answering has the application answer method path itself, ahead of
// Keyring, wherever answer gives a response; nil passes the request on.
func answering(method, path string, answer func(r *web.Request) *web.Response) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		before := options.Middleware
		options.Middleware = func(m *laravel.Middleware, cfg *config.Config) {
			if before != nil {
				before(m, cfg)
			}
			m.Global.Prepend(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				if r.Method == method && r.URL.Path == path {
					if res := answer(r); res != nil {
						return res
					}
				}

				return next(r)
			}))
		}
	})
}

// withBareRoutes adds bare routes of the application's own.
func withBareRoutes(routes func(route *routing.Router)) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			routes(route)
		}
	})
}

func TestAPasswordThatDoesntSignInFailsTheSignInCheck(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() })
	c.Password = "not-what-the-users-have"

	failsSaying(t, "the wrong password", check(t, c, keyringtest.SignsInWithAPasswordOrAsksForMore), "answered 422")

	c = conformance(func() *keyring.Keyring[user] { return keyring.New[user]() },
		answering("POST", "/login", func(*web.Request) *web.Response { return web.JSON(map[string]any{"two_factor": false}) }))
	failsSaying(t, "a 200 that signs nobody in", check(t, c, keyringtest.SignsInWithAPasswordOrAsksForMore), "the browser isn't signed in")
}

func TestSayingWhichAccountsExistFailsTheSameErrorCheck(t *testing.T) {
	// The application looks the address up before Keyring does.
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() },
		answering("POST", "/login", func(r *web.Request) *web.Response {
			input, _ := r.Bind[map[string]any]()
			if known, _ := db.Table("users").Where("email", "=", input["email"]).Exists(r); known {
				return nil
			}

			return web.Fail(&web.InputError{Fields: validation.Errors{{Field: "email", Messages: []string{"We can't find an account with that address."}}}})
		}))

	failsSaying(t, "a lookup first", check(t, c, keyringtest.GivesTheSameErrorForWrongPasswordsAndUnknownAccounts), "must not reveal which accounts exist")
}

func TestAFactorThatCantBeginFailsTheEnrollingCheck(t *testing.T) {
	c := conformance(func() *keyring.Keyring[guarded] {
		return everything[guarded]().AddCodeFactor(keyring.CodeFactor[guarded]{Key: "text", DefaultName: "Text message", Sender: texts[guarded]{fails: true}})
	})

	failsSaying(t, "a sender that fails", check(t, c, keyringtest.LetsEveryEnrollableFactorBeginEnrolling), "text answered 500")
}

func TestEveryFactorBeginsEnrollingUnderTheDefaultFormsLimit(t *testing.T) {
	// The default, the PHP package's keyring limiter, which everything
	// turns off.
	const forms = 6
	c := conformance(func() *keyring.Keyring[guarded] {
		k := everything[guarded](func(cfg *keyring.Config) { cfg.Limits.Forms = forms })
		// More factors than the limit lets one user press for in a minute.
		for _, key := range []string{"text-1", "text-2", "text-3", "text-4", "text-5", "text-6"} {
			k.AddCodeFactor(keyring.CodeFactor[guarded]{Key: key, DefaultName: "Text message", Sender: texts[guarded]{}})
		}

		return k
	})

	passes(t, "more factors than Forms", check(t, c, keyringtest.LetsEveryEnrollableFactorBeginEnrolling))
}

func TestASignOutThatEndsNothingFailsTheSessionChecks(t *testing.T) {
	// The application answers the sign out itself, and forgets to.
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() },
		answering("POST", "/logout", func(*web.Request) *web.Response { return web.NoContent() }))

	failsSaying(t, "revoking", check(t, c, keyringtest.RevokesTheSessionOnSignOut), "should revoke the registered session")
	failsSaying(t, "announcing", check(t, c, keyringtest.AnnouncesEachSessionThatEnds), "announced 0 times")
}

func TestWithoutKeyringsSessionMiddlewareTheSessionChecksFail(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] {
		return keyring.New[user](func(cfg *keyring.Config) { cfg.Sessions.Middleware = false })
	})

	failsSaying(t, "revoking", check(t, c, keyringtest.RevokesTheSessionOnSignOut), "Signed-in sessions should be registered")
	failsSaying(t, "announcing", check(t, c, keyringtest.AnnouncesEachSessionThatEnds), "Signed-in sessions should be registered")
	failsSaying(t, "the routes", check(t, c, keyringtest.ChecksTheSessionOnEverySignedInRoute), "No route runs Keyring's AuthenticateSession")
}

func TestMissingAnnouncementColumnsFailTheirCheck(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() })
	app := c.App
	c.App = func(t testing.TB) *laraveltest.Client {
		client := app(t)
		if _, err := db.Exec(client.Context(), "alter table keyring_sessions drop column announce_after"); err != nil {
			t.Fatal(err)
		}
		// On MySQL, ALTER TABLE implicitly commits, so restore the column
		// for subsequent tests sharing RefreshDatabase's database.
		if dialect := db.From(client.Context()).Dialect(); dialect == db.MySQL || dialect == db.MariaDB {
			pool := db.From(client.Context()).Pool()
			t.Cleanup(func() {
				_, _ = pool.ExecContext(context.Background(), "alter table keyring_sessions add announce_after int unsigned null")
			})
		}

		return client
	}

	failsSaying(t, "a dropped column", check(t, c, keyringtest.CanNoteWhichEndedSessionsWereAnnounced), "run Keyring's migrations")
}

func TestARouteWithTheGuardButNoSessionCheckFails(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() },
		withBareRoutes(func(route *routing.Router) {
			route.Middleware(auth.Session[user]{}).Get("/own-guard", noContent)
		}))

	failsSaying(t, "auth.Session alone", check(t, c, keyringtest.ChecksTheSessionOnEverySignedInRoute), "/own-guard")
}

func TestAnApplicationThatGuardsChangesItselfSaysHow(t *testing.T) {
	c := conformance(func() *keyring.Keyring[unguarded] {
		return everything[unguarded](func(cfg *keyring.Config) { cfg.GuardChangesManually = true })
	})

	failsSaying(t, "without its update", check(t, c, keyringtest.ProtectsEmailAndPassword), "Conformance.Update")

	c.Update = guardedUpdate[unguarded]
	passes(t, "with its update", check(t, c, keyringtest.ProtectsEmailAndPassword))
}

func TestAnAddressHeldAsAPointerIsRead(t *testing.T) {
	c := conformance(func() *keyring.Keyring[pointerEmail] {
		return everything[pointerEmail](func(cfg *keyring.Config) { cfg.GuardChangesManually = true })
	})
	c.Update = guardedUpdate[pointerEmail]

	for name, outcome := range outcomes(t, c) {
		passes(t, name, outcome)
	}
}

// guardedUpdate saves a user's changes as an application with
// GuardChangesManually does: through Keyring.GuardChanges first.
func guardedUpdate[U auth.Authenticatable](ctx context.Context, u *U, values db.Values) error {
	if err := keyring.From[U](ctx).GuardChanges(ctx, u, values); err != nil {
		return err
	}

	return model.Update(ctx, u, values)
}

// pointerEmail is a user whose address may be missing.
type pointerEmail struct {
	ID              int64
	Name            string
	Email           *string
	EmailVerifiedAt *time.Time
	Password        *string
	RememberToken   *string
	CreatedAt       *time.Time
	UpdatedAt       *time.Time
}

func (pointerEmail) TableName() string {
	return "users"
}

func (u pointerEmail) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u pointerEmail) AuthPassword() string { return textOf(u.Password) }

func (u pointerEmail) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u pointerEmail) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u pointerEmail) EmailForVerification() string { return textOf(u.Email) }

// texts is a code factor's sender that sends nothing, or fails.
type texts[U any] struct {
	fails bool
}

func (s texts[U]) Deliver(context.Context, *U, keyring.CodeRecipient, string) error {
	if s.fails {
		return errors.New("the text gateway is down")
	}

	return nil
}
