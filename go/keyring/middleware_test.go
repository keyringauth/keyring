package keyring_test

import (
	"context"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// placedByTheApplication is Keyring with [keyring.Sessions.Middleware]
// off.
func placedByTheApplication() *keyring.Keyring[user] {
	return quick(func(cfg *keyring.Config) {
		cfg.Sessions.Middleware = false
	})
}

// webGroup appends middleware to the application's web group.
func webGroup(middleware ...web.Middleware) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(middleware...)
		}
	})
}

// ownLogout is a route signing the browser out with auth.Logout, behind
// middleware of the application's own.
func ownLogout(middleware ...web.Middleware) func(route *routing.Router) {
	return func(route *routing.Router) {
		ownRememberedSignIn(route)
		route.Middleware(middleware...).Post("/own-logout", func(r *web.Request) *web.Response {
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}
}

func TestAuthenticateSessionPlacedByTheApplicationChecksEverySession(t *testing.T) {
	parallel(t)

	client := newApp(t, placedByTheApplication(), webGroup(keyring.AuthenticateSession[user]{}), webRoutes(ownLogout()))
	id := createUser(t, client, "taylor@example.test")

	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID
	b.PostJSON("/own-logout", map[string]any{}).AssertNoContent()
	if reason := endReasonOf(t, client, record); reason != "logged_out" {
		t.Errorf("the application's own sign out ended the record as %q, want logged_out", reason)
	}

	remembered := rememberedBrowser(t, client)
	assertSignedOut(t, remembered.GetJSON("/user/sessions"))

	before := map[string]bool{}
	for _, row := range sessionRows(t, client) {
		before[row.ID] = true
	}
	deleted := signedInBrowser(t, client, "Browser 2")
	for _, row := range sessionRows(t, client) {
		if !before[row.ID] {
			record = row.ID
		}
	}
	if _, err := db.Table("users").Where("id", "=", id).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	assertSignedOut(t, deleted.GetJSON("/user/sessions"))
	if reason := endReasonOf(t, client, record); reason != "logged_out" {
		t.Errorf("the deleted user's record ended as %q, want logged_out", reason)
	}
}

func TestAGuardBeforeAuthenticateSessionRefusesEveryRequest(t *testing.T) {
	parallel(t)

	// The order the docs once gave: auth.Session would recall a remember
	// cookie, or empty a deleted user's session, before Keyring saw it.
	client := newApp(t, placedByTheApplication(), webGroup(auth.Session[user]{}, keyring.AuthenticateSession[user]{}), webRoutes(ownLogout()))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertStatus(500)
	browser(client, "Browser 1").GetJSON("/user/sessions").AssertStatus(500)

	client.AssertReported(keyring.ErrGuardOutsideForTest)
	if rows := sessionRows(t, client); len(rows) != 0 {
		t.Errorf("there are %d records, want none", len(rows))
	}
}

func TestActingAsStillSignsInATestsRequests(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	found, err := auth.ModelUsers[user]{}.Find(client.Context(), itoa(id))
	if err != nil || found == nil {
		t.Fatalf("found %v, %v", found, err)
	}

	client.ActingAs(found).WithHeader("Accept", "application/json").GetJSON("/user/sessions").AssertOK()
}

func TestAnAuthSessionOfTheApplicationsOwnInsideKeyringsSignsOutWithTheRecordEnded(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(ownLogout(auth.Session[user]{})))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	record := sessionRows(t, client)[0].ID

	b.PostJSON("/own-logout", map[string]any{}).AssertNoContent()

	if reason := endReasonOf(t, client, record); reason != "logged_out" {
		t.Errorf("the record ended as %q, want logged_out", reason)
	}
	if signedIn(t, b) {
		t.Error("the browser is still signed in")
	}
}

// regenerating moves the session to a new ID on a request asking for it,
// as middleware before Keyring's might.
type regenerating struct{}

func (regenerating) Handle(r *web.Request, next web.Next) *web.Response {
	if r.Header.Get("X-Regenerate") != "" {
		r.Session().Regenerate()
	}

	return next(r)
}

func TestASignedInSessionRegeneratedBeforeKeyringIsNotMistakenForARememberRecall(t *testing.T) {
	parallel(t)

	// With auth.ViaRemember, middleware regenerating a pre-existing session
	// ahead of AuthenticateSession is no longer mistaken for a remember-cookie
	// recall: the session is registered cleanly instead of signed out.
	client := newApp(t, placedByTheApplication(), webGroup(regenerating{}, keyring.AuthenticateSession[user]{}), webRoutes(func(route *routing.Router) {
		route.Post("/forget-record", func(r *web.Request) *web.Response {
			r.Session().Forget("keyring.session")

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.PostJSON("/forget-record", map[string]any{}).AssertNoContent()

	b.WithHeader("X-Regenerate", "1").GetJSON("/user/sessions").AssertOK()
	if rows := sessionRows(t, client); len(rows) != 2 {
		t.Errorf("there are %d records, want the original and the newly registered one", len(rows))
	}
}

// panickingRememberTokens finds users as auth.ModelUsers does, but panics
// as it saves a remember token, as auth.ModelUsers would for a user type
// without one, were Keyring to start with it.
type panickingRememberTokens struct {
	auth.ModelUsers[user]
}

func (panickingRememberTokens) UpdateRememberToken(context.Context, *user, string) error {
	panic("the user type has no RememberToken")
}

func TestASignOutWhoseGuardPanicsStillEmptiesTheSession(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Users = append(options.Users, laravel.Users[user](panickingRememberTokens{}))
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.PostJSON("/logout", map[string]any{}).AssertStatus(500)

	b.GetJSON("/user/sessions").AssertUnauthorized()
	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].EndReason == nil || *rows[0].EndReason != "logged_out" {
		t.Errorf("signing out left %v, want the record ended as logged_out", rows)
	}
}

func TestASignInEndedWhoseGuardCantSignOutIsntRecordedAfresh(t *testing.T) {
	parallel(t)

	// The password changes while the sign in is checked, which ends it, and
	// the guard couldn't save a new remember token. Signing out this
	// browser alone, as the PHP package does, asks it for none, so the sign
	// in is refused as any ended one is.
	k := quick()
	k.FindUsersWith(changingUsers{})
	client := newApp(t, k, withBrokenRememberTokens())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertUnprocessable()

	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].RevokedAt == nil {
		t.Errorf("the sign in left %v, want its record ended and no other", rows)
	}
	if signedIn(t, b) {
		t.Error("the browser signed in")
	}
}

// innerSignIn is a route signing taylor@example.test in with auth.Login,
// behind an auth.Session of the application's own.
func innerSignIn(route *routing.Router) {
	route.Middleware(auth.Session[user]{}).Post("/inner-sign-in", func(r *web.Request) *web.Response {
		found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
		if err != nil {
			return web.Fail(err)
		}
		if err := auth.Login(r, found, false); err != nil {
			return web.Fail(err)
		}

		return web.NoContent()
	})
}

func TestASignInByAnAuthSessionOfTheApplicationsOwnInsideKeyringsIsRecordedAtOnce(t *testing.T) {
	parallel(t)

	// With the cookie driver the session is the cookie, so a copy of the
	// sign in's own, kept from before the browser signed out, comes back
	// signed in: it has to carry the record that signing out ended.
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}), webRoutes(innerSignIn), withDDL)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	first := b.PostJSON("/inner-sign-in", map[string]any{}).AssertNoContent().Cookie(sessionCookie(client))
	if rows := sessionRows(t, client); len(rows) != 1 {
		t.Fatalf("the sign in left %d records, want one", len(rows))
	}
	b.GetJSON("/user/sessions").AssertOK().AssertJSONCount("sessions", 1)
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	assertSignedOut(t, copyOf(t, client, first, "Browser 1").GetJSON("/user/sessions"))
	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].EndReason == nil || *rows[0].EndReason != "logged_out" {
		t.Errorf("the copy left %v, want the one record, ended as logged_out", rows)
	}
}

func TestASignInByAnAuthSessionOfTheApplicationsOwnThatCantBeRecordedIsSignedOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}), webRoutes(innerSignIn), withDDL)
	createUser(t, client, "taylor@example.test")
	refuseRecording(t, client)
	b := browser(client, "Browser 1")

	res := b.PostJSON("/inner-sign-in", map[string]any{}).AssertStatus(500)

	allowRecording(t, client)
	copyOf(t, client, res.Cookie(sessionCookie(client)), "Browser 1").GetJSON("/user/sessions").AssertUnauthorized()
	if rows := sessionRows(t, client); len(rows) != 0 {
		t.Errorf("there are %d records, want none", len(rows))
	}
}
