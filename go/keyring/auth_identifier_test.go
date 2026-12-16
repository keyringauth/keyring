package keyring_test

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// misidentified is a user type whose AuthIdentifier is its address, not
// its ID, for an address starting "odd", as an application that keeps
// users by address might write it.
type misidentified struct {
	ID            int64
	Email         string
	Password      *string
	RememberToken *string
	CreatedAt     *time.Time
	UpdatedAt     *time.Time
}

func (misidentified) TableName() string { return "users" }

func (u misidentified) AuthIdentifier() string {
	if strings.HasPrefix(u.Email, "odd") {
		return u.Email
	}

	return strconv.FormatInt(u.ID, 10)
}

func (u misidentified) AuthPassword() string { return textOf(u.Password) }

func (u misidentified) AuthRememberToken() string { return textOf(u.RememberToken) }

// misidentifiedApp is an application with Keyring for misidentified,
// impersonation allowed for anyone, and the application's own sign in as a
// user (POST /sign-in-as/{id}).
func misidentifiedApp(t testing.TB) *laraveltest.Client {
	t.Helper()

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}
	k := keyring.New[misidentified](func(cfg *keyring.Config) {
		cfg.Timebox = 0
		cfg.Features.Impersonation = true
		cfg.Impersonation.Middleware = []web.Middleware{}
	}).AllowImpersonationWhen(func(context.Context, *misidentified, *misidentified) bool { return true })

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{k},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
		},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Post("/sign-in-as/{id}", func(r *web.Request) *web.Response {
				found, err := k.FindUserForTest(r.Context(), r.PathValue("id"))
				if err != nil || found == nil {
					return web.Fail(err)
				}
				if _, err := k.SignInAs(r, found, []keyring.Proved{keyring.ProvedPassword()}, false); err != nil {
					return web.Fail(err)
				}

				return web.NoContent()
			})
		}},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}), laraveltest.RefreshDatabase)
}

// assertSetNoRememberCookies checks the answer gave the browser no remember
// cookie.
func assertSetNoRememberCookies(t testing.TB, res *webtest.Response) {
	t.Helper()

	for _, name := range []string{"remember_web", "remembered_session"} {
		if set := res.Cookie(name); set != nil && set.Value != "" {
			t.Errorf("the answer set the %s cookie", name)
		}
	}
}

func TestAUserWhoseAuthIdentifierIsntTheirIDIsNeverSignedIn(t *testing.T) {
	parallel(t)

	client := misidentifiedApp(t)
	createUser(t, client, "odd@example.test")
	b := browser(client, "Browser 1")
	b.GetJSON("/login").AssertOK()

	res := b.PostJSON("/login", map[string]any{"email": "odd@example.test", "password": password, "remember": true})

	res.AssertStatus(500)
	assertSetNoRememberCookies(t, res)
	if rows := sessionRows(t, client); len(rows) != 0 {
		t.Errorf("the refused sign in left %d keyring_sessions rows", len(rows))
	}
	b.GetJSON("/user/sessions").AssertUnauthorized()
}

func TestAnImpersonationOfAUserWhoseAuthIdentifierIsntTheirIDNeverStarts(t *testing.T) {
	parallel(t)

	client := misidentifiedApp(t)
	createUser(t, client, "admin@example.test")
	odd := createUser(t, client, "odd@example.test")
	b := browser(client, "Admin's browser")
	signIn(b, "admin@example.test", password).AssertOK()

	b.PostJSON("/impersonate/"+itoa(odd), map[string]any{}).AssertStatus(500)

	// The admin carries on as themselves, and the record the start opened
	// for the user is taken back.
	sessions := listedSessions(t, b)
	if len(sessions) != 1 || sessions[0]["impersonated"] == true {
		t.Errorf("the admin's browser lists %v", sessions)
	}
	for _, row := range sessionRows(t, client) {
		if row.UserID == itoa(odd) && row.RevokedAt == nil {
			t.Errorf("the refused impersonation left the record %s open", row.ID)
		}
	}
}

func TestSigningInAsAUserWhoseAuthIdentifierIsntTheirIDLeavesAnImpersonationRunning(t *testing.T) {
	parallel(t)

	client := misidentifiedApp(t)
	createUser(t, client, "admin@example.test")
	taylor := createUser(t, client, "taylor@example.test")
	odd := createUser(t, client, "odd@example.test")
	b := browser(client, "Admin's browser")
	signIn(b, "admin@example.test", password).AssertOK()
	b.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}).AssertOK()

	// Refused before anything else, so the impersonation isn't ended on
	// the way to an error.
	b.PostJSON("/sign-in-as/"+itoa(odd), map[string]any{}).AssertStatus(500)

	sessions := listedSessions(t, b)
	if len(sessions) != 1 || sessions[0]["impersonated"] != true {
		t.Errorf("the impersonating browser lists %v", sessions)
	}
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt != nil {
			t.Errorf("the refused sign in ended the record %s (%v)", row.ID, row.EndReason)
		}
	}
}
