package keyringtest_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// user is the application's user, as a new Laravel application's model
// has it.
type user struct {
	ID              int64
	Name            string
	Email           string
	EmailVerifiedAt *time.Time
	Password        *string
	RememberToken   *string
	CreatedAt       *time.Time
	UpdatedAt       *time.Time
}

func (u user) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u user) AuthPassword() string { return textOf(u.Password) }

func (u user) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u user) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u user) EmailForVerification() string { return u.Email }

// textOf is a *string field's value, or "" for nil.
func textOf(text *string) string {
	if text == nil {
		return ""
	}

	return *text
}

// password is every test user's password.
const password = "correct horse battery staple"

// email is the test user's address.
const email = "taylor@example.test"

// newApp is an application with Keyring for user installed, on SQLite in
// memory, or on the PostgreSQL database KEYRING_TEST_DATABASE_URL names,
// with routes of its own behind a step-up: DELETE /danger needs a fresh
// verification within five minutes, and GET /aal1, /aal2,
// /aal2-device-bound and /aal3 the level each names.
func newApp[U auth.Authenticatable](t testing.TB, k *keyring.Keyring[U], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Packages: []laravel.Package{k},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
		},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Delete("/danger", noContent).Middleware(keyring.RequireFreshVerification[U]{Within: 5 * time.Minute})
			route.Get("/aal1", noContent).Middleware(keyring.RequireAssurance[U]{Level: keyring.AAL1})
			route.Get("/aal2", noContent).Middleware(keyring.RequireAssurance[U]{Level: keyring.AAL2})
			route.Get("/aal2-device-bound", noContent).Middleware(keyring.RequireAssurance[U]{Level: keyring.AAL2, DeviceBound: true})
			route.Get("/aal3", noContent).Middleware(keyring.RequireAssurance[U]{Level: keyring.AAL3})
		}},
	}, with...)
}

func noContent(*web.Request) *web.Response {
	return web.NoContent()
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.Timestamp("email_verified_at").Precision(0).Nullable()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamp("created_at").Precision(0).Nullable()
		table.Timestamp("updated_at").Precision(0).Nullable()
	})
}

// createUser adds a user with the address and the test password, and
// returns them.
func createUser(t testing.TB, client *laraveltest.Client, address string) *user {
	t.Helper()

	return find[user](t, client, insertUser(t, client, address, password))
}

// insertUser adds a user with the address and password, and returns
// their ID.
func insertUser(t testing.TB, client *laraveltest.Client, address, password string) int64 {
	t.Helper()

	hashed, err := hash.Make(client.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(client.Context(), db.Values{
		"name": "Taylor", "email": address, "password": hashed, "email_verified_at": now, "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}

	return id
}

// find is the user with this ID.
func find[U auth.Authenticatable](t testing.TB, client *laraveltest.Client, id int64) *U {
	t.Helper()

	found, err := auth.ModelUsers[U]{}.Find(client.Context(), fmt.Sprint(id))
	if err != nil || found == nil {
		t.Fatalf("found %v, %v", found, err)
	}

	return found
}

// browser is one browser, with a cookie jar of its own, that asks for
// JSON.
func browser(client *laraveltest.Client) *laraveltest.Client {
	return client.NewBrowser().WithHeader("Accept", "application/json")
}

// signIn posts the address and password to /login.
func signIn(b *laraveltest.Client, address, pass string) *webtest.Response {
	return b.PostJSON("/login", map[string]any{"email": address, "password": pass})
}

// signedIn reports whether the browser is signed in, asked the way a
// frontend would.
func signedIn(t testing.TB, b *laraveltest.Client) bool {
	t.Helper()

	switch res := b.GetJSON("/user/sessions"); res.Status {
	case 200:
		return true
	case 401:
		return false
	default:
		t.Fatalf("GET /user/sessions answered %d", res.Status)
	}

	return false
}

// recorder is a test that notes what it's told failed, for checking the
// messages of keyringtest's assertions, and otherwise is t. A Fatal ends
// the goroutine that called it, as testing's does: run what may call one
// with fatally.
type recorder struct {
	testing.TB

	mu     sync.Mutex
	errors []string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (r *recorder) Error(args ...any) {
	r.Errorf("%s", fmt.Sprint(args...))
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

func (r *recorder) Fatal(args ...any) {
	r.Error(args...)
	runtime.Goexit()
}

// failures is what it was told failed so far, and forgets them.
func (r *recorder) failures() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	failures := r.errors
	r.errors = nil

	return failures
}

// sha256Hex is the SHA-256 of s, in hex.
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])
}

// fatally runs f on a goroutine of its own, so a Fatal ends only it.
func fatally(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	<-done
}

// lastUsedAt is when the authenticator with this ID was last used, or nil.
func lastUsedAt(t testing.TB, client *laraveltest.Client, id string) *time.Time {
	t.Helper()

	type row struct {
		LastUsedAt *time.Time `db:"last_used_at"`
	}
	rows, err := db.Table("keyring_authenticators").Select("last_used_at").Where("id", "=", id).Get[row](client.Context())
	if err != nil || len(rows) != 1 {
		t.Fatalf("found %v, %v", rows, err)
	}

	return rows[0].LastUsedAt
}
