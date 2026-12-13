package keyring_test

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"
	"go.laravel.com/str"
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

// Updating guards each save of a user, as an application's user model
// does with Keyring installed.
func (u *user) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[user](ctx).GuardChanges(ctx, u, values)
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

// authenticatable gives a user type a test declares in a function, which
// can't have methods of its own, the methods auth.Authenticatable asks
// for, for the tests that never sign it in.
type authenticatable struct{}

func (authenticatable) AuthIdentifier() string    { return "" }
func (authenticatable) AuthPassword() string      { return "" }
func (authenticatable) AuthRememberToken() string { return "" }

// assertCSRFMismatch checks ValidateCSRFToken refused the request's CSRF
// token: Laravel for Go's 403 with X-CSRF-Error: token-mismatch, where PHP
// answers 419.
func assertCSRFMismatch(res *webtest.Response) *webtest.Response {
	return res.AssertStatus(http.StatusForbidden).AssertHeader("X-CSRF-Error", "token-mismatch")
}

// password is every test user's password.
const password = "correct horse battery staple"

// wrong is a password that's never right.
const wrong = "not the password"

// newApp returns an application with Keyring installed, on SQLite in
// memory, or on the PostgreSQL database KEYRING_TEST_DATABASE_URL names,
// with Keyring's tables and a users table migrated.
func newApp(t testing.TB, k *keyring.Keyring[user], with ...laraveltest.Option) *laraveltest.Client {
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
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{k},
		// The test client's own address is a trusted proxy, so a request
		// with X-Forwarded-For came through one, as a HeaderLocator needs.
		// No test sends one otherwise.
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Proxies = []string{testPeer}
		},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
			{Name: "0001_01_01_000003_create_password_reset_tokens_table", Run: createPasswordResetTokensTable},
		},
	}, with...)
}

// testPeer is the address the test client sends from.
const testPeer = "192.0.2.1"

// quick is Keyring for a test: refusals aren't held back, so the tests
// don't wait out the timebox, unless a test changes it back.
func quick(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return keyring.New[user](append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Timebox = 0
	}}, configure...)...)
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

// createPasswordResetTokensTable creates a new Laravel application's
// password reset tokens, which Keyring's password resets keep their links
// in.
func createPasswordResetTokensTable(ctx context.Context) error {
	return schema.Create(ctx, "password_reset_tokens", func(table *schema.Blueprint) {
		table.String("email").Primary()
		table.String("token")
		table.Timestamp("created_at").Precision(0).Nullable()
	})
}

// createUser adds a user with the address and the test password, and
// returns their ID.
func createUser(t testing.TB, client *laraveltest.Client, email string) int64 {
	t.Helper()

	hashed, err := hash.Make(client.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(client.Context(), db.Values{
		"name": "Taylor", "email": email, "password": hashed, "email_verified_at": now, "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}

	return id
}

// addTotp gives the user a confirmed authenticator app, added daysAgo days
// ago, as the contract app's hook does.
func addTotp(t testing.TB, client *laraveltest.Client, id int64, daysAgo int) string {
	t.Helper()

	at := date.Now(client.Context()).UTC().Truncate(time.Second).AddDate(0, 0, -daysAgo)
	authenticator := strings.ToLower(str.ULID())
	err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": authenticator, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "totp", "name": "Authenticator app", "secret": "encrypted", "meta": `{"algorithm":"sha1"}`,
		"confirmed_at": at, "created_at": at, "updated_at": at,
	})
	if err != nil {
		t.Fatal(err)
	}

	return authenticator
}

// browser is one browser, with a cookie jar and a user agent of its own.
func browser(client *laraveltest.Client, agent string) *laraveltest.Client {
	return client.NewBrowser().WithHeader("User-Agent", agent).WithHeader("Accept", "application/json")
}

// signIn posts the address and password to /login.
func signIn(b *laraveltest.Client, email, pass string) *webtest.Response {
	return b.PostJSON("/login", map[string]any{"email": email, "password": pass})
}

// signedIn reports whether the browser is signed in, asked the way a
// frontend would.
func signedIn(t testing.TB, b *laraveltest.Client) bool {
	t.Helper()

	res := b.GetJSON("/user/sessions")
	switch res.Status {
	case 200:
		return true
	case 401:
		return false
	}
	t.Fatalf("GET /user/sessions answered %d", res.Status)

	return false
}

// sessionRow is a keyring_sessions row as a test reads it.
type sessionRow struct {
	ID              string  `db:"id"`
	UserID          string  `db:"user_id"`
	UserType        string  `db:"user_type"`
	Guard           string  `db:"guard"`
	DeviceID        *string `db:"device_id"`
	Assurance       int64   `db:"assurance"`
	IP              *string `db:"ip"`
	UserAgent       *string `db:"user_agent"`
	AuthenticatedAt int64   `db:"authenticated_at"`
	LastActivityAt  int64   `db:"last_activity_at"`
	ExpiresAt       int64   `db:"expires_at"`
	RevokedAt       *int64  `db:"revoked_at"`
	Remembered      bool    `db:"remembered"`
	EndReason       *string `db:"end_reason"`
	AnnouncedAt     *int64  `db:"announced_at"`
	Origin          *string `db:"origin"`
}

// sessionRows are the keyring_sessions rows, oldest first.
func sessionRows(t testing.TB, client *laraveltest.Client) []sessionRow {
	t.Helper()

	rows, err := db.Select[sessionRow](client.Context(), `select id, user_id, user_type, guard, device_id, assurance, ip,
		user_agent, authenticated_at, last_activity_at, expires_at, revoked_at, remembered, end_reason, announced_at,
		origin from keyring_sessions order by authenticated_at, id`)
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

// sessionCookie is the name of the application's session cookie.
func sessionCookie(client *laraveltest.Client) string {
	return config.From(client.Context()).Session.Cookie
}

// site is a URL on the site the test client's requests go to.
func site(path string) string {
	return "http://example.com" + path
}

// copyOf is another browser holding a copy of the cookie a response set,
// as whoever kept or stole it would send it back.
func copyOf(t testing.TB, client *laraveltest.Client, set *http.Cookie, agent string) *laraveltest.Client {
	t.Helper()

	if set == nil {
		t.Fatal("there's no cookie to copy")
	}
	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	copied := browser(client, agent)
	copied.SetCookie(set.Name, cookie.Encrypt(encrypter, set.Name, set.Value))

	return copied
}
