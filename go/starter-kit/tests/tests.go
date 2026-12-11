// Package tests starts the application for its tests, from the same
// bootstrap.Options main.go runs.
package tests

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/str"

	keyring "keyringauth.com/go"

	"app/bootstrap"
	"app/models"
)

// Password is every test user's password.
const Password = "correct horse battery staple"

// New starts the application for a test, on SQLite in memory, as it's set
// up to start: a second factor for everyone.
func New(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{
			"APP_ENV":               "testing",
			"APP_DEBUG":             "true",
			"BCRYPT_ROUNDS":         "4",
			"CACHE_STORE":           "memory",
			"DATABASE_URL":          "sqlite::memory:",
			"DB_TIME_PRECISION":     "0",
			"INERTIA_SSR":           "false",
			"MAIL_MAILER":           "log",
			"OTEL_SDK_DISABLED":     "true",
			"QUEUE_CONNECTION":      "sync",
			"REQUIRE_SECOND_FACTOR": "true",
			"PASSWORD_SIGN_IN":      "true",
			"EMAIL_SIGN_IN":         "false",
			"LAST_LOGIN_METHOD":     "false",
			"SESSION_DRIVER":        "memory",
		}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, bootstrap.Options(), with...)
}

// User adds a user with the address given, verified or not, whose
// password is Password.
func User(t testing.TB, client *laraveltest.Client, email string, verified bool) *models.User {
	t.Helper()

	ctx := client.Context()
	hashed, err := hash.Make(ctx, Password)
	if err != nil {
		t.Fatal(err)
	}

	now := date.Now(ctx).UTC().Truncate(time.Second)
	values := db.Values{"name": "Taylor", "email": email, "password": hashed, "created_at": now, "updated_at": now}
	if verified {
		values["email_verified_at"] = now
	}
	if err := db.Table("users").Insert(ctx, values); err != nil {
		t.Fatal(err)
	}

	user, err := db.Table("users").Where("email", "=", email).First[models.User](ctx)
	if err != nil {
		t.Fatal(err)
	}

	return &user
}

// Enroll gives the user an authenticator app, as adding one leaves it:
// their second factor.
func Enroll(t testing.TB, client *laraveltest.Client, user *models.User) {
	t.Helper()

	secret, err := crypt.EncryptString(client.Context(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err != nil {
		t.Fatal(err)
	}

	addAuthenticator(t, client, user, db.Values{
		"factor": "totp",
		"name":   "Authenticator app",
		"secret": secret,
		"meta":   `{"algorithm":"sha1"}`,
	})
}

// EnrollPasskey gives the user a passkey, as adding one leaves it. Its key
// is never checked: it's here for what the user has, not to sign in with.
func EnrollPasskey(t testing.TB, client *laraveltest.Client, user *models.User) {
	t.Helper()

	addAuthenticator(t, client, user, db.Values{
		"factor":        "passkey",
		"name":          "Passkey",
		"credential_id": strings.ToLower(str.ULID()),
		"public_key":    "{}",
	})
}

// addAuthenticator saves one of the user's sign-in methods, confirmed and
// their default, with the values given.
func addAuthenticator(t testing.TB, client *laraveltest.Client, user *models.User, values db.Values) {
	t.Helper()

	ctx := client.Context()
	now := date.Now(ctx).UTC().Truncate(time.Second)
	row := db.Values{
		"id":                   strings.ToLower(str.ULID()),
		"authenticatable_type": keyring.From[models.User](ctx).Config().AuthenticatableType,
		"authenticatable_id":   user.ID,
		"is_default":           true,
		"confirmed_at":         now,
		"created_at":           now,
		"updated_at":           now,
	}
	for column, value := range values {
		row[column] = value
	}
	if err := db.Table("keyring_authenticators").Insert(ctx, row); err != nil {
		t.Fatal(err)
	}
}

// WithKeyring changes Keyring's settings for a test, after the app's own
// and the environment's. Keyring comes with what reads the environment's
// settings for it and the middleware that reads its cookies, so all of
// those are replaced together.
func WithKeyring(configure func(cfg *keyring.Config)) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		with := bootstrap.OptionsWith(configure)
		options.Packages, options.Configure, options.Register, options.Middleware = with.Packages, with.Configure, with.Register, with.Middleware
	})
}
