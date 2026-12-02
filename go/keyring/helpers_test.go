package keyring_test

import (
	"os"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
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

// newApp returns an application with Keyring installed, on SQLite in
// memory, or on the PostgreSQL database KEYRING_TEST_DATABASE_URL names,
// with Keyring's tables migrated.
func newApp(t testing.TB, k *keyring.Keyring[user], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": database}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{k},
	}, with...)
}
