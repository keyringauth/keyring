package hooks_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"

	"app/bootstrap"
)

func newApp(t *testing.T) *laraveltest.Client {
	t.Helper()

	return laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL":  "sqlite::memory:",
			"BCRYPT_ROUNDS": "4",
			// The app reads no .env file, so a test gives it a key of its
			// own, as contract/bin/run-go does.
			"APP_KEY": "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)
}

func TestTheUsersHookMakesAVerifiedUserWhoSignsInWithAPassword(t *testing.T) {
	client := newApp(t)

	res := client.PostJSON("/_keyring-test/users", map[string]any{}).AssertCreated()
	body := res.JSON[map[string]any]()

	email, _ := body["email"].(string)
	if !strings.HasPrefix(email, "user-") || !strings.HasSuffix(email, "@example.test") || email != strings.ToLower(email) {
		t.Errorf("the hook made the address %q, want a random user-...@example.test", email)
	}
	res.AssertJSONPath("password", "correct horse battery staple")

	hashed, err := db.Table("users").Where("email", "=", email).Value[string](client.Context(), "password")
	if err != nil {
		t.Fatal(err)
	}
	if !hash.Check("correct horse battery staple", hashed) {
		t.Error("the user's password isn't the one the hook answered with")
	}

	client.AssertDatabaseHas("users", db.Values{"email": email, "name": "Contract User"})
	verified, err := db.Table("users").Where("email", "=", email).WhereNotNull("email_verified_at").Exists(client.Context())
	if err != nil || !verified {
		t.Errorf("the user's address isn't verified (%v)", err)
	}
}

func TestTheUsersHookLowercasesTheAddressAndTakesTheNameAndPassword(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/users", map[string]any{
		"email":    "Taylor@Example.TEST",
		"password": "another password",
		"name":     "Admin Taylor",
	}).
		AssertCreated().
		AssertJSONPath("email", "taylor@example.test").
		AssertJSONPath("password", "another password")

	client.AssertDatabaseHas("users", db.Values{"email": "taylor@example.test", "name": "Admin Taylor"})
}

func TestAnAddressThatHasAnAccountIsA409(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taken@example.test"}).AssertCreated()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "TAKEN@example.test"}).
		AssertConflict().
		AssertJSONStructure([]any{"message"})
}

func TestABadBodyIsA422(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/users", map[string]any{"email": "not an address"}).AssertUnprocessable()
	client.PostJSON("/_keyring-test/users", map[string]any{"name": 42}).AssertUnprocessable()
}
