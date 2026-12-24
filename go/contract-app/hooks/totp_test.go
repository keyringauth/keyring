package hooks_test

import (
	"regexp"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
)

func TestTheTotpHookGivesTheUserAConfirmedAuthenticatorApp(t *testing.T) {
	client := newApp(t)
	client.FreezeSecond()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	res := client.PostJSON("/_keyring-test/totp", map[string]any{"email": "Taylor@Example.test", "addedDaysAgo": 8}).
		AssertCreated().
		AssertJSONPath("algorithm", "SHA1").
		AssertJSONPath("digits", 6).
		AssertJSONPath("period", 30)
	secret := res.JSON[map[string]any]()["secret"].(string)
	if !regexp.MustCompile(`^[A-Z2-7]{32}$`).MatchString(secret) {
		t.Errorf("the secret is %q, want 32 base32 characters", secret)
	}

	type row struct {
		Type        string    `db:"authenticatable_type"`
		Factor      string    `db:"factor"`
		Name        string    `db:"name"`
		Secret      string    `db:"secret"`
		Meta        string    `db:"meta"`
		ConfirmedAt time.Time `db:"confirmed_at"`
		CreatedAt   time.Time `db:"created_at"`
	}
	stored, err := db.SelectOne[row](client.Context(), "select authenticatable_type, factor, name, secret, meta, confirmed_at, created_at from keyring_authenticators")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Type != `Workbench\App\Models\User` || stored.Factor != "totp" || stored.Name != "Authenticator app" || stored.Meta != `{"algorithm":"sha1"}` {
		t.Errorf("the authenticator is %+v", stored)
	}
	// Encrypted with the APP_KEY, as the PHP package's encrypted cast keeps
	// it.
	if decrypted, err := crypt.DecryptString(client.Context(), stored.Secret); err != nil || decrypted != secret {
		t.Errorf("the stored secret decrypts to %q (%v), want the secret answered", decrypted, err)
	}
	added := client.Now().UTC().Truncate(time.Second).AddDate(0, 0, -8)
	if !stored.ConfirmedAt.Equal(added) || !stored.CreatedAt.Equal(added) {
		t.Errorf("the authenticator was added %v and confirmed %v, want %v", stored.CreatedAt, stored.ConfirmedAt, added)
	}
}

func TestTheTotpHookAnswersA404ForAnAddressNobodyHas(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/totp", map[string]any{"email": "nobody@example.test"}).
		AssertNotFound().
		AssertJSONStructure([]any{"message"})
}

func TestTheTotpHookChecksItsFields(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	client.PostJSON("/_keyring-test/totp", map[string]any{}).AssertUnprocessable()
	client.PostJSON("/_keyring-test/totp", map[string]any{"email": "taylor@example.test", "addedDaysAgo": 3651}).AssertUnprocessable()
	client.PostJSON("/_keyring-test/totp", map[string]any{"email": "taylor@example.test", "addedDaysAgo": -1}).AssertUnprocessable()
	client.PostJSON("/_keyring-test/totp", map[string]any{"email": "taylor@example.test", "addedDaysAgo": "soon"}).AssertUnprocessable()
}

func TestTheRecoveryCodesHookGivesTheUserASetKeptAsThePHPPackageKeepsIt(t *testing.T) {
	client := newApp(t)
	client.FreezeSecond()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	res := client.PostJSON("/_keyring-test/recovery-codes", map[string]any{"email": "taylor@example.test", "addedDaysAgo": 2}).AssertCreated()
	codes := res.JSON[map[string][]string]()["codes"]
	if len(codes) != 8 {
		t.Fatalf("the hook answered %d codes, want 8", len(codes))
	}
	for _, code := range codes {
		if !regexp.MustCompile(`^[a-z2-7]{4}(-[a-z2-7]{4}){5}-[a-z2-7]{2}$`).MatchString(code) {
			t.Errorf("the code %q isn't Keyring's form", code)
		}
	}

	type row struct {
		Type      string    `db:"authenticatable_type"`
		Factor    string    `db:"factor"`
		Name      string    `db:"name"`
		Secret    string    `db:"secret"`
		Meta      *string   `db:"meta"`
		CreatedAt time.Time `db:"created_at"`
	}
	stored, err := db.SelectOne[row](client.Context(), "select authenticatable_type, factor, name, secret, meta, created_at from keyring_authenticators")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Type != `Workbench\App\Models\User` || stored.Factor != "recovery" || stored.Name != "Recovery codes" || stored.Meta != nil {
		t.Errorf("the set is %+v", stored)
	}
	// A JSON list of the codes' keyed hashes, encrypted with the APP_KEY.
	decrypted, err := crypt.DecryptString(client.Context(), stored.Secret)
	if err != nil || !regexp.MustCompile(`^\["[0-9a-f]{64}"(,"[0-9a-f]{64}"){7}\]$`).MatchString(decrypted) {
		t.Errorf("the stored secret decrypts to %q (%v), want eight keyed hashes", decrypted, err)
	}
	if added := client.Now().UTC().Truncate(time.Second).AddDate(0, 0, -2); !stored.CreatedAt.Equal(added) {
		t.Errorf("the set was added %v, want %v", stored.CreatedAt, added)
	}

	client.PostJSON("/_keyring-test/recovery-codes", map[string]any{"email": "nobody@example.test"}).AssertNotFound()
}

func TestTheEmailCodeHookGivesTheUserAConfirmedEmailedCodeWithNoSecret(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	id := client.PostJSON("/_keyring-test/email-code", map[string]any{"email": "taylor@example.test"}).AssertCreated().JSON[map[string]any]()["id"]

	type row struct {
		ID     string  `db:"id"`
		Factor string  `db:"factor"`
		Name   string  `db:"name"`
		Secret *string `db:"secret"`
		Meta   *string `db:"meta"`
	}
	stored, err := db.SelectOne[row](client.Context(), "select id, factor, name, secret, meta from keyring_authenticators")
	if err != nil {
		t.Fatal(err)
	}
	if stored.ID != id || stored.Factor != "email-code" || stored.Name != "Email" || stored.Secret != nil || stored.Meta != nil {
		t.Errorf("the authenticator is %+v, answered %v", stored, id)
	}
	client.PostJSON("/_keyring-test/email-code", map[string]any{"email": "nobody@example.test"}).AssertNotFound()
}

func TestTheEmailCodeHookLeavesTheRowUnconfirmedWhenAsked(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	client.PostJSON("/_keyring-test/email-code", map[string]any{"email": "taylor@example.test", "unconfirmed": true}).AssertCreated()

	unconfirmed, err := db.Table("keyring_authenticators").WhereNull("confirmed_at").Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if unconfirmed != 1 {
		t.Errorf("%d rows are unconfirmed", unconfirmed)
	}
}
