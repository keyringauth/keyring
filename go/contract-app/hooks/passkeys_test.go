package hooks_test

import (
	"strings"
	"testing"

	"go.laravel.com/db"
)

const (
	testCredentialID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testX            = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	testY            = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
)

func TestThePasskeysHookStoresAPasskeyAsThePHPAppDoes(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	res := client.PostJSON("/_keyring-test/passkeys", map[string]any{
		"email": "taylor@example.test", "credentialId": testCredentialID,
		"publicKey": map[string]any{"kty": "EC", "crv": "P-256", "x": testX, "y": testY},
	}).AssertCreated()
	handle := res.JSON[map[string]string]()["userHandle"]

	type row struct {
		Factor       string `db:"factor"`
		Name         string `db:"name"`
		CredentialID string `db:"credential_id"`
		PublicKey    string `db:"public_key"`
		SignCount    int64  `db:"sign_count"`
		AAGUID       string `db:"aaguid"`
		Transports   string `db:"transports"`
		Meta         string `db:"meta"`
	}
	stored, err := db.SelectOne[row](client.Context(), "select factor, name, credential_id, public_key, sign_count, aaguid, transports, meta from keyring_authenticators")
	if err != nil {
		t.Fatal(err)
	}
	// The PHP app's row for the same key, byte for byte, but for the
	// handle, which is made with the APP_KEY.
	want := `{"publicKeyCredentialId":"` + testCredentialID + `","type":"public-key","transports":["internal"],"attestationType":"none","trustPath":[],"aaguid":"00000000-0000-0000-0000-000000000000","credentialPublicKey":"pQECAyYgASFYIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBIlggAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","userHandle":"` + handle + `","counter":0,"backupEligible":false,"backupStatus":false,"uvInitialized":true}`
	if stored.PublicKey != want {
		t.Errorf("the record is\n%s\nwant\n%s", stored.PublicKey, want)
	}
	if stored.Factor != "passkey" || stored.Name != "Passkey" || stored.CredentialID != testCredentialID || stored.SignCount != 0 ||
		stored.AAGUID != "00000000-0000-0000-0000-000000000000" || stored.Transports != `["internal"]` ||
		stored.Meta != `{"user_verified":true,"backup_eligible":false,"backed_up":false}` {
		t.Errorf("the passkey is %+v", stored)
	}
	if len(handle) != 86 || strings.ContainsAny(handle, "+/=") {
		t.Errorf("the handle is %q, want a hex keyed hash in base64url", handle)
	}
}

func TestThePasskeysHookRefusesWhatThePHPAppsRulesDo(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	res := client.PostJSON("/_keyring-test/passkeys", map[string]any{
		"email": "taylor@example.test", "credentialId": "short",
		"publicKey": map[string]any{"kty": "RSA", "crv": "P-384", "x": "x", "y": testY},
	}).AssertUnprocessable()
	errs := res.JSON[struct {
		Errors map[string][]string `json:"errors"`
	}]().Errors
	for _, field := range []string{"credentialId", "publicKey.kty", "publicKey.crv", "publicKey.x"} {
		if len(errs[field]) != 1 {
			t.Errorf("%s isn't refused: %v", field, errs)
		}
	}
	if len(errs["publicKey.y"]) != 0 {
		t.Errorf("a right y is refused: %v", errs)
	}

	client.PostJSON("/_keyring-test/passkeys", map[string]any{
		"email": "nobody@example.test", "credentialId": testCredentialID,
		"publicKey": map[string]any{"kty": "EC", "crv": "P-256", "x": testX, "y": testY},
	}).AssertNotFound()
}
