package hooks_test

import (
	"testing"

	"go.laravel.com/db"
)

func TestTheNameHookRenamesTheUser(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	client.PostJSON("/_keyring-test/name", map[string]any{"email": "Taylor@Example.test", "name": "Keyless Taylor"}).
		AssertCreated().
		AssertExactJSON(map[string]any{"name": "Keyless Taylor"})

	name, err := db.Table("users").Value[string](client.Context(), "name")
	if err != nil || name != "Keyless Taylor" {
		t.Errorf("the user's name is %q (%v)", name, err)
	}
}

func TestTheNameHookAnswersA404ForAnAddressNobodyHas(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/name", map[string]any{"email": "nobody@example.test", "name": "Someone"}).
		AssertNotFound().
		AssertJSONStructure([]any{"message"})
}

func TestTheNameHookChecksItsFields(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	client.PostJSON("/_keyring-test/name", map[string]any{"email": "taylor@example.test"}).AssertUnprocessable()
	client.PostJSON("/_keyring-test/name", map[string]any{"name": "Someone"}).AssertUnprocessable()
}
