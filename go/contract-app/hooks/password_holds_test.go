package hooks_test

import (
	"testing"

	"go.laravel.com/db"
)

func TestThePasswordHoldHookHoldsTheUserWithTheReason(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()

	client.PostJSON("/_keyring-test/password-hold", map[string]any{"email": "Taylor@Example.test", "reason": "Found in a breach"}).
		AssertCreated().
		AssertExactJSON(map[string]any{"held": true})

	reason, err := db.Table("keyring_password_holds").Value[string](client.Context(), "reason")
	if err != nil || reason != "Found in a breach" {
		t.Errorf("the hold's reason is %q (%v)", reason, err)
	}
}

func TestThePasswordHoldHookAnswersA404ForAnAddressNobodyHas(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/password-hold", map[string]any{"email": "nobody@example.test"}).
		AssertNotFound().
		AssertJSONStructure([]any{"message"})
}
