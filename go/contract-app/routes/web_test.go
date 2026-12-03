package routes_test

import (
	"encoding/base64"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"app/bootstrap"
)

func TestTheAppsOwnSignOutSignsOutPastKeyringWhichEndsTheRecord(t *testing.T) {
	client := laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL":  "sqlite::memory:",
			"BCRYPT_ROUNDS": "4",
			"APP_KEY":       "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	browser := client.NewBrowser().WithHeader("Accept", "application/json")
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()

	browser.PostJSON("/contract/logout", map[string]any{}).AssertNoContent()

	browser.GetJSON("/user/sessions").AssertUnauthorized()
	reason, err := db.Table("keyring_sessions").Value[string](client.Context(), "end_reason")
	if err != nil || reason != "logged_out" {
		t.Errorf("the record ended for %q (%v), want logged_out", reason, err)
	}
	// Keyring's own sign out is the one it logs.
	signedOut, err := db.Table("keyring_events").Where("type", "=", "signed_out").Exists(client.Context())
	if err != nil || signedOut {
		t.Errorf("the app's own sign out was logged as Keyring's (%v)", err)
	}
}
