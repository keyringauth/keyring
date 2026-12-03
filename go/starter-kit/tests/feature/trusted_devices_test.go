package feature_test

import (
	"testing"

	"github.com/keyringphp/keyring/go/keyring/keyringtest"

	"app/models"
	"app/tests"
)

// The challenge page's "don't ask again on this device" box, and the
// sessions page's "a trusted one isn't asked for your second factor": a
// browser the user trusted signs in with the password alone, and any other
// is still asked.
func TestATrustedBrowserIsntAskedForTheSecondFactorAgain(t *testing.T) {
	client := tests.New(t)
	kt := keyringtest.New[models.User](t, client)
	user := tests.User(t, client, "taylor@example.com", true)
	app := kt.Add(user, keyringtest.TOTP())
	credentials := map[string]any{"email": "taylor@example.com", "password": tests.Password}

	trusted := client.NewBrowser().WithHeader("User-Agent", "Browser 1").WithHeader("Accept", "application/json")
	trusted.PostJSON("/login", credentials).AssertStatus(202)
	trusted.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(app, 0), "trust": true}).AssertOK()
	trusted.PostJSON("/logout", map[string]any{}).AssertNoContent()

	trusted.PostJSON("/login", credentials).AssertOK()
	trusted.GetJSON("/dashboard").AssertOK()

	// Another browser is still asked.
	other := client.NewBrowser().WithHeader("User-Agent", "Browser 2").WithHeader("Accept", "application/json")
	other.PostJSON("/login", credentials).AssertStatus(202)
}
