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

func TestAHeldUserIsKeptFromTheAppsOwnPageUntilTheirActionSavesANewPassword(t *testing.T) {
	client := laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL":  "sqlite::memory:",
			"BCRYPT_ROUNDS": "4",
			"APP_KEY":       "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	client.PostJSON("/_keyring-test/password-hold", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	browser := client.NewBrowser().WithHeader("Accept", "application/json")
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()

	browser.GetJSON("/enrolled").AssertForbidden().AssertJSONPath("redirect", "/settings/password")

	// The action takes Keyring's rules for the user.
	browser.PutJSON("/user/password", map[string]any{
		"current_password": "correct horse battery staple", "password": "short", "password_confirmation": "short",
	}).AssertUnprocessable().AssertJSONPath("errors.password.0", "The password field must be at least 15 characters.")
	browser.PutJSON("/user/password", map[string]any{
		"current_password": "correct horse battery staple", "password": "saffron kettle orbit meadow", "password_confirmation": "saffron kettle orbit meadow",
	}).AssertOK()

	// Past the hold, the page still asks for a second factor.
	browser.GetJSON("/enrolled").AssertForbidden().AssertJSONPath("status", "enroll-first").AssertJSONPath("redirect", "/settings/security")
}

func TestAHeldUserWithoutASecondFactorReachesThePasswordPageThenIsAskedToEnroll(t *testing.T) {
	client := laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL":  "sqlite::memory:",
			"BCRYPT_ROUNDS": "4",
			"APP_KEY":       "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	client.PostJSON("/_keyring-test/password-hold", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	browser := client.NewBrowser().WithHeader("Accept", "application/json")
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()

	// The hold sends the enrollment page to the password page, which is let
	// through rather than sent back to enroll.
	browser.GetJSON("/settings/security").AssertForbidden().AssertJSONPath("status", "change-password").AssertJSONPath("redirect", "/settings/password")
	browser.GetJSON("/settings/password").AssertOK().AssertExactJSON(map[string]any{"page": "settings.password"})

	browser.PutJSON("/user/password", map[string]any{
		"current_password": "correct horse battery staple", "password": "saffron kettle orbit meadow", "password_confirmation": "saffron kettle orbit meadow",
	}).AssertOK()

	browser.GetJSON("/settings/password").AssertForbidden().AssertJSONPath("status", "enroll-first").AssertJSONPath("redirect", "/settings/security")
	browser.GetJSON("/settings/security").AssertOK().AssertExactJSON(map[string]any{"page": "settings.security"})
}

func TestTheAppsOwnPagesAskForASecondFactorAndTheKeysPageForAPhishingResistantOne(t *testing.T) {
	client := laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL":  "sqlite::memory:",
			"BCRYPT_ROUNDS": "4",
			"APP_KEY":       "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)
	browser := client.NewBrowser().WithHeader("Accept", "application/json")
	browser.GetJSON("/enrolled").AssertOK().AssertExactJSON(map[string]any{"page": "enrolled"})

	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()

	browser.GetJSON("/enrolled").AssertForbidden().AssertJSONPath("redirect", "/settings/security")
	browser.GetJSON("/enrolled/keys").AssertForbidden().AssertJSONPath("status", "enroll-first")
}

func TestTheWelcomePageServesGuestsAndCarriesAnEndedSessionOnAsOne(t *testing.T) {
	client := laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL":  "sqlite::memory:",
			"BCRYPT_ROUNDS": "4",
			"APP_KEY":       "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	browser := client.NewBrowser()
	browser.GetJSON("/welcome").AssertOK().AssertExactJSON(map[string]any{"user": nil, "status": nil})
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()
	browser.GetJSON("/docs/install").AssertOK().AssertJSONPath("status", nil)

	if _, err := db.Table("keyring_sessions").Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	page := browser.WithHeader("Accept", "text/html").WithoutRedirects()
	page.Get("/docs/install").AssertRedirectContains("/docs/install")
	page.Get("/docs/install").AssertOK().AssertExactJSON(map[string]any{"user": nil, "status": "signed-out"})
}

func TestAnInertiaVisitGetsKeyringsPageObject(t *testing.T) {
	client := laraveltest.New(t, bootstrap.Options(),
		laraveltest.Env(map[string]string{
			"DATABASE_URL": "sqlite::memory:",
			"APP_KEY":      "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}),
		laraveltest.RefreshDatabase,
	)

	client.WithHeader("X-Inertia", "true").WithHeader("Accept", "text/html").Get("/login").AssertOK().
		AssertHeader("X-Inertia", "true").
		AssertJSONPath("component", "auth/login").
		AssertJSONPath("props.errors", map[string]any{})
}
