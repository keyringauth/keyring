// The starter kit's own routes: who reaches the dashboard and the settings
// pages, and what registering checks. Keyring's routes have the package's
// own tests and the contract suite.
package feature_test

import (
	"net/url"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"

	"app/tests"
)

// optionalSecondFactor is the app with REQUIRE_SECOND_FACTOR=false.
var optionalSecondFactor = laraveltest.Env(map[string]string{"REQUIRE_SECOND_FACTOR": "false"})

// signingInUnverifiedUsers has registration reveal a taken address and
// sign new users in straight away, before they've verified their address:
// then the app's own pages send them to verify it.
func signingInUnverifiedUsers() []laraveltest.Option {
	return []laraveltest.Option{optionalSecondFactor, tests.WithKeyring(func(cfg *keyring.Config) {
		cfg.Registration.RevealTaken = true
	})}
}

func TestAGuestIsSentToTheLoginPage(t *testing.T) {
	client := tests.New(t)
	page := client.WithoutRedirects()

	for _, path := range []string{"/dashboard", "/settings/profile", "/settings/password", "/settings/security", "/settings/sessions"} {
		page.Get(path).AssertRedirect("/login")
	}

	// A JSON request gets a 401 instead.
	client.GetJSON("/dashboard").AssertUnauthorized()
}

func TestAUserWhoHasntVerifiedTheirAddressIsSignedOut(t *testing.T) {
	// As registration hides who has an account, Keyring signs them out:
	// they sign in from the browser that opened the link, which verifies.
	client := tests.New(t)
	user := tests.User(t, client, "unverified@example.com", false)

	client.ActingAs(user).WithoutRedirects().Get("/dashboard").AssertRedirectContains("/login")
}

func TestAUserWhoHasntVerifiedTheirAddressIsSentToVerifyIt(t *testing.T) {
	client := tests.New(t, signingInUnverifiedUsers()...)
	user := tests.User(t, client, "unverified@example.com", false)

	for _, path := range []string{"/dashboard", "/settings/profile", "/settings/security"} {
		client.ActingAs(user).WithoutRedirects().Get(path).AssertRedirect("/email/verify")
	}

	client.ActingAs(user).GetJSON("/dashboard").AssertForbidden()
}

func TestAVerifiedUserReachesTheDashboardAndProfile(t *testing.T) {
	client := tests.New(t)
	user := tests.User(t, client, "verified@example.com", true)
	tests.Enroll(t, client, user)

	for path, component := range map[string]string{"/dashboard": "dashboard", "/settings/profile": "settings/profile"} {
		client.ActingAs(user).Get(path).
			AssertOK().
			AssertInertia(component).
			AssertProp("auth.user.email", "verified@example.com").
			AssertProp("auth.user.emailVerified", true)
	}
}

func TestTheSettingsThatChangeHowAUserSignsInAskForAFreshVerification(t *testing.T) {
	// Signed in with nothing Keyring checked in this session, as when the
	// last verification has run out.
	client := tests.New(t)
	user := tests.User(t, client, "stale@example.com", true)
	tests.Enroll(t, client, user)

	for _, path := range []string{"/settings/password", "/settings/security", "/settings/sessions"} {
		client.ActingAs(user).WithoutRedirects().Get(path).AssertRedirectContains("/confirm")
		client.ActingAs(user).GetJSON(path).AssertStatus(423)
	}
}

func TestAUserWithoutASecondFactorIsSentToAddOne(t *testing.T) {
	client := tests.New(t)
	user := tests.User(t, client, "password-only@example.com", true)

	for _, path := range []string{"/dashboard", "/settings/profile", "/settings/password"} {
		client.ActingAs(user).WithoutRedirects().Get(path).AssertRedirect("/settings/security")
	}

	client.ActingAs(user).GetJSON("/dashboard").
		AssertForbidden().
		AssertJSONPath("status", "enroll-first").
		AssertJSONPath("redirect", "/settings/security")

	// The page they're sent to is let through, to its own fresh
	// verification.
	client.ActingAs(user).WithoutRedirects().Get("/settings/security").AssertRedirectContains("/confirm")
}

func TestWithTheSwitchOffAPasswordIsEnough(t *testing.T) {
	client := tests.New(t, optionalSecondFactor)
	user := tests.User(t, client, "password-only@example.com", true)

	client.ActingAs(user).Get("/dashboard").AssertOK().AssertInertia("dashboard")
}

func TestRegisteringRefusesAnAddressThatIsntOne(t *testing.T) {
	client := tests.New(t)

	for _, email := range []string{
		"taylor@example.com, other@example.com",
		"taylor @example.com",
		"taylor@exa@mple.com",
		"Taylor <taylor@example.com>",
		"taylor@example.com;",
		"taylor\a@example.com",
	} {
		client.PostJSON("/register", map[string]any{
			"name":                  "Taylor",
			"email":                 email,
			"password":              tests.Password,
			"password_confirmation": tests.Password,
		}).AssertUnprocessable().AssertJSONPath("errors.email.0", "The email field must be a valid email address.")
	}
}

func TestSigningUpSavesTheAddressLowercasedAndUnverifiedUntilItsLinkIsOpened(t *testing.T) {
	client := tests.New(t, optionalSecondFactor)
	browser := client.NewBrowser().WithHeader("Accept", "application/json")

	browser.PostJSON("/register", map[string]any{
		"name":                  "Taylor",
		"email":                 "Taylor@Example.com",
		"password":              "saffron kettle orbit meadow",
		"password_confirmation": "saffron kettle orbit meadow",
	}).AssertSuccessful()
	client.AssertDatabaseHas("users", map[string]any{"email": "taylor@example.com", "email_verified_at": nil})

	// The address isn't verified, so signing in asks for the link first.
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.com", "password": "saffron kettle orbit meadow"}).AssertClientError()
}

func TestTheProfileSavesTheNameAndNotTheAddress(t *testing.T) {
	client := tests.New(t)
	user := tests.User(t, client, "verified@example.com", true)
	tests.Enroll(t, client, user)

	client.ActingAs(user).WithoutRedirects().From("/settings/profile").
		Patch("/settings/profile", url.Values{"name": {"Abigail"}, "email": {"other@example.com"}}).
		AssertRedirect("/settings/profile")
	client.AssertDatabaseHas("users", map[string]any{"id": user.ID, "name": "Abigail", "email": "verified@example.com"})

	client.ActingAs(user).PatchJSON("/settings/profile", map[string]any{"name": ""}).AssertInvalid("name")
}

func TestAStatusOfTheAppsOwnOrKeyringsIsSharedWithItsMessage(t *testing.T) {
	client := tests.New(t)
	user := tests.User(t, client, "verified@example.com", true)
	tests.Enroll(t, client, user)

	client.ActingAs(user).WithSession(map[string]any{"status": "profile-updated"}).Get("/dashboard").
		AssertProp("status", "profile-updated").
		AssertProp("statusMessage", "Your profile has been saved.")

	message, _ := keyring.StatusMessage("authenticator-added")
	client.ActingAs(user).WithSession(map[string]any{"status": "authenticator-added"}).Get("/dashboard").
		AssertProp("statusMessage", message).
		AssertProp("keyringResult", nil).
		AssertProp("keyringAlerts", []any{})
}
