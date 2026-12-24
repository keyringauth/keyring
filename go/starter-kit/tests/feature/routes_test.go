// The starter kit's own routes: who reaches the dashboard and the settings
// pages, and what registering checks. Keyring's routes have the package's
// own tests and the contract suite.
package feature_test

import (
	"net/url"
	"strings"
	"testing"

	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"

	"app/models"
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

	for _, path := range []string{"/dashboard", "/settings/profile", "/settings/password", "/settings/security", "/settings/sessions", "/settings/appearance"} {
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

	client.ActingAs(user).WithoutRedirects().Get("/dashboard").AssertRedirect("/login")
}

func TestAUserWhoHasntVerifiedTheirAddressIsSentToVerifyIt(t *testing.T) {
	client := tests.New(t, signingInUnverifiedUsers()...)
	user := tests.User(t, client, "unverified@example.com", false)

	for _, path := range []string{"/dashboard", "/settings/profile", "/settings/security"} {
		client.ActingAs(user).WithoutRedirects().Get(path).AssertRedirect("/email/verify")
	}

	client.ActingAs(user).GetJSON("/dashboard").AssertForbidden()
}

func TestAVerifiedUserReachesTheDashboardProfileAndAppearance(t *testing.T) {
	client := tests.New(t)
	user := tests.User(t, client, "verified@example.com", true)
	tests.Enroll(t, client, user)

	for path, component := range map[string]string{
		"/dashboard":           "dashboard",
		"/settings/profile":    "settings/profile",
		"/settings/appearance": "settings/appearance",
	} {
		client.ActingAs(user).Get(path).
			AssertOK().
			AssertInertia(component).
			AssertProp("auth.user.email", "verified@example.com").
			AssertProp("auth.user.emailVerified", true)
	}
}

func TestThePageIsDarkFromItsFirstPaintWhenTheUserChoseDark(t *testing.T) {
	// The appearance settings page keeps the choice in a cookie the
	// browser writes, unencrypted, which the root view reads. SetCookie
	// sends it as a browser would, through EncryptCookies.
	client := tests.New(t)

	client.SetCookie("appearance", "dark")
	client.Get("/").AssertOK().AssertSee(`<html lang="en" class="dark">`)

	// Light, the system's, or anything else: the inline script follows the
	// system's preference for "system".
	for _, appearance := range []string{"light", "system", "'</script>"} {
		client.SetCookie("appearance", appearance)
		client.Get("/").
			AssertOK().
			AssertSee(`<html lang="en">`).
			AssertDontSee(`</script>'`)
	}
}

func TestTheSidebarStaysAsTheUserLeftIt(t *testing.T) {
	client := tests.New(t)
	user := tests.User(t, client, "verified@example.com", true)
	tests.Enroll(t, client, user)

	client.ActingAs(user).Get("/dashboard").AssertOK().AssertProp("sidebarOpen", true)

	// As the sidebar writes it, unencrypted.
	for state, open := range map[string]bool{"true": true, "false": false} {
		client.SetCookie("sidebar_state", state)
		client.ActingAs(user).Get("/dashboard").AssertOK().AssertProp("sidebarOpen", open)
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
	client := tests.New(t, tests.WithKeyring(func(cfg *keyring.Config) {
		cfg.Limits.GuestForms = 1000
	}))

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
	fake := mailtest.New(client)
	browser := client.NewBrowser().WithHeader("Accept", "application/json")

	browser.PostJSON("/register", map[string]any{
		"name":                  "Taylor",
		"email":                 "Taylor@Example.com",
		"password":              "saffron kettle orbit meadow",
		"password_confirmation": "saffron kettle orbit meadow",
	}).AssertSuccessful()
	client.AssertDatabaseHas("users", map[string]any{"email": "taylor@example.com", "email_verified_at": nil})

	// The address isn't verified, so signing in asks for the link first.
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.com", "password": "saffron kettle orbit meadow"}).
		AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	// Opening the link from the browser that signs in verifies it.
	root := strings.TrimRight(config.From(client.Context()).App.URL, "/")
	var link string
	for _, email := range fake.Emails() {
		if !email.HasTo("taylor@example.com") {
			continue
		}
		if _, after, found := strings.Cut(email.Text, "Verify Email Address: "+root); found {
			link, _, _ = strings.Cut(after, "\n")
		}
	}
	if link == "" {
		t.Fatal("the new address was mailed no verification link")
	}

	browser.GetJSON(link).AssertUnauthorized().AssertJSONPath("status", "sign-in-to-verify")
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.com", "password": "saffron kettle orbit meadow"}).AssertSuccessful()

	user, err := db.Table("users").Where("email", "=", "taylor@example.com").First[models.User](client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if user.EmailVerifiedAt == nil {
		t.Error("signing in from the browser that opened the link didn't verify the address")
	}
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

func TestSecuritySettingsListsConfiguredSSOProvidersWhenEnabled(t *testing.T) {
	// Default: no SSO providers configured, so `providers` is empty.
	client := tests.New(t, optionalSecondFactor)
	user := tests.User(t, client, "verified@example.com", true)
	b := client.NewBrowser()
	b.PostJSON("/login", map[string]any{"email": user.Email, "password": tests.Password}).AssertOK()
	b.Get("/settings/security").
		AssertOK().
		AssertInertia("settings/security").
		AssertProp("providers", []any{})

	// With SSO enabled and providers configured: buildable ones are listed
	// in order, and unbuildable ones are skipped.
	ssoClient := tests.New(t, optionalSecondFactor, tests.WithKeyring(func(cfg *keyring.Config) {
		cfg.Factors.SingleSignOn = true
		cfg.SSO.Providers = []keyring.SSOProvider{
			keyring.GoogleProvider("google", "google-client", "google-secret"),
			keyring.GitHubProvider("broken", "", "github-secret"),
			keyring.GitHubProvider("github", "github-client", "github-secret"),
		}
	}))
	ssoUser := tests.User(t, ssoClient, "sso@example.com", true)
	sb := ssoClient.NewBrowser()
	sb.PostJSON("/login", map[string]any{"email": ssoUser.Email, "password": tests.Password}).AssertOK()
	sb.Get("/settings/security").
		AssertOK().
		AssertInertia("settings/security").
		AssertProp("providers", []any{
			map[string]any{"name": "google", "label": "Google"},
			map[string]any{"name": "github", "label": "GitHub"},
		})
}
