// The starter kit's own settings, from the environment: PASSWORD_SIGN_IN,
// EMAIL_SIGN_IN and LAST_LOGIN_METHOD.
package feature_test

import (
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"

	"app/bootstrap"
	"app/tests"
)

// passwordless is the app with PASSWORD_SIGN_IN=false and EMAIL_SIGN_IN=true,
// and no second factor needed.
var passwordless = laraveltest.Env(map[string]string{
	"PASSWORD_SIGN_IN":      "false",
	"EMAIL_SIGN_IN":         "true",
	"REQUIRE_SECOND_FACTOR": "false",
})

func TestByDefaultUsersSignInWithAPasswordAndNotAnEmailedCode(t *testing.T) {
	tests.New(t).Get("/login").
		AssertOK().
		AssertInertia("auth/login").
		AssertProp("canSignInWithPassword", true).
		AssertProp("emailSignIn", nil).
		AssertPropMissing("lastLoginMethod").
		AssertProp("passwords", true)
}

func TestLastLoginMethodPutsTheMethodOnTheLoginPage(t *testing.T) {
	// Nothing's remembered in a browser that hasn't signed in yet.
	tests.New(t, laraveltest.Env(map[string]string{"LAST_LOGIN_METHOD": "true"})).Get("/login").
		AssertOK().
		AssertProp("lastLoginMethod", nil)
}

func TestEmailSignInPutsTheCodeOnTheLoginPage(t *testing.T) {
	tests.New(t, laraveltest.Env(map[string]string{"EMAIL_SIGN_IN": "true"})).Get("/login").
		AssertOK().
		AssertInertia("auth/login").
		AssertProp("canSignInWithPassword", true).
		AssertProp("emailSignIn.sent", false).
		AssertProp("emailSignIn.length", 8)
}

func TestTheAppWontStartWithoutPasswordsOrEmailSignIn(t *testing.T) {
	options := bootstrap.Options()
	options.Env = config.NewEnv(map[string]string{
		"APP_KEY":          "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL":     "sqlite::memory:",
		"PASSWORD_SIGN_IN": "false",
	})

	_, err := laravel.New(options)
	if err == nil || !strings.Contains(err.Error(), "EMAIL_SIGN_IN") {
		t.Fatalf("the app started with neither passwords nor email sign-in: %v", err)
	}
}

func TestWithoutPasswordsThereAreNoPasswordRoutesOrPages(t *testing.T) {
	client := tests.New(t, passwordless)
	user := tests.User(t, client, "verified@example.com", true)

	client.Get("/login").
		AssertOK().
		AssertProp("canSignInWithPassword", false).
		AssertProp("emailSignIn.sent", false).
		AssertProp("passwords", false)

	client.PostJSON("/login", map[string]any{"email": "verified@example.com", "password": tests.Password}).AssertNotFound()
	client.ActingAs(user).WithoutRedirects().Get("/settings/password").AssertNotFound()
	client.ActingAs(user).PutJSON("/user/password", map[string]any{
		"current_password":      tests.Password,
		"password":              "saffron kettle orbit meadow",
		"password_confirmation": "saffron kettle orbit meadow",
	}).AssertNotFound()
}

func TestWithoutPasswordsRegisteringTakesANameAndAnAddress(t *testing.T) {
	client := tests.New(t, passwordless)

	client.NewBrowser().PostJSON("/register", map[string]any{"name": "Taylor", "email": "taylor@example.com"}).
		AssertSuccessful()
	client.AssertDatabaseHas("users", map[string]any{"email": "taylor@example.com", "password": nil, "email_verified_at": nil})
}

func TestWithoutPasswordsTheRequiredSecondFactorIsAPasskey(t *testing.T) {
	required := laraveltest.Env(map[string]string{"PASSWORD_SIGN_IN": "false", "EMAIL_SIGN_IN": "true", "REQUIRE_SECOND_FACTOR": "true"})

	// An emailed code isn't a factor, so an authenticator app beside it is
	// one factor, not two.
	client := tests.New(t, required)
	user := tests.User(t, client, "totp@example.com", true)
	tests.Enroll(t, client, user)
	client.ActingAs(user).WithoutRedirects().Get("/dashboard").AssertRedirect("/settings/security")

	// A passkey that checks it's you is two on its own.
	client = tests.New(t, required)
	user = tests.User(t, client, "passkey@example.com", true)
	tests.EnrollPasskey(t, client, user)
	client.ActingAs(user).Get("/dashboard").AssertOK().AssertInertia("dashboard")
}

func TestWithPasswordsRegisteringNeedsOne(t *testing.T) {
	client := tests.New(t, optionalSecondFactor)

	for _, password := range []any{nil, ""} {
		form := map[string]any{"name": "Taylor", "email": "taylor@example.com"}
		if password != nil {
			form["password"], form["password_confirmation"] = password, password
		}
		client.NewBrowser().PostJSON("/register", form).AssertUnprocessable().AssertInvalid("password")
	}
	client.AssertDatabaseMissing("users", map[string]any{"email": "taylor@example.com"})
}

func TestWithoutPasswordsAPostedPasswordIsIgnored(t *testing.T) {
	client := tests.New(t, passwordless)

	client.NewBrowser().PostJSON("/register", map[string]any{
		"name":                  "Taylor",
		"email":                 "taylor@example.com",
		"password":              "saffron kettle orbit meadow",
		"password_confirmation": "saffron kettle orbit meadow",
	}).AssertSuccessful()
	client.AssertDatabaseHas("users", map[string]any{"email": "taylor@example.com", "password": nil})
}
