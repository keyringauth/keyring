package keyring_test

import (
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
)

// Requiring a second factor (RequireEnrollment, the PHP package's
// keyring.enrolled): a user who hasn't set up enough is sent to
// EnrollmentURL, and once they add a sign-in method that meets what the
// page asked, confirming it hands the page back as continue.

// enrolling is an application with pages of its own behind
// RequireEnrollment, managing sign-in methods, with EnrollmentURL at
// /settings/security, unless configure changes it.
func enrolling(t testing.TB, configure ...func(cfg *keyring.Config)) *laraveltest.Client {
	t.Helper()

	k := quick(append([]func(cfg *keyring.Config){managingAuthenticators, func(cfg *keyring.Config) {
		cfg.Limits.Forms = 0
		cfg.EnrollmentURL = "/settings/security"
		cfg.EnrollmentExcept = []string{"", "billing.*"}
		cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()
	}}, configure...)...)

	return newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Post("/sign-in-with-password", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, found); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Post("/sign-in-at-aal2", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInProvingForTest(r, found, r.URL.Query().Get("totp")); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Post("/intend-billing", func(r *web.Request) *web.Response {
			r.Session().Put("url.intended", site("/billing"))

			return web.NoContent()
		})
		route.Get("/session-has", func(r *web.Request) *web.Response {
			return web.JSON(map[string]bool{"has": r.Session().Has(r.URL.Query().Get("key"))})
		})
		route.Middleware(keyring.RequireEnrollment[user]{}).Group(func(route *routing.Router) {
			route.Get("/enrolled", ok)
			route.Get("/billing", ok).Name("billing.index")
			route.Get("/settings/security", ok)
		})
		route.Get("/enrolled/keys", ok).Middleware(keyring.RequireEnrollment[user]{PhishingResistant: true})
		route.Get("/enrolled/aal3", ok).Middleware(keyring.RequireEnrollment[user]{Level: keyring.AAL3})
		route.Get("/enrolled/bad", ok).Middleware(keyring.RequireEnrollment[user]{Level: 4})
		route.Get("/guarded", ok).Middleware(keyring.RequireAssurance[user]{PhishingResistant: true})
		route.Get("/fresh", ok).Middleware(keyring.RequireFreshVerification[user]{})
	}))
}

// assertEnrollFirst checks the JSON 403 that sends a user to enroll.
func assertEnrollFirst(t testing.TB, b *laraveltest.Client, path string) {
	t.Helper()

	b.GetJSON(path).AssertForbidden().
		AssertJSONPath("status", "enroll-first").
		AssertJSONPath("message", "Set up another way to sign in, like an authenticator app or a passkey, before going on.").
		AssertJSONPath("redirect", "/settings/security")
}

// addedApp begins and confirms an authenticator app, and returns what
// confirming answered.
func addedApp(t testing.TB, client *laraveltest.Client, b *laraveltest.Client) map[string]any {
	t.Helper()

	secret := beganApp(t, b, map[string]any{"password": password})

	return b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK().JSON[map[string]any]()
}

func TestAUserWithoutASecondFactorIsToldToEnrollFirst(t *testing.T) {
	client := enrolling(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	assertEnrollFirst(t, b, "/enrolled")
	res := navigating(b).Get("/enrolled").AssertRedirect(site("/settings/security"))
	if res.Status != 302 && res.Status != 303 {
		t.Fatalf("a page visit got %d", res.Status)
	}
	// A guest is left to auth.
	browser(client, "Guest").GetJSON("/enrolled").AssertOK()
}

func TestWithoutAnEnrollmentPageItsA403(t *testing.T) {
	client := enrolling(t, func(cfg *keyring.Config) { cfg.EnrollmentURL = "" })
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	b.GetJSON("/enrolled").AssertForbidden().AssertJSONPath("status", "enroll-first").AssertJSONPath("redirect", nil)
	navigating(b).Get("/enrolled").AssertForbidden()
}

func TestRecoveryCodesAndAnEmailedCodeDontCount(t *testing.T) {
	client := enrolling(t)
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 30)
	addRecoveryCodes(t, client, id)
	b := withPassword(t, client)

	assertEnrollFirst(t, b, "/enrolled")
}

func TestAUserWithAnAppGoesThroughUnlessThePageAsksForMore(t *testing.T) {
	client := enrolling(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)

	b.GetJSON("/enrolled").AssertOK()
	assertEnrollFirst(t, b, "/enrolled/keys")
	assertEnrollFirst(t, b, "/enrolled/aal3")
	b.GetJSON("/enrolled/bad").AssertStatus(500)
}

func TestTheRoutesNeededToEnrollAndSignOutAreLetThrough(t *testing.T) {
	client := enrolling(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	// The enrollment page, and the application's own exceptions.
	b.GetJSON("/settings/security").AssertOK()
	b.GetJSON("/billing").AssertOK()
	// Keyring's own routes and signing out are let through as the
	// application has them, behind it or not.
	b.GetJSON("/user/sessions").AssertOK()
	b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
}

func TestThePageABrowserWasGoingToComesBackAsContinue(t *testing.T) {
	client := enrolling(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	navigating(b).Get("/enrolled?tab=billing").AssertRedirect(site("/settings/security"))

	if added := addedApp(t, client, b); added["continue"] != site("/enrolled?tab=billing") {
		t.Fatalf("%v", added)
	}
	b.GetJSON("/enrolled").AssertOK()
}

func TestOnlyANavigationIsRemembered(t *testing.T) {
	client := enrolling(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	b.GetJSON("/enrolled").AssertForbidden()
	navigating(b).WithHeader("Sec-Purpose", "prefetch;prerender").Get("/enrolled")
	navigating(b).WithHeader("Sec-Fetch-Dest", "image").Get("/enrolled")
	b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/enrolled")

	if added := addedApp(t, client, b); added["continue"] != nil {
		t.Fatalf("%v", added)
	}
}

func TestAPageThatAsksForMoreWaitsForAMethodThatMeetsIt(t *testing.T) {
	client := enrolling(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	navigating(b).Get("/enrolled/keys").AssertRedirect(site("/settings/security"))

	// An app isn't phishing resistant: the page stays saved for a key.
	if added := addedApp(t, client, b); added["continue"] != nil {
		t.Fatalf("%v", added)
	}
	b.GetJSON("/session-has?key=keyring.continue_after_enrollment").AssertJSONPath("has", true)
}

func TestAnEmailedCodeLeavesThePageSavedForASecondFactor(t *testing.T) {
	client := enrolling(t)
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	navigating(b).Get("/enrolled").AssertRedirect(site("/settings/security"))

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	added := b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertOK().JSON[map[string]any]()
	if added["continue"] != nil {
		t.Fatalf("%v", added)
	}
	if added := addedApp(t, client, b); added["continue"] != site("/enrolled") {
		t.Fatalf("%v", added)
	}
}

func TestAStepUpThatCantBeConfirmedSavesThePage(t *testing.T) {
	client := enrolling(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)

	// No key to confirm with: sent to enroll, the page saved with what it
	// asks.
	navigating(b).Get("/guarded").AssertRedirect(site("/settings/security"))
	b.GetJSON("/session-has?key=keyring.continue_after_enrollment").AssertJSONPath("has", true)
}

func TestAConfirmThatCantGoOnSavesThePageItWasFor(t *testing.T) {
	// Adding a method without confirming first, which this account can't.
	client := enrolling(t, func(cfg *keyring.Config) { cfg.ChangesMiddleware = nil })
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)
	client.Travel(16 * time.Minute)

	// Sent to confirm for the page, the password given, then the app goes.
	navigating(b).Get("/fresh").AssertRedirect(site("/confirm"))
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	navigating(b).Get("/confirm").AssertRedirect(site("/settings/security"))
	b.GetJSON("/session-has?key=keyring.continue_after_enrollment").AssertJSONPath("has", true)

	// Handed back once the account could confirm what the page asks.
	if added := addedApp(t, client, b); added["continue"] != site("/fresh") {
		t.Fatalf("%v", added)
	}
}

func TestAConfirmPageVisitedOnItsOwnSavesNothing(t *testing.T) {
	client := enrolling(t)
	id := createUser(t, client, "taylor@example.test")
	// Nothing to confirm with.
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	b := withPassword(t, client)
	// Whatever someone last left there isn't what the confirm was for.
	b.PostJSON("/intend-billing", map[string]any{}).AssertNoContent()

	navigating(b).Get("/confirm").AssertRedirect(site("/settings/security"))
	b.GetJSON("/session-has?key=keyring.continue_after_enrollment").AssertJSONPath("has", false)
	secret := beganApp(t, b, map[string]any{})
	added := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK().JSON[map[string]any]()
	if added["continue"] != nil {
		t.Fatalf("%v", added)
	}
}
