package routes

import (
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/models"
)

// Web adds the contract app's own routes in the web group, as
// contract/README.md specifies them.
func Web(route *routing.Router, _ *config.Config) {
	// Signing out from a route of the app's own, past Keyring, with
	// auth.Logout as an app's own sign out would, as the PHP app calls
	// Auth::logout().
	route.Post("/contract/logout", signOut)

	// A partner's callback of the app's own, which signs in with the
	// partner factor through Keyring's pipeline, for guests and under the
	// session lock, as the PHP app's runs Keyring::attempt().
	route.Post("/contract/partner/callback", partnerCallback).Middleware(keyring.Guest[models.User]{}, keyring.BlockSession{})
	// Signing up with the contract provider from routes of the app's own,
	// which sign people in with Keyring.AttemptSSO and Keyring.SignInAs, for
	// guests, as the PHP docs' example puts them behind guest: a signed-in
	// browser, an impersonating one too, is sent on rather than signed in
	// as the new account.
	route.Get("/contract/sign-up", signUp).Middleware(keyring.Guest[models.User]{})
	route.Get("/contract/sign-up/callback", signUpBack).Middleware(keyring.Guest[models.User]{})

	// Pages of the app's own behind RequireEnrollment, as
	// contract/README.md has them: one that needs a second factor (and
	// which a held user is kept from), and one that needs a
	// phishing-resistant one.
	route.Get("/enrolled", func(*web.Request) *web.Response {
		return web.JSON(map[string]any{"page": "enrolled"})
	}).Middleware(keyring.RequireEnrollment[models.User]{})
	// The pages PasswordChangeURL and EnrollmentURL name, behind
	// RequireEnrollment as a frontend's settings pages would be.
	route.Get("/settings/password", func(*web.Request) *web.Response {
		return web.JSON(map[string]any{"page": "settings.password"})
	}).Middleware(keyring.RequireEnrollment[models.User]{})
	route.Get("/settings/security", func(*web.Request) *web.Response {
		return web.JSON(map[string]any{"page": "settings.security"})
	}).Middleware(keyring.RequireEnrollment[models.User]{})
	// Pages that also serve guests, listed in Sessions.ContinueAsGuest by
	// their names, the docs pages by a pattern, as the PHP app names its.
	route.Get("/welcome", welcome).Name("contract.welcome")
	route.Get("/docs/{page}", welcome).Name("contract.docs.page")
	route.Get("/enrolled/keys", func(*web.Request) *web.Response {
		return web.JSON(map[string]any{"page": "keys"})
	}).Middleware(keyring.RequireEnrollment[models.User]{PhishingResistant: true})
	// Routes of the app's own behind the assurance middleware, for the
	// policy tests: keyring:aal2 and keyring:aal2,device-bound.
	route.Get("/contract/aal2", reached).Middleware(keyring.RequireAssurance[models.User]{Level: keyring.AAL2})
	route.Get("/contract/aal2-device-bound", reached).Middleware(keyring.RequireAssurance[models.User]{Level: keyring.AAL2, DeviceBound: true})
}

// reached answers the routes behind the assurance middleware.
func reached(*web.Request) *web.Response {
	return web.JSON(map[string]any{"reached": true})
}

// signOut answers POST /contract/logout: it signs the browser out with the
// framework's own auth.Logout, which empties the session and gives it a new
// ID, then a new CSRF token, as the PHP app's invalidate() and
// regenerateToken(), and answers 204.
func signOut(r *web.Request) *web.Response {
	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}
	r.Session().RegenerateToken()

	return web.NoContent()
}

// welcome answers GET /welcome and GET /docs/{page}: who is signed in, if
// anyone, and the status flashed to the page.
func welcome(r *web.Request) *web.Response {
	var user any
	if signedIn := auth.User[models.User](r); signedIn != nil {
		user = signedIn.ID
	}

	return web.JSON(map[string]any{"user": user, "status": r.Session().Get("status")})
}
