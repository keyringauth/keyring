// Package routes holds the application's own routes: the home page, the
// dashboard and the settings pages, appearance among them. Keyring
// registers everything under /login, /register, /confirm, /user/... and
// the emailed links itself.
package routes

import (
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/handlers/pages"
	"app/handlers/settings"
	"app/models"
)

// Web adds the application's routes to the web group.
func Web(route *routing.Router, _ *config.Config) {
	route.Get("/", pages.Welcome).Name("home")

	// A signed-in user whose email address is verified. A guest goes to
	// the login page, which sends them back here once they've signed in,
	// and a user who hasn't verified their address to /email/verify. A
	// JSON request gets a 401 or 403 instead.
	route.Middleware(auth.Authenticate{}, auth.RequireVerifiedEmail{}).Group(func(route *routing.Router) {
		route.Get("/dashboard", pages.Dashboard).Name("dashboard")

		route.Get("/settings", func(*web.Request) *web.Response {
			return web.Redirect("/settings/profile")
		})
		route.Get("/settings/profile", settings.Profile).Name("profile.edit")
		// Only the user changes their profile: an admin impersonating them
		// is refused, as on Keyring's own routes that change the account.
		route.Patch("/settings/profile", settings.UpdateProfile).Name("profile.update").
			Middleware(keyring.RefuseWhileImpersonating{})
		route.Get("/settings/appearance", settings.Appearance).Name("appearance.edit")

		// Pages that change how the user signs in ask for a recent
		// verification as they load, so the requests they make to
		// Keyring's routes, which ask for one too, don't stop halfway.
		route.Middleware(keyring.RequireFreshVerification[models.User]{}).Group(func(route *routing.Router) {
			route.Get("/settings/password", settings.Password).Name("password.edit")
			route.Get("/settings/security", settings.Security).Name("security.edit")
			route.Get("/settings/sessions", settings.Sessions).Name("sessions.edit")
		})
	})
}
