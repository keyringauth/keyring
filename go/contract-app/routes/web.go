package routes

import (
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Web adds the contract app's own routes in the web group, as
// contract/README.md specifies them.
func Web(route *routing.Router, _ *config.Config) {
	// Signing out from a route of the app's own, past Keyring, with
	// auth.Logout as an app's own sign out would, as the PHP app calls
	// Auth::logout().
	route.Post("/contract/logout", signOut)

	// A page of the app's own, which a held user is kept from. Requiring
	// a second factor on it, as contract/README.md has it, comes with
	// requiring enrollment (step 9b of go/PLAN.md).
	route.Get("/enrolled", func(*web.Request) *web.Response {
		return web.JSON(map[string]any{"page": "enrolled"})
	})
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
