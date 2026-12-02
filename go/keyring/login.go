package keyring

import (
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// showLogin answers GET /login with the login page.
func (k *Keyring[U]) showLogin(r *web.Request) *web.Response {
	return k.render(r, "login", map[string]any{
		"canResetPassword": urls.Has(r, "password.request"),
		"canRegister":      urls.Has(r, "register"),
		// Keyring flashes no status of its own yet, so there's none to
		// show.
		"status": nil,
		// The identity providers to offer buttons for, once single sign-on
		// is on.
		"providers": []any{},
	})
}
