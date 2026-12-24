// Package settings holds the settings pages. They show what's there and
// post to Keyring's routes: POST /user/email for a new address,
// PUT /user/password, and /user/authenticators, /user/sessions and
// /user/devices from @keyringjs/keyring.
package settings

import (
	"slices"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/inertia"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/models"
)

// Profile is the name and the email address, with the change to a new
// address that's waiting for confirmation, if there is one, as
// GET /user/email gives it.
func Profile(r *web.Request) *web.Response {
	user := auth.User[models.User](r)
	change, err := keyring.From[models.User](r).PendingEmailChange(r, user)
	if err != nil {
		return web.Fail(err)
	}

	var pending any
	if change != nil {
		pending = map[string]any{
			"email":                    change.Email,
			"confirmed":                change.ConfirmedAt != nil,
			"needsCurrentConfirmation": change.NeedsCurrentConfirmation,
			"expiresAt":                change.ExpiresAt.UTC().Format("2006-01-02T15:04:05+00:00"),
		}
	}

	return inertia.Render("settings/profile", inertia.Props{"pendingEmail": pending})
}

// profileForm is the profile form: the name alone.
type profileForm struct {
	Name string `json:"name"`
}

// Rules checks the name.
func (f *profileForm) Rules(*web.Request) (validation.Rules, error) {
	return validation.For(f, rule.Field(&f.Name, rule.Required, rule.String, rule.Max(255))), nil
}

// UpdateProfile saves the name. The email address changes through
// Keyring's POST /user/email, which confirms the new address before it's
// used.
func UpdateProfile(r *web.Request) *web.Response {
	form, err := r.Validate[profileForm]()
	if err != nil {
		return web.Fail(err)
	}

	// Only the name: the address changes through Keyring's flow, and a
	// protected attribute written here would fail.
	user := auth.User[models.User](r)
	values := db.Values{"name": form.Name, "updated_at": date.Now(r).UTC().Truncate(time.Second)}
	if err := keyring.From[models.User](r).GuardChanges(r, user, values); err != nil {
		return web.Fail(err)
	}
	if _, err := db.Table("users").Where("id", "=", user.ID).Update(r, values); err != nil {
		return web.Fail(err)
	}

	return web.Back().With("status", "profile-updated")
}

// Password is the password page, which posts to Keyring's
// PUT /user/password.
func Password(r *web.Request) *web.Response {
	user := auth.User[models.User](r)
	hasPassword := user.Password != nil
	takesCurrent := false
	if hasPassword {
		var err error
		takesCurrent, err = keyring.From[models.User](r).TakesCurrentPassword(r, user)
		if err != nil {
			return web.Fail(err)
		}
	}

	return inertia.Render("settings/password", inertia.Props{
		"hasPassword":          hasPassword,
		"takesCurrentPassword": takesCurrent,
	})
}

// Security is the user's sign-in methods, what they can add, which of
// those take their password, whether the account's sign-in methods are
// frozen, and the configured identity providers when single sign-on can
// be linked.
func Security(r *web.Request) *web.Response {
	k := keyring.From[models.User](r)
	methods, err := k.SignInMethods(r, auth.User[models.User](r))
	if err != nil {
		return web.Fail(err)
	}

	providers := []map[string]string{}
	if slices.Contains(methods.Enrollable, "sso") {
		for _, provider := range k.SSOProviders(r) {
			providers = append(providers, map[string]string{
				"name":  provider.Name,
				"label": provider.Label,
			})
		}
	}

	return inertia.Render("settings/security", inertia.Props{
		"methods":   methods,
		"providers": providers,
	})
}

// Sessions is the sessions and devices page, which loads them itself from
// GET /user/sessions and GET /user/devices.
func Sessions(*web.Request) *web.Response {
	return inertia.Render("settings/sessions")
}

// Appearance is light, dark or the system's: the page saves the choice in
// the browser itself, and HandleAppearance reads it back for the root
// view.
func Appearance(*web.Request) *web.Response {
	return inertia.Render("settings/appearance")
}
