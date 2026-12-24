package bootstrap

import (
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/inertia"
	"go.laravel.com/view"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/models"
)

// PlainCookies are the cookies the browser writes itself, which
// EncryptCookies lets through as they are: the appearance settings page's
// choice, and whether the sidebar is open.
var PlainCookies = []string{"appearance", "sidebar_state"}

// share is what every page gets, as Laravel's HandleInertiaRequests shares
// it. The root view is resources/views/app.html, and the asset version a
// hash of Vite's build manifest, Laravel for Go's defaults.
func share(r *web.Request) (inertia.Props, error) {
	var user any
	if signedIn := auth.User[models.User](r); signedIn != nil {
		user = signedIn.Shared()
	}

	// Keyring flashes a status after a change ("authenticator-added",
	// "password-updated"...) and the data that came with it, such as new
	// recovery codes, encrypted, which FlashedResult reads.
	status, _ := r.Session().Get("status").(string)
	var statusValue, message any
	if status != "" {
		statusValue, message = status, statusMessage(status)
	}

	// The "was this you?" alerts a sign in flashes: entries in the
	// security log worth asking the user about, such as a wrong second
	// factor, each {type, factor, at, ip}.
	alerts := r.Session().Get("keyring.alerts")
	if alerts == nil {
		alerts = []any{}
	}

	// Open unless the sidebar's own cookie says it was closed.
	sidebarOpen := true
	if state, err := r.Cookie("sidebar_state"); err == nil {
		sidebarOpen = state.Value == "true"
	}

	return inertia.Props{
		"name":          config.From(r).App.Name,
		"auth":          map[string]any{"user": user},
		"sidebarOpen":   sidebarOpen,
		"status":        statusValue,
		"statusMessage": message,
		"keyringResult": keyring.FlashedResult(r),
		"keyringAlerts": alerts,
		// Whether users have passwords (PASSWORD_SIGN_IN), for the pages
		// that offer to set or change one.
		"passwords": keyring.From[models.User](r).Config().Factors.Password,
	}, nil
}

// statusMessage is the message for a flashed status: the app's own
// statuses, then Keyring's, then any other text as it is.
func statusMessage(status string) string {
	switch status {
	case "profile-updated":
		return "Your profile has been saved."
	}
	if message, ok := keyring.StatusMessage(status); ok {
		return message
	}

	return status
}

// HandleAppearance shares the appearance cookie the appearance settings
// page writes with the root view, as the Laravel starter kit's middleware
// of the same name does: light, dark or system, the default. The root
// view marks the page dark before it draws, so it doesn't flash light
// first.
type HandleAppearance struct{}

// Handle shares the appearance with the views rendered for r.
func (HandleAppearance) Handle(r *web.Request, next web.Next) *web.Response {
	appearance := "system"
	switch value := r.CookieValue("appearance"); value {
	case "light", "dark":
		appearance = value
	}

	return next(view.Share(r, "appearance", appearance))
}
