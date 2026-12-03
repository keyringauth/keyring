package bootstrap

import (
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/inertia"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// share is what every page gets, as Laravel's HandleInertiaRequests shares
// it. The root view is resources/views/app.html, and the asset version a
// hash of Vite's build manifest, Laravel Go's defaults.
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

	return inertia.Props{
		"name":          config.From(r).App.Name,
		"auth":          map[string]any{"user": user},
		"status":        statusValue,
		"statusMessage": message,
		"keyringResult": keyring.FlashedResult(r),
		"keyringAlerts": alerts,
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
