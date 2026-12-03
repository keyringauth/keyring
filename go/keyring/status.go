package keyring

import (
	"encoding/json"

	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// StatusMessage is the message for one of the statuses Keyring answers
// with or flashes, such as authenticator-added or password-updated, as the
// PHP package's lang/en/status.php has them and the Rust crate's
// status_message() gives them, for an application's pages to show beside
// its own: false for a status that isn't Keyring's.
func StatusMessage(status string) (string, bool) {
	message, ok := statusMessages[status]

	return message, ok
}

// FlashedResult is what came with the status Keyring flashed to a browser
// after a change, such as a new authenticator app's secret or new recovery
// codes, decrypted from the session, as the PHP package's
// StatusResponse::result() and the Rust crate's result() read it, for an
// application to give its pages once: a JSON object, or nil when there's
// none or it can't be read (an untyped nil, so a page's prop is null).
func FlashedResult(r *web.Request) any {
	if !r.HasSession() {
		return nil
	}
	payload, ok := r.Session().Get(resultKey).(string)
	if !ok || payload == "" {
		return nil
	}
	decrypted, err := crypt.DecryptString(r, payload)
	if err != nil {
		return nil
	}

	var result map[string]any
	if json.Unmarshal([]byte(decrypted), &result) != nil {
		return nil
	}

	return result
}
