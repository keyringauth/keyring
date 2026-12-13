package keyring

import (
	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// LoginAttemptIDForTest is the ID of the sign in the request's session has
// in progress, which its codes are kept by, or "" for none.
func LoginAttemptIDForTest[U auth.Authenticatable](r *web.Request) (string, error) {
	current, _, err := From[U](r).storedAttempt(r, purposeLogin, 0)
	if err != nil || current == nil {
		return "", err
	}

	return current.ID, nil
}
