package keyring

import (
	"errors"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// ExhaustConfirmForTest has the confirm in progress on r run out of
// guesses, as too many wrong codes would.
func ExhaustConfirmForTest[U auth.Authenticatable](r *web.Request, user *U) error {
	current, _, err := From[U](r).currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return err
	}
	if current == nil {
		return errors.New("no confirm is in progress")
	}
	current.Exhausted = true

	return saveAttempt(r, *current)
}

// RevokeProviderTokenForTest is the job that revokes a link's refresh
// token at its provider.
type RevokeProviderTokenForTest = revokeProviderToken

// SSOLeewayForTest is how many seconds a provider's clock and this
// server's may disagree by.
const SSOLeewayForTest = ssoLeeway
