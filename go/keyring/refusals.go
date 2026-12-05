package keyring

import (
	"errors"
	"net/http"

	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// RefusalReason is why Keyring refused, as the PHP package's RefusalReason:
// the "reason" its 422 and 429 JSON answers carry beside "message" and
// "errors", so a frontend can tell a throttle from a lockout or a wrong
// password without reading the wording. Field validation, last_factor, a
// frozen change and its proof, a failed single sign-on callback and a bad
// reset token carry none. A later release may add reasons.
type RefusalReason string

const (
	// ReasonInvalidCredentials is a username and password, or a first
	// factor, that matched no account.
	ReasonInvalidCredentials RefusalReason = "invalid_credentials"
	// ReasonInvalidProof is a wrong answer to a step, a confirm or an
	// enrollment, or a wrong password to add or remove a sign-in method or
	// to change the password.
	ReasonInvalidProof RefusalReason = "invalid_proof"
	// ReasonTooManyCodes is too many wrong codes for one sign in or
	// enrollment.
	ReasonTooManyCodes RefusalReason = "too_many_codes"
	// ReasonExpired is a sign in, step-up or enrollment that ran out of
	// time.
	ReasonExpired RefusalReason = "expired"
	// ReasonThrottled is a rate limit, for a while.
	ReasonThrottled RefusalReason = "throttled"
	// ReasonAccountLocked is too many failures in a row, which a password
	// reset ends.
	ReasonAccountLocked RefusalReason = "account_locked"
	// ReasonFactorLocked is too many failures in a row on one sign-in
	// method, which has to be set up again.
	ReasonFactorLocked RefusalReason = "factor_locked"
	// ReasonUnavailable is an account that needs a sign-in method the
	// application doesn't have.
	ReasonUnavailable RefusalReason = "unavailable"
)

// refusedError is a refusal Keyring decided: its message on a field, as any
// form's error, whose JSON also says why. A browser that doesn't ask for
// JSON gets the errors back on the form.
type refusedError struct {
	*web.InputError
	reason RefusalReason
	status int
}

// refusedBecause is the refusal with message on field, for the reason
// given.
func refusedBecause(reason RefusalReason, field, message string) error {
	return &refusedError{
		InputError: &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{message}}}},
		reason:     reason,
		status:     http.StatusUnprocessableEntity,
	}
}

// StatusCode returns the refusal's status.
func (e *refusedError) StatusCode() int {
	return e.status
}

func (e *refusedError) Unwrap() error {
	return e.InputError
}

// Respond answers JSON as Laravel for Go answers an InputError, with the
// reason, and leaves any other request to it.
func (e *refusedError) Respond(r *web.Request) *web.Response {
	if !r.ExpectsJSON() || e.reason == "" {
		return nil
	}

	return web.JSON(map[string]any{"message": e.Error(), "errors": e.Fields, "reason": e.reason}).WithStatus(e.status)
}

// RefusalReasonOf is why Keyring refused with err, as its JSON says it,
// such as ReasonThrottled, for an Errors.Render of your own, which comes
// ahead of Keyring's answer and so leaves the reason out unless it adds
// it. It's "" for an error Keyring didn't refuse with, such as ordinary
// validation.
func RefusalReasonOf(err error) RefusalReason {
	if refused, ok := errors.AsType[*refusedError](err); ok {
		return refused.reason
	}
	if _, ok := errors.AsType[*tooManyChanges](err); ok {
		return ReasonThrottled
	}

	return ""
}
