package keyring

import (
	"errors"
	"net/http"

	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Why Keyring refused, as the PHP package's RefusalReason: the "reason"
// its 422 and 429 JSON answers carry beside "message" and "errors", so a
// frontend can tell a throttle from a lockout or a wrong password without
// reading the wording. Field validation, last_factor, a frozen change and
// its proof, a failed single sign-on callback and a bad reset token carry
// none.
const (
	// becauseInvalidCredentials is a username and password, or a first
	// factor, that matched no account.
	becauseInvalidCredentials = "invalid_credentials"
	// becauseInvalidProof is a wrong answer to a step, a confirm or an
	// enrollment, or a wrong password to add or remove a sign-in method or
	// to change the password.
	becauseInvalidProof = "invalid_proof"
	// becauseTooManyCodes is too many wrong codes for one sign in or
	// enrollment.
	becauseTooManyCodes = "too_many_codes"
	// becauseExpired is a sign in, step-up or enrollment that ran out of
	// time.
	becauseExpired = "expired"
	// becauseThrottled is a rate limit, for a while.
	becauseThrottled = "throttled"
	// becauseAccountLocked is too many failures in a row, which a password
	// reset ends.
	becauseAccountLocked = "account_locked"
	// becauseFactorLocked is too many failures in a row on one sign-in
	// method, which has to be set up again.
	becauseFactorLocked = "factor_locked"
	// becauseUnavailable is an account that needs a sign-in method the
	// application doesn't have.
	becauseUnavailable = "unavailable"
)

// reasonOf is why Keyring refused with one of its own messages. Each
// fixed message stands for one reason; the countdown of a throttle isn't
// fixed, so throttledOn is told its reason.
var reasonOf = map[string]string{
	authFailed:               becauseInvalidCredentials,
	invalidMessage:           becauseInvalidProof,
	tooManyCodesMessage:      becauseTooManyCodes,
	enrollmentTooManyCodes:   becauseTooManyCodes,
	expiredMessage:           becauseExpired,
	enrollmentExpiredMessage: becauseExpired,
	unavailableMessage:       becauseUnavailable,
}

// refusedError is a refusal Keyring decided: its message on a field, as any
// form's error, whose JSON also says why. A browser that doesn't ask for
// JSON gets the errors back on the form.
type refusedError struct {
	*web.InputError
	reason string
	status int
}

// refusedOnField is the refusal with message on field, for the reason
// its message stands for.
func refusedOnField(field, message string) error {
	return refusedBecause(reasonOf[message], field, message)
}

// refusedBecause is the refusal with message on field, for the reason
// given, where the message alone doesn't say: a wrong password to remove
// the last second factor is worded as a missing one is.
func refusedBecause(reason, field, message string) error {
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

// RefusalReason is why Keyring refused with err, as its JSON says it, such
// as "throttled", for an Errors.Render of your own, which comes ahead of
// Keyring's answer and so leaves the reason out unless it adds it. It's ""
// for an error Keyring didn't refuse with, such as ordinary validation.
func RefusalReason(err error) string {
	if refused, ok := errors.AsType[*refusedError](err); ok {
		return refused.reason
	}
	if _, ok := errors.AsType[*tooManyChanges](err); ok {
		return becauseThrottled
	}

	return ""
}
