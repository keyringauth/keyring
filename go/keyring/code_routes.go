package keyring

import (
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// Sending a code, for the factors that send one, at the challenge and on
// the confirm page, as the PHP package's ChallengeController::send(): POST
// /login/challenge/{factor}/send and POST /confirm/{factor}/send. Apart
// from showing the page, so prefetching or reloading it never sends
// anything. Each send replaces the code before it, and counts against the
// account's codes (Limits.Codes), a sign in's in the bucket of its browser,
// a confirm's in the signed-in user's.

// sendChallengeCode answers POST /login/challenge/{factor}/send: a code for
// the sign in waiting for its next factor. Without one, the browser starts
// again at the login page, as it does once the sign in is out of guesses.
func (k *Keyring[U]) sendChallengeCode(r *web.Request) *web.Response {
	pending, user, err := k.currentAttempt(r, purposeLogin, 0)
	if err != nil {
		return web.Fail(err)
	}
	startOver := func() *web.Response {
		forgetPendingLogin(r)

		return k.startAgainAtLogin(r, ReasonTooManyCodes, tooManyCodesMessage)
	}
	if pending == nil {
		return k.startAgainAtLogin(r, ReasonExpired, expiredMessage)
	}
	if pending.Exhausted {
		return startOver()
	}

	return k.sendFor(r, user, pending, false, startOver)
}

// sendConfirmCode answers POST /confirm/{factor}/send: a code for the
// confirm in progress, counted as the signed-in user's. Without one, the
// confirm page starts again, as it does once the confirm is out of
// guesses.
func (k *Keyring[U]) sendConfirmCode(r *web.Request) *web.Response {
	user := auth.User[U](r)
	confirming, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return web.Fail(err)
	}
	if confirming == nil {
		return k.expired(r, user, ReasonExpired, expiredMessage)
	}
	if confirming.Exhausted {
		return k.startOver(r, user)
	}

	return k.sendFor(r, user, confirming, true, func() *web.Response { return k.startOver(r, user) })
}

// sendFor sends a code for the attempt to the authenticator of the factor
// the route names: the one the request names (authenticator), the one the
// page showed, or the factor's only one among what the attempt can still
// take. A factor that sends no codes, or that the attempt has none of to
// offer, is a 404, and nothing is counted. Sending finding the attempt out
// of guesses, where this copy of the session didn't know it, starts over.
func (k *Keyring[U]) sendFor(r *web.Request, user *U, current *attempt, signedIn bool, startOver func() *web.Response) *web.Response {
	factor := r.PathValue("factor")
	settings, ok := k.config.codeSettingsOf(factor)
	if !ok {
		return web.Abort(http.StatusNotFound)
	}

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	options := usefulFor(r, *current.Requirement, current.Verifications, answering(authenticators, current.Purpose))
	to, ok := pick(*current, options, factor, stringField(input, "authenticator"), true)
	if !ok {
		return web.Abort(http.StatusNotFound)
	}

	if err := k.sending(r, factor, accountOf(k.config, user), signedIn); err != nil {
		return web.Fail(err)
	}

	sent, err := k.sendCode(r, user, settings, *current, to)
	if err != nil {
		return web.Fail(err)
	}
	if !sent {
		current.Exhausted = true

		return startOver()
	}
	if err := saveAttempt(r, *current); err != nil {
		return web.Fail(err)
	}

	return statusWith(r, "code-sent", nil)
}
