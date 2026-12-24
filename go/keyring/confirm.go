package keyring

import (
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// The confirm page, as the PHP package's ChallengeController serves it for
// a step-up (challenge.go has what it shares with the challenge at sign
// in): GET /confirm/{factor?} shows one of the factors the confirm in
// progress can take, and POST /confirm/{factor} takes its answer, through
// the same rate limits and timebox as signing in. Once what the confirm
// asks is met, the browser moves to a new session ID and a new record, what
// it proved is kept with when, and it carries on to where it was going.

// showConfirm answers GET /confirm/{factor?}: the page for one of the
// confirm's options, the user's default when none is named, with the
// others as alternatives. Visiting it without being sent there starts a
// confirm of one factor, as Laravel's password.confirm sends users.
func (k *Keyring[U]) showConfirm(r *web.Request) *web.Response {
	user := auth.User[U](r)
	current, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return web.Fail(err)
	}

	confirming := current
	if confirming == nil {
		started, err := k.confirming(r, user)
		if err != nil {
			return web.Fail(err)
		}
		confirming = &started
	}

	if confirming.Exhausted {
		return k.startOver(r, user)
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	options := confirming.options(u)

	// Nothing is missing, as what it still waited for is off the account by
	// now. It starts again, to be finished with an answer.
	if len(options) == 0 && confirming.complete(u) {
		started := newAttempt(r, k.config, purposeConfirm, user, nil, *confirming.Requirement)
		started.Confirms = confirming.Confirms
		if err := saveAttempt(r, started); err != nil {
			return web.Fail(err)
		}
		confirming = &started
		options = confirming.options(u)
	}

	// With nothing to confirm with, coming back here would only loop.
	// Once enrolled, they carry on to the page the confirm was for, if
	// they were sent here for one: on a visit of their own, url.intended
	// is whatever someone last left in it. It's handed back once the
	// account can meet what the confirm asks.
	if len(options) == 0 {
		forgetAttempt(r, purposeConfirm)
		// Nothing the account counts on can, and nothing they add could.
		if confirming.Confirms != confirmsNone {
			return k.cannotConfirm(r)
		}

		continueTo := ""
		if current != nil {
			continueTo = confirmingFor(r)
		}

		return k.enrollFirst(r, user, continueTo, confirming.Requirement)
	}

	return k.showOption(r, user, confirming, options, u.all, k.confirmURL(r))
}

// confirmingFor is the page a confirm is for, as the PHP package's
// ChallengeController::confirmingFor(): where the browser was sent here
// from (url.intended), when it's on this site. One anywhere else is
// forgotten, so nothing after goes on to it either.
func confirmingFor(r *web.Request) string {
	intended, _ := r.Session().Value[string]("url.intended")
	if page, own := ownPage(r, intended); intended != "" && own {
		return page
	}
	r.Session().Forget("url.intended")

	return ""
}

// confirming starts a confirm for a visit to the confirm page nobody sent
// the user to, as the PHP package's ChallengeController::confirming(): one
// factor that can be proved recently, but not a recovery code alone, as
// Laravel's password.confirm asks for a recent proof.
func (k *Keyring[U]) confirming(r *web.Request, user *U) (attempt, error) {
	return k.beginConfirm(r, user, aal1().withoutRecoveryCodes().freshlyProved(), nil, confirmsVisit)
}

// verifyConfirm answers POST /confirm/{factor}: an answer for the confirm
// in progress, under the factor's rate limits and inside the timebox, as
// the PHP package's pipeline runs it for a step-up. Once the confirm's
// requirement is met, it's done: a 200 on to where the browser was going.
// Short of it, a 202 back to the confirm page for the next factor. A wrong
// answer is a 422 on the factor's field, and a lockout a 429.
func (k *Keyring[U]) verifyConfirm(r *web.Request) *web.Response {
	user := auth.User[U](r)
	factor := r.PathValue("factor")

	confirming, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return web.Fail(err)
	}
	if confirming == nil {
		return k.expired(r, user, ReasonExpired, expiredMessage)
	}

	verify, ok := challengeVerifiers[U](k.config)[factor]
	if !ok {
		return web.Abort(http.StatusNotFound)
	}

	complete, res := k.checkAnswer(r, user, confirming, factor, verify, k.confirmURL(r))
	if !complete {
		return res
	}

	if err := k.confirmed(r, user, *confirming); err != nil {
		return web.Fail(err)
	}

	return k.confirmedAnswer(r)
}

// expired sends the browser back to the confirm page to start again, with
// why on the field the page asks for next, as the PHP package's
// ChallengeController::expired(): a JSON request gets the error as a
// validation error, with the page by name. A new confirm of one factor is
// begun for that page.
func (k *Keyring[U]) expired(r *web.Request, user *U, reason RefusalReason, message string) *web.Response {
	confirming, err := k.confirming(r, user)
	if err != nil {
		return web.Fail(err)
	}
	u, err := k.keyringOf(r, user)
	if err != nil {
		return web.Fail(err)
	}

	field := k.config.Username
	if options := confirming.options(u); len(options) > 0 {
		next, _ := choose(confirming, options, "", "")
		field = k.errorKeyOf(next.Factor)
	}

	return k.startAgain(r, "confirm", k.confirmURL(r), field, reason, message)
}

// startOver drops a confirm whose code was guessed too many times: the
// only way on is to start again.
func (k *Keyring[U]) startOver(r *web.Request, user *U) *web.Response {
	forgetAttempt(r, purposeConfirm)

	return k.expired(r, user, ReasonTooManyCodes, tooManyCodesMessage)
}

// confirmed finishes a confirm that met its requirement, as the PHP
// package's SignIn::confirm(): the browser moves to a new session ID and a
// new record, so a copy of the session from before doesn't carry on beside
// the one that just proved more; what it proved is kept, with when; and the
// record notes the level the session has reached, with what it proved
// before and what the confirm added together.
func (k *Keyring[U]) confirmed(r *web.Request, user *U, done attempt) error {
	if err := k.rotateSession(r, user); err != nil {
		return err
	}
	u, err := k.keyringOf(r, user)
	if err != nil {
		return err
	}
	var added []verification
	if len(u.unregistered()) == 0 {
		added = u.counted().withoutNewRecoveryCodes().verificationsOf(done.added())
	}
	confirmAssurance(r, done.Verifications, added)

	if id := recordOf(r); id != "" {
		counted, err := k.provedBy(r, user)
		if err != nil {
			return err
		}
		if err := elevateSession(r, id, counted.level(0)); err != nil {
			return err
		}
	}

	return event.Dispatch(r, Confirmed[U]{User: user, Factors: done.factors()})
}

// rotateSession gives the session a new ID and moves its record to a new
// one, so a copy of the session made before now stops working, as the PHP
// package's Sessions::rotate() does after a confirm. The session gets its
// new ID whatever happens to the record. When moving it fails, the record
// the session is on is ended before the failure is returned: a copy is
// cut off, and so is this browser, rather than both staying signed in.
// When another request moved it first, both are signed out (moveRecord),
// and SessionContested says so.
func (k *Keyring[U]) rotateSession(r *web.Request, user *U) error {
	owner := accountOf(k.config, user)
	now := unixNow(r)

	// Before the record moves, which signs out a copy sent alongside, and
	// before the session gets its new ID.
	replaceSession(r)

	var moved string
	var contested *sessionRecord
	var err error
	if id := recordOf(r); id != "" {
		moved, contested, err = moveRecord(r, owner, id, now)
	}
	var bound error
	if moved != "" {
		// The session's new record, for endUnsavedSignIns to end if the
		// session can't be saved.
		noteSignInRecord(r, moved)
		// The browser's "remember me" moves to the new record with it.
		bound = k.rebindMoved(r, moved)
	}
	r.Session().Regenerate()
	err = errors.Join(err, bound)

	if err != nil {
		if id := recordOf(r); id != "" {
			// A failure here is left to the one already being returned.
			_, _ = endSession(r, id, reasonRevoked, now)
		}

		return err
	}
	if contested == nil {
		return nil
	}

	handles, err := sessionHandles(r, contested.origin())
	if err != nil {
		return err
	}

	return event.Dispatch(r, SessionContested[U]{
		User:      user,
		Handle:    handles[0],
		Handles:   handles,
		DeviceID:  contested.DeviceID,
		UserAgent: contested.UserAgent,
	})
}

// confirmedAnswer answers a confirm that's done, as the PHP package's
// AuthenticatedResponse does without alerts (a confirm signs nobody in):
// on to the page the browser was going to when it was sent to confirm, or
// Home.
func (k *Keyring[U]) confirmedAnswer(r *web.Request) *web.Response {
	redirect := k.intendedOr(r, k.config.Home)

	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string `json:"status"`
			Redirect string `json:"redirect"`
		}{"authenticated", redirect})
	}

	return web.Redirect(redirect)
}
