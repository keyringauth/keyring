package keyring

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// The confirm page, as the PHP package's ChallengeController serves it for
// a step-up: GET /confirm/{factor?} shows one of the factors the confirm in
// progress can take, and POST /confirm/{factor} takes its answer, through
// the same rate limits and timebox as signing in. Once what the confirm
// asks is met, the browser moves to a new session ID and a new record, what
// it proved is kept with when, and it carries on to where it was going.
//
// Each factor plugs in by its key: confirmVerifiers says how to check an
// answer, and errorKeys which field a refusal goes on. Keyring for Go
// checks the password here; the authenticator app and recovery codes come
// with step 5 of the port, and until then the page can offer them (an
// account that has one needs it), but an answer for one is a 404.

// confirmVerifier checks an answer for a factor, from the request's input,
// and returns what it proved, or nil for a wrong one. An input error is
// answered as one, counted against the rate limits but not as a failure in
// a row.
type confirmVerifier[U any] func(k *Keyring[U], r *web.Request, user *U, shown authenticator, input map[string]any) (*verification, error)

// confirmVerifiers are the factors the confirm page can check an answer
// for, by key.
func confirmVerifiers[U any]() map[string]confirmVerifier[U] {
	return map[string]confirmVerifier[U]{"password": verifyPassword[U]}
}

// errorKeyOf is the field a refusal for a factor goes on, as the PHP
// package's errorKey(): password for the password, code for the rest.
func errorKeyOf(factor string) string {
	if factor == "password" {
		return "password"
	}

	return "code"
}

// Messages the confirm page answers with, as the PHP package's.
const (
	expiredMessage      = "Your sign in timed out. Please start again."
	invalidMessage      = "That didn't work. Check it and try again."
	tooManyCodesMessage = "Too many wrong codes. Please start again."
)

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

	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	options := usefulFor(r, *confirming.Requirement, confirming.Verifications, authenticators)

	// With nothing to confirm with, coming back here would only loop.
	if len(options) == 0 {
		forgetAttempt(r, purposeConfirm)

		return k.enrollFirst(r)
	}

	shown, ok := choose(*confirming, options, r.PathValue("factor"), r.URL.Query().Get("authenticator"))
	if !ok {
		return web.Redirect(k.confirmURL(r))
	}

	confirming.present(shown)
	if err := saveAttempt(r, *confirming); err != nil {
		return web.Fail(err)
	}

	alternatives := []map[string]any{}
	for _, option := range options {
		if option.ID != shown.ID {
			alternatives = append(alternatives, option.presented())
		}
	}

	return k.render(r, "confirm", map[string]any{
		"purpose":       purposeConfirm,
		"factor":        shown.Factor,
		"authenticator": shown.presented(),
		// What the factor sends the page to answer with: nothing for the
		// password, as PHP writes an empty array.
		"challenge":      []any{},
		"alternatives":   alternatives,
		"canTrustDevice": false,
		"expiresAt":      iso8601(confirming.ExpiresAt),
	})
}

// confirming starts a confirm for a visit to the confirm page nobody sent
// the user to, as the PHP package's ChallengeController::confirming(): one
// factor that can be proved recently, but not a recovery code alone, as
// Laravel's password.confirm asks for a recent proof.
func (k *Keyring[U]) confirming(r *web.Request, user *U) (attempt, error) {
	return k.beginConfirm(r, user, aal1().withoutRecoveryCodes().freshlyProved(), nil)
}

// presented is an authenticator as the confirm page offers it, as the PHP
// package's Factor::present() without when it was added or last used.
func (a authenticator) presented() map[string]any {
	var id any
	if !a.virtual {
		id = a.ID
	}

	return map[string]any{"factor": a.Factor, "id": id, "name": a.Name}
}

// choose is the option to show: the one asked for, by factor and, among
// that factor's, by ID or the one shown last, else its first; or with no
// factor named, the user's default, else the first. It reports false for a
// factor named that isn't among the options.
func choose(confirming attempt, options []authenticator, factor, id string) (authenticator, bool) {
	if factor == "" {
		for _, option := range options {
			if option.IsDefault {
				return option, true
			}
		}

		return options[0], true
	}

	return pick(confirming, options, factor, id, false)
}

// pick is the option of the factor with the ID given, or the one shown
// last. With no match, showing a page falls back to the factor's first,
// but checking an answer (strict) only when the factor has one, so there's
// no doubt which is meant.
func pick(confirming attempt, options []authenticator, factor, id string, strict bool) (authenticator, bool) {
	var candidates []authenticator
	for _, option := range options {
		if option.Factor == factor {
			candidates = append(candidates, option)
		}
	}

	if id == "" {
		id = confirming.Presented[factor]
	}
	for _, candidate := range candidates {
		if candidate.ID == id {
			return candidate, true
		}
	}
	if len(candidates) > 0 && (!strict || len(candidates) == 1) {
		return candidates[0], true
	}

	return authenticator{}, false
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
		return k.expired(r, user, expiredMessage)
	}

	verify, ok := confirmVerifiers[U]()[factor]
	if !ok {
		return web.Abort(http.StatusNotFound)
	}

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	box := startTimebox(k.config.Timebox)
	done, err := k.answerConfirm(r, user, confirming, factor, verify, input)
	if err != nil || done.refused != nil {
		// Every refusal takes as long, so how long it took says nothing
		// about how far it got.
		box.wait()
	}
	if err != nil {
		return web.Fail(err)
	}

	switch {
	case done.refused != nil:
		return web.Fail(k.refusedOn(r, errorKeyOf(factor), *done.refused, invalidMessage))
	case !done.complete:
		// A factor was just proved, so whoever planted or copied the old
		// session ID mustn't share the progress.
		regenerateSession(r)
		if err := saveAttempt(r, *confirming); err != nil {
			return web.Fail(err)
		}

		return k.challengedTo(r, "confirm", k.confirmURL(r))
	}

	forgetAttempt(r, purposeConfirm)
	if err := k.confirmed(r, user, *confirming); err != nil {
		return web.Fail(err)
	}

	return k.confirmedAnswer(r)
}

// answered is how an answer for a confirm went.
type answered struct {
	// complete is whether the confirm's requirement is met.
	complete bool
	refused  *signInRefusal
}

// answerConfirm checks an answer under the factor's rate limits, as the
// PHP package's EnsureNotThrottled and VerifyFactor steps do for a confirm,
// and notes what it proved on the attempt. A confirm names its account, so
// none of its limits refuse quietly: they're the address's (counted for
// the account alone from a browser it has signed in from), the account's
// minute for the factor, and the failures in a row on the authenticator,
// which the password shares with signing in.
func (k *Keyring[U]) answerConfirm(r *web.Request, user *U, confirming *attempt, factor string, verify confirmVerifier[U], input map[string]any) (answered, error) {
	if err := event.Dispatch(r, Attempting{Factor: factor, Purpose: purposeConfirm}); err != nil {
		return answered{}, err
	}

	owner := accountOf(k.config, user)
	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return answered{}, err
	}
	// Out of guesses, nothing can finish it. Failing it here rather than
	// refusing keeps the account's counts counting.
	var shown *authenticator
	if !confirming.Exhausted {
		options := usefulFor(r, *confirming.Requirement, confirming.Verifications, authenticators)
		if found, ok := pick(*confirming, options, factor, stringField(input, "authenticator"), true); ok {
			shown = &found
		}
	}

	known, err := k.knownBrowser(r, &owner)
	if err != nil {
		return answered{}, err
	}
	cleared, err := clearedMark(r, owner.key())
	if err != nil {
		return answered{}, err
	}
	limits := confirmLimits(k.config.Limits, k.config.Features.Devices, factor, r.IP(), owner, shown, known, cleared)

	check := func() (bool, error) {
		// Inside the limits, as the PHP package validates in its pipeline:
		// an answer that doesn't validate is counted, but not as a failure
		// in a row.
		if invalid := requiredString(input, errorKeyOf(factor)); invalid != nil {
			return false, invalid
		}
		if shown == nil {
			return false, nil
		}

		proof, err := verify(k, r, user, *shown, input)
		if err != nil || proof == nil {
			return false, err
		}

		confirming.record(*proof)
		if err := event.Dispatch(r, FactorVerified[U]{User: user, Factor: factor}); err != nil {
			return false, err
		}

		// One Keyring can't check would be skipped, letting less through,
		// so the confirm is refused instead, as the PHP package's
		// DetermineRequirement refuses it.
		if factors := unregistered(authenticators); len(factors) > 0 {
			laravel.Report(r, fmt.Errorf("keyring: user %d has authenticators of factors Keyring for Go doesn't have yet: %s", idOf(user), strings.Join(factors, ", ")))

			return false, unavailable(errorKeyOf(factor))
		}

		return true, nil
	}
	onFailed := func(bool, *int64) error {
		return event.Dispatch(r, FactorFailed[U]{User: user, Factor: factor})
	}

	throttled, err := throttle(r, limits, k.config.Limits, check, onFailed)
	// Said once the failure is counted, whatever a FactorFailed listener
	// did, as at sign in.
	if throttled.accountLocked && startsSignIn(factor) {
		err = errors.Join(err, event.Dispatch(r, AccountLocked[U]{User: user, Factor: factor}))
	}
	if err != nil {
		return answered{}, err
	}

	switch throttled.result {
	case failed:
		return answered{refused: &signInRefusal{}}, nil
	case lockedOut:
		if err := event.Dispatch(r, Lockout{Factor: factor, RetryAfter: throttled.retryAfter}); err != nil {
			return answered{}, err
		}

		return answered{refused: &signInRefusal{throttled: true, retryAfter: throttled.retryAfter}}, nil
	}

	return answered{complete: confirming.complete()}, nil
}

// startsSignIn reports whether a factor can start a sign in on its own:
// its limits are the account's, and failures in a row lock it for the
// account.
func startsSignIn(factor string) bool {
	return slices.Contains([]string{"password", "passkey", "sso"}, factor)
}

// verifyPassword checks the password typed on the confirm page against the
// user's, as the PHP package's Password::verify(): in NFC, and a password
// past what bcrypt reads never passes on its start. The hash isn't
// upgraded here, as it isn't at sign in: auth.Session signs a fingerprint
// of it into every session.
func verifyPassword[U any](_ *Keyring[U], r *web.Request, user *U, shown authenticator, input map[string]any) (*verification, error) {
	hashed := passwordOf(user)
	if hashed == "" || !hash.From(r).CheckLogin(forVerifying(stringField(input, "password"), hashed), hashed) {
		return nil, nil
	}

	proof := shown.wouldProve(unixNow(r))

	return &proof, nil
}

// stringField is a field of the input as a string, or "".
func stringField(input map[string]any, name string) string {
	value, _ := input[name].(string)

	return value
}

// requiredString refuses a field that's missing or isn't a string, as
// Laravel's required|string rules.
func requiredString(input map[string]any, field string) error {
	switch value := input[field].(type) {
	case string:
		// Laravel's TrimStrings leaves passwords as they are, and trims
		// the rest.
		if field == "password" && value != "" || strings.TrimSpace(value) != "" {
			return nil
		}
	case nil:
	default:
		return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{"The " + field + " field must be a string."}}}}
	}

	return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{"The " + field + " field is required."}}}}
}

// confirmLimits are the limits an answer on the confirm page runs under,
// as the PHP package's Throttle::limitsFor() gives a factor for a signed-in
// user (the Rust crate's challenge_limits): the address's, counted for the
// account alone from a browser it has signed in from; the account's minute
// for the factor, counted under the mark its limits were last cleared
// under for a factor that can start a sign in; and the failures in a row
// on the authenticator shown, when there is one to count them on. None
// refuses quietly: the account is the signed-in user's.
func confirmLimits(settings Limits, devices bool, factor, ip string, owner account, shown *authenticator, known bool, cleared string) []limit {
	suffix := ""
	if known {
		suffix = "|known"
	}
	since := ""
	var holdAfter int64
	if startsSignIn(factor) {
		since = "|cleared|" + cleared
		holdAfter = int64(settings.LockAfter)
	}

	var limits []limit
	if settings.PerIP > 0 {
		key := factor + "|ip|" + ip
		if known {
			key += "|account|" + owner.key()
		}
		ipLimit := perMinuteLimit(key, settings.PerIP, false)
		ipLimit.kind = shared
		limits = append(limits, ipLimit)
	}

	accountLimit := perMinuteLimit(factor+"|account|"+owner.key()+since+suffix, settings.PerAccount, false)
	accountLimit.holdAfter = holdAfter
	limits = append(limits, accountLimit)

	if counts := consecutiveFor(settings, devices, factor, &owner, known); counts != nil && shown != nil {
		counts.authenticator = shown.ID
		limits = append(limits, limit{
			key:      factor + "|consecutive" + suffix,
			max:      math.MaxInt64,
			kind:     consecutive,
			failures: counts,
		})
	}

	return limits
}

// expired sends the browser back to the confirm page to start again, with
// why on the field the page asks for next, as the PHP package's
// ChallengeController::expired(): a JSON request gets the error as a
// validation error, with the page by name. A new confirm of one factor is
// begun for that page.
func (k *Keyring[U]) expired(r *web.Request, user *U, message string) *web.Response {
	confirming, err := k.confirming(r, user)
	if err != nil {
		return web.Fail(err)
	}
	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return web.Fail(err)
	}

	field := k.config.Username
	if options := usefulFor(r, *confirming.Requirement, confirming.Verifications, authenticators); len(options) > 0 {
		next, _ := choose(confirming, options, "", "")
		field = errorKeyOf(next.Factor)
	}
	url := k.confirmURL(r)

	if !wantsJSON(r) {
		r.Session().FlashErrors("default", validation.Errors{{Field: field, Messages: []string{message}}})

		return web.Redirect(url)
	}

	return web.JSON(struct {
		Message  string              `json:"message"`
		Errors   map[string][]string `json:"errors"`
		Page     string              `json:"page"`
		Redirect string              `json:"redirect"`
	}{message, map[string][]string{field: {message}}, "confirm", url}).WithStatus(http.StatusUnprocessableEntity)
}

// startOver drops a confirm whose code was guessed too many times: the
// only way on is to start again.
func (k *Keyring[U]) startOver(r *web.Request, user *U) *web.Response {
	forgetAttempt(r, purposeConfirm)

	return k.expired(r, user, tooManyCodesMessage)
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
	confirmAssurance(r, done.Verifications, done.added())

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
	if moved != "" {
		r.Session().Put(sessionKey, moved)
	}
	r.Session().Regenerate()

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
