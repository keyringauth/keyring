package keyring

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"

	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// The challenge pages, as the PHP package's ChallengeController serves
// them, one set for both purposes: signing in, where a sign in that proved
// its password waits for a second factor (GET /login/challenge/{factor?}
// and POST /login/challenge/{factor}), and confirming it's you, a step-up
// (GET /confirm/{factor?} and POST /confirm/{factor}, in confirm.go). The
// page shows one of the factors the attempt can still take, the user's
// default when none is named, with the others as alternatives, each on a
// page of its own. An answer runs through the factor's rate limits, inside
// the timebox: a right one finishes the attempt when it's enough (signed
// in, or confirmed), or saves it and asks for the next factor; a wrong one
// is a 422 on the factor's field, and a lockout a 429. Each purpose keeps
// its attempt under a session key of its own (attempts.go), so nothing
// one keeps can answer the other.
//
// Each factor plugs in by its key: challengeVerifiers says how to check an
// answer, and errorKeyOf which field a refusal goes on. The factors that
// send a code (codes.go) send one only when asked (POST .../{factor}/send),
// never as the page is shown, so prefetching or reloading it sends nothing.

// challengeVerifier checks an answer for a factor, from the request's
// input, and returns what it proved, or nil for a wrong one. Anything
// single use is spent here, and what the page kept for the factor in the
// attempt (a passkey's options) is taken out of it. An input error is
// answered as one, counted against the rate limits but not as a failure in
// a row.
type challengeVerifier[U auth.Authenticatable] func(k *Keyring[U], r *web.Request, user *U, current *attempt, shown authenticator, candidates []authenticator, input map[string]any) (*verification, error)

// challengeVerifiers are the factors a challenge can check an answer for,
// by key: the password (while Factors.Password is on), passkeys (while Factors.Passkeys is on), the
// authenticator app and recovery codes, the same at sign in and on the
// confirm page, as the PHP package's factors don't look at the purpose,
// and every code factor the application has. Which of them a page takes is the attempt's to say
// (usefulFor): a recovery code only stands in beside another factor, so a
// confirm of one factor never offers it, and an answer for a factor not
// offered is refused as a wrong one.
func challengeVerifiers[U auth.Authenticatable](cfg Config) map[string]challengeVerifier[U] {
	verifiers := map[string]challengeVerifier[U]{"totp": verifyTotp[U], "recovery": verifyRecovery[U]}
	if cfg.Factors.Password {
		verifiers["password"] = verifyPassword[U]
	}
	for _, key := range cfg.webAuthnFactorKeys() {
		verifiers[key] = verifyPasskey[U]
	}
	for _, key := range cfg.codeFactorKeys() {
		verifiers[key] = verifyCode[U]
	}

	return verifiers
}

// errorKeyOf is the field a refusal for a factor goes on, as the PHP
// package's errorKey(): password for the password, credential for a
// WebAuthn key factor, code for the rest.
func errorKeyOf(factor string) string {
	switch factor {
	case "password":
		return "password"
	case "passkey", "security-key":
		return "credential"
	}
	if isCustomKeyFactor(factor) {
		return "credential"
	}

	return "code"
}

// errorKeyOf is the field a refusal for a factor goes on, as errorKeyOf,
// but for a link to an identity provider, whose problems show on the
// login page's username field, as the PHP package's
// SingleSignOn::errorKey(), and any WebAuthn key factor configured on k.
func (k *Keyring[U]) errorKeyOf(factor string) string {
	if factor == "sso" {
		return k.config.Username
	}
	if k.config.isWebAuthnFactor(factor) {
		return "credential"
	}

	return errorKeyOf(factor)
}

// Messages the challenge pages answer with, as the PHP package's.
const (
	expiredMessage      = "Your sign in timed out. Please start again."
	invalidMessage      = "That didn't work. Check it and try again."
	tooManyCodesMessage = "Too many wrong codes. Please start again."
	unavailableMessage  = "Your account needs a sign-in method that isn't set up. Please contact support."
)

// showChallenge answers GET /login/challenge/{factor?}: the page for one of
// the options of the sign in waiting for its next factor. Without one, or
// with nothing left that could finish it, the browser starts again at the
// login page.
func (k *Keyring[U]) showChallenge(r *web.Request) *web.Response {
	pending, user, err := k.currentAttempt(r, purposeLogin, 0)
	if err != nil {
		return web.Fail(err)
	}
	if pending == nil {
		return k.startAgainAtLogin(r, ReasonExpired, expiredMessage)
	}
	if pending.Exhausted {
		forgetPendingLogin(r)

		return k.startAgainAtLogin(r, ReasonTooManyCodes, tooManyCodesMessage)
	}

	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	options := usefulFor(r, *pending.Requirement, pending.Verifications, answering(authenticators, purposeLogin))

	// Nothing the user has can finish it, such as a second factor taken off
	// the account meanwhile, and coming back here would only loop.
	if len(options) == 0 {
		forgetPendingLogin(r)

		return k.startAgainAtLogin(r, ReasonUnavailable, unavailableMessage)
	}

	return k.showOption(r, user, pending, options, authenticators, k.challengeURL(r))
}

// showOption answers with the page for the option asked for, the user's
// default when none is named, with the others as alternatives, and keeps
// which one it showed on the attempt, with what the factor sends the page
// to answer with (challengeFor). A factor the attempt doesn't offer goes
// back to the page's default, at back. FactorChallenged says which was
// shown.
func (k *Keyring[U]) showOption(r *web.Request, user *U, shown *attempt, options, authenticators []authenticator, back string) *web.Response {
	// The query is trimmed as Laravel's TrimStrings trims it.
	chosen, ok := choose(*shown, options, r.PathValue("factor"), laravelTrimmed(r.URL.Query().Get("authenticator")))
	if !ok {
		return web.Redirect(back)
	}

	shown.present(chosen)
	challenge, err := k.challengeFor(r, shown, chosen, options)
	if err != nil {
		return web.Fail(err)
	}
	if err := saveAttempt(r, *shown); err != nil {
		return web.Fail(err)
	}

	challenged := FactorChallenged[U]{User: user, Purpose: shown.Purpose, Factor: chosen.Factor}
	if !chosen.virtual {
		challenged.AuthenticatorID = chosen.ID
	}
	if err := event.Dispatch(r, challenged); err != nil {
		return web.Fail(err)
	}

	alternatives := []map[string]any{}
	for _, option := range options {
		if option.ID != chosen.ID {
			alternatives = append(alternatives, option.presented())
		}
	}

	page := "challenge"
	if shown.Purpose == purposeConfirm {
		page = "confirm"
	}

	return k.render(r, page, map[string]any{
		"purpose":        shown.Purpose,
		"factor":         chosen.Factor,
		"authenticator":  chosen.presented(),
		"challenge":      challenge,
		"alternatives":   alternatives,
		"canTrustDevice": k.canTrustDevice(r, *shown, chosen),
		"expiresAt":      iso8601(shown.ExpiresAt),
	})
}

// challengeFor is what the factor sends the page to answer with, as the
// PHP package's Factor::challenge(): a passkey's options, kept in the
// attempt, a code factor's length and whether a code was sent, and
// nothing for the password, an authenticator app or recovery codes, as
// PHP writes an empty array.
func (k *Keyring[U]) challengeFor(ctx context.Context, shown *attempt, chosen authenticator, authenticators []authenticator) (any, error) {
	if k.config.isWebAuthnFactor(chosen.Factor) {
		return k.passkeyChallenge(shown, chosen.Factor, authenticators)
	}
	if chosen.Factor == "sso" {
		r, _ := ctx.(*web.Request)
		if r == nil {
			return []any{}, nil
		}

		return k.ssoChallenge(r, chosen)
	}
	if settings, ok := k.config.codeSettingsOf(chosen.Factor); ok {
		return codeChallenge(ctx, settings, *shown)
	}

	return []any{}, nil
}

// canTrustDevice reports whether "don't ask again on this device" could be
// earned by answering the authenticator shown, as the PHP package's
// canTrustDevice(): at sign in, with devices on and Devices.TrustFor set,
// where the answer would prove two factors. The answer asks for it with its
// trust field.
func (k *Keyring[U]) canTrustDevice(r *web.Request, shown attempt, chosen authenticator) bool {
	return shown.Purpose == purposeLogin &&
		k.config.Features.Devices &&
		k.config.Devices.TrustFor > 0 &&
		aal2().isMetBy(append(slices.Clone(shown.Verifications), chosen.wouldProve(unixNow(r))))
}

// verifyChallenge answers POST /login/challenge/{factor}: an answer for the
// sign in waiting for its next factor. Once its requirement is met the user
// is signed in, as after a password that was enough, with the sign in's
// alerts; short of it, a 202 back to the challenge page for the next one.
func (k *Keyring[U]) verifyChallenge(r *web.Request) *web.Response {
	return k.verifyChallengeOf(r, r.PathValue("factor"))
}

// verifyChallengeOf is verifyChallenge for the factor given: the route's,
// or the email code for a sign-in link's button.
func (k *Keyring[U]) verifyChallengeOf(r *web.Request, factor string) *web.Response {
	pending, user, err := k.currentAttempt(r, purposeLogin, 0)
	if err != nil {
		return web.Fail(err)
	}
	if pending == nil {
		return k.startAgainAtLogin(r, ReasonExpired, expiredMessage)
	}

	verify, ok := challengeVerifiers[U](k.config)[factor]
	if !ok {
		return web.Abort(http.StatusNotFound)
	}

	// "Remember me" was ticked with the password, and is on the attempt;
	// "don't ask again on this device" (the trust field) can be ticked
	// with any right answer, and is kept on it (answerAttempt).
	complete, res := k.checkAnswer(r, user, pending, factor, verify, k.challengeURL(r))
	if !complete {
		return res
	}

	alerts, err := k.completeSignIn(r, user, pending.Verifications, pending.Remember, pending.Device.Trust)
	if err != nil {
		return web.Fail(err)
	}

	return k.authenticated(r, alerts)
}

// checkAnswer checks an answer for the attempt inside the timebox, and
// reports whether it met the attempt's requirement, which has been
// forgotten from the session for the caller to finish. Otherwise it
// answers: a refusal, after the timebox, on the factor's field, or, for a
// right answer that isn't enough, the attempt saved on a new session ID
// and a 202 back to its page at back.
func (k *Keyring[U]) checkAnswer(r *web.Request, user *U, current *attempt, factor string, verify challengeVerifier[U], back string) (bool, *web.Response) {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return false, web.Fail(err)
	}

	return k.checkAnswerWith(r, user, current, factor, verify, back, input, "")
}

// checkAnswerWith is checkAnswer with the input given, a refusal sent to
// refusedTo with its errors for a browser when that's set: an identity
// provider's callback, which the browser didn't come from a form for.
func (k *Keyring[U]) checkAnswerWith(r *web.Request, user *U, current *attempt, factor string, verify challengeVerifier[U], back string, input map[string]any, refusedTo string) (bool, *web.Response) {
	box := k.startTimebox(r)
	done, err := k.answerAttempt(r, user, current, factor, verify, input)
	if err != nil || done.refused != nil {
		// Every refusal takes as long, so how long it took says nothing
		// about how far it got.
		box.wait()
	}
	if err != nil {
		return false, web.Fail(err)
	}

	switch {
	case done.refused != nil:
		reason, message := ReasonInvalidProof, invalidMessage
		if current.Exhausted {
			reason, message = ReasonTooManyCodes, tooManyCodesMessage
		}
		// Persist any state mutations made during verification (such as
		// clearing spent WebAuthn options or marking the attempt exhausted).
		if err := saveAttempt(r, *current); err != nil {
			return false, web.Fail(err)
		}

		return false, failedTo(r, refusedTo, k.refusedOn(r, factor, k.errorKeyOf(factor), *done.refused, reason, message))
	case !done.complete:
		// A factor was just proved, so whoever planted or copied the old
		// session ID mustn't share the progress.
		regenerateSession(r)
		if err := saveAttempt(r, *current); err != nil {
			return false, web.Fail(err)
		}

		page := "challenge"
		if current.Purpose == purposeConfirm {
			page = "confirm"
		}

		return false, k.challengedTo(r, page, back)
	}

	forgetAttempt(r, current.Purpose)

	return true, nil
}

// presented is an authenticator as a challenge page offers it, as the PHP
// package's Factor::present() without when it was added or last used: at
// sign in the page is shown to whoever has the password, who has no call to
// learn when its owner was last here. A set of recovery codes says how many
// are left, and whether one has been used, which is when the user should be
// asked to make a new set.
func (a authenticator) presented() map[string]any {
	var id any
	if !a.virtual {
		id = a.ID
	}

	presented := map[string]any{"factor": a.Factor, "id": id, "name": a.Name}
	if a.Factor == "recovery" {
		presented["remaining"], presented["replace"] = a.remaining, a.codeUsed
	}
	if a.Factor == "email-code" {
		presented["hint"] = a.hint
	}
	// A link says which provider and address it is, as the PHP package's
	// SingleSignOn::present().
	if a.Factor == "sso" {
		presented["provider"], presented["email"] = metaValue(a.Meta, "provider"), metaValue(a.Meta, "email")
	}

	return presented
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

// answered is how an answer at a challenge went.
type answered struct {
	// complete is whether the attempt's requirement is met.
	complete bool
	refused  *signInRefusal
}

// answerAttempt checks an answer for an attempt under the factor's rate
// limits, as the PHP package's EnsureNotThrottled and VerifyFactor steps
// do for a sign in that knows its user and for a confirm, and notes what it
// proved on the attempt. The attempt names its account, so none of its
// limits refuse quietly: they're the address's (counted for the account
// alone from a browser it has signed in from), the account's minute for
// the factor, and the failures in a row on the authenticator, which the
// password shares with signing in.
func (k *Keyring[U]) answerAttempt(r *web.Request, user *U, confirming *attempt, factor string, verify challengeVerifier[U], input map[string]any) (answered, error) {
	if err := event.Dispatch(r, Attempting{Factor: factor, Purpose: confirming.Purpose}); err != nil {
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
	var options []authenticator
	if !confirming.Exhausted {
		options = usefulFor(r, *confirming.Requirement, confirming.Verifications, answering(authenticators, confirming.Purpose))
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
	limits := challengeLimits(k.config.Limits, k.config.Features.Devices, k.config.emailSignsIn(), factor, clientIP(r), owner, shown, known, cleared)

	// Whether a step of the pipeline refused a right answer: refused as a
	// wrong one, without saying the factor failed.
	stepRefused := false
	check := func() (bool, error) {
		// Inside the limits, as the PHP package validates in its pipeline:
		// an answer that doesn't validate is counted, but not as a failure
		// in a row.
		// A test may decide the answer itself (keyringtest.Fake), for the
		// authenticator it's for, without looking at it, or the rules.
		passes, decided := k.decision(r, factor)
		if invalid := validAnswer(k.config, factor, input); invalid != nil && !decided {
			return false, invalid
		}
		if shown == nil {
			return false, nil
		}

		var proof *verification
		var err error
		if decided {
			// Marked as used, as the PHP package's VerifyFactor marks a
			// faked pass's authenticator.
			if passes && !shown.virtual {
				err = markUsed(r, shown.ID)
			}
			if passes {
				proved := shown.wouldProve(unixNow(r))
				proof = &proved
			}
		} else {
			proof, err = verify(k, r, user, confirming, *shown, options, input)
		}
		if err != nil {
			return false, err
		}
		// Noted once the answer was looked at, right even when a step
		// after the proof refuses it.
		k.noteCheck(r, factor, proof != nil)
		if proof == nil {
			return false, nil
		}

		confirming.record(*proof)
		if err := event.Dispatch(r, FactorVerified[U]{User: user, Factor: factor}); err != nil {
			return false, err
		}

		// "Don't ask again on this device", ticked with a right answer at
		// any step, is kept for when the sign in completes, as the PHP
		// package's ResolveDevice notes it after the factor is verified: a
		// wrong answer's is never kept. A confirm never trusts a device,
		// as the PHP package's SignIn::confirm() doesn't.
		if confirming.Purpose == purposeLogin && boolean(input["trust"]) {
			confirming.Device.Trust = true
		}

		// The pipeline's steps run for every answer, a confirm's too. The
		// policy is asked again on every answer at sign in, as the PHP
		// package's DetermineRequirement runs after each factor, so a
		// requirement that changed since the password is the one met. A
		// confirm keeps the requirement it was started with. One Keyring
		// can't check would be skipped, letting less through, so the
		// attempt is refused instead.
		seen, err := attemptFrom(r, k.config, *confirming, owner)
		if err != nil {
			return false, err
		}
		steps := &StepContext[U]{User: user, Factor: factor, Attempt: seen, errorKey: k.errorKeyOf(factor), owner: owner}
		required, err := k.runSteps(r, steps, authenticators, confirming.Requirement)
		if err != nil || required == nil {
			stepRefused = err == nil

			return false, err
		}
		steps.Attempt.noteOn(confirming)
		confirming.Requirement = required

		return true, nil
	}
	failure := FactorFailed[U]{User: user, Factor: factor, Purpose: confirming.Purpose, FirstFactor: confirming.firstFactor()}
	if first := confirming.firstVerification(); first != nil && first.Authenticator != nil {
		failure.firstAuthenticator = *first.Authenticator
	}
	if shown != nil && !shown.virtual {
		failure.AuthenticatorID = shown.ID
	}
	onFailed := func(bool, *int64) error {
		// The answer was right: a step refused it.
		if stepRefused {
			return nil
		}

		// A passkey whose count didn't go up is said once the failure is
		// counted, before it, as at sign in.
		var said error
		if suspected := confirming.suspected; suspected != nil {
			confirming.suspected = nil
			said = event.Dispatch(r, CloneSuspected[U]{User: user, Factor: suspected.Factor, AuthenticatorID: suspected.ID, Name: suspected.Name})
		}

		return errors.Join(said, event.Dispatch(r, failure))
	}

	throttled, err := throttle(r, limits, k.config.Limits, check, onFailed)
	// Said once the failure is counted, whatever a FactorFailed listener
	// did, as at sign in.
	if throttled.accountLocked && k.startsSignIn(factor) {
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
// account. The application's own primary factors (isPrimaryKey) can too.
func startsSignIn(factor string) bool {
	return startsSignInFor(false, factor)
}

func startsSignInFor(emailCodesSignIn bool, factor string) bool {
	return (emailCodesSignIn && factor == "email-code") || slices.Contains([]string{"password", "passkey", "sso"}, factor) || isPrimaryKey(factor)
}

func (k *Keyring[U]) startsSignIn(factor string) bool {
	return startsSignInFor(k.config.emailSignsIn(), factor)
}

// verifyPassword checks the password typed at a challenge against the
// user's, as the PHP package's Password::verify(): in NFC, and a password
// past what bcrypt reads never passes on its start. The hash isn't
// upgraded here, as it isn't at sign in: auth.Session signs a fingerprint
// of it into every session.
func verifyPassword[U auth.Authenticatable](k *Keyring[U], r *web.Request, user *U, _ *attempt, shown authenticator, _ []authenticator, input map[string]any) (*verification, error) {
	hashed := k.passwordOf(r, user)
	if hashed == "" || !hash.From(r).CheckLogin(forVerifying(stringField(input, "password"), hashed), hashed) {
		return nil, nil
	}

	proof := shown.wouldProve(unixNow(r))

	return &proof, nil
}

// stringField is a field of the input as a string, or "".
func stringField(input map[string]any, name string) string {
	value, _ := input[name].(string)
	if slices.Contains(untrimmed, name) {
		return value
	}

	return laravelTrimmed(value)
}

// requiredString refuses a field that's missing or isn't a string, as
// Laravel's required|string rules.
func requiredString(input map[string]any, field string) error {
	switch value := input[field].(type) {
	case string:
		// Laravel's TrimStrings leaves passwords as they are, and trims
		// the rest.
		if slices.Contains(untrimmed, field) && value != "" || laravelTrimmed(value) != "" {
			return nil
		}
	case nil:
	default:
		return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{"The " + field + " field must be a string."}}}}
	}

	return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{"The " + field + " field is required."}}}}
}

// challengeLimits are the limits an answer at a challenge runs under, as
// the PHP package's Throttle::limitsFor() gives a factor for an attempt
// that knows its user (the Rust crate's challenge_limits): the address's, counted for the
// account alone from a browser it has signed in from; the account's minute
// for the factor, counted under the mark its limits were last cleared
// under for a factor that can start a sign in; and the failures in a row
// on the authenticator shown, when there is one to count them on. None
// refuses quietly: the account is the one the attempt is for, which the
// browser proved a factor of already. A factor that only comes second has
// no hold after LockAfter lockouts: its user signs in another way.
func challengeLimits(settings Limits, devices, emailCodesSignIn bool, factor, ip string, owner account, shown *authenticator, known bool, cleared string) []limit {
	// A known browser's minute is told apart before the account, as
	// factorLimits() tells it apart.
	perAccount, suffix := "|account|", ""
	if known {
		perAccount, suffix = "|account-known|", "|known"
	}
	since := ""
	var holdAfter int64
	if startsSignInFor(emailCodesSignIn, factor) {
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

	accountLimit := perMinuteLimit(factor+perAccount+owner.key()+since, settings.PerAccount, false)
	accountLimit.holdAfter = holdAfter
	limits = append(limits, accountLimit)

	if counts := consecutiveFor(settings, devices, emailCodesSignIn, factor, &owner, known); counts != nil && shown != nil {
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

// startAgainAtLogin sends the browser back to the login page to start its
// sign in again, with why on the username, as the PHP package's
// ChallengeController::expired() does at sign in.
func (k *Keyring[U]) startAgainAtLogin(r *web.Request, reason RefusalReason, message string) *web.Response {
	return k.startAgain(r, "login", k.loginURL(r), k.config.Username, reason, message)
}

// startAgain sends the browser back to a page with why on one of its
// fields, as the PHP package's ChallengeController::startAgain(): a JSON
// request gets the error as a validation error would put it, with the page
// to go to by name, since a redirect followed would answer with that page
// as though it had gone through, and the error would be lost.
func (k *Keyring[U]) startAgain(r *web.Request, page, url, field string, reason RefusalReason, message string) *web.Response {
	if !wantsJSON(r) {
		r.Session().FlashErrors("default", validation.Errors{{Field: field, Messages: []string{message}}})

		return web.Redirect(url)
	}

	return web.JSON(struct {
		Message  string              `json:"message"`
		Errors   map[string][]string `json:"errors"`
		Page     string              `json:"page"`
		Redirect string              `json:"redirect"`
		Reason   RefusalReason       `json:"reason,omitempty"`
	}{message, map[string][]string{field: {message}}, page, url, reason}).WithStatus(http.StatusUnprocessableEntity)
}
