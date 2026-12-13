package keyring

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
	"golang.org/x/text/unicode/norm"
)

// alertsKey is where a sign in flashes its "was this you?" alerts, as the
// PHP package's SignIn::ALERTS.
const alertsKey = "keyring.alerts"

// showLogin answers GET /login with the login page.
func (k *Keyring[U]) showLogin(r *web.Request) *web.Response {
	emailSignIn, err := k.emailSignInProps(r)
	if err != nil {
		return web.Fail(err)
	}

	props := map[string]any{
		"canResetPassword": urls.Has(r, "password.request"),
		"canRegister":      urls.Has(r, "register"),
		// Whether the form takes a password, and, while emailed codes sign
		// in, how long a code is and whether this browser asked for one.
		"canSignInWithPassword": k.config.Factors.Password,
		"emailSignIn":           emailSignIn,
		// A status flashed before, such as a sign out's, as its message.
		"status": statusMessageOf(r),
		// The identity providers to offer buttons for, once single sign-on
		// is on.
		"providers": k.ssoProviders(r),
	}
	// How this browser last signed in, only with the feature on.
	if k.config.Features.LastLoginMethod {
		props["lastLoginMethod"] = nil
		if method := k.LastLoginMethod(r); method != "" {
			props["lastLoginMethod"] = method
		}
	}

	return k.render(r, "login", props)
}

// login answers POST /login: a sign in with a password, through the rate
// limits, the password and the policy, as the PHP package's pipeline runs
// it. Signed in, on to the challenge for a second factor, or refused.
// A 404 while Factors.Password is off.
func (k *Keyring[U]) login(r *web.Request) *web.Response {
	if !k.config.Factors.Password {
		return web.Abort(http.StatusNotFound)
	}

	return answerOf(k.signInWithPassword(r))
}

// answerOf is a sign in's answer, or its refusal or failure.
func answerOf(res *web.Response, err error) *web.Response {
	if err != nil {
		return web.Fail(err)
	}

	return res
}

// signInWithPassword signs in with the username and password the request
// sent, as POST /login does: the answer, or a refusal as the error.
func (k *Keyring[U]) signInWithPassword(r *web.Request) (*web.Response, error) {
	// As the PHP package's Keyring::attempt() forgets a sign in that was
	// half done in this browser first.
	startingSignIn(r)

	username, password, asked, invalid := k.credentials(r)
	if invalid != nil {
		return nil, invalid
	}

	box := k.startTimebox(r)
	result, err := k.attemptPassword(r, username, password, asked)
	if err != nil {
		// A failure takes as long as a refusal, so how long it took says
		// nothing about how far it got.
		box.wait()

		return nil, err
	}

	if result.refused != nil {
		box.wait()

		return nil, k.refusedOn(r, "password", k.config.Username, *result.refused, ReasonInvalidCredentials, authFailed)
	}

	// Trust asked for with a password that was enough is never earned:
	// it proved one factor.
	return k.finishSignIn(r, result, asked)
}

// finishSignIn finishes a sign in no limit or factor refused: on to the
// challenge for what's still to prove, or signed in.
func (k *Keyring[U]) finishSignIn(r *web.Request, result signInResult[U], asked ticked) (*web.Response, error) {
	if result.pending != nil {
		// A proof was just made, so whoever planted or copied the old
		// session ID mustn't share the progress.
		regenerateSession(r)
		if err := savePendingLogin(r, *result.pending); err != nil {
			return nil, err
		}

		return k.challenged(r), nil
	}

	alerts, err := k.completeSignIn(r, result.user, result.proved, asked.remember, asked.trust)
	if err != nil {
		return nil, err
	}

	return k.authenticated(r, alerts), nil
}

// ticked is what the user ticked with the password: "remember me", and
// "don't ask again on this device".
type ticked struct {
	remember bool
	trust    bool
}

// credentials returns the username and password the form sent, and what
// was ticked with them, or a 422 that names each field that's missing.
// They're checked before the rate limits, as the Rust crate checks them: a
// missing field says nothing about any account.
func (k *Keyring[U]) credentials(r *web.Request) (string, string, ticked, error) {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return "", "", ticked{}, err
	}

	// Trimmed as Laravel's TrimStrings trims it, the password aside.
	username, password := stringField(input, k.config.Username), stringField(input, "password")

	// As the PHP package's Password::identificationRules(): required, and
	// max:255, counted in characters.
	var errs validation.Errors
	switch {
	case username == "":
		errs = append(errs, validation.FieldError{Field: k.config.Username, Messages: []string{"The " + attributeLabel(k.config.Username) + " field is required."}})
	case utf8.RuneCountInString(username) > 255:
		errs = append(errs, validation.FieldError{Field: k.config.Username, Messages: []string{"The " + attributeLabel(k.config.Username) + " field must not be greater than 255 characters."}})
	}
	// A password a test passes needs nothing posted (keyringtest.Fake).
	if password == "" && !k.passesFaked(r, "password") {
		errs = append(errs, validation.FieldError{Field: "password", Messages: []string{"The password field is required."}})
	}
	if errs != nil {
		return "", "", ticked{}, &web.InputError{Fields: errs}
	}

	return username, password, ticked{remember: boolean(input["remember"]), trust: boolean(input["trust"])}, nil
}

// boolean reads a field as Laravel's Request::boolean() does: true, 1,
// "1", "true", "on" and "yes" are true, and anything else false.
func boolean(value any) bool {
	switch value := value.(type) {
	case bool:
		return value
	case float64:
		return value == 1
	case string:
		return slices.Contains([]string{"1", "true", "on", "yes"}, strings.ToLower(laravelTrimmed(value)))
	}

	return false
}

// signInResult is where a sign in with a primary factor (the password, a
// passkey, a link to an identity provider or a primary factor of the
// application's own) got to: signed in (user and proved), on to the
// challenge (pending), or refused.
type signInResult[U any] struct {
	user    *U
	proved  []verification
	pending *attempt
	refused *signInRefusal
}

// signInRefusal is why a sign in was refused.
type signInRefusal struct {
	// throttled is whether a rate limit refused it, rather than the
	// password.
	throttled bool
	// retryAfter is how many seconds until a throttled one may try again,
	// or nil when waiting won't.
	retryAfter *int64
}

// attemptPassword runs a password sign in up to the point of signing in.
// Nothing here changes the session. The account's limits are its user's,
// so the user is found by the name typed before the password is checked,
// as the PHP package does.
func (k *Keyring[U]) attemptPassword(r *web.Request, typed, password string, asked ticked) (signInResult[U], error) {
	const factor = "password"

	if err := event.Dispatch(r, Attempting{Factor: factor, Purpose: "login"}); err != nil {
		return signInResult[U]{}, err
	}

	username := normalizeUsername(typed)
	found, err := k.users.FindForLogin(r, username)
	if err != nil {
		return signInResult[U]{}, err
	}

	var owner *account
	if found != nil {
		found := accountOf(k.config, found)
		owner = &found
	}
	known, err := k.knownBrowser(r, owner)
	if err != nil {
		return signInResult[U]{}, err
	}
	// A name nobody has is looked for too, so it costs what a real one
	// does.
	markOf := "name:" + username
	if owner != nil {
		markOf = owner.key()
	}
	cleared, err := clearedMark(r, markOf)
	if err != nil {
		return signInResult[U]{}, err
	}
	limits := factorLimits(k.config.Limits, k.config.Features.Devices, factor, username, clientIP(r), owner, known, cleared)

	// Who the attempt is for: an account the name found that has a
	// password, as the PHP package's Password::identify() finds nobody for
	// a blank one, and that may be signed in here, as its VerifyFactor
	// finds nobody for someone it keeps out (an address registered but not
	// verified, from a browser that didn't follow its link): their right
	// password is refused as a wrong one, and costs as much. The limits
	// above are the account's either way.
	var identified *U
	if found != nil && k.hasPassword(r, found) && k.allowsSignIn(r, found) {
		identified = found
	}

	var result signInResult[U]
	// Whether a step of the pipeline refused a right password: refused as
	// a wrong one, without saying the factor failed.
	stepRefused := false
	check := func() (bool, error) {
		hashed := ""
		if identified != nil {
			hashed = k.passwordOf(r, identified)
		}

		// CheckLogin takes as long for a name nobody has as for a wrong
		// password, and the timebox evens out the rest. The hash isn't
		// upgraded here, as Laravel's Attempt would: auth.Session signs a
		// fingerprint of it into every session, so a new hash would sign
		// out the user's other sessions.
		// A test may decide the password itself (keyringtest.Fake), for
		// whoever the name identified.
		right := false
		if passes, decided := k.decision(r, factor); decided {
			right = passes
		} else {
			right = hash.From(r).CheckLogin(forVerifying(password, hashed), hashed)
		}
		if identified != nil {
			k.noteCheck(r, factor, right)
		}
		if !right || identified == nil {
			return false, nil
		}

		proof := passwordProof(r)
		if err := event.Dispatch(r, FactorVerified[U]{User: identified, Factor: factor}); err != nil {
			return false, err
		}

		authenticators, err := loadAuthenticators(r, k.config, *owner, true)
		if err != nil {
			return false, err
		}

		// The pipeline's steps, which note the device, ask the policy
		// (and refuse an account with a factor Keyring can't check, which
		// would be skipped, letting the password alone through) and run
		// the application's own.
		proved := []verification{proof}
		steps := &StepContext[U]{
			User: identified, Factor: factor, Identifying: true,
			Attempt:  Attempt{Purpose: purposeLogin, Remember: asked.remember, Verifications: []Verification{verificationOf(proof)}},
			errorKey: k.config.Username, owner: *owner,
		}
		required, err := k.runSteps(r, steps, authenticators, nil)
		if err != nil || required == nil {
			stepRefused = err == nil

			return false, err
		}

		if required.isMetBy(proved) {
			result.user, result.proved = identified, proved
		} else {
			pending := startAttempt(r, k.config, identified, proved, *required, asked)
			steps.Attempt.noteOn(&pending)
			result.pending = &pending
		}

		return true, nil
	}
	onFailed := func(refused bool, retryAfter *int64) error {
		// A quiet refusal is announced where the password would have been
		// checked, as a lockout.
		if refused {
			return event.Dispatch(r, Lockout{Factor: factor, RetryAfter: retryAfter})
		}
		// The password was right: a step refused it.
		if stepRefused {
			return nil
		}

		return event.Dispatch(r, FactorFailed[U]{User: identified, Factor: factor, Username: username, Purpose: purposeLogin})
	}

	throttledResult, err := throttle(r, limits, k.config.Limits, check, onFailed)

	// Said once the failure is counted, whatever a FactorFailed listener
	// did: a failing one mustn't keep the account's lock from being
	// announced, and logged, as the Rust crate's audit found.
	if throttledResult.accountLocked && identified != nil {
		err = errors.Join(err, event.Dispatch(r, AccountLocked[U]{User: identified, Factor: factor}))
	}
	if err != nil {
		return signInResult[U]{}, err
	}

	switch throttledResult.result {
	case failed:
		return signInResult[U]{refused: &signInRefusal{}}, nil
	case lockedOut:
		if !throttledResult.announced {
			if err := event.Dispatch(r, Lockout{Factor: factor, RetryAfter: throttledResult.retryAfter}); err != nil {
				return signInResult[U]{}, err
			}
		}

		return signInResult[U]{refused: &signInRefusal{throttled: true, retryAfter: throttledResult.retryAfter}}, nil
	}

	return result, nil
}

// forVerifying is the password to check against a stored hash, as the PHP
// package's PasswordRules::forVerifying(): in NFC, and for a bcrypt hash,
// which reads only 72 bytes and stops at a NUL, a password longer or with a
// NUL is swapped for a random one, a wrong password in every way, so it
// never passes on its start alone.
func forVerifying(password, hashed string) string {
	password = norm.NFC.String(password)

	if (hashed == "" || strings.HasPrefix(hashed, "$2")) && (len(password) > hash.MaxBytes || strings.ContainsRune(password, 0)) {
		return str.Random(32)
	}

	return password
}

// unavailable refuses a user with an authenticator of a factor Keyring for
// Go can't check yet, with a 422 on field, as the PHP package's
// "unavailable" message.
func unavailable(field string) error {
	return refusedBecause(ReasonUnavailable, field, unavailableMessage)
}

// refusedOn answers a refused sign in or confirm with its message on
// field: a 422 with wrong, for the reason given, for a wrong proof of
// factor (the same for a name nobody has), and a 429 for a lockout. A browser that doesn't ask for JSON gets
// the 422 whatever the refusal, which Laravel sends back to the form with
// the message, as the PHP package's ValidationException goes back whatever
// its status.
func (k *Keyring[U]) refusedOn(r *web.Request, factor, field string, refused signInRefusal, reason RefusalReason, wrong string) error {
	if !refused.throttled {
		return refusedBecause(reason, field, wrong)
	}

	reason, message := k.lockedOut(factor, refused.retryAfter)

	return throttledOn(r, field, reason, message)
}

// throttledOn is a refusal by the limits, its message on field, for the
// reason given: a 429 for JSON, and for a page the errors a form shows, as
// Laravel answers a ValidationException with status(429). Either way
// RefusalReasonOf reads its reason.
func throttledOn(r *web.Request, field string, reason RefusalReason, message string) error {
	status := http.StatusTooManyRequests
	if !r.ExpectsJSON() {
		status = http.StatusUnprocessableEntity
	}

	return &refusedError{
		InputError: &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{message}}}},
		reason:     reason,
		status:     status,
	}
}

// lockedOut is a lockout's reason and message for factor, as the PHP
// package's Throttle::lockedOut() words it: a lock that lifts by itself
// says how long it has left, and one past LongestLock says what ends it,
// which for a factor that can't start a sign in, refused for good after
// its failures in a row, is signing in another way and setting it up
// again.
func (k *Keyring[U]) lockedOut(factor string, retryAfter *int64) (reason RefusalReason, message string) {
	if retryAfter == nil || *retryAfter > seconds(k.config.Limits.LongestLock) {
		if !k.startsSignIn(factor) {
			return ReasonFactorLocked, "Too many failed attempts. Sign in another way, then remove this sign-in method and add it again."
		}

		return ReasonAccountLocked, "Too many failed attempts. Reset your password to sign in again."
	}

	return ReasonThrottled, countdownMessage(*retryAfter)
}

// countdownMessage is the PHP package's Throttle::exception(): Laravel's
// auth.throttle, counting down the seconds until the limit lifts.
func countdownMessage(retryAfter int64) string {
	wait := max(retryAfter, 1)
	unit := "seconds"
	if wait == 1 {
		unit = "second"
	}

	return "Too many login attempts. Please try again in " + strconv.FormatInt(wait, 10) + " " + unit + "."
}

// completeSignIn signs the user in: the one place a browser becomes signed
// in, as the PHP package's SignIn::complete(). auth.Login moves the browser
// to a new session ID, what was proved is kept in the session, the
// browser's device is recorded (and trusted, when the user asked to trust
// it and the sign in earned it), then the session is recorded in the
// registry at the level what was proved reaches, and a record the browser
// was on before ends. With "remember me" ticked (remember), auth.Session
// gives the browser its remember cookie, and Keyring its own, naming the
// record, which is kept as remembered. It returns the sign in's "was this you?" alerts, which
// it also flashes as keyring.alerts.
//
// If signing the guard in or recording the sign in fails, the record (if
// it was made) is ended and this browser alone signed out before the error
// is returned, as the PHP package's SignIn::complete() signs it out
// (onlyThisBrowser): the user's remember token stays, so their other
// remembered browsers do too, and the guard's remember cookie auth.Login
// queued is taken back. Once it's recorded the browser is signed in: a
// listener that fails after that returns its error with the sign in done.
func (k *Keyring[U]) completeSignIn(r *web.Request, user *U, proved []verification, remember, trust bool) ([]Alert, error) {
	// A user type Keyring can't keep sessions for fails before anything
	// changes: an impersonation on the browser isn't ended on the way to
	// the error.
	if err := checkIdentifier(user); err != nil {
		return nil, err
	}

	// Someone the application keeps out, or whose address isn't verified
	// where that keeps them out, is refused as a wrong password is, as the
	// PHP package's SignIn::complete() refuses them.
	if !k.allowsSignIn(r, user) {
		return nil, refusedBecause(ReasonInvalidCredentials, k.config.Username, authFailed)
	}

	// Signing in on a session that still holds an impersonation, an
	// application's own SignInAs while impersonating say, ends it first, as
	// the PHP package's SignIn::complete(): signed out, with the
	// impersonator's parked session, so nothing is left parked for the next
	// request to go back to. When that fails, the browser is signed out
	// before the failure is returned, rather than carrying on as whoever it
	// was impersonating, on an impersonation announced as ended.
	if parked := parkedOf(r); parked != nil {
		if err := k.impersonationSignedOut(r, parked); err != nil {
			return nil, errors.Join(err, k.signOutImpersonatingBrowser(r, reasonImpersonationEnded))
		}
	}

	// A reset or change stopped early may have saved since: what the old
	// password started goes before this session starts. A failure is
	// reported: it doesn't keep anyone from signing in.
	if _, err := k.settleUnsettled(r, user); err != nil {
		laravel.Report(r, err)
	}

	owner := accountOf(k.config, user)
	previous := recordOf(r)
	level := assuranceOf(proved)

	device, ended, err := k.recordSignIn(r, user, owner, proved, level, remember, trust && k.earnedTrust(user, proved), previous)
	if err != nil {
		// Whatever failed may fail again as the record is ended, and the
		// browser is signed out all the same.
		_ = k.signOutFailedSignIn(r, remember)

		return nil, err
	}

	// A password reset or change, an email change, or a sign-in method
	// taken off the account signs out the sessions registered by then. This
	// one was still being checked, and is only registered now, so it's
	// looked at again: changed meanwhile, it ends here.
	if ended {
		// The change stopped trusting every device before this one was
		// recorded, so whatever trust it was just given goes too. Signed
		// out whatever happens to that, as the PHP package's
		// SignIn::complete().
		distrusted := k.distrustDevices(r, owner, nil)
		if err := errors.Join(distrusted, k.signOutFailedSignIn(r, remember)); err != nil {
			return nil, err
		}

		return nil, refusedBecause(ReasonInvalidCredentials, k.config.Username, authFailed)
	}

	signedIn := Authenticated[U]{User: user}
	for _, v := range proved {
		signedIn.Factors = append(signedIn.Factors, v.Factor)
	}
	if device != nil {
		signedIn.DeviceID = device.id
	}
	if err := event.Dispatch(r, signedIn); err != nil {
		return nil, err
	}
	// Signing in from the browser that followed the verification link is
	// what verifies the address, as the PHP package's listener on
	// Authenticated does.
	if err := k.verifyOnSignIn(r, user); err != nil {
		return nil, err
	}
	// What started it, for the login page's "Last used" hint, as the PHP
	// package's listener on Authenticated. It never fails the sign in.
	k.rememberLastLoginMethod(r, user, proved)

	// "Was this you?" for anything suspicious since the user last signed
	// in. Flashed for the next page, JSON requests included, as the PHP
	// package flashes them; the JSON answer carries them too.
	alerts := k.signInAlerts(r, user, device)
	r.Session().Flash(alertsKey, alerts)

	if device != nil && device.isNew {
		if err := event.Dispatch(r, NewDeviceSignedIn[U]{User: user, DeviceID: device.id, DeviceName: device.name, DeviceLocation: device.location.fields()}); err != nil {
			return nil, err
		}
	}

	return alerts, nil
}

// signOutFailedSignIn signs out this browser alone, as the PHP package's
// SignIn::complete() does when a sign in fails after the guard signed it
// in, and takes back the remember cookie auth.Login queued for it, which
// the guard would otherwise still give the browser.
func (k *Keyring[U]) signOutFailedSignIn(r *web.Request, remember bool) error {
	signedOut := k.signOutThisBrowser(r, reasonLoggedOut)
	if !remember {
		return signedOut
	}

	return errors.Join(signedOut, takeBackGuardsCookie(r))
}

// earnedTrust reports whether a sign in may mark the device trusted, once
// the user asked for it, as the PHP package's SignIn::earnedTrust(): it
// proved two categories, so a second factor enrolled later is never
// skipped on a device that never proved one, on an account whose address
// is proven where email verification is on.
func (k *Keyring[U]) earnedTrust(user *U, proved []verification) bool {
	return aal2().isMetBy(proved) && k.addressVerified(user)
}

// recordSignIn signs the guard in and records the sign in: the device
// (trusted when trust says so), the session's record, and the end of the
// one the browser was on. It reports whether the user changed meanwhile,
// which ends the sign in.
func (k *Keyring[U]) recordSignIn(r *web.Request, user *U, owner account, proved []verification, level int, remember, trust bool, previous string) (*signedInDevice, bool, error) {
	// auth.Login gives the session a new ID, so one an attacker planted
	// stops working, and with "remember me" the browser auth.Session's
	// remember cookie. The ID the browser sent is remembered as replaced
	// first, so a request sent alongside can't find it gone without
	// finding it remembered.
	replaceSession(r)
	if err := auth.Login(r, user, remember); err != nil {
		return nil, false, err
	}
	resetAssurance(r, proved)
	// Where a hold stopped whoever was signed in before is theirs, not
	// this account's, as the PHP package's SignIn::complete() forgets it.
	// So are the sign-in methods they were adding, and the proofs they
	// asked for, which the Rust crate's audit forgets too.
	forgetDetours(r)
	forgetEnrollments(r)
	forgetFreezeProofs(r)

	device, err := k.recordDevice(r, owner, deviceProof{secondFactor: level >= 2, trust: trust, anything: true})
	if err != nil {
		return nil, false, err
	}

	now := unixNow(r)
	started := startedSession{
		owner:      owner,
		guard:      k.config.Guard,
		assurance:  level,
		ip:         recordedIP(r),
		userAgent:  storedUserAgent(r.Header.Get("User-Agent")),
		now:        now,
		expiresAt:  now + seconds(k.config.Sessions.Absolute),
		max:        k.config.Sessions.Max,
		idle:       idleOf(k.config),
		remembered: remember,
	}
	if device != nil {
		started.deviceID = &device.id
	}
	id, err := startSession(r, started)
	if err != nil {
		return nil, false, err
	}
	// For endUnsavedSignIns to end, should the request fail from here on.
	noteSignInRecord(r, id)
	if err := k.bindRecord(r, id, remember, started.expiresAt); err != nil {
		return nil, false, err
	}

	// A browser that signs in while it's on a record leaves it, so nothing
	// is left listed with nobody on it.
	if previous != "" && previous != id {
		if _, err := endSession(r, previous, reasonSignedInAgain, now); err != nil {
			return nil, false, err
		}
	}

	signInRecorded(r)
	changed, err := k.changedMeanwhile(r, user)
	if err != nil {
		return nil, false, err
	}
	if changed {
		return device, true, nil
	}

	kept, err := keepsItsAuthenticators(r, owner, proved)

	return device, !kept, err
}

// signInRecorded runs in recordSignIn once the sign in is recorded, before
// it's looked at again for a change made meanwhile. Only the tests set it.
var signInRecorded = func(context.Context) {}

// changedMeanwhile reports whether the user is gone, or their password or
// address is no longer the one this request loaded and checked. It's read
// after the session is registered: if they're still the same, a change
// hasn't saved yet, and its sign-out will find this session.
func (k *Keyring[U]) changedMeanwhile(r *web.Request, user *U) (bool, error) {
	now, err := k.users.Find(r, strconv.FormatInt(idOf(user), 10))
	if err != nil || now == nil {
		return now == nil, err
	}

	return subtle.ConstantTimeCompare([]byte(credentialsOf(user)), []byte(credentialsOf(now))) != 1, nil
}

// keepsItsAuthenticators reports whether every authenticator the sign in
// proved is still one of the account's, confirmed: one taken off meanwhile
// ends it.
func keepsItsAuthenticators(r *web.Request, owner account, proved []verification) (bool, error) {
	var ids []string
	for _, v := range proved {
		if v.Authenticator != nil {
			ids = append(ids, *v.Authenticator)
		}
	}
	if len(ids) == 0 {
		return true, nil
	}

	count, err := db.Table("keyring_authenticators").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNotNull("confirmed_at").
		WhereIn("id", ids).
		Count(r)

	return count == len(slices.Compact(slices.Sorted(slices.Values(ids)))), err
}

// signOut signs the browser out: it ends its record for reason, then
// auth.Logout, which gives the user a new remember token and moves the
// browser to a new, empty session with a new CSRF token, and takes both
// remember cookies back. The browser is signed out whatever happens to the
// record, as in the PHP package's SignIn::out(): a record that can't be
// ended is returned as the error, never left signed in for the next
// request to take up.
//
// A session a request sent alongside moved to a new record is followed
// there and ended too (endWhereMoved).
//
// As the PHP package's Auth::logout(), the new remember token signs the
// user's other remembered browsers out too. A session that ended signs
// out this browser alone (signOutThisBrowser).
//
// Signing out of an impersonation is the impersonator's doing, so it
// signs out this browser alone, leaving the user's remember token as it
// is, and the impersonator's parked session ends with it
// (impersonationSignedOut), as the PHP package's SignIn::out().
func (k *Keyring[U]) signOut(r *web.Request, reason endReason) error {
	if parked := parkedOf(r); parked != nil {
		signedOut := k.impersonationSignedOut(r, parked)

		return errors.Join(signedOut, k.signOutImpersonatingBrowser(r, reason))
	}

	// Before the record ends, which would sign out a copy of a cookie
	// session sent alongside, and before the session is emptied.
	replaceSession(r)

	var ended error
	if id := recordOf(r); id != "" {
		now := unixNow(r)
		ended = k.endWhereMoved(r, id, reason, now)
		if _, err := endSession(r, id, reason, now); err != nil {
			ended = errors.Join(ended, err)
		}
	}

	// auth.Logout returns before it empties the session when the user's new
	// remember token can't be saved, or panics where the auth.Users saving
	// it does, either of which would leave the session signed in with its
	// record ended, for the next request to register afresh.
	loggedOut := logOut(r)
	if loggedOut != nil {
		r.Session().Invalidate()
	}

	return errors.Join(ended, loggedOut, k.forgetRemembered(r))
}

// endWhereMoved ends, for reason, the record the session on record id has
// moved to since this request was let through, as the PHP package's
// SignIn::out() calls endLatest(): a request sent alongside gave the
// session a new record (a confirm, a sign out everywhere else), and ending
// only the one this request started on would leave the browser signed in
// on the new one, as this request's answer, sent with the session from
// before, isn't saved. A record that hasn't moved is left to signOut.
func (k *Keyring[U]) endWhereMoved(r *web.Request, id string, reason endReason, now int64) error {
	user := auth.User[U](r)
	if user == nil {
		return nil
	}

	record, err := findSession(r, id)
	if err != nil || record == nil || record.ReplacedBy == nil {
		return err
	}
	_, err = endLatest(r, accountOf(k.config, user), id, reason, now)

	return err
}

// logOut is auth.Logout, with a panic returned as an error, so the session
// is emptied and saved signed out before the request fails.
func logOut(r *web.Request) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("keyring: auth.Logout panicked: %v", p)
		}
	}()

	return auth.Logout(r)
}

// logout answers POST /logout: it ends the session's record as logged_out
// and signs the browser out, which moves it to a new session for the guest
// that's left. A JSON request gets a 204, and a browser goes to the site's
// root, both with nothing the session cached left in the browser.
func (k *Keyring[U]) logout(r *web.Request) *web.Response {
	user := auth.User[U](r)

	if err := k.signOut(r, reasonLoggedOut); err != nil {
		return web.Fail(err)
	}
	if user != nil {
		if err := event.Dispatch(r, LoggedOut[U]{User: user}); err != nil {
			return web.Fail(err)
		}
	}

	if wantsJSON(r) {
		return clearSiteData(web.NoContent())
	}

	return clearSiteData(web.Redirect(siteURL(r, "/")))
}

// clearSiteData has the browser drop what the session cached, as the PHP
// package does on any sign out.
func clearSiteData(res *web.Response) *web.Response {
	return res.WithHeader("Clear-Site-Data", `"cache", "storage"`)
}

// clearSiteStorage has the browser drop what it stored for the site, but
// not its HTTP cache, on an answer that moves it to a new session: starting
// or ending an impersonation, as the PHP package's clearSiteStorage().
// Chromium holds an answer with "cache" back, its new session cookie too,
// until the cache is cleared, which takes seconds on a well-used profile,
// and every request sent meanwhile carries the session ID just replaced.
// Keyring's own answers are sent with no-store, so there's little cached to
// hide.
func clearSiteStorage(res *web.Response) *web.Response {
	return res.WithHeader("Clear-Site-Data", `"storage"`)
}

// authenticated answers a sign in, as the PHP package's
// AuthenticatedResponse: on to the page the browser was going to before it
// was sent to sign in, or Home, with the sign in's "was this you?" alerts.
func (k *Keyring[U]) authenticated(r *web.Request, alerts []Alert) *web.Response {
	redirect := k.intendedOr(r, k.config.Home)

	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string  `json:"status"`
			Redirect string  `json:"redirect"`
			Alerts   []Alert `json:"alerts"`
		}{"authenticated", redirect, alerts})
	}

	return web.Redirect(redirect)
}

// intendedOr is the page the browser was going to before it was sent to
// sign in, which Laravel's auth keeps in the session, if it's on this site
// (ownPage), or else the path given, as an absolute URL.
func (k *Keyring[U]) intendedOr(r *web.Request, fallback string) string {
	if intended, ok := r.Session().Pull[string]("url.intended"); ok {
		if page, own := ownPage(r, intended); own {
			return page
		}
	}

	return siteURL(r, fallback)
}

// ownPage is an intended URL as a full URL on this site, as the PHP
// package's Url::ownPage(): never one with a control character, which
// browsers drop or a Location header can't carry. A path counts, such as
// an application's own url.intended of /billing, and is made a full URL
// on this site, as Laravel's redirect()->intended() makes it, but not
// //host or /\host, which browsers take for another host. So does one
// without the leading slash, when nothing before its first slash could be
// a scheme. Anything else has to be on the site already (onSite).
func ownPage(r *web.Request, url string) (string, bool) {
	if strings.ContainsFunc(url, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return "", false
	}

	if rest, ok := strings.CutPrefix(url, "/"); ok && !strings.HasPrefix(rest, "/") && !strings.HasPrefix(rest, "\\") || bareRelative(url) {
		return siteURL(r, "/"+strings.TrimLeft(url, "/")), true
	}

	return url, onSite(r, url)
}

// bareRelative reports whether url is a path without its leading slash, as
// an application's own url.intended of billing would be: a first segment
// with no slash, backslash, colon, question mark or hash in it, then one
// of /, ? or # or the end.
func bareRelative(url string) bool {
	end := strings.IndexAny(url, "/\\:?#")
	if url == "" || end == 0 {
		return false
	}

	return end < 0 || strings.ContainsRune("/?#", rune(url[end]))
}

// challenged answers a sign in that waits for a second factor, as the PHP
// package's ChallengeResponse: a 202 naming the challenge page for JSON,
// or a redirect to it.
func (k *Keyring[U]) challenged(r *web.Request) *web.Response {
	return k.challengedTo(r, "challenge", k.challengeURL(r))
}

// challengedTo answers an attempt that waits for another factor on page,
// the challenge at sign in or the confirm page for a step-up, as the PHP
// package's ChallengeResponse: a 202 naming the page for JSON, or a
// redirect to it.
func (k *Keyring[U]) challengedTo(r *web.Request, page, url string) *web.Response {
	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string `json:"status"`
			Page     string `json:"page"`
			Redirect string `json:"redirect"`
		}{"challenge", page, url}).WithStatus(http.StatusAccepted)
	}

	return web.Redirect(url)
}
