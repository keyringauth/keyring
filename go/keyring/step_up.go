package keyring

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Step-up: sending a signed-in user to prove who they are again before
// going on, as the PHP package's StepUp does. RequireFreshVerification asks
// for a recent verification and RequireAssurance for a level. Either one
// that isn't met starts a confirm, which the confirm page (confirm.go)
// takes, and answers with a 423 naming that page.

func init() {
	statusMessages["cannot-confirm"] = "We can't confirm that it's you with the sign-in methods on your account."
}

// Level is an assurance level, as the PHP package's Assurance names them.
type Level int

const (
	// LevelNone is nothing that counts toward a level.
	LevelNone Level = 0
	// AAL1 is at least one factor.
	AAL1 Level = 1
	// AAL2 is two kinds of factor, one of them something the user has.
	AAL2 Level = 2
	// AAL3 is AAL2 with an attested key that can't leave its device.
	AAL3 Level = 3
)

// AtLeast reports whether l is at least other, as the PHP package's
// Assurance::atLeast().
func (l Level) AtLeast(other Level) bool {
	return l >= other
}

// String is the level's name as the PHP package's enum cases have it:
// "None", "AAL1", "AAL2" or "AAL3".
func (l Level) String() string {
	switch l {
	case LevelNone:
		return "None"
	case AAL1:
		return "AAL1"
	case AAL2:
		return "AAL2"
	case AAL3:
		return "AAL3"
	default:
		return fmt.Sprintf("Level(%d)", l)
	}
}

// LevelFromName parses an assurance level by name ("none", "aal1", "aal2"
// or "aal3", case-insensitively), as the PHP package's
// Assurance::fromName(). Returns an error for an unknown name.
func LevelFromName(name string) (Level, error) {
	switch strings.ToLower(name) {
	case "none":
		return LevelNone, nil
	case "aal1":
		return AAL1, nil
	case "aal2":
		return AAL2, nil
	case "aal3":
		return AAL3, nil
	default:
		return LevelNone, fmt.Errorf("keyring: unknown assurance level [%s]", name)
	}
}

// LevelOf returns the highest level verifications reach together, as the
// PHP package's Assurance::of().
//
// Don't use it to rebuild a session's level from what counts toward a
// lower one: each level lapses on its own clock, so ask
// [SessionAssurance.Level] for that.
func LevelOf(verifications []Verification) Level {
	proved := make([]verification, 0, len(verifications))
	for _, v := range verifications {
		proved = append(proved, v.internal())
	}

	return levelFromInt(int64(assuranceOf(proved)))
}

func levelFromInt(level int64) Level {
	switch {
	case level <= 0:
		return LevelNone
	case level == 1:
		return AAL1
	case level == 2:
		return AAL2
	default:
		return AAL3
	}
}

// StepUpClockLeeway is how far ahead of this server's clock a step-up
// moment may be, as one another server stored a little ahead of it: the
// PHP package's StepUp::CLOCK_LEEWAY. It's taken as now.
const StepUpClockLeeway = 5 * time.Second

// StepUp asks a signed-in user to prove who they are again from a handler,
// as the PHP package's StepUp: for an integration, such as an OpenID
// Connect provider, that decides what to ask from parameters like
// acr_values and max_age. Get one from [Keyring.StepUp].
type StepUp[U auth.Authenticatable] struct {
	k *Keyring[U]
}

// StepUp returns the step-up helper for deciding a step-up in a handler,
// as the PHP package's StepUp.
func (k *Keyring[U]) StepUp() *StepUp[U] {
	return &StepUp[U]{k: k}
}

// UnlessMet asks for step-up from a handler, as the PHP package's
// StepUp::unlessMet(), when the session hasn't reached level, or the user
// hasn't verified at or after since, or both. A nil response means the
// request may carry on. Otherwise it's what the middleware answers: a
// redirect to the confirm page (a 423 naming it for JSON), the 403
// enroll-first for a user who can't reach what's asked, or the 403
// impersonating for a browser impersonating the user.
//
//   - level works as [RequireAssurance] does: the session must hold it,
//     with what still counts toward it on its own clock.
//   - since works as [RequireFreshVerification] does: the user must have
//     verified the strongest combination their account can give at or
//     after that moment. A moment alone doesn't check whether a level
//     lapsed, so give level too when the current level matters.
//   - With both, the confirm asks for both at once. When one confirm can't
//     give both, the user is asked in turn: the level first, then the
//     fresh verification.
//
// Give since as a fixed moment, such as when an authorization request
// arrived: once the user confirms, any moment before the confirm is met,
// while one that moves on with every request never is.
//
// Returns [auth.ErrUnauthenticated] when nobody is signed in, an error
// when nothing is asked, level is [LevelNone] or out of range, or since is
// more than [StepUpClockLeeway] in the future, and an error wrapping
// errNoSession outside a session with AuthenticateSession.
func (s *StepUp[U]) UnlessMet(r *web.Request, level *Level, since *time.Time) (*web.Response, error) {
	if r == nil {
		return nil, errNoSession
	}
	levelInt, sinceUnix, hasSince, err := stepUpAsked(r, level, since)
	if err != nil {
		return nil, err
	}
	user, err := stepUpUser[U](r)
	if err != nil {
		return nil, err
	}

	if !hasSince {
		return s.k.unlessReached(r, user, levelInt, assuranceRequirement(levelInt), false)
	}

	return s.k.unlessFreshAtLevel(r, user, sinceUnix, levelInt)
}

// Meets reports whether [StepUp.UnlessMet] would let the request carry on,
// asked without starting a confirm, saving the page to come back to, or
// sending the user to enroll, as the PHP package's StepUp::meets(): for a
// request that mustn't show the user anything, such as an OpenID Connect
// prompt=none, which answers login_required instead.
//
// Returns the same errors as [StepUp.UnlessMet] for invalid arguments,
// missing session/guard, or an unauthenticated guest.
func (s *StepUp[U]) Meets(r *web.Request, level *Level, since *time.Time) (bool, error) {
	if r == nil {
		return false, errNoSession
	}
	levelInt, sinceUnix, hasSince, err := stepUpAsked(r, level, since)
	if err != nil {
		return false, err
	}
	user, err := stepUpUser[U](r)
	if err != nil {
		return false, err
	}

	u, err := s.k.keyringOf(r, user)
	if err != nil {
		return false, err
	}
	counted, err := s.k.provedBy(r, user)
	if err != nil {
		return false, err
	}
	if !s.k.checksEvery(r, user, u) {
		return false, nil
	}

	if !hasSince {
		return reached(counted, levelInt, assuranceRequirement(levelInt)), nil
	}

	required, err := s.k.toChange(r, user, u, levelInt)
	if err != nil {
		return false, err
	}
	if verifiedSinceAtLevel(counted, sinceUnix, required, levelInt, u) {
		return true, nil
	}
	if levelInt == 0 {
		return false, nil
	}

	// In turn, as a confirm would ask them.
	if !(confirming{u}).isPossible(required, confirmsChange, nil) && reached(counted, levelInt, assuranceRequirement(levelInt)) {
		freshOnly, err := s.k.toChange(r, user, u, 0)
		if err != nil {
			return false, err
		}

		return verifiedSinceAtLevel(counted, sinceUnix, freshOnly, 0, u), nil
	}

	return false, nil
}

func stepUpAsked(r *web.Request, level *Level, since *time.Time) (levelInt int, sinceUnix int64, hasSince bool, err error) {
	if level != nil {
		if *level == LevelNone {
			return 0, 0, false, errors.New("keyring: ask for a level of at least AAL1")
		}
		if *level < LevelNone || *level > AAL3 {
			return 0, 0, false, fmt.Errorf("keyring: unknown assurance level %d: give it keyring.AAL1, AAL2 or AAL3", *level)
		}
		levelInt = int(*level)
	}
	if level == nil && since == nil {
		return 0, 0, false, errors.New("keyring: ask for a level, a verification since a moment, or both")
	}
	if since != nil {
		now := unixNow(r)
		if since.Unix() > now+seconds(StepUpClockLeeway) {
			return 0, 0, false, errors.New("keyring: a verification can't be asked for since a moment in the future")
		}
		sinceUnix = min(since.Unix(), now)
		hasSince = true
	}

	return levelInt, sinceUnix, hasSince, nil
}

func stepUpUser[U auth.Authenticatable](r *web.Request) (*U, error) {
	if !r.HasSession() || !hasGuard(r) {
		return nil, fmt.Errorf("%w: run StepUp on a route in the web group, inside AuthenticateSession", errNoSession)
	}

	user := auth.User[U](r)
	if user == nil {
		return nil, auth.ErrUnauthenticated
	}

	return user, nil
}

// defaultWindow is how long a verification counts for when nothing says
// otherwise: keyring.fresh without a window.
const defaultWindow = 15 * time.Minute

// RequireFreshVerification lets a request through when the signed-in user
// proved who they are within Within (15 minutes when it's zero), as the PHP
// package's keyring.fresh middleware (keyring.fresh:5m is Within: 5 *
// time.Minute), with the strongest the account can give: both factors for
// a user with two, as signing in would ask, and something they have
// whenever they have one. The window is fixed from the moment each factor
// was proved, and doesn't move on with activity.
//
// Otherwise it starts a confirm and answers a JSON request with a 423
// {"message", "page": "confirm", "redirect"}, and a browser with a
// redirect to the confirm page, keeping where it was going for afterwards.
// A user the confirm page couldn't take it from, who would only go round in
// a loop, gets the 403 enroll-first instead (see [Config.EnrollmentURL]),
// and a guest is turned away as auth.Authenticate turns one away.
//
// Keyring puts it on its own routes that change how someone signs in (see
// [Config.ChangesMiddleware]). A route of the application's own, deleting
// the account say, can take it too, in the web group, inside
// AuthenticateSession: without the session or a guard it fails closed,
// with a 500.
//
//	route.Middleware(keyring.RequireFreshVerification[models.User]{Within: 5 * time.Minute}).Group(...)
type RequireFreshVerification[U auth.Authenticatable] struct {
	// Within is how long ago the user may have proved it at most. Zero is
	// 15 minutes.
	Within time.Duration
}

// Handle lets a request with a fresh verification through.
func (m RequireFreshVerification[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if m.Within < 0 {
		return web.Fail(fmt.Errorf("keyring: RequireFreshVerification.Within is %s: give it how long ago the user may have proved who they are, or zero for 15 minutes", m.Within))
	}
	window := cmp.Or(m.Within, defaultWindow)

	return stepUp[U](r, next, "RequireFreshVerification", func(k *Keyring[U], user *U) (*web.Response, error) {
		return k.unlessFresh(r, user, unixNow(r)-seconds(window))
	})
}

// RequireOwner lets a request through when the signed-in user proved what
// their account counts on within Within (15 minutes when it's zero), as
// the PHP package's keyring.owner middleware: for something that only ends
// what somebody else may have, such as signing out other sessions or
// removing a new sign-in method. An owner has to be able to, whatever else
// is on the account by then, so it asks for less than
// [RequireFreshVerification] does: nothing that's new, and any sign in of
// theirs will do, also through an identity provider that never says when
// they signed in there. Anything that adds or changes takes
// [RequireFreshVerification].
type RequireOwner[U auth.Authenticatable] struct {
	// Within is how long ago the user may have proved it at most. Zero is
	// 15 minutes.
	Within time.Duration
}

// Handle lets a request from a recently confirmed owner through.
func (m RequireOwner[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if m.Within < 0 {
		return web.Fail(fmt.Errorf("keyring: RequireOwner.Within is %s: give it how long ago the user may have proved who they are, or zero for 15 minutes", m.Within))
	}
	window := cmp.Or(m.Within, defaultWindow)

	return stepUp[U](r, next, "RequireOwner", func(k *Keyring[U], user *U) (*web.Response, error) {
		return k.unlessOwner(r, user, unixNow(r)-seconds(window))
	})
}

// requireCountedAssurance is what RequireAssurance is in
// Impersonation.Middleware, as the PHP package's RequireCountedAssurance:
// a level of AAL2 or above must be reached with what the impersonator's
// account counts on.
type requireCountedAssurance[U auth.Authenticatable] struct {
	RequireAssurance[U]
}

func (m requireCountedAssurance[U]) Handle(r *web.Request, next web.Next) *web.Response {
	level, required, err := m.asks()
	if err != nil {
		return web.Fail(err)
	}

	return stepUp[U](r, next, "RequireAssurance", func(k *Keyring[U], user *U) (*web.Response, error) {
		return k.unlessReached(r, user, level, required, level >= 2)
	})
}

// changesToTakeAway returns Config.ChangesMiddleware with RequireOwner in
// place of RequireFreshVerification, for the same window, as the PHP
// package's ChangesMiddleware::toTakeAway().
func (k *Keyring[U]) changesToTakeAway() []web.Middleware {
	swapped := make([]web.Middleware, len(k.config.ChangesMiddleware))
	for i, m := range k.config.ChangesMiddleware {
		switch m := m.(type) {
		case RequireFreshVerification[U]:
			swapped[i] = RequireOwner[U]{Within: m.Within}
		case *RequireFreshVerification[U]:
			if m != nil {
				swapped[i] = RequireOwner[U]{Within: m.Within}
			} else {
				swapped[i] = m
			}
		default:
			swapped[i] = m
		}
	}

	return swapped
}

// confirmChange returns middleware that picks between Config.ChangesMiddleware
// and changesToTakeAway() depending on what the route acts on, as the PHP
// package's ConfirmChange middleware: "ending" always takes
// changesToTakeAway(); "password" returns 404 when AllowPasswordsWhen
// refuses the user and takes changesToTakeAway() when the password is new;
// "authenticator" takes changesToTakeAway() when the named authenticator is
// new.
func (k *Keyring[U]) confirmChangeMiddleware(what string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if what == "ending" {
			return through(r, next, k.changesToTakeAway()...)
		}

		user := auth.User[U](r)
		if user == nil {
			return through(r, next, k.config.ChangesMiddleware...)
		}
		if what == "password" && !k.AllowsPassword(r, user) {
			return web.Abort(http.StatusNotFound)
		}

		u, err := k.keyringOf(r, user)
		if err != nil {
			return web.Fail(err)
		}

		var isNew bool
		if what == "password" {
			isNew = k.hasPassword(r, user) && !u.takesCurrentPassword()
		} else {
			a, found := u.find(r.PathValue("authenticator"))
			isNew = found && !u.counts(a)
		}

		if isNew {
			return through(r, next, k.changesToTakeAway()...)
		}

		return through(r, next, k.config.ChangesMiddleware...)
	})
}

// RequireAssurance lets a request through once the session has reached an
// assurance level, as the PHP package's keyring:aal2 middleware: AAL2
// unless Level says otherwise. What the session proved counts toward each
// level on that level's own clock ([Sessions.Levels]), so a level lapses,
// and the next route that asks for it asks again. A recovery code stands
// in for a lost factor beside another one, never as the whole of AAL1, as
// the Rust crate's audit settled. DeviceBound and PhishingResistant ask
// more of the level, as keyring:aal2,device-bound and
// keyring:aal2,phishing-resistant do: a key that can't leave its device,
// or any passkey or security key, among what was proved.
//
// A session short of it starts a confirm that builds on what still counts
// toward the level, and is answered as RequireFreshVerification answers.
//
//	route.Middleware(keyring.RequireAssurance[models.User]{}).Group(...)          // keyring:aal2
//	route.Middleware(keyring.RequireAssurance[models.User]{Level: keyring.AAL1}).Group(...)
type RequireAssurance[U auth.Authenticatable] struct {
	// Level is the level asked for. Zero is AAL2.
	Level             Level
	DeviceBound       bool
	PhishingResistant bool
}

// Handle lets a request from a session at the level through.
func (m RequireAssurance[U]) Handle(r *web.Request, next web.Next) *web.Response {
	level, required, err := m.asks()
	if err != nil {
		return web.Fail(err)
	}

	return stepUp[U](r, next, "RequireAssurance", func(k *Keyring[U], user *U) (*web.Response, error) {
		return k.unlessReached(r, user, level, required, false)
	})
}

// asks is the level asked for and what still counts toward it has to
// meet.
func (m RequireAssurance[U]) asks() (int, requirement, error) {
	level := int(cmp.Or(m.Level, AAL2))
	if level < 1 || level > 3 {
		return 0, requirement{}, fmt.Errorf("keyring: RequireAssurance.Level is %d: give it keyring.AAL1, AAL2 or AAL3", m.Level)
	}

	required := assuranceRequirement(level)
	if m.PhishingResistant {
		required = required.phishingResistant()
	}
	if m.DeviceBound {
		required = required.deviceBound()
	}

	return level, required, nil
}

// errNoSession is the error for a step-up middleware on a route without
// the session, or without AuthenticateSession's guard.
var errNoSession = errors.New("keyring: a step-up middleware runs without the session")

// stepUp runs a step-up middleware's check: a guest is turned away, and the
// request carries on when check answers nothing.
func stepUp[U auth.Authenticatable](r *web.Request, next web.Next, name string, check func(k *Keyring[U], user *U) (*web.Response, error)) *web.Response {
	// Without the session there's nothing to say what was proved, and
	// letting the request through would skip the check altogether.
	if !r.HasSession() || !hasGuard(r) {
		return web.Fail(fmt.Errorf("%w: put %s on a route in the web group, inside AuthenticateSession", errNoSession, name))
	}

	user := auth.User[U](r)
	if user == nil {
		// Turned away as auth.Authenticate turns a guest away, and never
		// let through.
		return auth.Authenticate{}.Handle(r, func(*web.Request) *web.Response {
			return web.Abort(http.StatusUnauthorized)
		})
	}

	res, err := check(From[U](r), user)
	if err != nil {
		return web.Fail(err)
	}
	if res != nil {
		return res
	}

	return next(r)
}

// unlessFresh is RequireFreshVerification's decision, as the PHP package's
// StepUp::unlessFresh() without a level: what toChange asks, proved at or
// after since with what the account counts on, or else a confirm that asks
// for it afresh. Nil lets the request through; an account with a factor
// Keyring for Go can't check never is (see checksEvery).
func (k *Keyring[U]) unlessFresh(r *web.Request, user *U, since int64) (*web.Response, error) {
	u, err := k.keyringOf(r, user)
	if err != nil {
		return nil, err
	}
	known := k.checksEvery(r, user, u)

	return k.unlessFreshChecked(r, user, since, u, known)
}

func (k *Keyring[U]) unlessFreshChecked(r *web.Request, user *U, since int64, u userKeyring, known bool) (*web.Response, error) {
	required, err := k.toChange(r, user, u, 0)
	if err != nil {
		return nil, err
	}

	counted, err := k.provedBy(r, user)
	if err != nil {
		return nil, err
	}
	if known && verifiedSinceAtLevel(counted, since, required, 0, u) {
		return nil, nil
	}

	return k.require(r, user, u, required, nil, confirmsChange)
}

// unlessFreshAtLevel is the PHP package's StepUp::unlessFresh($request,
// $since, $level) behind StepUp.UnlessMet: the fresh requirement with the
// level's as well, in one confirm. When the account can't give both in one
// confirm, they're asked in turn: the level first, then the fresh
// verification alone. With level 0 it's unlessFresh.
func (k *Keyring[U]) unlessFreshAtLevel(r *web.Request, user *U, since int64, level int) (*web.Response, error) {
	if level == 0 {
		return k.unlessFresh(r, user, since)
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return nil, err
	}
	required, err := k.toChange(r, user, u, level)
	if err != nil {
		return nil, err
	}
	counted, err := k.provedBy(r, user)
	if err != nil {
		return nil, err
	}
	known := k.checksEvery(r, user, u)

	if known && verifiedSinceAtLevel(counted, since, required, level, u) {
		return nil, nil
	}

	if !(confirming{u}).isPossible(required, confirmsChange, nil) {
		res, err := k.unlessReachedChecked(r, user, level, assuranceRequirement(level), u, known, false)
		if err != nil || res != nil {
			return res, err
		}

		return k.unlessFreshChecked(r, user, since, u, known)
	}

	return k.require(r, user, u, required, nil, confirmsChange)
}

// unlessOwner is RequireOwner's decision, as the PHP package's
// StepUp::unlessOwner(): what the account counts on, verified at or after
// since (including coming back from an identity provider that never says
// when). An unregistered factor stands in nobody's way here.
func (k *Keyring[U]) unlessOwner(r *web.Request, user *U, since int64) (*web.Response, error) {
	u, err := k.keyringOf(r, user)
	if err != nil {
		return nil, err
	}
	policy, err := k.policyFor(r, user, u)
	if err != nil {
		return nil, err
	}
	c := confirming{u}
	recently := c.requirement(policy, true, nil)
	ever := c.requirement(policy, false, nil)

	p, err := k.provedBy(r, user)
	if err != nil {
		return nil, err
	}
	proved := p.provedOrCameBackSince(since)
	if c.isMet(recently, proved, confirmsTakeAway) || c.isMet(ever, proved, confirmsTakeAway) {
		return nil, nil
	}

	ask := ever
	if c.isPossible(recently, confirmsChange, nil) {
		ask = recently
	}

	return k.require(r, user, u, ask, nil, confirmsTakeAway)
}

// unlessReached is RequireAssurance's decision, as the PHP package's
// StepUp::unlessReached(): the session must have reached the level, and
// what still counts toward it must meet the requirement. What's missing is
// asked for, building on what still counts. With counted, only what the
// account counts on meets it (confirmsLevel).
func (k *Keyring[U]) unlessReached(r *web.Request, user *U, level int, required requirement, counted bool) (*web.Response, error) {
	u, err := k.keyringOf(r, user)
	if err != nil {
		return nil, err
	}
	known := k.checksEvery(r, user, u)

	return k.unlessReachedChecked(r, user, level, required, u, known, counted)
}

func (k *Keyring[U]) unlessReachedChecked(r *web.Request, user *U, level int, required requirement, u userKeyring, known, counted bool) (*web.Response, error) {
	p, err := k.provedBy(r, user)
	if err != nil {
		return nil, err
	}
	confirms := confirmsNone
	if counted {
		confirms = confirmsLevel
	}
	if !known {
		// Asked afresh, so the confirm page takes an answer and refuses
		// it, rather than finding nothing left to ask.
		return k.require(r, user, u, required, nil, confirms)
	}
	var isReached bool
	if confirms == confirmsNone {
		isReached = reached(p, level, required)
	} else {
		isReached = p.level(0) >= level && confirming{u}.isMet(required, p.countingToward(level, 0), confirms)
	}
	if isReached {
		return nil, nil
	}

	// Not built on a code it doesn't take, or the confirm would be met
	// before it began.
	return k.require(r, user, u, required, withRecoveryCodesIf(required, p.countingToward(level, 0)), confirms)
}

// checksEvery reports whether Keyring for Go can check every factor the
// user has an authenticator of.
func (k *Keyring[U]) checksEvery(r *web.Request, user *U, u userKeyring) bool {
	factors := u.unregistered()
	if len(factors) == 0 {
		return true
	}
	laravel.Report(r, fmt.Errorf("keyring: user %d has authenticators of factors Keyring for Go doesn't have yet: %s", idOf(user), strings.Join(factors, ", ")))

	return false
}

// assuranceRequirement is the requirement for a step-up asking for level:
// forLevel(level), without recovery codes below AAL2 so a recovery code
// stands in for a lost factor beside another one, never as the whole of
// what's asked.
func assuranceRequirement(level int) requirement {
	required := forLevel(level)
	if level < 2 {
		return required.withoutRecoveryCodes()
	}

	return required
}

// reached reports whether the session has reached the level, and what
// still counts toward it meets the requirement, a recovery code only where
// it takes one.
func reached(counted proved, level int, required requirement) bool {
	return counted.level(0) >= level && required.isMetBy(withRecoveryCodesIf(required, counted.countingToward(level, 0)))
}

// verifiedSinceAtLevel reports whether the user proved what required asks
// at or after since with what the account counts on, and when level is
// positive, that the session has also reached level.
func verifiedSinceAtLevel(counted proved, since int64, required requirement, level int, u userKeyring) bool {
	if level > 0 && !reached(counted, level, assuranceRequirement(level)) {
		return false
	}

	return confirming{u}.isMet(required, counted.provedSince(since), confirmsChange)
}

// withRecoveryCodesIf is the verifications without recovery codes, unless
// the requirement takes them.
func withRecoveryCodesIf(required requirement, verifications []verification) []verification {
	if required.AcceptsRecoveryCodes {
		return verifications
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool { return v.Factor == "recovery" })
}

// require starts a confirm for the requirement, building on what was
// proved (nothing, to ask afresh), and answers with the 423, as the PHP
// package's StepUp::require(): or cannot-confirm / enroll-first when the
// confirm page couldn't meet it. Whoever is impersonating the user gets
// the 403 impersonating.
func (k *Keyring[U]) require(r *web.Request, user *U, u userKeyring, required requirement, proved []verification, confirms confirmsKind) (*web.Response, error) {
	if parkedOf(r) != nil {
		return refuseImpersonating(r), nil
	}
	if confirms != confirmsNone && !(confirming{u}).isPossible(required, confirms, proved) && (confirms != confirmsLevel || u.canConfirm(required, proved)) {
		return k.cannotConfirm(r), nil
	}
	if (confirms == confirmsNone || confirms == confirmsLevel) && !u.canConfirm(required, proved) {
		return k.enrollFirst(r, user, "", &required), nil
	}

	if _, err := k.beginConfirm(r, user, required, proved, confirms); err != nil {
		return nil, err
	}

	return k.confirmationRequired(r), nil
}

// cannotConfirm refuses someone whom nothing their account counts on can
// confirm, as the PHP package's StepUp::cannotConfirm().
func (k *Keyring[U]) cannotConfirm(r *web.Request) *web.Response {
	message := statusMessages["cannot-confirm"]
	if wantsJSON(r) {
		return web.JSON(struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}{"cannot-confirm", message}).WithStatus(http.StatusForbidden)
	}

	return web.Abortf(http.StatusForbidden, "%s", message)
}

// beginConfirm starts a confirm, or carries on with the one in progress
// when it's for the same requirement and confirm kind, so a page that asks
// again halfway through doesn't lose what the user already proved, as the
// PHP package's StepUp::begin().
func (k *Keyring[U]) beginConfirm(r *web.Request, user *U, required requirement, proved []verification, confirms confirmsKind) (attempt, error) {
	current, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return attempt{}, err
	}
	if current != nil && current.Requirement.same(required) && current.Confirms == confirms {
		return *current, nil
	}

	started := newAttempt(r, k.config, purposeConfirm, user, proved, required)
	started.Confirms = confirms

	return started, saveAttempt(r, started)
}

// authenticatorsOf is the user's confirmed authenticators, the password
// first when they have one.
func (k *Keyring[U]) authenticatorsOf(r *web.Request, user *U) ([]authenticator, error) {
	all, err := loadAuthenticators(r, k.config, accountOf(k.config, user), k.hasPassword(r, user))

	return k.hinted(user, all), err
}

// toChange returns what confirming a change requires for user, as the PHP
// package's StepUp::toChange().
func (k *Keyring[U]) toChange(r *web.Request, user *U, u userKeyring, level int) (requirement, error) {
	policy, err := k.policyFor(r, user, u)
	if err != nil {
		return requirement{}, err
	}
	var also *requirement
	if level > 0 {
		req := forLevel(level)
		also = &req
	}

	return confirming{u}.requirement(policy, true, also), nil
}

// policyFor is what signing in would ask of user as far as they can,
// taking the stricter answer between this browser and an unknown device,
// as the PHP package's StepUp::policyFor().
func (k *Keyring[U]) policyFor(r *web.Request, user *U, u userKeyring) (requirement, error) {
	here := unknownAttempt()
	device, err := k.deviceOf(r, accountOf(k.config, user))
	if err != nil {
		return requirement{}, err
	}
	here.ResolveDevice(device)

	return k.requirementOf(r, user, here, u, true).atLeast(k.requirementOf(r, user, unknownAttempt(), u, true)), nil
}

// withoutFallbacks is the authenticators without recovery codes: a way
// back in, not a factor to rely on.
func withoutFallbacks(authenticators []authenticator) []authenticator {
	return slices.DeleteFunc(slices.Clone(authenticators), func(a authenticator) bool { return a.Factor == "recovery" })
}

// factorPriorities are how far up the confirm page offers each factor, as
// the PHP package's factors' priority(): the higher first, 50 for any
// other.
var factorPriorities = map[string]int{"passkey": 100, "security-key": 90, "totp": 60, "password": 40, "email-code": 30, "sso": 30, "recovery": 0}

// securityKeyPriority is how far up a custom WebAuthn security-key factor is
// offered, matching WebAuthn::securityKeys() priority (90).
const securityKeyPriority = 90

// codePriority is how far up a code factor of the application's own is
// offered, as the PHP package's CodeFactor::priority().
const codePriority = 30

// offerOrder is the authenticators in the order a page offers them: the
// user's default first, then by factor, then oldest first, as the PHP
// package's UserKeyring sorts them.
func offerOrder(authenticators []authenticator) []authenticator {
	priority := func(a authenticator) int {
		if p, ok := factorPriorities[a.Factor]; ok {
			return p
		}
		if a.isKey {
			return securityKeyPriority
		}
		if a.sendsCodes {
			return codePriority
		}

		return 50
	}
	created := func(a authenticator) int64 {
		if a.CreatedAt == nil {
			return 0
		}

		return a.CreatedAt.Unix()
	}

	sorted := slices.Clone(authenticators)
	slices.SortStableFunc(sorted, func(a, b authenticator) int {
		if a.IsDefault != b.IsDefault {
			if a.IsDefault {
				return -1
			}

			return 1
		}

		return cmp.Or(cmp.Compare(priority(b), priority(a)), cmp.Compare(created(a), created(b)))
	})

	return sorted
}

// confirmURL is the confirm page's URL, by its route's name, as the PHP
// package's route('keyring.confirm.challenge'), or the path Keyring's own
// would have under [Config.Prefix].
func (k *Keyring[U]) confirmURL(r *web.Request) string {
	if url, err := urls.Route(r, "keyring.confirm.challenge"); err == nil {
		return url
	}

	return urls.To(r, k.config.Prefix+"/confirm")
}

// confirmationRequired sends the browser to the confirm page, as the PHP
// package's ConfirmationRequiredResponse, keeping where it was going to
// come back to afterwards: a 423 naming the page for JSON, or a redirect
// to it.
func (k *Keyring[U]) confirmationRequired(r *web.Request) *web.Response {
	r.Session().Put("url.intended", k.intendedURL(r))
	url := k.confirmURL(r)

	if wantsJSON(r) {
		return web.JSON(struct {
			Message  string `json:"message"`
			Page     string `json:"page"`
			Redirect string `json:"redirect"`
		}{"Please confirm it's you to continue.", "confirm", url}).WithStatus(http.StatusLocked)
	}

	return web.Redirect(url)
}

// enrollFirstMessage is the enroll-first status's message.
const enrollFirstMessage = "Set up another way to sign in, like an authenticator app or a passkey, before going on."

// enrollFirst answers a user who has to set up another way to sign in
// before going on, as the PHP package's StepUp::enrollFirst() and
// EnrollmentRequiredResponse: a 403 naming [Config.EnrollmentURL] as it's
// set for JSON, and a browser on to that page with the enroll-first
// status, or a 403 without one, or when it's that page asking, which would
// only go round in a loop. Where a page visit was going (this page, or
// continueTo for one of Keyring's own) is saved first, with what it asks,
// for confirming a new sign-in method that meets it to hand back as
// continue.
func (k *Keyring[U]) enrollFirst(r *web.Request, user *U, continueTo string, required *requirement) *web.Response {
	k.rememberDetour(r, user, enrollmentDetour, continueTo, required)

	// As the setting has it, as the PHP package answers with
	// config('keyring.enrollment_url'), a path or a full URL.
	var redirect *string
	if k.config.EnrollmentURL != "" {
		redirect = &k.config.EnrollmentURL
	}

	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string  `json:"status"`
			Message  string  `json:"message"`
			Redirect *string `json:"redirect"`
		}{"enroll-first", enrollFirstMessage, redirect}).WithStatus(http.StatusForbidden)
	}

	if redirect == nil || samePath(r, *redirect) {
		return web.Abortf(http.StatusForbidden, "%s", enrollFirstMessage)
	}

	return web.Redirect(siteURL(r, *redirect)).With("status", "enroll-first")
}

// samePath reports whether the request is for the URL's path.
func samePath(r *web.Request, url string) bool {
	parsed, err := neturl.Parse(url)

	return err == nil && strings.Trim(parsed.Path, "/") == strings.Trim(r.URL.Path, "/")
}
