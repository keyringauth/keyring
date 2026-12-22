package keyring

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// keyringCookies is the middleware that gives Keyring's routes a jar for
// the cookies Keyring sets as it signs someone in, and sets them on the
// response, when AuthenticateSession isn't running outside to do it.
type keyringCookies struct{}

// Handle runs next with a cookie jar.
func (keyringCookies) Handle(r *web.Request, next web.Next) *web.Response {
	return withCookieJar(r, next)
}

// Guest is the middleware on Keyring's routes for guests, such as GET and
// POST /login: a browser someone is signed in on is sent on with a 302, a
// JSON request too, where the PHP package's guest middleware (Laravel's
// RedirectIfAuthenticated) sends it: the route named dashboard, else the
// one named home, else the site's root, written as Laravel's url('/').
// Laravel for Go's auth.RedirectIfAuthenticated asks the same names, but writes
// the root with a trailing slash. Not Config.Home, which is where a sign
// in goes on to: the PHP package leaves this to the application's
// redirectUsersTo(), which Laravel for Go doesn't have.
type Guest[U any] struct{}

// Handle sends a signed-in browser on, and lets a guest through.
func (Guest[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if !auth.Check(r) {
		return next(r)
	}

	for _, name := range []string{"dashboard", "home"} {
		if url, err := urls.Route(r, name); err == nil {
			return web.Redirect(url)
		}
	}

	return web.Redirect(siteRoot(r))
}

// AuthenticateSession checks every signed-in request against the session
// registry, as the PHP package's AuthenticateSession does, so ending a
// session takes effect on its next request, whatever the session driver:
// one whose record has ended, expired, gone unused too long or isn't the
// user's is signed out, and answered as signed out: a 401 the frontend
// reads as such for JSON, or a redirect to the login page, or for a page
// visit to a page that also serves guests ([Sessions.ContinueAsGuest]), a
// redirect back to that page, which it then gets as a guest. A signed-in
// request carries on, noting that the session was
// used (once a minute at most, so the table isn't written on every
// request).
//
// It notes each request for the session's assurance, lapsing a level whose
// idle limit has passed ([Sessions.Levels]), and with [Sessions.EndOnLapse]
// signs out a session whose level it signed in at has run out, for idle or
// expired.
//
// With signals that run at [CheckpointRequest] ([Keyring.RiskSignals]),
// each signed-in request is assessed too, and the answer carried out: one
// that reauthenticates, denies or signs out everywhere signs this browser
// out as risk (with the session its "remember me" would carry on), and a
// step-up forgets what the session proved and moves it to a new record
// with the address and browser it has now, or signs it out as risk where
// [Sessions.EndOnLapse] ends a session with its level. A risk lock signs
// out a browser "remember me" would bring back, as risk, since the cookie
// signs in with nothing proved.
//
// A browser impersonating someone ([Features.Impersonation]) is held to
// the impersonation in place of all that, as the PHP package's: it ends,
// back to the impersonator, once it has run for Impersonation.Lifetime,
// its session was ended or the user's password changed, or the
// application no longer allows it, and signs out when the impersonator's
// own session has ended meanwhile. Nothing it does counts as the user's
// activity, and the request risk signals don't run.
//
// A browser auth.Session's remember cookie signed back in is carried on
// by "remember me" (remember.go): the session Keyring's own cookie names
// comes back on a new record, or the browser is signed out. A record
// "remember me" carried on from that's used again, as a cookie or a
// session still on it, ends the session for both browsers, as reused.
// Every session that ends here signs out this browser alone: the user's
// remember token, and so their other remembered browsers, stay.
//
// A session that signed in some other way, the application's own
// auth.Login or auth.Attempt, is given a record of its own at dispatch,
// through Keyring's listener on auth.LoggedIn. One that ticked "remember
// me" gets Keyring's cookie next to the guard's. One the application
// signed out itself, with auth.Logout or auth.LogoutCurrentDevice, has
// its record ended immediately as logged_out by Keyring's listeners on
// auth.LoggedOut and auth.CurrentDeviceLoggedOut.
//
// One auth.Session lets go of because the user is gone or their password
// changed since it signed in has its record ended as logged_out too. In
// the PHP package that's the Logout listener's doing for a changed password
// alone, when Laravel's auth.session middleware signs the browser out; a
// session whose user was deleted carries on there as a guest's, with its
// record left open until it expires or is swept.
//
// It runs auth.Session[U] itself, inside it, so it reads which record the
// session is on before the guard can empty the session or a remember
// cookie can sign it in. Keyring puts it in the web group unless
// [Sessions.Middleware] is off. Either way, every route that runs
// auth.Session (or any other guard) has to run it inside
// AuthenticateSession. One before it would sign the session in or out
// before Keyring checks its record, so AuthenticateSession refuses every
// request it finds one on with a 500 saying so. One on routes
// AuthenticateSession doesn't run on at all, a group beside the one it's
// in, can't be refused: its remember cookie signs the browser in on a
// session with no record, which the next route of Keyring's records as a
// sign in of its own, so a session that ended comes back. laraveltest's
// ActingAs is fine. An auth.Session inside it, around some routes of the
// application's own, works: its auth.Logout ends the record as the
// guard's does, and its auth.Login is recorded as the guard's is, at once,
// when auth.LoggedIn is dispatched. One Keyring can't record, as when its users don't find the
// user, is signed out again, and the request fails.
type AuthenticateSession[U auth.Authenticatable] struct{}

// errGuardOutside is the error for an auth.Session, or another guard, that
// runs before AuthenticateSession.
var errGuardOutside = errors.New("keyring: a guard runs before keyring.AuthenticateSession")

// Handle checks the request's session against its record.
func (m AuthenticateSession[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if !r.HasSession() {
		return next(r)
	}
	if guardOutside[U](r) {
		return web.Fail(fmt.Errorf("%w, so it can sign the session in or out before Keyring checks its record: take auth.Session[%s] out of the web group, as AuthenticateSession runs it itself", errGuardOutside, reflect.TypeFor[U]()))
	}

	return withCookieJar(r, func(r *web.Request) *web.Response {
		// Read first: a guard that lets the user go empties the session.
		k := From[U](r)
		recorded := recordOf(r)
		parked := parkedOf(r)
		r, state := withRequestAuth(r)

		// RememberFor keeps the guard's remember cookie (and its signed
		// payload's expiry) to Sessions.Absolute, in whole minutes, matching
		// the PHP package's configureRememberMe().
		rememberFor := k.config.Sessions.Absolute
		if rememberFor >= time.Minute {
			rememberFor = rememberFor.Truncate(time.Minute)
		}

		return auth.Session[U]{Username: k.config.Username, RememberFor: rememberFor}.Handle(r, func(r *web.Request) *web.Response {
			state.setRequest(r)

			return m.handle(r, next, recorded, parked, state)
		})
	})
}

// guardOutside reports whether a guard already runs on the request:
// auth.Session, for U or another type, or auth.Via. One auth.WithUser put
// there, as laraveltest's ActingAs does, doesn't count, as auth.Session
// takes its user as it is. Laravel for Go has no way to ask which kind a guard
// is, so auth.Via is asked to authenticate the request: it asks its
// function for a user unless the guard is ActingAs's, and the function
// answers none, so nothing changes.
func guardOutside[U auth.Authenticatable](r *web.Request) bool {
	if !hasGuard(r) {
		return false
	}

	asked := false
	auth.Via(func(*web.Request) (*U, error) {
		asked = true

		return nil, nil
	}).Handle(r, func(*web.Request) *web.Response {
		return web.NoContent()
	})

	return asked
}

// hasGuard reports whether any guard runs on the request, which auth.Check
// panics without.
func hasGuard(r *web.Request) (has bool) {
	defer func() {
		if recover() != nil {
			has = false
		}
	}()
	auth.Check(r)

	return true
}

func (AuthenticateSession[U]) handle(r *web.Request, next web.Next, recorded string, parked *parkedImpersonation, state *requestAuth) *web.Response {
	k := From[U](r)
	user := auth.User[U](r)

	// Impersonating a user the guard let go of, deleted say, or whose
	// password changed: what's parked isn't left for the next sign in on
	// this session to go back with. It ends, back to the impersonator when
	// it's still this browser's impersonation and they can go back, and
	// otherwise the browser is signed out.
	if user == nil && parked != nil {
		intended := k.intendedURL(r)
		var current *sessionRecord
		if recorded != "" {
			found, err := findSession(r, recorded)
			if err != nil {
				return web.Fail(err)
			}
			current = found
		}
		reason, err := k.endImpersonation(r, parked, current, nil, endedRevoked)
		if err != nil {
			return web.Fail(err)
		}

		return k.impersonationEndedAnswer(r, reason, intended)
	}

	if user == nil {
		// A session Keyring recorded whose user the guard let go of: the
		// user is gone, or their password changed since it signed in, and
		// auth.Session emptied it without Keyring. The record ends, and the
		// browser is told it was signed out.
		if recorded != "" {
			// The password may have changed under a reset or change that
			// was stopped early: what was started with the old one since
			// goes now (settleUnsettled).
			k.settleRecordsUser(r, recorded)
			ended, err := k.endedBeforeGuard(r, recorded)
			if err != nil {
				return web.Fail(err)
			}
			if _, err := endSession(r, recorded, reasonLoggedOut, unixNow(r)); err != nil {
				return web.Fail(err)
			}
			forgetRecord(r)
			if err := k.forgetRemembered(r); err != nil {
				return web.Fail(err)
			}
			if ended != nil {
				if err := event.Dispatch(r, *ended); err != nil {
					return web.Fail(err)
				}
			}

			return k.signedOutAnswer(r, k.intendedURL(r))
		}

		state.enterHandler()
		res := next(r)
		// If an application's auth.Login couldn't be recorded in Keyring's
		// auth.LoggedIn listener, the listener already signed the browser out
		// and noted the error (auth.Login doesn't return what a listener
		// does, and what the listener returned only stopped the dispatch).
		if err := state.takeFailedLogin(); err != nil {
			return web.Fail(err)
		}

		return res
	}

	// A reset or change stopped early may have saved since: if so, what the
	// old password started goes, this session's record with it, which the
	// rest of this signs the browser out for, back to the impersonator for
	// one impersonating the user. A failure is reported, not answered: a
	// cache that can't be read doesn't sign anyone out.
	if _, err := k.settleUnsettled(r, user); err != nil {
		laravel.Report(r, err)
	}

	id := recordOf(r)
	var record *sessionRecord
	if id != "" {
		found, err := findSession(r, id)
		if err != nil {
			return web.Fail(err)
		}
		record = found
	}

	if state := requestAuthOf(r); state != nil {
		k.noteRecaller(r, state, user)
	}

	// A browser that's impersonating someone is held to the impersonation,
	// in place of what the user's own sessions are: it ends, back to the
	// impersonator, rather than signing anyone out.
	if parked != nil || record != nil && record.ImpersonatorID != nil {
		return k.impersonating(r, next, user, parked, record)
	}

	// Someone Keyring no longer lets sign in (AllowSignInWhen, or an
	// address that isn't verified where that keeps them out) isn't left
	// signed in, whatever kept them so: a session, a "remember me" cookie,
	// or a sign in the application started, as the PHP package's
	// keepOut(). Before "remember me" resumes anything.
	if !k.allowsSignIn(r, user) {
		return k.keepOut(r, user)
	}

	if id == "" {
		// auth.ViaRemember reports that auth.Session's remember cookie
		// brought the browser back and signed it in. "Remember me" carries
		// on the session Keyring's cookie names, or signs the browser out,
		// so a session that ended can't come back with a whole new window.
		//
		// Marked at once, before anything can fail, as the PHP package's
		// Sessions::markRecalled() and the Rust crate mark it: a request
		// that panics before the session is bound to a record or emptied
		// (a listener of an ending, say) still has its session saved by
		// StartSession, signed in with no record, and the next request on
		// it won't have ViaRemember set any more. Marked, it's carried on
		// or signed out as the recall it was, never recorded as a new sign in.
		recalled := auth.ViaRemember(r)
		if recalled {
			r.Session().Put(rememberedKey, true)
		}
		if recalled || markedRemembered(r) {
			if res := k.resume(r, user, true); res != nil {
				return res
			}

			return k.carryOn(r, next)
		}

		// Otherwise it signed in with no record, as sessions from before
		// Keyring did. One an auth.Session on routes this doesn't run on
		// signed in with a remember cookie looks the same, and is recorded
		// as well: Keyring can't tell, which is why every auth.Session has
		// to run inside this.
		if err := k.register(r, user); err != nil {
			return web.Fail(err)
		}

		return k.carryOn(r, next)
	}

	now := unixNow(r)
	// The session was registered, but its record is gone (revoked and
	// pruned, or the table was cleared): signed out rather than started
	// over with a fresh window.
	if record == nil {
		return k.signedOutBy(r, reasonRevoked)
	}
	if reason := k.ended(*record, accountOf(k.config, user), now); reason != "" {
		// Still open on a record "remember me" has carried on from, so this
		// isn't the browser that did.
		if reason == reasonReplaced {
			return k.reusedBy(r, user, *record)
		}

		return k.signedOutBy(r, reason)
	}

	// Before anything checks the level, so inactivity lapses it first.
	touchAssurance(r, k.config)

	// With Sessions.EndOnLapse, a session ends with the level it signed in
	// at, where it would otherwise carry on at a lower one.
	if reason := lapseOf(r, k.config); reason != "" {
		return k.signedOutBy(r, reason)
	}

	// The cheap signals that run on every signed-in request, such as the
	// session turning up in another browser.
	if len(k.SignalsAt(CheckpointRequest)) > 0 {
		if res := k.assessRequest(r, user, *record, now); res != nil {
			return res
		}
	}

	if now-record.LastActivityAt >= 60 {
		if err := touchSession(r, record.ID, now); err != nil {
			return web.Fail(err)
		}
	}

	return k.carryOn(r, next)
}

// keepOut signs out someone Keyring no longer lets sign in, as the PHP
// package's AuthenticateSession::keepOut(). The first request that's
// refused while the account has any open session record, idled out or
// not, as the PHP package's registry()->forUser() finds them, ends every
// one of them, with its "remember me" cookies and trusted devices
// (signOutEverywhere), and says how many with SessionsRevoked: one that
// stayed away while the account was kept out would otherwise work again
// the moment it's let back, and one that idled out still could through
// "remember me" until it expires. After that there are none left, so the
// account's other browsers are only signed out themselves as each finds
// out. This browser is signed out whatever happens to the rest, and the
// session its "remember me" cookie would carry on ends with it, as the PHP
// package's signOut() for not_allowed (endRemembered).
func (k *Keyring[U]) keepOut(r *web.Request, user *U) *web.Response {
	owner := accountOf(k.config, user)
	open, err := openSessions(r, owner, unixNow(r))
	if err == nil && len(open) > 0 {
		var count int
		count, err = k.signOutEverywhere(r, user, "", reasonNotAllowed)
		if err == nil {
			err = event.Dispatch(r, SessionsRevoked[U]{User: user, Count: count})
		}
	}
	// Whatever happened to the rest, the session "remember me" would carry
	// on ends.
	err = errors.Join(err, k.endRemembered(r, owner, reasonNotAllowed))
	if err != nil {
		if signedOut := k.signOutThisBrowser(r, reasonNotAllowed); signedOut != nil {
			err = errors.Join(err, signedOut)
		}

		return web.Fail(err)
	}

	return k.signedOutBy(r, reasonNotAllowed)
}

// endRemembered ends the session the browser's "remember me" cookie would
// carry on, for reason, as the PHP package's AuthenticateSession::signOut()
// does for not_allowed with Sessions::endLatest(), and the Rust crate's
// kept_out: otherwise the same cookies would sign the account in again the
// moment it's let back. Only when the cookie's record is the owner's: the
// cookie is the browser's to send, and may name someone else's. It's kept
// apart from signedOutBy, which every other reason goes through and which
// leaves the remembered session alone.
func (k *Keyring[U]) endRemembered(r *web.Request, owner account, reason endReason) error {
	remembered, err := k.rememberedRecord(r)
	if err != nil || remembered == nil || !remembered.belongsTo(owner) {
		return err
	}
	_, err = endLatest(r, owner, remembered.ID, reason, unixNow(r))

	return err
}

// endedBeforeGuard is the SessionEnded to say for a session auth.Session
// let go of, when its record had ended already, or nil: a password change
// or reset that signed the user out everywhere ended it, and changed the
// password the guard's fingerprint is of, so the guard emptied the session
// before Keyring could look. In the PHP package the guard keeps no
// fingerprint, so its AuthenticateSession finds the record ended and says
// so, as this does, with the reason it would give (revoked, expired or
// idle), for the record's user while they're still there. A record that
// moved on (a confirm, say) carried on elsewhere, and isn't said.
func (k *Keyring[U]) endedBeforeGuard(r *web.Request, recorded string) (*SessionEnded[U], error) {
	record, err := findSession(r, recorded)
	if err != nil || record == nil || record.RevokedAt == nil || record.ReplacedBy != nil {
		return nil, err
	}

	user, err := k.users.Find(r, record.UserID)
	if err != nil || user == nil || !record.belongsTo(accountOf(k.config, user)) {
		return nil, err
	}

	return &SessionEnded[U]{User: user, Reason: string(k.ended(*record, accountOf(k.config, user), unixNow(r)))}, nil
}

// carryOn runs the rest of a signed-in request. Application calls to
// auth.Logout, auth.LogoutCurrentDevice, auth.Login and auth.Attempt are
// handled immediately at dispatch by Keyring's auth event listeners; the
// fallback below still catches a handler that empties the session directly
// (such as r.Session().Flush()) without going through the guard.
func (k *Keyring[U]) carryOn(r *web.Request, next web.Next) *web.Response {
	id := recordOf(r)
	// Read first: emptying the session drops both keys.
	parked := parkedOf(r)
	if state := requestAuthOf(r); state != nil {
		state.enterHandler()
	}
	res := next(r)
	if state := requestAuthOf(r); state != nil {
		if err := state.takeFailedLogin(); err != nil {
			return web.Fail(err)
		}
	}

	// The session started impersonating someone: its record is parked,
	// for the impersonator to come back to.
	if started := parkedOf(r); id != "" && started != nil && started.Session == id {
		return res
	}

	// Fallback for a handler that emptied the session directly without going
	// through auth.Logout / auth.LogoutCurrentDevice / auth.Login. What
	// Keyring or its auth event listeners already settled isn't ended again.
	if parked != nil && id != "" {
		if settled, _ := impersonationNoted(r); !settled && (parkedOf(r) == nil || !k.stillImpersonated(r, parked)) {
			if err := k.impersonationSignedOut(r, parked); err != nil {
				laravel.Report(r, err)
			}
			// Signed in as someone else on the impersonated record: it ends
			// below, and the new sign in is recorded on the next request.
			if recordOf(r) == id {
				forgetRecord(r)
			}
		}
	}

	if id != "" && (!auth.Check(r) || recordOf(r) != id) {
		state := requestAuthOf(r)
		if state == nil || !state.isSettled(id) {
			if _, err := endSession(r, id, reasonLoggedOut, unixNow(r)); err != nil {
				return web.Fail(err)
			}
			// Unless it's signed in again since, on a record of its own.
			if recordOf(r) == "" {
				if err := k.forgetRemembered(r); err != nil {
					return web.Fail(err)
				}
			}
		}
	}

	return res
}

// ended is why this user can't carry on with the record, or "" when they
// can, as the PHP package's AuthenticateSession::ended() decides.
// reasonReplaced is a record "remember me" has carried on from.
func (k *Keyring[U]) ended(record sessionRecord, owner account, now int64) endReason {
	idle := idleOf(k.config)

	switch {
	// Revoked for timing out, as the sweep does, says so, as the same
	// visit would had nothing swept it first. Not a record "remember me"
	// carried on from, which is revoked for a reuse.
	case record.ReplacedBy == nil && record.timedOut(idle):
		if record.ExpiresAt <= *record.RevokedAt {
			return reasonExpired
		}

		return reasonIdle
	case record.RevokedAt != nil:
		return reasonRevoked
	case record.ExpiresAt <= now:
		return reasonExpired
	case !record.belongsTo(owner):
		return reasonOtherUser
	// One "remember me" carried on from, which moves without ending: the
	// browser still on it isn't the one that carried on. A record a confirm
	// or signing out everywhere else moved on from has ended as well, and
	// is caught above.
	case record.ReplacedBy != nil:
		return reasonReplaced
	case record.idledOut(now, idle):
		return reasonIdle
	}

	return ""
}

// register records a session that signed in some other way, as the PHP
// package's AuthenticateSession::register(): on the browser's device, if
// it has one, at no assurance level, since Keyring saw nothing proved.
func (k *Keyring[U]) register(r *web.Request, user *U) error {
	return k.registerWithRemember(r, user, false)
}

// registerWithRemember records a session signed in outside Keyring's flows
// (for example, through the application's own auth.Login or auth.Attempt),
// binding Keyring's remember cookie alongside the guard's when remembered.
func (k *Keyring[U]) registerWithRemember(r *web.Request, user *U, remembered bool) error {
	owner := accountOf(k.config, user)
	now := unixNow(r)
	started := startedSession{
		owner:      owner,
		guard:      k.config.Guard,
		ip:         recordedIP(r),
		userAgent:  storedUserAgent(r.Header.Get("User-Agent")),
		now:        now,
		expiresAt:  now + seconds(k.config.Sessions.Absolute),
		max:        k.config.Sessions.Max,
		idle:       idleOf(k.config),
		remembered: remembered,
	}

	device, err := findDevice(r, k.deviceToken(r), owner, 0)
	if err != nil {
		return err
	}
	if device != nil {
		started.deviceID = &device.ID
	}

	id, err := startSession(r, started)
	if err != nil {
		return err
	}
	if err := k.bindRecord(r, id, remembered, started.expiresAt); err != nil {
		return err
	}
	r.Session().Put(activeKey, now)

	return nil
}

// signedOutBy signs out a browser whose session ended, for reason, says so
// with SessionEnded when a user was signed in, and answers it as the PHP
// package's SignedOutResponse: a 401 naming the login page for JSON, or a
// redirect to it with the signed-out status, or for a page visit to a page
// that also serves guests ([Sessions.ContinueAsGuest]) a redirect back to
// it (signedOutAnswer), with nothing the session cached left in the
// browser. Only this browser is signed out
// (signOutThisBrowser), as the PHP package's AuthenticateSession does: the
// user's remember token stays, so their other remembered browsers do too.
// A signed-in copy of a session Keyring gave a new ID while it was on its
// way is signed out the same way; its answer isn't kept
// (lookUpReplacedSession), so the browser stays on the new ID.
func (k *Keyring[U]) signedOutBy(r *web.Request, reason endReason) *web.Response {
	return k.signedOutSaying(r, reason, nil)
}

// signedOutSaying is signedOutBy, running say once the browser is signed
// out and before SessionEnded, for an event that's said first in the PHP
// package, where a listener that fails mustn't keep the browser signed in.
func (k *Keyring[U]) signedOutSaying(r *web.Request, reason endReason, say func() error) *web.Response {
	intended := k.intendedURL(r)
	user := auth.User[U](r)
	if err := k.signOutThisBrowser(r, reason); err != nil {
		return web.Fail(err)
	}
	if say != nil {
		if err := say(); err != nil {
			return web.Fail(err)
		}
	}
	if user != nil {
		if err := event.Dispatch(r, SessionEnded[U]{User: user, Reason: string(reason)}); err != nil {
			return web.Fail(err)
		}
	}

	return k.signedOutAnswer(r, intended)
}

// signedOutMessage is the signed-out status's message.
const signedOutMessage = "You've been signed out. Please sign in again."

// signedOutAnswer is the answer to a browser that was just signed out,
// which keeps where it was going in the new session, for once it signs in
// again, as Laravel's own auth middleware does.
//
// A page that also serves guests (Sessions.ContinueAsGuest) is asked for
// again instead, as the PHP package's AuthenticateSession::signedOut(): a
// redirect to the same URL, not the rest of this request, which would run
// on the session that just ended. Inertia loads it in full, since it
// follows a redirect with the same headers, so a partial reload would come
// back with only the props it asked for and the page would go on showing
// who was signed in; a prefetch gets the same answer. The signed-out
// status is flashed on the new session, for the request the browser is
// sent back with, and no intended URL is kept.
func (k *Keyring[U]) signedOutAnswer(r *web.Request, intended string) *web.Response {
	if k.continuesAsGuest(r) {
		r.Session().Flash("status", "signed-out")

		return signedOutHeaders(r, loadInFullOrRedirect(r, r.FullURL()))
	}

	r.Session().Put("url.intended", intended)
	login := k.loginURL(r)
	if wantsJSON(r) {
		return signedOutHeaders(r, web.JSON(struct {
			Status   string `json:"status"`
			Message  string `json:"message"`
			Page     string `json:"page"`
			Redirect string `json:"redirect"`
		}{"signed-out", signedOutMessage, "login", login}).WithStatus(http.StatusUnauthorized))
	}

	return signedOutHeaders(r, web.Redirect(login).With("status", "signed-out"))
}

// signedOutHeaders are a signed-out answer's: nothing the session cached
// left in the browser, and the answer itself kept by no cache, as
// Keyring's own routes' answers aren't (SecurityHeaders). It answers any
// route, the application's own too, and comes from no page of Keyring's.
// One whose impersonation another request ended first clears only what the
// browser stored, as the PHP package's clearSiteDataOnSignOut(): it signs
// nothing out, as that request hands the browser its session, so it
// mustn't be held back as an answer with "cache" is.
func signedOutHeaders(r *web.Request, res *web.Response) *web.Response {
	if impersonationLeft(r) {
		res = clearSiteStorage(res)
	} else {
		res = clearSiteData(res)
	}

	return res.WithHeader("Cache-Control", "no-store, private")
}

// continuesAsGuest reports whether a signed-out request carries on as a
// guest, as the PHP package's AuthenticateSession::continuesAsGuest(): a
// GET that doesn't want JSON, to a route Sessions.ContinueAsGuest names.
func (k *Keyring[U]) continuesAsGuest(r *web.Request) bool {
	routes := k.config.Sessions.ContinueAsGuest

	return len(routes) > 0 && r.Method == http.MethodGet && !wantsJSON(r) && r.RouteIs(routes...)
}
