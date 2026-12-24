package keyring

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Integration with Laravel for Go's authentication events (go.laravel.com/auth),
// matching the PHP package's listeners and DispatchLaravelEvents, and the Rust
// crate's auth_events:
//
//   - auth.LoggedOut and auth.CurrentDeviceLoggedOut end the browser's Keyring
//     session record (and any active impersonation) immediately when the
//     application calls auth.Logout or auth.LogoutCurrentDevice itself, rather
//     than waiting for the handler to return.
//   - auth.LoggedIn registers an application's own auth.Login / auth.Attempt
//     immediately with its Remember flag intact so Keyring's remembered_session
//     cookie stays in step, ending any previous record on the session
//     (signed_in_again) and clearing stale assurance proofs. A login that
//     can't be recorded is signed out again and fails the request, and the
//     application's own auth.LoggedIn and auth.UserAuthenticated listeners
//     aren't run for it (errLoginUndone).
//   - Keyring's FactorFailed, Lockout, PasswordReset, Registered and Verified
//     are forwarded to auth.LoginFailed, auth.LoginThrottled,
//     auth.PasswordReset, auth.Registered and auth.EmailVerified so listeners
//     built for Laravel for Go's auth events keep working with Keyring.
//     (auth.PasswordResetLinkSent is dispatched in mailResetLink, and
//     auth.LoggedIn, auth.UserAuthenticated, auth.LoggedOut and
//     auth.CurrentDeviceLoggedOut are dispatched automatically by auth.Session
//     when Keyring calls auth.Login, auth.Logout and auth.LogoutCurrentDevice.)

type requestAuthKey struct{}

// requestAuth holds per-request state shared between AuthenticateSession and
// Keyring's listeners on Laravel for Go's auth events.
type requestAuth struct {
	mu            sync.Mutex
	request       *web.Request
	record        string
	parked        *parkedImpersonation
	settledRecord string
	inHandler     bool
	ownLogin      int
	ownLogout     int
	failedLogin   error
	// recalls is whether the browser came with a remember cookie of
	// auth.Session's that still signed its user in (noteRecaller).
	recalls bool
	// undoneLogin is whether the auth.UserAuthenticated of a login that
	// couldn't be recorded, which Laravel for Go dispatches straight after
	// its auth.LoggedIn, is still to come: Keyring's listener stops it
	// reaching the application's.
	undoneLogin bool
}

func requestAuthOf(ctx context.Context) *requestAuth {
	state, _ := ctx.Value(requestAuthKey{}).(*requestAuth)

	return state
}

func withRequestAuth(r *web.Request) (*web.Request, *requestAuth) {
	state := &requestAuth{
		request: r,
		record:  recordOf(r),
		parked:  parkedOf(r),
	}

	return r.WithContext(context.WithValue(r.Context(), requestAuthKey{}, state)), state
}

func (s *requestAuth) setRequest(r *web.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.request = r
}

func (s *requestAuth) enterHandler() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.inHandler = true
}

func (s *requestAuth) markSettled(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	s.settledRecord = id
	s.mu.Unlock()
}

func (s *requestAuth) isSettled(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.settledRecord == id
}

func (s *requestAuth) takeFailedLogin() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	err := s.failedLogin
	s.failedLogin = nil

	return err
}

func (s *requestAuth) setFailedLogin(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failedLogin == nil {
		s.failedLogin = err
	}
	s.undoneLogin = true
}

func (s *requestAuth) takeUndoneLogin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	undone := s.undoneLogin
	s.undoneLogin = false

	return undone
}

// errLoginUndone is what Keyring's auth.LoggedIn and auth.UserAuthenticated
// listeners return for a login of the application's own that Keyring signed
// out again, to stop the dispatch before the application's listeners. It
// answers nobody: Laravel for Go reports what a listener of these events
// returns, and a *web.Error with no cause isn't a fault, so this isn't
// reported either. What kept the login from being recorded is, once, when it
// fails the request (takeFailedLogin).
var errLoginUndone = &web.Error{
	Status:  http.StatusConflict,
	Message: "Keyring signed this login out again, as it couldn't be recorded.",
}

// noteRequestRecord keeps the active Keyring session record ID in sync with
// requestAuth so logout listeners see it even after auth.Logout invalidates
// the session.
func noteRequestRecord(ctx context.Context, id string) {
	if state := requestAuthOf(ctx); state != nil {
		state.mu.Lock()
		state.record = id
		state.mu.Unlock()
	}
}

// noteRequestParked keeps the active parked impersonation in sync with
// requestAuth so logout listeners see it even after auth.Logout invalidates
// the session.
func noteRequestParked(ctx context.Context, parked *parkedImpersonation) {
	if state := requestAuthOf(ctx); state != nil {
		var copied *parkedImpersonation
		if parked != nil {
			v := *parked
			copied = &v
		}
		state.mu.Lock()
		state.parked = copied
		state.mu.Unlock()
	}
}

// putRecord stores the browser's active Keyring session record ID in the
// session and keeps requestAuth in sync.
func putRecord(r *web.Request, id string) {
	r.Session().Put(sessionKey, id)
	noteRequestRecord(r, id)
}

// forgetRecord removes the browser's Keyring session record ID from the
// session and keeps requestAuth in sync.
func forgetRecord(r *web.Request) {
	r.Session().Forget(sessionKey)
	noteRequestRecord(r, "")
}

// putParked stores the browser's parked impersonation in the session and keeps
// requestAuth in sync.
func putParked(r *web.Request, parked parkedImpersonation) {
	r.Session().Put(impersonationKey, parked)
	noteRequestParked(r, &parked)
}

// forgetParked removes the browser's parked impersonation from the session and
// keeps requestAuth in sync.
func forgetParked(r *web.Request) {
	r.Session().Forget(impersonationKey)
	noteRequestParked(r, nil)
}

// inOwnLogin runs Keyring's own auth.Login call so Keyring's auth.LoggedIn
// listener does not treat it as an application-initiated login.
func inOwnLogin(ctx context.Context, work func() error) error {
	state := requestAuthOf(ctx)
	if state != nil {
		state.mu.Lock()
		state.ownLogin++
		state.mu.Unlock()
		defer func() {
			state.mu.Lock()
			state.ownLogin--
			state.mu.Unlock()
		}()
	}

	return work()
}

// inOwnLogout runs Keyring's own auth.Logout or auth.LogoutCurrentDevice call
// so Keyring's logout listeners do not end the record a second time.
func inOwnLogout(ctx context.Context, work func() error) error {
	state := requestAuthOf(ctx)
	if state != nil {
		state.mu.Lock()
		state.ownLogout++
		state.mu.Unlock()
		defer func() {
			state.mu.Lock()
			state.ownLogout--
			state.mu.Unlock()
		}()
	}

	return work()
}

// authSessionListeners sync Keyring's session registry with application calls
// to auth.Login, auth.Attempt, auth.Logout and auth.LogoutCurrentDevice.
func (k *Keyring[U]) authSessionListeners() []laravel.Listener {
	return []laravel.Listener{
		laravel.ListenAtDispatch(k.onAuthLoggedIn),
		laravel.ListenAtDispatch(k.onAuthUserAuthenticated),
		laravel.ListenAtDispatch(k.onAuthLoggedOut),
		laravel.ListenAtDispatch(k.onAuthCurrentDeviceLoggedOut),
	}
}

// authEventForwarders dispatch Laravel for Go's auth events alongside
// Keyring's own events so application listeners built for package auth keep
// working with Keyring.
func (k *Keyring[U]) authEventForwarders() []laravel.Listener {
	return []laravel.Listener{
		laravel.ListenAtDispatch(k.forwardLoginFailed),
		laravel.ListenAtDispatch(k.forwardLoginThrottled),
		laravel.ListenAtDispatch(k.forwardPasswordReset),
		laravel.ListenAtDispatch(k.forwardRegistered),
		laravel.ListenAtDispatch(k.forwardEmailVerified),
	}
}

// onAuthLoggedIn handles auth.LoggedIn[U] when the application calls
// auth.Login or auth.Attempt inside a route handler: it ends any active
// impersonation, flushes stale assurance proofs, registers the new session
// record immediately with Remember intact (queuing Keyring's
// remembered_session cookie when remembered), and ends any previous record on
// the session as signed_in_again.
//
// A login that can't be recorded isn't left signed in with no record: the
// browser is signed out, the request fails with the error once the handler
// returns (takeFailedLogin), and errLoginUndone stops the dispatch, so the
// application's own listeners aren't told of a login that was undone.
func (k *Keyring[U]) onAuthLoggedIn(ctx context.Context, e auth.LoggedIn[U]) error {
	state := requestAuthOf(ctx)
	if state == nil {
		return nil
	}

	state.mu.Lock()
	if state.ownLogin > 0 || !state.inHandler || state.request == nil {
		state.mu.Unlock()

		return nil
	}
	baseReq := state.request
	previous := state.record
	parked := state.parked
	state.record = ""
	state.parked = nil
	state.mu.Unlock()

	// Remember-cookie recall on an inner auth.Session is not an explicit login.
	if hasGuard(baseReq.WithContext(ctx)) && auth.ViaRemember(ctx) {
		return nil
	}

	r := baseReq.WithContext(ctx)
	if previous == "" {
		previous = recordOf(r)
	}
	if parked == nil {
		parked = parkedOf(r)
	}

	// A browser that was impersonating someone when the application signed a
	// user in itself ends that impersonation rather than carrying it over.
	if parked != nil {
		if err := k.impersonationSignedOut(r, parked); err != nil {
			laravel.Report(r, err)
		}
	}

	// What the previous user proved does not carry over to a new login.
	flushAssurance(r)

	user := e.User
	if err := k.registerWithRemember(r, &user, e.Remember); err != nil {
		// The record the session is still on, if it's on one, is the
		// previous user's, not e.User's: if it can't be ended, it's its
		// owner's remember token that changes.
		if signedOut := k.signOutUndoneLogin(r, reasonLoggedOut); signedOut != nil {
			err = errors.Join(err, signedOut)
		}
		state.setFailedLogin(err)

		return errLoginUndone
	}

	// A browser that signed in while already signed in leaves the record it
	// was on: end it as signed_in_again, matching Sessions::start().
	if previous != "" && recordOf(r) != previous {
		state.markSettled(previous)
		if _, err := endSession(r, previous, reasonSignedInAgain, unixNow(r)); err != nil {
			laravel.Report(r, err)
		}
	}

	return nil
}

// onAuthUserAuthenticated handles auth.UserAuthenticated[U], which Laravel
// for Go dispatches straight after auth.LoggedIn whatever its listeners
// returned: after a login Keyring signed out again, it stops here, ahead of
// the application's listeners.
func (k *Keyring[U]) onAuthUserAuthenticated(ctx context.Context, _ auth.UserAuthenticated[U]) error {
	if state := requestAuthOf(ctx); state != nil && state.takeUndoneLogin() {
		return errLoginUndone
	}

	return nil
}

// onAuthLoggedOut handles auth.LoggedOut[U] when the application calls
// auth.Logout itself: end any active impersonation and revoke the Keyring
// session record immediately as logged_out.
func (k *Keyring[U]) onAuthLoggedOut(ctx context.Context, _ auth.LoggedOut[U]) error {
	k.endOnAppLogout(ctx, nil)

	return nil
}

// onAuthCurrentDeviceLoggedOut handles auth.CurrentDeviceLoggedOut[U] when the
// application calls auth.LogoutCurrentDevice itself: end any active
// impersonation and revoke the Keyring session record immediately as
// logged_out. If ending the record fails for a non-impersonated session, cycle
// the user's remember token so its cookies cannot bring the session back,
// matching the PHP package's Sessions::signedOut().
func (k *Keyring[U]) onAuthCurrentDeviceLoggedOut(ctx context.Context, e auth.CurrentDeviceLoggedOut[U]) error {
	user := e.User
	k.endOnAppLogout(ctx, &user)

	return nil
}

func (k *Keyring[U]) endOnAppLogout(ctx context.Context, currentDeviceUser *U) {
	state := requestAuthOf(ctx)
	if state == nil {
		return
	}

	state.mu.Lock()
	if state.ownLogout > 0 || !state.inHandler || state.request == nil {
		state.mu.Unlock()

		return
	}
	baseReq := state.request
	record := state.record
	parked := state.parked
	state.record = ""
	state.parked = nil
	state.mu.Unlock()

	r := baseReq.WithContext(ctx)
	if record == "" {
		record = recordOf(r)
	}
	if parked == nil {
		parked = parkedOf(r)
	}

	wasImpersonating := parked != nil
	if parked != nil {
		if err := k.impersonationSignedOut(r, parked); err != nil {
			laravel.Report(r, err)
		}
	}

	revokeFailed := false
	if record != "" {
		state.markSettled(record)
		found, err := findSession(r, record)
		if err != nil {
			laravel.Report(r, err)
			revokeFailed = true
		} else if found != nil && found.RevokedAt == nil && found.ReplacedBy == nil {
			if _, err := endSession(r, record, reasonLoggedOut, unixNow(r)); err != nil {
				laravel.Report(r, err)
				revokeFailed = true
			}
		}
	}

	// A copy of the guard's remember cookie Keyring kept for the browser
	// this request, as going back from an impersonation does, would be set
	// after the guard's own forgetting of it.
	unkeepGuardsCookie(r)
	forgetRecord(r)
	if err := k.forgetRemembered(r); err != nil {
		laravel.Report(r, err)
	}
	flushAssurance(r)

	if revokeFailed && currentDeviceUser != nil && !wasImpersonating {
		if err := k.cycleRememberToken(r, currentDeviceUser); err != nil {
			laravel.Report(r, fmt.Errorf("keyring: the record couldn't be ended, nor the remember token changed in its place: %w", err))
		}
	}
}

func (k *Keyring[U]) forwardLoginFailed(ctx context.Context, e FactorFailed[U]) error {
	login := e.Username
	if login == "" && e.User != nil {
		login = emailOf(e.User)
	}

	return event.Dispatch(ctx, auth.LoginFailed[U]{User: e.User, Login: login})
}

func (k *Keyring[U]) forwardLoginThrottled(ctx context.Context, e Lockout) error {
	ip := ""
	if noted, ok := ctx.Value(visitorKey{}).(visitor); ok {
		ip = noted.realIP
	}
	var retryAfter time.Duration
	if e.RetryAfter != nil && *e.RetryAfter > 0 {
		retryAfter = time.Duration(*e.RetryAfter) * time.Second
	}

	return event.Dispatch(ctx, auth.LoginThrottled{Login: "", IP: ip, RetryAfter: retryAfter})
}

func (k *Keyring[U]) forwardPasswordReset(ctx context.Context, e PasswordReset[U]) error {
	if e.User == nil {
		return nil
	}

	return event.Dispatch(ctx, auth.PasswordReset[U]{User: *e.User})
}

func (k *Keyring[U]) forwardRegistered(ctx context.Context, e Registered[U]) error {
	if e.User == nil {
		return nil
	}

	return event.Dispatch(ctx, auth.Registered[U]{User: *e.User})
}

func (k *Keyring[U]) forwardEmailVerified(ctx context.Context, e Verified[U]) error {
	if e.User == nil {
		return nil
	}

	return event.Dispatch(ctx, auth.EmailVerified[U]{User: *e.User})
}
