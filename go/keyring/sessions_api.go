package keyring

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Programmatic access to Keyring's session registry, matching the PHP
// package's Sessions service, SessionRegistry::revokeEveryone() and
// SignIn::out(): listing where a user is signed in, checking whether a
// handle is still signed in, ending one session or all of them, and
// signing the current browser out.

// errNoUser is returned when a programmatic method that acts on a user is
// called with a nil *U.
var errNoUser = errors.New("keyring: no user was given")

// RegisteredSession is one of a user's sessions in Keyring's registry, as
// the PHP package's RegisteredSession, without the registry IDs, which
// never leave the server: whoever could read one could come back as the
// session. It goes by its Handle, as GET /user/sessions names it.
type RegisteredSession struct {
	// Handle is what the session goes by outside the server, the same
	// across every record it moves to.
	Handle string
	// DeviceID is the device it signed in from, or nil.
	DeviceID        *string
	IP              *string
	UserAgent       *string
	Assurance       Level
	AuthenticatedAt time.Time
	LastActivityAt  time.Time
	ExpiresAt       time.Time
	// RevokedAt is when it ended, or nil if it hasn't.
	RevokedAt    *time.Time
	Remembered   bool
	Impersonated bool

	// Registry IDs stay on the server.
	id       string
	replaced bool
}

// IsActive reports whether the session can still be carried on at at, as
// the PHP package's RegisteredSession::isActive(): not ended, not moved to
// a newer record, and not past its end. One that has gone unused too long
// counts until something comes across it.
func (s RegisteredSession) IsActive(at time.Time) bool {
	return s.RevokedAt == nil && !s.replaced && s.ExpiresAt.After(at)
}

func registeredSessionOf(ctx context.Context, record sessionRecord) (RegisteredSession, error) {
	handles, err := sessionHandles(ctx, record.origin())
	if err != nil {
		return RegisteredSession{}, err
	}

	s := RegisteredSession{
		Handle:          handles[0],
		DeviceID:        cloneStringPtr(record.DeviceID),
		IP:              cloneStringPtr(record.IP),
		UserAgent:       cloneStringPtr(record.UserAgent),
		Assurance:       levelFromInt(record.Assurance),
		AuthenticatedAt: time.Unix(record.AuthenticatedAt, 0).UTC(),
		LastActivityAt:  time.Unix(record.LastActivityAt, 0).UTC(),
		ExpiresAt:       time.Unix(record.ExpiresAt, 0).UTC(),
		Remembered:      record.Remembered,
		Impersonated:    record.ImpersonatorID != nil,
		id:              record.ID,
		replaced:        record.ReplacedBy != nil,
	}
	if record.RevokedAt != nil {
		revoked := time.Unix(*record.RevokedAt, 0).UTC()
		s.RevokedAt = &revoked
	}

	return s, nil
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p

	return &v
}

// SignOutEverywhere signs user out everywhere but except (nil for every
// session), and closes the other ways back in without a full sign in, as
// the PHP package's Sessions::signOutEverywhere(): the remember token
// changes, so no "remember me" cookie brings a browser back; no device
// stays trusted (but except's, if it belongs to user); and an email change
// waiting for confirmation is cancelled, though its "this wasn't me" link
// keeps working. Returns how many sessions ended, each announced as
// [RegisteredSessionEnded] for "revoked". Nothing else is dispatched:
// dispatch [SessionsRevoked] yourself if listeners should hear of it, as
// keyring:sign-out does.
//
// Each step runs whether or not ending the sessions failed part way, and
// the first failure is returned once they finish.
func (k *Keyring[U]) SignOutEverywhere(ctx context.Context, user *U, except *RegisteredSession) (int, error) {
	if user == nil {
		return 0, errNoUser
	}

	exceptID := ""
	if except != nil {
		exceptID = except.id
	}

	return k.signOutEverywhere(ctx, user, exceptID, reasonRevoked)
}

// SignOutOthers signs user out everywhere but r's browser, as the PHP
// package's Sessions::signOutOthers() and DELETE /user/sessions: as
// [Keyring.SignOutEverywhere], for "signed_out_everywhere", keeping this
// session's device trusted, then this session moves to a new ID and
// record, so whoever copied its cookie doesn't get to stay either.
// Dispatches [SessionsRevoked] once the session has moved, and returns how
// many sessions ended. The route's rate limit isn't applied.
func (k *Keyring[U]) SignOutOthers(r *web.Request, user *U) (int, error) {
	if user == nil {
		return 0, errNoUser
	}
	if r == nil || !r.HasSession() {
		return 0, errNoSession
	}

	return k.signOutOthers(r, user)
}

// ActiveSessions returns user's sessions that can still be carried on,
// most recently active first, as the PHP package's Sessions::active(). One
// that has idled out is over, and left out, though its record only says so
// once something comes across it.
func (k *Keyring[U]) ActiveSessions(ctx context.Context, user *U) ([]RegisteredSession, error) {
	if user == nil {
		return nil, errNoUser
	}

	records, err := activeSessions(ctx, accountOf(k.config, user), unixNow(ctx), idleOf(k.config))
	if err != nil {
		return nil, err
	}

	sessions := make([]RegisteredSession, 0, len(records))
	for _, record := range records {
		s, err := registeredSessionOf(ctx, record)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}

	return sessions, nil
}

// ListSessions returns user's sessions as GET /user/sessions lists them,
// as the PHP package's Sessions::list(): most recently active first, each
// under its handle, with its device's name, and Current true for the one
// r's session is on. An impersonated session has no name, IP address or
// device, and is left out with Impersonation.ShowInSessions off unless
// it's r's own session.
func (k *Keyring[U]) ListSessions(r *web.Request, user *U) ([]ListedSession, error) {
	if user == nil {
		return nil, errNoUser
	}
	if r == nil {
		return nil, errNoSession
	}

	current := ""
	if r.HasSession() {
		current = recordOf(r)
	}

	records, err := activeSessions(r, accountOf(k.config, user), unixNow(r), idleOf(k.config))
	if err != nil {
		return nil, err
	}

	sessions := make([]ListedSession, 0, len(records))
	for _, record := range records {
		// One someone else is signed in to as the user is left out with
		// Impersonation.ShowInSessions off, unless it's the one asking.
		if record.ImpersonatorID != nil && k.config.Impersonation.ShowInSessions != nil && !*k.config.Impersonation.ShowInSessions && record.ID != current {
			continue
		}
		handles, err := sessionHandles(r, record.origin())
		if err != nil {
			return nil, err
		}

		// Someone else signed in as the user, with impersonation: what the
		// record holds is theirs, not the user's, and who it is is said by
		// name.
		listed := ListedSession{
			ID:           handles[0],
			Remembered:   record.Remembered,
			SignedInAt:   iso8601(record.AuthenticatedAt),
			LastActiveAt: iso8601(record.LastActivityAt),
			ExpiresAt:    iso8601(record.ExpiresAt),
			Current:      record.ID == current,
			Impersonated: record.ImpersonatorID != nil,
		}
		if !listed.Impersonated {
			if record.UserAgent != nil {
				listed.Name = nullable(k.describeDevice(r, *record.UserAgent))
			}
			listed.IP, listed.Device = cloneStringPtr(record.IP), cloneStringPtr(record.DeviceID)
		} else if listed.Impersonator, err = k.describeImpersonator(r, record); err != nil {
			return nil, err
		}
		sessions = append(sessions, listed)
	}

	return sessions, nil
}

// FindSession returns user's active session with this handle, or nil, as
// the PHP package's Sessions::find(): only ever looked for among user's
// own sessions. A handle given under a previous application key still
// counts.
func (k *Keyring[U]) FindSession(ctx context.Context, user *U, handle string) (*RegisteredSession, error) {
	if user == nil {
		return nil, errNoUser
	}

	record, err := findByHandle(ctx, accountOf(k.config, user), handle, unixNow(ctx), idleOf(k.config))
	if err != nil || record == nil {
		return nil, err
	}

	s, err := registeredSessionOf(ctx, *record)
	if err != nil {
		return nil, err
	}

	return &s, nil
}

// RevokeSession ends one of user's sessions, wherever it is by now, as the
// PHP package's Sessions::revoke(): "remember me" or a step-up may have
// carried it on to another record since it was found. It ends for
// "revoked" and is announced as [RegisteredSessionEnded]. Returns whether
// a session ended here: false when it had ended already, is nil, or isn't
// user's.
//
// Ending the current browser's session this way leaves it signed in until
// its next request, which AuthenticateSession signs out. Use
// [Keyring.SignOut] for the current browser.
func (k *Keyring[U]) RevokeSession(ctx context.Context, user *U, session *RegisteredSession) (bool, error) {
	if user == nil {
		return false, errNoUser
	}
	if session == nil || session.id == "" {
		return false, nil
	}

	return revokeSession(ctx, accountOf(k.config, user), session.id, reasonRevoked, unixNow(ctx))
}

// CurrentSession returns the session r's browser is on, whatever its
// state, as the PHP package's Sessions::current(), or nil outside a
// session Keyring registered.
func (k *Keyring[U]) CurrentSession(r *web.Request) (*RegisteredSession, error) {
	if r == nil || !r.HasSession() {
		return nil, nil
	}
	id := recordOf(r)
	if id == "" {
		return nil, nil
	}

	record, err := findSession(r, id)
	if err != nil || record == nil {
		return nil, err
	}

	s, err := registeredSessionOf(r, *record)
	if err != nil {
		return nil, err
	}

	return &s, nil
}

// StillSignedIn reports whether user is still signed in on the session
// with this handle, as the PHP package's Sessions::stillSignedIn(), for
// code that knows a session by its handle and nothing else, such as a
// single sign-on provider that signed a client in on it. Only while
// Keyring still lets user sign in (AllowSignInWhen, and a verified address
// where registration hides who has an account), and the session can still
// be carried on, under Keyring's guard. Asking changes nothing: it doesn't
// count as activity.
func (k *Keyring[U]) StillSignedIn(ctx context.Context, user *U, handle string) (bool, error) {
	if user == nil {
		return false, errNoUser
	}
	if !k.allowsSignInCtx(ctx, user) {
		return false, nil
	}

	record, err := findByHandle(ctx, accountOf(k.config, user), handle, unixNow(ctx), idleOf(k.config))
	if err != nil || record == nil {
		return false, err
	}

	return record.Guard == k.config.Guard, nil
}

// SignOutEveryone signs every user out of every session, as the PHP
// package's SessionRegistry::revokeEveryone() and keyring:sign-out --all:
// every session that signed in up to now ends, and one
// [EveryoneSignedOut] says so in place of an event for each. A sign in
// after it starts a session as usual. Trusted devices and passwords are
// left as they are.
func (k *Keyring[U]) SignOutEveryone(ctx context.Context) error {
	return signOutEveryone(ctx)
}

// SignOut signs r's browser out, as the PHP package's SignIn::out() and
// POST /logout: its session ends for "logged_out", and it moves to a new,
// empty session with a new CSRF token. Returns who was signed in, and
// dispatches [LoggedOut] for them.
//
// Signing out on purpose gives the user a new remember token, as
// auth.Logout does, which signs out every browser "remember me" would
// bring back. With onlyThisBrowser true, auth.LogoutCurrentDevice clears
// the guard and leaves the remember token alone (unless the session record
// couldn't be ended, in which case the token is rotated as a fallback). A
// browser impersonating someone is always signed out of this browser only,
// and the impersonator's parked session ends with it.
//
// The browser is signed out whatever happens to the record: a record that
// can't be ended is returned as the error, never left signed in.
func (k *Keyring[U]) SignOut(r *web.Request, onlyThisBrowser bool) (*U, error) {
	if r == nil || !r.HasSession() {
		return nil, errNoSession
	}

	user := signedInAs[U](r)

	var err error
	if onlyThisBrowser && parkedOf(r) == nil {
		err = k.signOutCurrentBrowser(r, reasonLoggedOut)
	} else {
		err = k.signOut(r, reasonLoggedOut)
	}
	if err != nil {
		return nil, err
	}

	if user != nil {
		if err := event.Dispatch(r, LoggedOut[U]{User: user}); err != nil {
			return user, err
		}
	}

	return user, nil
}

// signOutCurrentBrowser signs only this browser out for reason, as
// SignOut(r, true): ends the record (and wherever a concurrent request
// moved it), leaves the user's remember token alone unless ending failed,
// clears the guard via auth.LogoutCurrentDevice (emptying the session on a
// new ID and taking back the guard's remember cookie), and forgets
// Keyring's remember cookie.
func (k *Keyring[U]) signOutCurrentBrowser(r *web.Request, reason endReason) error {
	replaceSession(r)

	var ended error
	if id := recordOf(r); id != "" {
		now := unixNow(r)
		ended = k.endWhereMoved(r, id, reason, now)
		if _, err := endSession(r, id, reason, now); err != nil {
			ended = errors.Join(ended, err)
		}
	}
	if ended != nil {
		if user := signedInAs[U](r); user != nil {
			if err := k.cycleRememberToken(r, user); err != nil {
				ended = errors.Join(ended, fmt.Errorf("keyring: the record couldn't be ended, nor the remember token changed in its place: %w", err))
			}
		}
	}

	unkeepGuardsCookie(r)
	loggedOut := logOutCurrentDevice(r)
	if loggedOut != nil {
		r.Session().Invalidate()
	}
	noteRequestRecord(r, "")
	noteRequestParked(r, nil)

	return errors.Join(ended, loggedOut, k.forgetRemembered(r))
}
