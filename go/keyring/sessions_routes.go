package keyring

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// listSessions answers GET /user/sessions with the user's sessions, as the
// PHP package's SessionController::index() lists them: most recently
// active first, each under its handle, the one asking marked current. A
// record's own ID never leaves the server.
func (k *Keyring[U]) listSessions(r *web.Request) *web.Response {
	user := auth.User[U](r)
	current := recordOf(r)

	records, err := activeSessions(r, accountOf(k.config, user), unixNow(r), idleOf(k.config))
	if err != nil {
		return web.Fail(err)
	}

	sessions := make([]listedSession, 0, len(records))
	for _, record := range records {
		// One someone else is signed in to as the user is left out with
		// Impersonation.ShowInSessions off, unless it's the one asking.
		if record.ImpersonatorID != nil && k.config.Impersonation.ShowInSessions != nil && !*k.config.Impersonation.ShowInSessions && record.ID != current {
			continue
		}
		handles, err := sessionHandles(r, record.origin())
		if err != nil {
			return web.Fail(err)
		}

		// Someone else signed in as the user, with impersonation: what the
		// record holds is theirs, not the user's, and who it is is said by
		// name.
		listed := listedSession{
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
			listed.IP, listed.Device = record.IP, record.DeviceID
		} else if listed.Impersonator, err = k.describeImpersonator(r, record); err != nil {
			return web.Fail(err)
		}
		sessions = append(sessions, listed)
	}

	return web.JSON(map[string]any{"sessions": sessions})
}

// listedSession is a session as GET /user/sessions lists it, in the PHP
// package's order.
type listedSession struct {
	ID           string  `json:"id"`
	Name         *string `json:"name"`
	IP           *string `json:"ip"`
	Device       *string `json:"device"`
	Remembered   bool    `json:"remembered"`
	SignedInAt   string  `json:"signedInAt"`
	LastActiveAt string  `json:"lastActiveAt"`
	ExpiresAt    string  `json:"expiresAt"`
	Current      bool    `json:"current"`
	Impersonated bool    `json:"impersonated"`
	// Impersonator is who is signed in as the user, {name}, for an
	// impersonated session whose impersonator is still there.
	Impersonator any `json:"impersonator"`
}

// iso8601 is a Unix time as the PHP package's toIso8601String() writes it,
// such as 2026-01-02T03:04:05+00:00.
func iso8601(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("2006-01-02T15:04:05-07:00")
}

// changeRoutes adds the routes that change how someone signs in, which
// Routes places behind Config.ChangesMiddleware, as the PHP package's
// routes have them. Sessions are kept whatever the features, so ending them
// is always there; signing devices out is there with Features.Devices.
//
// Signing out everywhere else, from the sessions list or the devices list,
// and changing the password (with Features.UpdatePasswords) count against
// the PHP package's keyring-session-changes limits
// (limitSessionChanges), and take the session lock, as the PHP package's
// block() does: it keeps this session while it signs the others out, and
// gives it a new ID, so of two sent with one session ID, a double click or
// a stolen copy's and the owner's, the second finds the session the first
// moved on, rather than ending the record the first moved it to. Signing
// one device out has neither, as in the PHP package.
func (k *Keyring[U]) changeRoutes(route *routing.Router) {
	route.Delete("/user/sessions", k.endOtherSessions).
		Middleware(limitSessionChanges[U]{}, BlockSession{}).
		Name("keyring.sessions.destroy-others")
	// Only something shaped like a handle gets as far as being looked for,
	// or logged: anything else is the 404 of a route that doesn't match,
	// before the fresh verification is asked for. A record's own ID never
	// is one.
	route.Delete("/user/sessions/{session}", k.endOneSession).
		Where("session", routing.Matches(`[0-9a-f]{64}`)).
		Name("keyring.sessions.destroy")

	if k.config.Features.Devices {
		route.Delete("/user/devices", k.endOtherSessions).
			Middleware(limitSessionChanges[U]{}, BlockSession{}).
			Name("keyring.devices.destroy-others")
		// Any ID is looked for, and one that isn't the user's logged, as the
		// PHP package's route takes any.
		route.Delete("/user/devices/{device}", k.signOutDevice).Name("keyring.devices.destroy")
	}

	// Changing or removing the password signs the others out and gives
	// this session a new ID, so they share the limiter and take the
	// session lock too. Neither is there without passwords.
	if k.config.Features.UpdatePasswords && k.config.Factors.Password {
		route.Put("/user/password", k.changePassword).
			Middleware(limitSessionChanges[U]{}, BlockSession{}).
			Name("user-password.update")
		route.Delete("/user/password", k.removePassword).
			Middleware(limitSessionChanges[U]{}, BlockSession{}).
			Name("user-password.destroy")
	}

	// Asking for a new address, which mails both addresses, so it draws on
	// the forms' limit as well as the notices'.
	if k.config.Features.EmailChanges {
		route.Post("/user/email", k.requestEmailChange).Middleware(limitForms[U]{}).Name("keyring.email.store")
	}

	// Adding, renaming and removing sign-in methods.
	k.authenticatorRoutes(route)
}

// endOneSession answers DELETE /user/sessions/{session}: it ends one of the
// user's sessions, named by its handle, as the PHP package's
// SessionController::destroy(). Someone else's, one that has ended and one
// that never existed are all the 404 a missing one gets, and the attempt
// goes on record (AccessRefused). Ending this one is signing out, answered
// as POST /logout is.
func (k *Keyring[U]) endOneSession(r *web.Request) *web.Response {
	user := auth.User[U](r)
	handle := r.PathValue("session")
	owner := accountOf(k.config, user)
	now := unixNow(r)

	record, err := findByHandle(r, owner, handle, now, idleOf(k.config))
	if err != nil {
		return web.Fail(err)
	}
	if record == nil {
		if err := event.Dispatch(r, AccessRefused[U]{User: user, Resource: "session", ID: handle}); err != nil {
			return web.Fail(err)
		}

		return web.Abort(http.StatusNotFound)
	}

	if record.ID == recordOf(r) {
		return k.logout(r)
	}

	if _, err := revokeSession(r, owner, record.ID, reasonRevoked, now); err != nil {
		return web.Fail(err)
	}
	if err := event.Dispatch(r, SessionsRevoked[U]{User: user, Count: 1}); err != nil {
		return web.Fail(err)
	}

	return statusAnswer(r, "session-revoked")
}

// endOtherSessions answers DELETE /user/sessions, and DELETE /user/devices
// as the PHP package's DeviceController::destroyOthers(): it signs the
// user out everywhere but here (signOutOthers).
func (k *Keyring[U]) endOtherSessions(r *web.Request) *web.Response {
	if _, err := k.signOutOthers(r, auth.User[U](r)); err != nil {
		return web.Fail(err)
	}

	return statusAnswer(r, "sessions-revoked")
}

// signOutOthers signs user out everywhere but on r's session, as the PHP
// package's Sessions::signOutOthers(), and returns how many sessions
// ended: every other session of theirs ends, as signed_out_everywhere, and
// the ways back in without a full sign in close (signOutEverywhere). This
// session then moves to a new ID and record, so whoever copied its cookie
// doesn't get to stay either, and SessionsRevoked says how many ended.
//
// The session moves whether or not signing out the others failed part
// way, so a copy of this session is shut out too. What ended before the
// failure stays ended, unless the revocation held the user's row (on
// PostgreSQL and MySQL), whose transaction rolls it back whole
// (signOutEverywhere).
// That failure is the one returned, and a failure to move is reported. A
// failure to move alone is returned once the session has its new ID, with
// the record it was on ended (rotateSession). SessionsRevoked is dispatched
// last, so a listener that fails can't keep the session from its new ID.
func (k *Keyring[U]) signOutOthers(r *web.Request, user *U) (int, error) {
	count, signedOut := k.signOutEverywhere(r, user, recordOf(r), reasonSignedOutEverywhere)
	rotated := k.rotateSession(r, user)

	if signedOut != nil {
		if rotated != nil {
			laravel.Report(r, rotated)
		}

		return count, signedOut
	}
	if rotated != nil {
		return count, rotated
	}

	return count, event.Dispatch(r, SessionsRevoked[U]{User: user, Count: count})
}

// signOutEverywhere ends every session of the user's but except (a record
// ID, or "" for none) for reason, gives them a new remember token, and
// stops trusting their devices, but the one except is on, as the PHP
// package's Sessions::signOutEverywhere(). Each of those happens whether
// or not the ones before it failed: the ways back in close as they would
// have, and the sessions that ended stay ended, unless the revocation held
// the user's row, whose transaction rolls back whole, as the PHP package's
// database registry does (revokeOthers). The revocation's failure is the
// one returned, with the others' reported. It returns how many sessions
// ended.
//
// An email change waiting for confirmation is cancelled too, as the PHP
// package's signOutEverywhere() cancels it: whoever asked for it may be
// who's being signed out.
func (k *Keyring[U]) signOutEverywhere(ctx context.Context, user *U, except string, reason endReason) (int, error) {
	return k.signOutEverywhereAnd(ctx, user, except, reason, true)
}

// signOutEverywhereButEmailChanges is signOutEverywhere leaving an email
// change waiting for confirmation to the caller, for one already holding
// the user's row: confirming or undoing a change takes the change's row
// before the user's, as the PHP package's do, so cancelling from inside
// the user's row could deadlock with one on a database both serve. The
// caller cancels it before taking the row, or once it has let go.
func (k *Keyring[U]) signOutEverywhereButEmailChanges(ctx context.Context, user *U, reason endReason) (int, error) {
	return k.signOutEverywhereAnd(ctx, user, "", reason, false)
}

// signOutEverywhereAnd is signOutEverywhere, cancelling email changes
// waiting for confirmation only with cancelChanges.
func (k *Keyring[U]) signOutEverywhereAnd(ctx context.Context, user *U, except string, reason endReason, cancelChanges bool) (int, error) {
	owner := accountOf(k.config, user)

	// The device this browser is on keeps its trust. Looked for first, as
	// the PHP package does: without it, nothing else is done.
	var kept *string
	if except != "" {
		record, err := findSession(ctx, except)
		if err != nil {
			return 0, err
		}
		if record != nil {
			kept = record.DeviceID
		}
	}

	count, revoked := revokeOthers(ctx, owner, except, reason, unixNow(ctx))
	cycled := k.cycleRememberToken(ctx, user)
	distrusted := k.distrustDevices(ctx, owner, kept)
	var cancelled error
	if cancelChanges {
		cancelled = cancelEmailChanges(ctx, k.config, owner)
	}

	if revoked != nil {
		// Only the first is returned, so the others are reported, as
		// signOutOthers reports a failure to move.
		for _, err := range []error{cycled, distrusted, cancelled} {
			if err != nil {
				laravel.Report(ctx, err)
			}
		}

		return count, revoked
	}

	return count, errors.Join(cycled, distrusted, cancelled)
}

// cycleRememberToken gives a user who has a remember token a new one, as
// the PHP package's Sessions::cycleRememberToken(), so no "remember me"
// cookie brings another browser back. One with none, or a user type with
// no RememberToken field, is left as it is, where the PHP package gives
// one with none a token too (Laravel's getRememberToken() casts a null to
// "", which isn't null): no cookie carries a token the user doesn't have,
// and saving one would wait on the user's row with no limit, when the PHP
// side holds it. A panic saving it is returned as an error, so what comes
// after it is still done.
func (k *Keyring[U]) cycleRememberToken(ctx context.Context, user *U) (err error) {
	if !reflect.ValueOf(user).Elem().FieldByName("RememberToken").IsValid() || textOf(user, "RememberToken") == "" {
		return nil
	}

	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("keyring: saving the user's new remember token panicked: %v", p)
		}
	}()

	return k.users.UpdateRememberToken(ctx, user, str.Random(60))
}

// statusMessages are the messages for the statuses Keyring answers with,
// as the PHP package's lang/en/status.php has them.
var statusMessages = map[string]string{
	"change-password":        "Choose a new password to carry on.",
	"password-reset":         "Your password has been reset. Please sign in.",
	"password-updated":       "Your password has been changed.",
	"reset-link-sent":        "If that address has an account, we've emailed a link to reset the password.",
	"device-reported":        "We've signed that device out. We recommend changing your password now.",
	"email-verified":         "Your email address is verified.",
	"registered":             "Your account has been created. You can sign in once it's ready.",
	"registration-received":  "Thanks for registering. We've emailed that address with what to do next.",
	"sign-in-to-verify":      "Sign in to finish verifying your email address.",
	"verification-link-sent": "We've emailed you a new verification link.",
	"device-revoked":         "That device has been signed out.",
	"email-change-cancelled": "The email change was cancelled.",
	"email-change-confirmed": "Thanks! The change applies once the other address confirms too.",
	"email-change-invalid":   "That link has expired or was already used.",
	"email-change-requested": "Check your inbox to confirm the new address.",
	"email-change-reverted":  "Your old email address is back and every session was signed out. Please reset your password.",
	"email-changed":          "Your email address has been changed.",
	"impersonating":          impersonatingMessage,
	"impersonation-ended":    "You're back in your own account.",
	"impersonation-refused":  impersonationRefusedMessage,
	"impersonation-started":  "You're now signed in as someone else. Stop impersonating to go back to your own account.",
	"not-impersonating":      "You're not signed in as someone else.",
	"enroll-first":           enrollFirstMessage,
	"session-revoked":        "That session has been signed out.",
	"sessions-revoked":       "You've been signed out everywhere else.",
	"signed-out":             signedOutMessage,
}

// statusMessageOf is the flashed status as a message for a page to show,
// as the PHP package's RespondsWithStatus::statusMessage(): one of
// Keyring's statuses as its message, any other text (like the password
// broker's) as it is, and nil for no status, or one that isn't text.
func statusMessageOf(r *web.Request) any {
	status, ok := r.Session().Get("status").(string)
	if !ok {
		return nil
	}
	if message, ok := statusMessages[status]; ok {
		return message
	}

	return status
}

// statusAnswer answers an action that's done with its status, as the PHP
// package's StatusResponse: the status and its message for JSON, or back
// to the page the browser came from with the status flashed.
func statusAnswer(r *web.Request, status string) *web.Response {
	return statusResponse(r, status, nil, "")
}
