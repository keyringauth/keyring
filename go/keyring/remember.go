package keyring

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// "Remember me", as the PHP package carries it: auth.Session's remember
// cookie signs the browser back in once its session is gone, and a cookie
// of Keyring's own names the session record it was ticked for, so only
// that session comes back, and only while its record lasts.
//
// auth.Session's cookie (remember_web) holds the user's remember token,
// the same in every browser they ticked it in, and nothing on the server
// makes it run out. AuthenticateSession has the browser keep it for
// Sessions.Absolute, as the PHP package sets the guard's remember
// duration, where auth.Session would have it kept 400 days. Keyring's,
// remembered_session (prefixed over HTTPS, as the device cookie is), holds
// the record's ID, works once and is replaced: the session moves to a new
// record with a new cookie, so a copy of the pair brings nothing back, and
// gives itself away when it's tried (RememberMeReused). AuthenticateSession
// does the carrying on.
//
// The guard signs a browser in with its cookie wherever auth.Session runs.
// Inside AuthenticateSession, which runs it, Keyring sees every such sign
// in (the session it's on was given a new ID with no record) and carries
// on the session the browser's cookie of Keyring's names, or signs the
// browser out. On routes AuthenticateSession doesn't cover, an
// auth.Session of the application's own can't be watched: Laravel for Go
// dispatches nothing as the guard signs in, and has no viaRemember(), so
// the next route of Keyring's finds a signed-in session with no record,
// which looks the same as one from before Keyring and is recorded as a
// sign in (see AuthenticateSession). The PHP package marks such a session
// as it signs in (Sessions::markRecalled, on Laravel's Login event).
//
// Neither cookie can be shared with a PHP application on the same
// database. Keyring's could: Laravel for Go encrypts cookies as Laravel does,
// with the cookie's name prefixed, so with the same APP_KEY and cookie name
// either side reads the other's, and the record it names is in the shared
// keyring_sessions. But Keyring only reads it once the guard has signed
// the browser in with its own cookie, and auth.Session's (a JSON object of
// ID, token and password fingerprint, under remember_web) is nothing like
// Laravel's (ID|token|hash, under remember_web_<sha1 of the guard's
// class>), so neither side's guard takes the other's.

// rememberedKey is the session key set on a session "remember me" may
// bring back, the PHP package's Sessions::REMEMBERED. On a signed-in
// session with no record it says the guard's remember cookie signed it in
// (AuthenticateSession marks it as it sees the recall).
const rememberedKey = "keyring.remembered"

// rememberedCookie is Keyring's remember cookie's name without a prefix,
// for what it does, not for Keyring.
const rememberedCookie = "remembered_session"

// keyringRememberCookie is the name of Keyring's remember cookie:
// configured (Sessions.RememberCookie), or remembered_session with the
// prefix the application's setup allows.
func keyringRememberCookie(cfg *config.Config, configured string) string {
	return cookieName(cfg, configured, rememberedCookie)
}

// rememberCookieName is the name of Keyring's remember cookie for ctx's
// application.
func (k *Keyring[U]) rememberCookieName(ctx context.Context) string {
	return keyringRememberCookie(config.From(ctx), k.config.Sessions.RememberCookie)
}

// markedRemembered reports whether the request's session may be brought
// back by "remember me", or, with no record, was signed in by the guard's
// remember cookie.
func markedRemembered(r *web.Request) bool {
	marked, ok := r.Session().Value[bool](rememberedKey)

	return ok && marked
}

// bindRecord points the request's session at its record, as the PHP
// package's Sessions::bind(). A remembered one also gets the cookie that
// lets "remember me" bring it back, naming the record, for as long as the
// record lasts (expiresAt).
func (k *Keyring[U]) bindRecord(r *web.Request, id string, remembered bool, expiresAt int64) error {
	r.Session().Put(sessionKey, id)
	if !remembered {
		r.Session().Forget(rememberedKey)

		return nil
	}

	r.Session().Put(rememberedKey, true)
	// In whole minutes, at least one, as the PHP package queues it.
	minutes := max(1, (expiresAt-unixNow(r)+59)/60)

	return queueCookie(r, k.rememberCookieName(r), id, time.Duration(minutes)*time.Minute)
}

// rebindMoved points the request's session at the record it moved to,
// which takes the browser's "remember me" with it, as the PHP package's
// swapRecord() binds it.
func (k *Keyring[U]) rebindMoved(r *web.Request, moved string) error {
	if !markedRemembered(r) {
		r.Session().Put(sessionKey, moved)

		return nil
	}

	record, err := findSession(r, moved)
	if err != nil || record == nil {
		r.Session().Put(sessionKey, moved)

		return err
	}

	return k.bindRecord(r, moved, true, record.ExpiresAt)
}

// forgetRemembered takes Keyring's remember cookie back from the browser,
// as the PHP package's Sessions::end() does with a session that ends.
func (k *Keyring[U]) forgetRemembered(r *web.Request) error {
	r.Session().Forget(rememberedKey)

	return forgetCookie(r, k.rememberCookieName(r))
}

// rememberedRecord is the record the browser's "remember me" belongs to, if
// there still is one, as the PHP package's Sessions::remembered(): under
// today's name or the one from before the application was served over
// HTTPS, 40 characters, and the configured guard's. Another guard's record
// doesn't count: its users can have the same IDs.
func (k *Keyring[U]) rememberedRecord(r *web.Request) (*sessionRecord, error) {
	name := k.rememberCookieName(r)
	id := r.CookieValue(name)
	if id == "" {
		id = earlierCookie(r, name)
	}
	if len(id) != 40 {
		return nil, nil
	}

	record, err := findSession(r, id)
	if err != nil || record == nil || record.Guard != k.config.Guard {
		return nil, err
	}

	return record, nil
}

// resume lets "remember me" carry on the session it was ticked for, and
// nothing else, as the PHP package's AuthenticateSession::resume(), once
// auth.Session's remember cookie signed the browser in. That cookie works
// for as long as the browser sends it, so on its own a copy kept after a
// timeout would start a new session with a whole new window. Keyring's
// cookie names the record it goes with, and the record has to still be
// good. It returns the signed-out answer when it isn't, or nil to carry
// on.
//
// The cookie works once: the session moves to a new record with a new
// cookie, so a copy of the pair brings nothing back, and gives itself away
// when it's tried (reusedBy). The browser's other requests sent alongside
// the one that used it join the session that one resumed, within
// Sessions.RememberGrace and from the same browser.
//
// An account the application no longer lets sign in (AllowSignInWhen) is
// signed out before this is reached (keepOut), as in the PHP package, and
// one a risk lock holds is signed out here, as the cookie signs in with
// nothing proved: like any other sign in, it's refused.
func (k *Keyring[U]) resume(r *web.Request, user *U, retry bool) *web.Response {
	owner := accountOf(k.config, user)

	locked, err := k.riskLocked(r, owner)
	if err != nil {
		return k.failSignedOut(r, err)
	}
	if locked {
		return k.signedOutForRisk(r, user)
	}

	// No cookie, or no record left for it: both are kept for as long as
	// the session could last, so it has run out.
	record, err := k.rememberedRecord(r)
	if err != nil {
		return k.failSignedOut(r, err)
	}
	if record == nil {
		return k.signedOutBy(r, reasonExpired)
	}

	now := unixNow(r)
	ended := k.ended(*record, owner, now)

	// A browser's first requests back arrive together, all with the cookie
	// the first of them uses up. The rest join the session that one
	// resumed, if it's still good.
	joining := false
	if ended == reasonReplaced {
		resumed, err := k.overlapped(r, *record, now)
		if err != nil {
			return k.failSignedOut(r, err)
		}
		if resumed != nil {
			joining, record = true, resumed
			ended = k.ended(*record, owner, now)
		}
	}

	switch ended {
	case "":
	case reasonReplaced:
		return k.reusedBy(r, user, *record)
	case reasonIdle:
		// An idle session ends for good, as when its own request shows it.
		if _, err := endSession(r, record.ID, reasonIdle, now); err != nil {
			return k.failSignedOut(r, err)
		}

		return k.signedOutBy(r, ended)
	default:
		return k.signedOutBy(r, ended)
	}

	// The cookie proves nothing, so it can't carry a session on where a
	// session ends with the level it signed in at.
	if k.config.Sessions.EndOnLapse {
		if _, err := endSession(r, record.ID, reasonExpired, now); err != nil {
			return k.failSignedOut(r, err)
		}

		return k.signedOutBy(r, reasonExpired)
	}

	// Whatever this session held, the cookie proved none of it.
	flushAssurance(r)

	if joining {
		if err := k.bindRecord(r, record.ID, true, record.ExpiresAt); err != nil {
			return k.failSignedOut(r, err)
		}
		touchAssurance(r, k.config)

		return nil
	}

	agent := r.Header.Get("User-Agent")
	current, err := resumeRecord(r, owner, record.ID, recordedIP(r), storedUserAgent(agent), now)
	if err != nil {
		return k.failSignedOut(r, err)
	}
	if current == "" {
		// A request sent alongside this one used the cookie first, or the
		// session was revoked a moment ago. Looking again says which.
		if retry {
			return k.resume(r, user, false)
		}

		return k.signedOutBy(r, reasonRevoked)
	}
	if err := k.bindRecord(r, current, true, record.ExpiresAt); err != nil {
		return web.Fail(err)
	}

	// Recorded like a sign in, so a browser the account hasn't used is
	// announced as a new device. Only the request that resumed records
	// one, so the session's device is the one it came from. The cookie
	// proved nothing, so it never makes room for one under Devices.Limit:
	// at the limit, a browser the account hasn't used gets none, its
	// session is on no device rather than the one its record named, and
	// the owner is told all the same. Signing out or reporting the device
	// it signed in on still ends it (endOnDevices).
	device, err := k.recordDevice(r, owner, deviceProof{})
	if err != nil {
		return web.Fail(err)
	}
	unrecorded := device == nil && k.config.Features.Devices
	deviceID := record.DeviceID
	switch {
	case unrecorded:
		deviceID = nil
	case device != nil:
		deviceID = &device.id
	}
	if !sameText(deviceID, record.DeviceID) {
		if _, err := db.Table("keyring_sessions").Where("id", "=", current).Update(r, db.Values{"device_id": deviceID}); err != nil {
			return web.Fail(err)
		}
	}

	touchAssurance(r, k.config)

	handles, err := sessionHandles(r, record.origin())
	if err != nil {
		return web.Fail(err)
	}
	if err := event.Dispatch(r, SessionResumed[U]{
		User:      user,
		Handle:    handles[0],
		Handles:   handles,
		DeviceID:  deviceID,
		IP:        recordedIP(r),
		UserAgent: storedUserAgent(agent),
	}); err != nil {
		return web.Fail(err)
	}

	switch {
	case device != nil && device.isNew:
		err = event.Dispatch(r, NewDeviceSignedIn[U]{User: user, DeviceID: device.id, DeviceName: device.name, DeviceLocation: device.location.fields()})
	case unrecorded:
		err = event.Dispatch(r, UnrecordedDeviceSignedIn[U]{User: user, Handle: handles[0], DeviceName: k.describeDevice(r, agent)})
	}
	if err != nil {
		return web.Fail(err)
	}

	return nil
}

// failSignedOut signs out a browser "remember me" couldn't carry on because
// something failed, and fails the request with the error, so it isn't left
// signed in with no record for the next request to record afresh.
func (k *Keyring[U]) failSignedOut(r *web.Request, err error) *web.Response {
	if signedOut := k.signOutThisBrowser(r, reasonRevoked); signedOut != nil {
		err = errors.Join(err, signedOut)
	}

	return web.Fail(err)
}

// overlapped is the session a request may join when the cookie it came
// with was used up a moment ago, as the PHP package's
// Sessions::overlapped(): a browser coming back often sends several
// requests at once, all with the same cookie, and the first replaces it.
// Only within Sessions.RememberGrace of the cookie being replaced, however
// often it's sent, and only for the browser that replaced it: the same
// cookie from two browsers is two holders, however close together. Nil for
// anything else.
func (k *Keyring[U]) overlapped(r *web.Request, replaced sessionRecord, now int64) (*sessionRecord, error) {
	if replaced.ReplacedBy == nil || replaced.ReplacedAt == nil || now-*replaced.ReplacedAt >= seconds(k.config.Sessions.RememberGrace) {
		return nil, nil
	}

	session, err := findSession(r, *replaced.ReplacedBy)
	if err != nil || session == nil || !sameText(session.UserAgent, storedUserAgent(r.Header.Get("User-Agent"))) {
		return nil, err
	}

	return session, nil
}

// reusedBy answers a browser that turned up with a record "remember me"
// already carried on from: as its cookie, too late or from another browser
// to be a request sent alongside, or as a session still open on it. Two
// browsers held the same cookies, and nothing says which is the owner's,
// so the session ends for both (reused), and this browser is signed out.
// RememberMeReused says so once the browser is signed out, so a listener
// that fails can't leave it signed in, as the Rust crate orders it, and
// before SessionEnded, so the security log has the two in the PHP
// package's order.
//
// The user's remember token is left alone, as the PHP package leaves it:
// neither browser's cookies lead to a record that works any more, and
// changing the token would sign out every other browser the user ticked
// "remember me" in.
func (k *Keyring[U]) reusedBy(r *web.Request, user *U, record sessionRecord) *web.Response {
	said, failed := reused(r, accountOf(k.config, user), record, idleOf(k.config), unixNow(r))
	res := k.signedOutSaying(r, reasonReused, func() error {
		if said == nil {
			return nil
		}
		handles, err := sessionHandles(r, said.origin())
		if err != nil {
			return err
		}

		return event.Dispatch(r, RememberMeReused[U]{User: user, Handle: handles[0], Handles: handles, DeviceID: said.DeviceID, UserAgent: said.UserAgent})
	})
	if failed != nil {
		return web.Fail(failed)
	}

	return res
}

// reused ends a session whose "remember me" was used twice, as the PHP
// package's Sessions::reused(): the record the other browser holds now
// ends, as reused, and so does the used one, as revoked, so sending it
// again is refused as revoked and the reuse is said once. It returns the
// record that was said to be reused, or nil when there's nothing to say.
//
// A session it was carried on to that has since timed out, maybe ended by
// the sweep, is no reason to keep quiet: the cookie was still used twice.
// Nothing is said when it had already ended some other way.
func reused(ctx context.Context, owner account, record sessionRecord, idle idleLimits, now int64) (*sessionRecord, error) {
	said, err := endLatest(ctx, owner, record.ID, reasonReused, now)
	if err == nil && said == nil {
		var latest *sessionRecord
		latest, err = latestRecord(ctx, record.ID)
		if err == nil && (latest == nil || !latest.belongsTo(owner) || !latest.timedOut(idle)) {
			return nil, nil
		}
		said = latest
	}
	if err != nil {
		// A chain of moves that loops never resolves, so the used record
		// ends all the same, and its cookie, sent again, is refused as
		// revoked rather than looked up again. Anything else, a lock or a
		// row that wasn't free in time, may pass: the record is left as
		// it is, as the PHP package's throw leaves it, so the next time
		// the cookie comes back the reuse is caught again and said.
		if errors.Is(err, errMovesLoop) {
			if _, ended := endSession(ctx, record.ID, reasonRevoked, now); ended != nil {
				err = errors.Join(err, ended)
			}
		}

		return nil, err
	}

	if _, err := endSession(ctx, record.ID, reasonRevoked, now); err != nil {
		return nil, err
	}

	return said, nil
}

// endLatest ends the session a record of the owner's has become by now,
// for reason, as the PHP package's Sessions::endLatest(): under the
// owner's lock and holding the user's row, so a move to a new record can't
// slip in between finding it and ending it. It returns the record that was
// ended, or nil when there was nothing left to end. Another user's record
// is never ended.
func endLatest(ctx context.Context, owner account, id string, reason endReason, now int64) (*sessionRecord, error) {
	var current *sessionRecord
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			current = nil
			latest, err := latestRecord(ctx, id)
			if err != nil || latest == nil || !latest.belongsTo(owner) {
				return err
			}
			if latest.RevokedAt != nil || latest.ReplacedBy != nil || latest.ExpiresAt <= now {
				return nil
			}

			done, err := endOpen(ctx, latest.ID, reason, now)
			if err != nil || !done {
				return err
			}
			*ended = append(*ended, endedRecord{id: latest.ID, reason: reason, at: now})
			current = latest

			return nil
		})
	})
	if err != nil {
		return nil, err
	}

	return current, nil
}

// resumeRecord carries a remembered session on in the browser's new
// session, under a new record, as the PHP package's Sessions::resume():
// in one transaction the old record names the new one, without ending
// (only "remember me" moves a record and leaves it open, which is how a
// copy of its cookie gives itself away), and the new one is a copy of it
// that keeps the limits it started with and the record it started on, so
// the session keeps its handle. Its address and browser are this
// request's, and its level starts again, as the cookie proved nothing. It
// holds the owner's lock and the user's row, as moveRecord does.
//
// It returns the new record's ID, or "" when the record couldn't be
// replaced: a request sent alongside this one used the cookie first, or
// the session was just revoked. Only a record of the owner's moves.
func resumeRecord(ctx context.Context, owner account, id string, ip, userAgent *string, now int64) (string, error) {
	var moved string
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		next := newRecordID()

		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			swapped, err := db.TransactionValue(ctx, func(ctx context.Context) (bool, error) {
				result, err := db.Exec(ctx, `update keyring_sessions set replaced_by = ?, replaced_at = ?
					where id = ? and user_id = ? and user_type = ? and revoked_at is null and replaced_by is null`,
					next, now, id, owner.sessionUserID(), owner.sessionKind)
				if err != nil {
					return false, err
				}
				if rows, err := result.RowsAffected(); err != nil || rows != 1 {
					return false, err
				}

				resumingRecord(ctx)

				_, err = db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id,
						assurance, ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered,
						impersonator_id, impersonator_type, impersonator_session)
					select ?, coalesce(origin, id), user_id, user_type, guard, device_id, 0, ?, ?,
						authenticated_at, ?, expires_at, remembered, impersonator_id, impersonator_type,
						impersonator_session
					from keyring_sessions where id = ?`, next, ip, userAgent, now, id)

				return err == nil, err
			})
			if swapped {
				moved = next
			}

			return err
		})
	})
	if err != nil {
		return "", err
	}

	return moved, nil
}

// resumingRecord runs in resumeRecord once the old record names the new
// one, before the new one is stored, for a test to act meanwhile.
var resumingRecord = func(context.Context) {}

// rememberRegistered gives a session the application's own auth.Login
// signed in with "remember me" (recorded at the end of its request,
// registerSignedIn) Keyring's cookie next to auth.Session's, as the PHP
// package's AuthenticateSession registers it remembered when the guard
// queued its cookie: its record is marked remembered, held to
// Sessions.RememberIdle, and "remember me" can bring it back.
func (k *Keyring[U]) rememberRegistered(r *web.Request, id string) error {
	if _, err := db.Table("keyring_sessions").Where("id", "=", id).Update(r, db.Values{"remembered": true}); err != nil {
		return err
	}

	record, err := findSession(r, id)
	if err != nil || record == nil {
		return err
	}

	return k.bindRecord(r, id, true, record.ExpiresAt)
}

// queuesGuardsRememberCookie reports whether the response gives the browser
// auth.Session's remember cookie, as a sign in that ticked "remember me"
// does. Signing out sets one too, with nothing in it.
func queuesGuardsRememberCookie(res *web.Response) bool {
	for _, c := range res.Cookies() {
		if c != nil && c.Name == rememberCookie && c.Value != "" && c.MaxAge >= 0 {
			return true
		}
	}

	return false
}

// signOutThisBrowser signs this browser out alone, as the PHP package's
// AuthenticateSession signs out a session that ended (SignIn::out with
// onlyThisBrowser, logoutCurrentDevice()): its record ends for reason, the
// session is emptied and moved to a new ID, and both remember cookies are
// taken back, without auth.Logout, which would give the user a new remember
// token and sign out every other browser they ticked "remember me" in.
// Laravel for Go has no logoutCurrentDevice(), so the guard isn't told: it
// still holds the user for the rest of the request, which ends with the
// signed-out answer.
//
// When the record can't be ended, its "remember me" cookies would still
// bring it back, so the user's remember token changes instead, as the PHP
// package's Logout listener does for logoutCurrentDevice(). The browser is
// signed out whatever happens to either.
func (k *Keyring[U]) signOutThisBrowser(r *web.Request, reason endReason) error {
	// Before the record ends, which would sign out a copy of a cookie
	// session sent alongside, and before the session is emptied.
	replaceSession(r)

	var ended error
	if id := recordOf(r); id != "" {
		_, ended = endSession(r, id, reason, unixNow(r))
	}
	if ended != nil {
		if user := auth.User[U](r); user != nil {
			if err := k.cycleRememberToken(r, user); err != nil {
				ended = errors.Join(ended, fmt.Errorf("keyring: the record couldn't be ended, nor the remember token changed in its place: %w", err))
			}
		}
	}

	r.Session().Invalidate()

	return errors.Join(ended, forgetGuardsCookie(r), k.forgetRemembered(r))
}

// forgetGuardsCookie has the browser drop auth.Session's remember cookie,
// if it sent one, made exactly as the guard makes it (cookie.Forget, with
// its path, domain, Secure and SameSite left to the session's when the
// response is written), so the browser takes it as the one it holds. One
// made as Keyring's own cookies are would be Secure wherever APP_URL is
// HTTPS, which a browser on plain HTTP ignores, keeping the guard's.
func forgetGuardsCookie(r *web.Request) error {
	if r.CookieValue(rememberCookie) == "" {
		return nil
	}

	return takeBackGuardsCookie(r)
}

// takeBackGuardsCookie has the browser drop auth.Session's remember cookie,
// whether it sent one or not: the guard queued one this request that it's
// not to have. Made as the guard makes it, it replaces the guard's on the
// response, as Keyring's cookie jar sets its cookies once the guard has.
func takeBackGuardsCookie(r *web.Request) error {
	jar, ok := r.Context().Value(cookieJarKey{}).(*cookieJar)
	if !ok {
		return errNoCookieJar
	}
	jar.queue(cookie.Forget(rememberCookie))

	return nil
}

// keepGuardsCookie has the browser keep auth.Session's remember cookie as
// it sent it, for lifetime seconds at most, made as the guard makes it:
// it replaces one the guard took back this request, as the guard does when
// the user it held changed their password, which wasn't the cookie's
// owner. Nothing when the browser sent none.
func keepGuardsCookie(r *web.Request, lifetime int64) error {
	sent := r.CookieValue(rememberCookie)
	if sent == "" {
		return nil
	}
	jar, ok := r.Context().Value(cookieJarKey{}).(*cookieJar)
	if !ok {
		return errNoCookieJar
	}
	kept := cookie.Forever(rememberCookie, sent)
	kept.MaxAge = int(max(60, lifetime))
	jar.queue(kept)

	return nil
}

// sameText reports whether two optional strings are the same.
func sameText(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}

	return *a == *b
}
