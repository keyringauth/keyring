package keyring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

// Risk on signed-in requests, as the PHP package's
// AuthenticateSession::assessRisk(): the signals that run at
// CheckpointRequest look at every signed-in request, and what's done
// about what they find is carried out there.

// assessRequest runs the request's signals for a signed-in session, and
// carries out the answer: the browser is signed out for an answer that
// reauthenticates, denies or signs out everywhere, and for a step-up where
// a session ends with the level it signed in at (Sessions.EndOnLapse). A
// step-up otherwise forgets what the session proved, so anything that asks
// for a fresh verification asks again, and the session moves to a new
// record with the address and browser it has now, so the same change
// isn't acted on twice; any other answer notes them on the record. It
// returns the answer when the request goes no further, or nil.
func (k *Keyring[U]) assessRequest(r *web.Request, user *U, record sessionRecord, now int64) *web.Response {
	assessment := k.NewAssessment(r, user, CheckpointRequest)
	assessment.Session = recordedSessionOf(record)

	found, err := k.Assess(assessment)
	if err != nil {
		return web.Fail(err)
	}
	action, err := k.Enforce(r, user, found, CheckpointRequest)
	if err != nil {
		return web.Fail(err)
	}

	if action.Reauthenticate || action.Deny || action.RevokeSessions {
		return k.signedOutForRisk(r, user)
	}

	// A step-up forgets what the session proved, which is the level it
	// signed in at running out. Where that ends a session, it ends this
	// one, as it does one "remember me" brings back with nothing proved.
	if action.StepUp && k.config.Sessions.EndOnLapse && signedInLevel(r) > 0 {
		return k.signedOutForRisk(r, user)
	}

	if !action.DoesSomething() {
		return nil
	}

	// What's been seen, so the same change isn't acted on twice.
	ip, agent := recordedIP(r), storedUserAgent(r.Header.Get("User-Agent"))

	// Ask again before anything sensitive. Only this request's copy of the
	// session forgets what it proved, so the session gets a new record: an
	// older cookie, or a request that overlapped this one and saves after
	// it, holds the old one and is signed out.
	if action.StepUp {
		flushAssurance(r)
		moved, err := moveRecordQuietly(r, accountOf(k.config, user), record, ip, agent, now)
		if err == nil && moved != "" {
			err = k.rebindMoved(r, moved)
		}
		if err != nil {
			return web.Fail(err)
		}

		return nil
	}

	if _, err := db.Table("keyring_sessions").Where("id", "=", record.ID).Update(r, db.Values{"ip": ip, "user_agent": agent}); err != nil {
		return web.Fail(err)
	}

	return nil
}

// recordedSessionOf is a session's record as a signal sees it.
func recordedSessionOf(record sessionRecord) *RecordedSession {
	return &RecordedSession{
		IP:              record.IP,
		UserAgent:       record.UserAgent,
		DeviceID:        record.DeviceID,
		AuthenticatedAt: time.Unix(record.AuthenticatedAt, 0).UTC(),
		LastActivityAt:  time.Unix(record.LastActivityAt, 0).UTC(),
		Remembered:      record.Remembered,
		Impersonated:    record.ImpersonatorID != nil,
	}
}

// signedOutForRisk signs this browser out for a risk answer, or a risk
// lock that refused "remember me", as the PHP package's signOut('risk'):
// the session the browser's "remember me" would carry on ends too, when
// it's this user's, or the same cookies would sign it in again the moment
// the lock lifts. Then the browser is signed out alone, and told so.
func (k *Keyring[U]) signedOutForRisk(r *web.Request, user *U) *web.Response {
	owner := accountOf(k.config, user)
	remembered, err := k.rememberedRecord(r)
	if err == nil && remembered != nil && remembered.belongsTo(owner) {
		_, err = endLatest(r, owner, remembered.ID, reasonRisk, unixNow(r))
	}
	if err != nil {
		if signedOut := k.signOutThisBrowser(r, reasonRisk); signedOut != nil {
			err = errors.Join(err, signedOut)
		}

		return web.Fail(err)
	}

	return k.signedOutBy(r, reasonRisk)
}

// steppedUpFor is how long the note that a risk step-up made a record
// lasts, as the PHP package's ReplacedSessions::REMEMBER_FOR.
const steppedUpFor = 300 * time.Second

// steppedUpKey is where that note is kept, hashed so the cache holds no
// record IDs, as the PHP package's Sessions::steppedUpKey().
func steppedUpKey(id string) string {
	sum := sha256.Sum256([]byte(id))

	return "keyring:stepped-up-session:" + hex.EncodeToString(sum[:])
}

// moveRecordQuietly moves the session to a new record with the address
// and browser it has now, for the risk step-up a signed-in request makes
// on its own, as the PHP package's Sessions::reregisterQuietly(), and
// returns the record the session is on now, or "" to stay where it is.
//
// A browser's requests that arrive together after such a change all step
// up, and only one of them moves the record. Each of the others joins the
// record it moved to, when a risk step-up made that one, with the address
// and browser this request has, which differ from those of the record it
// moved on from. Otherwise it stays, and its browser's next request finds
// the record it's on ended. Nothing here is a contest: no record ends for
// it, as moveRecord would end one.
//
// The new record was last used now, as resumeRecord's is: the request
// moving it is a use, and the record it moved on from is the one
// AuthenticateSession would note it on, so a copied last_activity_at would
// have a session stepped up near its idle limit idle out moments later.
// The PHP package and the Rust crate copy it.
func moveRecordQuietly(ctx context.Context, owner account, record sessionRecord, ip, agent *string, now int64) (string, error) {
	next := newRecordID()

	// Noted before the record is stored, so a request stepping up
	// alongside never finds it unmarked. A store that's down notes
	// nothing, and the requests alongside carry on without a new record.
	_ = cache.Put(ctx, steppedUpKey(next), true, steppedUpFor)

	var swapped bool
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			var err error
			swapped, err = db.TransactionValue(ctx, func(ctx context.Context) (bool, error) {
				result, err := db.Exec(ctx, `update keyring_sessions set replaced_by = ?, replaced_at = ?, revoked_at = ?
					where id = ? and user_id = ? and user_type = ? and revoked_at is null and replaced_by is null`,
					next, now, now, record.ID, owner.sessionUserID(), owner.sessionKind)
				if err != nil {
					return false, err
				}
				if rows, err := result.RowsAffected(); err != nil || rows != 1 {
					return false, err
				}

				_, err = db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id,
						assurance, ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered,
						impersonator_id, impersonator_type, impersonator_session)
					select ?, coalesce(origin, id), user_id, user_type, guard, device_id, assurance, ?, ?,
						authenticated_at, ?, expires_at, remembered, impersonator_id, impersonator_type,
						impersonator_session
					from keyring_sessions where id = ?`, next, ip, agent, now, record.ID)

				return err == nil, err
			})

			return err
		})
	})
	if err != nil {
		return "", err
	}
	if swapped {
		return next, nil
	}

	joined, err := steppedUpAlongside(ctx, record, ip, agent, now)
	if err != nil || joined == nil {
		return "", err
	}

	return joined.ID, nil
}

// steppedUpAlongside is the record another request moved the session to
// as it stepped up alongside this one, as the PHP package's
// Sessions::steppedUpAlongside(): if it's still good, a risk step-up made
// it, and it was stepped up to the address and browser this request's new
// record would have had, which differ from the record it moved on from. A
// record a rotation moved to (a password change, signing out the others)
// is never joined, even with the address and browser this request has: a
// copy would otherwise carry on past the rotation. Nor is one "remember
// me" carried on to, which leaves the record it moved on from open.
func steppedUpAlongside(ctx context.Context, record sessionRecord, ip, agent *string, now int64) (*sessionRecord, error) {
	moved, err := findSession(ctx, record.ID)
	if err != nil || moved == nil || moved.RevokedAt == nil || moved.ReplacedBy == nil {
		return nil, err
	}
	joined, err := findSession(ctx, *moved.ReplacedBy)
	if err != nil || joined == nil {
		return nil, err
	}

	active := joined.RevokedAt == nil && joined.ReplacedBy == nil && joined.ExpiresAt > now
	wanted := sameText(joined.IP, ip) && sameText(joined.UserAgent, agent)
	changed := !sameText(joined.IP, moved.IP) || !sameText(joined.UserAgent, moved.UserAgent)
	if !active || !wanted || !changed {
		return nil, nil
	}
	steppedUp, found, err := cache.Get[bool](ctx, steppedUpKey(joined.ID))
	if err != nil || !found || !steppedUp {
		return nil, nil
	}

	return joined, nil
}
