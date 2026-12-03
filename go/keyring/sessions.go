package keyring

import (
	"cmp"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/str"
	"go.laravel.com/web"

	laravel "go.laravel.com"
)

// Keyring's registry of signed-in sessions, the keyring_sessions table, so
// a user can list where they're signed in on any session driver, as the PHP
// package's DatabaseSessionRegistry keeps it: the same rows, so a PHP
// application and a Go one on the same table read each other's sessions.
//
// Each record has an ID of its own, never the session ID: 40 random
// characters kept inside the session, which never leave the server. What a
// page shows and a revocation names is the record's handle, a keyed hash of
// the ID it started on, as the PHP package makes it.
//
// A change that counts or finds an owner's sessions before it changes them
// (starting one kept to Sessions.Max, ending all of them on some devices)
// runs under a lock on the owner, as the PHP package's Sessions::holding()
// runs them under a row lock on the user. See holding. Ending one record
// by its ID (endSession) doesn't take it: it's one update that only ends a
// record still open, so there's nothing for another change to miss.

// sessionKey is the session key that holds the ID of the browser's record:
// the PHP package's Sessions::KEY.
const sessionKey = "keyring.session"

// sessionRecord is a signed-in session's record, as the PHP package's
// RegisteredSession stores it. Its times are Unix seconds.
type sessionRecord struct {
	ID       string  `db:"id"`
	UserID   string  `db:"user_id"`
	UserType string  `db:"user_type"`
	Guard    string  `db:"guard"`
	DeviceID *string `db:"device_id"`
	// Assurance is the level it's at, 0 to 3.
	Assurance       int64   `db:"assurance"`
	IP              *string `db:"ip"`
	UserAgent       *string `db:"user_agent"`
	AuthenticatedAt int64   `db:"authenticated_at"`
	LastActivityAt  int64   `db:"last_activity_at"`
	ExpiresAt       int64   `db:"expires_at"`
	RevokedAt       *int64  `db:"revoked_at"`
	// ReplacedBy is the record it moved to, if it has.
	ReplacedBy *string `db:"replaced_by"`
	ReplacedAt *int64  `db:"replaced_at"`
	Remembered bool    `db:"remembered"`
	// Origin is the record it started on, when it's moved since.
	Origin              *string `db:"origin"`
	ImpersonatorID      *string `db:"impersonator_id"`
	ImpersonatorType    *string `db:"impersonator_type"`
	ImpersonatorSession *string `db:"impersonator_session"`
}

// recordColumns are the columns a sessionRecord reads.
const recordColumns = `id, user_id, user_type, guard, device_id, assurance, ip, user_agent,
	authenticated_at, last_activity_at, expires_at, revoked_at, replaced_by, replaced_at,
	remembered, origin, impersonator_id, impersonator_type, impersonator_session`

// origin is the ID of the record this session started on, which every
// record it moves to keeps.
func (s sessionRecord) origin() string {
	if s.Origin != nil {
		return *s.Origin
	}

	return s.ID
}

// belongsTo reports whether the record is the account's.
func (s sessionRecord) belongsTo(owner account) bool {
	return s.UserID == owner.sessionUserID() && s.UserType == owner.sessionKind
}

// idledOut reports whether it has gone unused for longer than it may by
// now. With no idle limit it never does.
func (s sessionRecord) idledOut(now int64, idle idleLimits) bool {
	limit := idle.limit(s.Remembered)

	return limit > 0 && now-s.LastActivityAt > limit
}

// timedOut reports whether it ended by timing out, as the PHP package's
// timedOut() asks: revoked once it had expired, or had gone unused too
// long.
func (s sessionRecord) timedOut(idle idleLimits) bool {
	return s.RevokedAt != nil && (s.ExpiresAt <= *s.RevokedAt || s.idledOut(*s.RevokedAt, idle))
}

// idleLimits are how long a session may go unused, in seconds:
// Sessions.Idle, or Sessions.RememberIdle for one that ticked "remember
// me". Zero is no limit, as the PHP package's null.
type idleLimits struct {
	plain, remembered int64
}

func idleOf(cfg Config) idleLimits {
	return idleLimits{plain: seconds(cfg.Sessions.Idle), remembered: seconds(cfg.Sessions.RememberIdle)}
}

func (i idleLimits) limit(remembered bool) int64 {
	if remembered {
		return i.remembered
	}

	return i.plain
}

func seconds(d time.Duration) int64 {
	return int64(d / time.Second)
}

// unixNow is the time as keyring_sessions keeps it: whole seconds since the
// epoch.
func unixNow(ctx context.Context) int64 {
	return date.Now(ctx).Unix()
}

// endReason is why a session ended, as the PHP package's SessionEndReason
// keeps it in end_reason.
type endReason string

const (
	reasonRevoked             endReason = "revoked"
	reasonLoggedOut           endReason = "logged_out"
	reasonSignedOutEverywhere endReason = "signed_out_everywhere"
	reasonSignedInAgain       endReason = "signed_in_again"
	reasonDeviceLimit         endReason = "device_limit"
	reasonSessionLimit        endReason = "session_limit"
	reasonIdle                endReason = "idle"
	reasonExpired             endReason = "expired"
	reasonOtherUser           endReason = "other_user"
	reasonContested           endReason = "contested"
)

// startedSession is a new record's details, from the sign-in request.
type startedSession struct {
	owner     account
	guard     string
	assurance int
	deviceID  *string
	ip        *string
	userAgent *string
	now       int64
	expiresAt int64
	// remembered is whether the user ticked "remember me".
	remembered bool
	// max is how many sessions the account may have, or 0.
	max  int
	idle idleLimits
}

// newRecordID is a new record ID: 40 random letters and digits, as the PHP
// package's Str::random(40) makes them.
func newRecordID() string {
	return str.Random(40)
}

// sessionHandles are what a session goes by outside the server: HMAC-SHA256
// of the ID of the record it started on, with a key derived from the
// application key for this purpose alone, as the PHP package's KeyedHash
// makes it. One per key, the current key's first, so a handle given out
// before the key was rotated still names its session.
func sessionHandles(ctx context.Context, origin string) ([]string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return nil, err
	}

	var handles []string
	for _, key := range encrypter.Keys() {
		handle, err := keyedHash(key, "session-handles", origin)
		if err != nil {
			return nil, err
		}
		handles = append(handles, handle)
	}

	return handles, nil
}

// keyedHash is HMAC-SHA256 of value in hex, with a key derived from key
// with HKDF-SHA256 and the purpose's name, as KeyedHash::make() does.
func keyedHash(key []byte, purpose, value string) (string, error) {
	derived, err := hkdf.Key(sha256.New, key, nil, "keyring:"+purpose, 32)
	if err != nil {
		return "", err
	}

	mac := hmac.New(sha256.New, derived)
	mac.Write([]byte(value))

	return hex.EncodeToString(mac.Sum(nil)), nil
}

// How long a change to an owner's sessions holds their lock at most, and how
// long another waits for it: as long as the session lock's.
const (
	holdOwnerFor = 10 * time.Second
	waitForOwner = 10 * time.Second
)

// holding runs a change to which sessions the owner has while holding a
// lock on the owner, so it and any other wait for each other, as the PHP
// package's Sessions::holding() does with a row lock on the user. Without
// it, signing out everywhere else could miss a record inserted after its
// update began, as PostgreSQL's READ COMMITTED lets it, or a sign in kept to
// Sessions.Max could count the sessions without another's.
//
// The lock is a cache lock keyed on the owner rather than a row lock: the
// user's table is the application's. It needs what the session lock needs
// already, a cache store with locks every server shares. What the change
// ended is announced once the lock has gone, so no listener runs while it's
// held.
func holding(ctx context.Context, owner account, change func(ctx context.Context, ended *[]endedRecord) error) error {
	sum := sha256.Sum256([]byte(owner.sessionKind + "|" + owner.sessionUserID()))
	lock := cache.Lock(ctx, "keyring:sessions:"+hex.EncodeToString(sum[:]), holdOwnerFor)

	var ended []endedRecord
	err := lock.BlockRun(ctx, waitForOwner, func(ctx context.Context) error {
		return change(ctx, &ended)
	})
	announce(ctx, ended)

	// Laravel answers its own lock timeout with a 423, which a Keyring
	// client reads as a step-up the request needs.
	if timeout, ok := errors.AsType[*cache.LockTimeoutError](err); ok {
		return fmt.Errorf("keyring: the lock on the user's sessions wasn't free within %s: %s", waitForOwner, timeout.Name)
	}

	return err
}

// startSession records a session that just signed in, and returns the
// record's ID, keeping the account to Sessions.Max sessions as the PHP
// package's Sessions::register() does: past that, whichever has gone unused
// longest ends, for session_limit. Two sign ins at once take turns under
// the owner's lock, so neither counts the sessions without the other's. A
// revocation that fails takes the record back, so it doesn't count toward
// the limit, and the sign in fails with it.
func startSession(ctx context.Context, started startedSession) (string, error) {
	if err := ensureOneUserType(ctx, started.owner, started.now); err != nil {
		return "", err
	}

	id := newRecordID()
	err := holding(ctx, started.owner, func(ctx context.Context, ended *[]endedRecord) error {
		err := db.Table("keyring_sessions").Insert(ctx, db.Values{
			"id":               id,
			"user_id":          started.owner.sessionUserID(),
			"user_type":        started.owner.sessionKind,
			"guard":            started.guard,
			"device_id":        started.deviceID,
			"assurance":        started.assurance,
			"ip":               started.ip,
			"user_agent":       started.userAgent,
			"authenticated_at": started.now,
			"last_activity_at": started.now,
			"expires_at":       started.expiresAt,
			"remembered":       started.remembered,
		})
		if err != nil || started.max <= 0 {
			return err
		}

		if err := keepTo(ctx, started.owner, id, started.max, started.idle, started.now, ended); err != nil {
			// A failure here is left to the one already being returned.
			_, _ = db.Table("keyring_sessions").Where("id", "=", id).Delete(ctx)

			return err
		}

		return nil
	})
	if err != nil {
		return "", err
	}

	return id, nil
}

// ensureOneUserType fails closed when the user has an open session that
// hasn't expired under another connection:table for the same table: then
// Config.SessionUserType doesn't match what the PHP side writes for this
// user (pgsql:users against postgres:users, say). Signing in anyway would
// split their sessions in two, and the sessions list on each side would
// hide the other's.
func ensureOneUserType(ctx context.Context, owner account, now int64) error {
	table := tableOf(owner.sessionKind)
	types, err := db.Table("keyring_sessions").
		Where("user_id", "=", owner.sessionUserID()).
		Where("user_type", "!=", owner.sessionKind).
		WhereNull("revoked_at").
		WhereNull("replaced_by").
		Where("expires_at", ">", now).
		Pluck[string](ctx, "user_type")
	if err != nil {
		return err
	}

	for _, stored := range types {
		if tableOf(stored) == table {
			return fmt.Errorf("keyring: refused to sign in user %d: keyring_sessions has open sessions for them under the type %q, but Config.SessionUserType is %q. Set it (or KEYRING_SESSION_USER_TYPE) to the connection:table the PHP package writes for this user. If %q is that, and %q was this application's old setting, move its sessions over: UPDATE keyring_sessions SET user_type = '%s' WHERE user_type = '%s'",
				owner.id, stored, owner.sessionKind, owner.sessionKind, stored, owner.sessionKind, stored)
		}
	}

	return nil
}

// tableOf is the table a connection:table user type names.
func tableOf(userType string) string {
	if _, table, ok := strings.Cut(userType, ":"); ok {
		return table
	}

	return userType
}

// keepTo ends the owner's sessions past the max most recently used, but
// kept (the one just started) and any someone is impersonating the user in,
// for session_limit. One that has idled out is over already, so it goes
// first.
func keepTo(ctx context.Context, owner account, kept string, max int, idle idleLimits, now int64, ended *[]endedRecord) error {
	return endWhileFound(ctx, func(ctx context.Context) ([]string, error) {
		others, err := db.Select[sessionRecord](ctx, "select "+recordColumns+` from keyring_sessions
			where user_type = ? and user_id = ? and revoked_at is null and replaced_by is null
				and expires_at > ? and impersonator_id is null and id != ?`,
			owner.sessionKind, owner.sessionUserID(), now, kept)
		if err != nil {
			return nil, err
		}

		slices.SortStableFunc(others, func(a, b sessionRecord) int {
			if idledA, idledB := a.idledOut(now, idle), b.idledOut(now, idle); idledA != idledB {
				if idledA {
					return 1
				}

				return -1
			}

			return cmp.Compare(b.LastActivityAt, a.LastActivityAt)
		})

		var past []string
		for i, other := range others {
			if i >= max-1 {
				past = append(past, other.ID)
			}
		}
		slices.Sort(past)

		return past, nil
	}, reasonSessionLimit, now, ended)
}

// rounds is how many times endWhileFound finds again at most. Each time
// ends what it found or follows where it went, so this only guards against
// a table someone else keeps writing a loop into.
const rounds = 64

// endWhileFound ends, for reason, every open record find turns up, and
// finds again until it turns up none, so what's announced is exactly what
// this call ended and nothing open is left behind. One statement a record,
// as each says whether it ended that record.
func endWhileFound(ctx context.Context, find func(ctx context.Context) ([]string, error), reason endReason, now int64, ended *[]endedRecord) error {
	closed := map[string]bool{}

	for range rounds + 1 {
		found, err := find(ctx)
		if err != nil {
			return err
		}
		found = slices.DeleteFunc(found, func(id string) bool { return closed[id] })
		if len(found) == 0 {
			return nil
		}

		for _, id := range found {
			changed, err := endOpen(ctx, id, reason, now)
			if err != nil {
				return err
			}
			if changed {
				*ended = append(*ended, endedRecord{id: id, reason: reason, at: now})
			} else {
				closed[id] = true
			}
		}
	}

	return fmt.Errorf("keyring: the user still had sessions open after ending them %d times over", rounds)
}

// findSession returns the record with this ID, whatever its state, or nil.
func findSession(ctx context.Context, id string) (*sessionRecord, error) {
	record, err := db.SelectOne[sessionRecord](ctx, "select "+recordColumns+" from keyring_sessions where id = ?", id)
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &record, nil
}

// endSession ends a record for reason, unless it has ended already, and
// announces it. It reports whether it ended it.
func endSession(ctx context.Context, id string, reason endReason, now int64) (bool, error) {
	ended, err := endRecord(ctx, id, reason, now)
	if err != nil || !ended {
		return false, err
	}

	announce(ctx, []endedRecord{{id: id, reason: reason, at: now}})

	return true, nil
}

// endRecord ends a record for reason unless it has ended already, without
// announcing it, and reports whether it did.
func endRecord(ctx context.Context, id string, reason endReason, now int64) (bool, error) {
	result, err := db.Exec(ctx, "update keyring_sessions set revoked_at = ?, end_reason = ? where id = ? and revoked_at is null", now, string(reason), id)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()

	return rows > 0, err
}

// endOpen ends a record for reason unless it has ended or moved on already,
// and reports whether it did.
func endOpen(ctx context.Context, id string, reason endReason, now int64) (bool, error) {
	result, err := db.Exec(ctx, "update keyring_sessions set revoked_at = ?, end_reason = ? where id = ? and revoked_at is null and replaced_by is null", now, string(reason), id)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()

	return rows > 0, err
}

// touchSession notes that the session was used at now.
func touchSession(ctx context.Context, id string, now int64) error {
	_, err := db.Table("keyring_sessions").Where("id", "=", id).Update(ctx, db.Values{"last_activity_at": now})

	return err
}

// activeSessions are the owner's records that can still be carried on,
// most recently active first. One that has idled out is over, though its
// record only says so once something comes across it.
func activeSessions(ctx context.Context, owner account, now int64, idle idleLimits) ([]sessionRecord, error) {
	records, err := db.Select[sessionRecord](ctx, "select "+recordColumns+` from keyring_sessions
		where user_type = ? and user_id = ? and revoked_at is null and replaced_by is null and expires_at > ?
		order by last_activity_at desc`,
		owner.sessionKind, owner.sessionUserID(), now)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(records, func(record sessionRecord) bool { return record.idledOut(now, idle) }), nil
}

// endOnDevices ends the owner's open sessions on the devices given, for
// reason.
func endOnDevices(ctx context.Context, owner account, devices []string, reason endReason, now int64) error {
	if len(devices) == 0 {
		return nil
	}

	return holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return endWhileFound(ctx, func(ctx context.Context) ([]string, error) {
			return db.Table("keyring_sessions").
				Where("user_id", "=", owner.sessionUserID()).
				WhereIn("device_id", devices).
				WhereNull("revoked_at").
				WhereNull("replaced_by").
				Pluck[string](ctx, "id")
		}, reason, now, ended)
	})
}

// endedRecord is a record a call ended, for its announcement.
type endedRecord struct {
	id     string
	reason endReason
	at     int64
}

// RegisteredSessionEnded is dispatched for every session that ends, as the
// PHP package's event is: signed out, revoked, timed out, or ended by a
// sign out everywhere. Handle is what the sessions list calls it (Handles
// has one per application key, the current key's first). A record that
// moved to a new one isn't announced: its session carried on there.
type RegisteredSessionEnded struct {
	Handle   string
	Handles  []string
	UserID   string
	UserType string
	Guard    string
	DeviceID *string
	EndedAt  int64
	Reason   string
}

// announce dispatches a RegisteredSessionEnded for each record ended, and
// notes in keyring_sessions which went out, as the PHP package's
// AnnouncingSessionRegistry notes them for the sweep: announced_at, or a
// failed try and when to try again. A listener that fails is reported, and
// stops neither the rest nor whatever was ending them. Never call it inside
// a transaction: a rollback would leave announced a session that never
// ended.
func announce(ctx context.Context, ended []endedRecord) {
	for _, one := range ended {
		if err := announceOne(ctx, one); err != nil {
			laravel.Report(ctx, err)
		}
	}
}

func announceOne(ctx context.Context, ended endedRecord) error {
	record, err := findSession(ctx, ended.id)
	if err != nil || record == nil || record.ReplacedBy != nil {
		return err
	}

	handles, err := sessionHandles(ctx, record.origin())
	if err == nil {
		err = event.Dispatch(ctx, RegisteredSessionEnded{
			Handle:   handles[0],
			Handles:  handles,
			UserID:   record.UserID,
			UserType: record.UserType,
			Guard:    record.Guard,
			DeviceID: record.DeviceID,
			EndedAt:  ended.at,
			Reason:   string(ended.reason),
		})
	}

	now := unixNow(ctx)
	if err == nil {
		_, noted := db.Table("keyring_sessions").Where("id", "=", ended.id).Update(ctx, db.Values{"announced_at": now})

		return noted
	}

	attempts := int64(1)
	if tried, readErr := db.Table("keyring_sessions").Where("id", "=", ended.id).Value[int64](ctx, "announce_attempts"); readErr == nil {
		attempts = tried + 1
	}
	_, _ = db.Table("keyring_sessions").Where("id", "=", ended.id).Update(ctx, db.Values{
		"announce_attempts": attempts,
		"announce_after":    now + announceRetryAfter(attempts),
	})

	return err
}

// announceRetryAfter is how many seconds to wait before trying a failed
// announcement again, after its attempts-th try: five minutes, then
// doubling, until the day is out, as the PHP package's Sweep::retryAfter().
func announceRetryAfter(attempts int64) int64 {
	const grace, giveUpAfter int64 = 300, 86_400

	return min(giveUpAfter, grace<<min(20, max(0, attempts-1)))
}

// recordOf returns the ID of the record the request's session is on, or "".
func recordOf(r *web.Request) string {
	id, _ := r.Session().Value[string](sessionKey)

	return id
}

// elevateSession notes on the record the level a confirm reached, for the
// sessions list, as the PHP package's Sessions::elevate(): never lower than
// it was. The session keeps its own limits; levels lapse on their own.
func elevateSession(ctx context.Context, id string, level int) error {
	_, err := db.Exec(ctx, "update keyring_sessions set assurance = ? where id = ? and assurance < ?", level, id, level)

	return err
}

// moveRecord moves the session's record to a new one, under the owner's
// lock, as the PHP package's Sessions::reregister() swaps it after a
// confirm: in one transaction, the old record names the new one and ends,
// and the new one is a copy of it that keeps the record it started on, so
// the session keeps its handle. Only this request's session learns the new
// ID, so a copy of the session from before now (an older cookie, a request
// that overlapped and saves later) is signed out when it's next used.
//
// When the record had ended or moved on without this request, another
// request holding the same session swapped or ended it first. Nothing says
// which of the two is the owner's, so wherever the record went ends, with
// contested, and so does the one this request was on, and neither carries
// on (the PHP package's contested()). It returns the new record's ID, or
// the record the contest ended, if it ended one.
func moveRecord(ctx context.Context, owner account, id string, now int64) (string, *sessionRecord, error) {
	var moved string
	var contested *sessionRecord

	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		next := newRecordID()
		swapped, err := db.TransactionValue(ctx, func(ctx context.Context) (bool, error) {
			result, err := db.Exec(ctx, `update keyring_sessions set replaced_by = ?, replaced_at = ?, revoked_at = ?
				where id = ? and revoked_at is null and replaced_by is null`, next, now, now, id)
			if err != nil {
				return false, err
			}
			if rows, err := result.RowsAffected(); err != nil || rows != 1 {
				return false, err
			}

			_, err = db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id,
					assurance, ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered,
					impersonator_id, impersonator_type, impersonator_session)
				select ?, coalesce(origin, id), user_id, user_type, guard, device_id, assurance, ip, user_agent,
					authenticated_at, last_activity_at, expires_at, remembered, impersonator_id, impersonator_type,
					impersonator_session
				from keyring_sessions where id = ?`, next, id)

			return err == nil, err
		})
		if err != nil {
			return err
		}
		if swapped {
			moved = next

			return nil
		}

		latest, err := latestRecord(ctx, id)
		if err != nil || latest == nil {
			return err
		}
		done, err := endContested(ctx, latest.ID, now, ended)
		if err != nil || !done {
			return err
		}
		contested = latest

		// The record this request was on too, when "remember me" carried it
		// on rather than ending it: left open, its browser's next request
		// would be taken for a used cookie.
		if latest.ID != id {
			_, err = endContested(ctx, id, now, ended)
		}

		return err
	})

	return moved, contested, err
}

// endRecordFor ends a record as contested, noting it for holding to
// announce.
func endContested(ctx context.Context, id string, now int64, ended *[]endedRecord) (bool, error) {
	done, err := endRecord(ctx, id, reasonContested, now)
	if done {
		*ended = append(*ended, endedRecord{id: id, reason: reasonContested, at: now})
	}

	return done, err
}

// latestRecord is the record a replaced one became, however many times it
// has moved since, or nil when that record is gone, as the PHP package's
// Sessions::latest().
func latestRecord(ctx context.Context, id string) (*sessionRecord, error) {
	record, err := findSession(ctx, id)
	for range rounds {
		if err != nil || record == nil || record.ReplacedBy == nil {
			return record, err
		}
		record, err = findSession(ctx, *record.ReplacedBy)
	}

	return nil, fmt.Errorf("keyring: a session record moved more than %d times", rounds)
}

// findByHandle returns the owner's session with this handle, if it's one
// that can still be carried on, or nil, as the PHP package's
// Sessions::find(): only ever looked for among the owner's own, so another
// user's handle finds nothing. A handle given under a previous application
// key still counts. Every handle of every session is compared, whichever
// matches, so how long it takes doesn't say which.
func findByHandle(ctx context.Context, owner account, handle string, now int64, idle idleLimits) (*sessionRecord, error) {
	records, err := activeSessions(ctx, owner, now, idle)
	if err != nil {
		return nil, err
	}

	var found *sessionRecord
	for _, record := range records {
		handles, err := sessionHandles(ctx, record.origin())
		if err != nil {
			return nil, err
		}

		matched := 0
		for _, candidate := range handles {
			matched |= subtle.ConstantTimeCompare([]byte(candidate), []byte(handle))
		}
		if matched == 1 && found == nil {
			found = &record
		}
	}

	return found, nil
}

// revokingLatest runs in revokeSession between finding where the record
// is now and ending it, for a test to move it meanwhile.
var revokingLatest = func(context.Context) {}

// revokeSession ends one of the owner's sessions for reason, wherever it is
// by now, as the PHP package's Sessions::revoke(): a confirm may have moved
// it to another record since it was listed. It reports whether a record
// ended here.
//
// Holding the owner's lock, none of Keyring's moves can land between
// finding the latest record and ending it. One that moved anyway, from a
// process whose cache doesn't share the lock, is followed: ending it
// changes nothing once it has moved, so the latest is looked for again. A
// record that isn't the owner's is never ended.
func revokeSession(ctx context.Context, owner account, id string, reason endReason, now int64) (bool, error) {
	revoked := false
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		for range rounds {
			latest, err := latestRecord(ctx, id)
			if err != nil || latest == nil || !latest.belongsTo(owner) {
				return err
			}
			if latest.RevokedAt != nil && latest.ReplacedBy == nil {
				return nil
			}

			revokingLatest(ctx)

			done, err := endRecord(ctx, latest.ID, reason, now)
			if err != nil {
				return err
			}
			if done {
				*ended = append(*ended, endedRecord{id: latest.ID, reason: reason, at: now})
				revoked = true

				return nil
			}
		}

		return nil
	})

	return revoked, err
}

// revokingFound runs in revokeOthers each time it has found the records to
// end, before ending them, for a test to move one meanwhile.
var revokingFound = func(context.Context) {}

// revokeOthers ends every one of the owner's open sessions but except (a
// record ID, or "" for none), for reason, as the PHP package's
// revokeAll() does for signing out everywhere else, and returns how many
// ended. Those written for the user under another SessionUserType for the
// same table end too, as the Rust crate's audit found: a PHP application
// sharing the table under a type that doesn't match would otherwise keep
// its sessions open. Each is announced once the owner's lock has gone.
//
// Under the owner's lock, so a move to a new record can't slip in between
// finding a record and ending it; what moves anyway is found again where
// it went (endWhileFound).
func revokeOthers(ctx context.Context, owner account, except string, reason endReason, now int64) (int, error) {
	count := 0
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		before := len(*ended)
		defer func() { count = len(*ended) - before }()

		return endWhileFound(ctx, func(ctx context.Context) ([]string, error) {
			ids, err := openSessionIDs(ctx, owner, except)
			revokingFound(ctx)

			return ids, err
		}, reason, now, ended)
	})

	return count, err
}

// openSessionIDs are the IDs of the owner's open records but except, by
// ID, those under another user type for the same table included.
func openSessionIDs(ctx context.Context, owner account, except string) ([]string, error) {
	type found struct {
		ID       string `db:"id"`
		UserType string `db:"user_type"`
	}

	// Two ranges either side of the owner's own type, so each reads the
	// (user_type, user_id) index.
	rows, err := db.Select[found](ctx, `select id, user_type from keyring_sessions
		where ((user_type = ? and user_id = ?) or (user_type < ? and user_id = ?) or (user_type > ? and user_id = ?))
			and revoked_at is null and replaced_by is null and id != ?
		order by id`,
		owner.sessionKind, owner.sessionUserID(), owner.sessionKind, owner.sessionUserID(),
		owner.sessionKind, owner.sessionUserID(), except)
	if err != nil {
		return nil, err
	}

	table := tableOf(owner.sessionKind)
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		// A type for another table is another user who has the same ID.
		if tableOf(row.UserType) == table {
			ids = append(ids, row.ID)
		}
	}

	return ids, nil
}
