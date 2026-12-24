package keyring

import (
	"cmp"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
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
// runs them under a row lock on the user. See holding. Those changes, and
// moving a record to a new one, also lock the user's row as the PHP
// package does, so they and the PHP side's wait for each other on a shared
// database: see holdingUserRow. Ending one record by its ID (endSession)
// doesn't take either: it's one update that only ends a record still open,
// so there's nothing for another change to miss.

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
	reasonDeviceRevoked       endReason = "device_revoked"
	reasonDeviceReported      endReason = "device_reported"
	reasonDeviceLimit         endReason = "device_limit"
	reasonSessionLimit        endReason = "session_limit"
	reasonAccountDeleted      endReason = "account_deleted"
	reasonIdle                endReason = "idle"
	reasonExpired             endReason = "expired"
	reasonOtherUser           endReason = "other_user"
	reasonContested           endReason = "contested"
	reasonReused              endReason = "reused"
	reasonPasswordChanged     endReason = "password_changed"
	reasonPasswordReset       endReason = "password_reset"
	reasonPasswordRemoved     endReason = "password_removed"
	reasonEmailChanged        endReason = "email_changed"
	reasonEmailChangeUndone   endReason = "email_change_undone"
	// reasonNotAllowed is an account the application no longer lets sign
	// in (AllowSignInWhen), or whose address isn't verified where that
	// keeps it out.
	reasonNotAllowed endReason = "not_allowed"
	// reasonRisk is a risk response that ended the session, or every
	// session of the account, or a risk lock that refused "remember me".
	reasonRisk endReason = "risk"
	// reasonProviderSignedOut is an identity provider that told the
	// application the user stopped using it with the application, or
	// deleted their account there (Apple's consent-revoked and
	// account-delete), which ends every session of theirs.
	reasonProviderSignedOut endReason = "provider_signed_out"

	// reasonReplaced is no reason a record ends for: ended gives it for a
	// record "remember me" carried on from, which ends as reused.
	reasonReplaced endReason = "replaced"
)

// storedEndReasons are the reasons the PHP package's SessionEndReason has,
// which either side may have written to end_reason on a shared database.
var storedEndReasons = []endReason{
	reasonRevoked, reasonLoggedOut, reasonSignedOutEverywhere, reasonSignedInAgain, reasonDeviceRevoked,
	reasonDeviceReported, reasonDeviceLimit, reasonSessionLimit, reasonAccountDeleted, reasonPasswordChanged,
	reasonPasswordReset, reasonPasswordRemoved, reasonEmailChanged, reasonEmailChangeUndone, reasonRisk, reasonIdle, reasonExpired,
	reasonOtherUser, reasonReused, reasonContested, reasonNotAllowed, reasonImpersonationEnded,
	reasonProviderSignedOut,
}

// endReasonOf is the reason end_reason holds, or revoked for one that's
// empty or that the PHP package doesn't know, as its
// SessionEndReason::tryFrom() ?? Revoked.
func endReasonOf(stored *string) endReason {
	if stored != nil && slices.Contains(storedEndReasons, endReason(*stored)) {
		return endReason(*stored)
	}

	return reasonRevoked
}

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

// holdOwnerFor is how long a change to an owner's sessions holds their lock
// at most, as long as the session lock's.
const holdOwnerFor = 10 * time.Second

// waitForOwner is how long another change waits for the owner's lock, as
// long as the session lock's (waitForSession): a second past the lock's
// time, which its expiry rounded up to the database's time precision can
// run over.
var waitForOwner = holdOwnerFor + time.Second

// actionLeeway is how long before the owner's lock lapses an application's
// password action run under it (a change's or a reset's) has to be done:
// what follows it under the lock, reading what it saved and using up the
// link, needs the rest.
var actionLeeway = 2 * time.Second

// underOwnerLock is ctx for an application's action run while holding the
// owner's lock, which was taken at taken: its deadline comes actionLeeway
// before the lock lapses, so a slow step in it can't run on after the lock
// has gone and let another change or reset in alongside, as a reset link
// used twice. Have I Been Pwned is the slow step to expect (Laravel waits
// 30 seconds for it), and a breach check fits its wait to the deadline
// (breachTimeout).
func underOwnerLock(ctx context.Context, taken time.Time) (context.Context, context.CancelFunc) {
	return context.WithDeadline(ctx, taken.Add(holdOwnerFor-actionLeeway))
}

// stoppedEarly says whether an action run under acting (underOwnerLock)
// failed once its context had ended: at its deadline, or because the
// client went away. Its outcome is then unknown. A driver gives up on a
// statement when the context ends without waiting for the server, which
// can still run it to the end and commit it, as MySQL does until it
// notices the connection has gone, after Keyring has looked. A write the
// action made somewhere other than the transaction holding the user's row
// (another pool, or outside it) can land after that transaction rolls
// back. So Keyring takes it as one that may have saved, wherever it ran.
func stoppedEarly(acting context.Context, failed error) bool {
	return failed != nil && acting.Err() != nil
}

// settleFor is how long what follows a password action may take once the
// request's own context has ended (detached).
const settleFor = 30 * time.Second

// detached is ctx without its cancellation, for what has to follow a
// password action even when the client went away meanwhile, which
// cancels the request's context: for settleFor at most.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleFor)
}

// holding runs a change to which sessions the owner has while holding a
// lock on the owner, so it and any other wait for each other, as the PHP
// package's Sessions::holding() does with a row lock on the user. Without
// it, signing out everywhere else could miss a record inserted after its
// update began, as PostgreSQL's READ COMMITTED lets it, or a sign in kept to
// Sessions.Max could count the sessions without another's.
//
// The lock is a cache lock keyed on the owner, so it holds on SQLite, which
// has no row locks, and for a user table Keyring can't find: the changes
// that need to wait for the PHP side's lock the user's row as well, inside
// it (holdingUserRow). It needs what the session lock needs already, a
// cache store with locks every server shares. What the change ended is
// announced once the lock has gone, so no listener runs while it's held.
//
// A change made inside another for the same owner, with the context the
// outer one was given, as an application's password action that calls
// ForceRemoveAllAuthenticators while a reset holds the lock, runs under the
// lock that's held rather than waiting on it: the cache lock isn't
// re-entrant, so it would wait on itself. What it ends is announced when the
// outer change lets go, or by itself when the outer one let go first. Only
// while the lock is still the outer change's, though: once it has lapsed,
// as it does for an outer change that runs past holdOwnerFor (a password
// action that ignores its context's deadline), the nested one takes it
// again, waiting for anyone who took it meanwhile. A nested change has to
// run on the outer one's goroutine, one after another: two run at once from
// goroutines the outer change starts aren't kept apart from each other, and
// one still running once the outer change has returned takes the lock
// again.
func holding(ctx context.Context, owner account, change func(ctx context.Context, ended *[]endedRecord) error) error {
	name := ownerLockName(owner)
	if held, ok := ctx.Value(heldOwnerLock{name}).(*heldLock); ok && held.holds(date.Now(ctx)) {
		var ended []endedRecord
		changed := change(ctx, &ended)
		if !held.add(ended) {
			announce(ctx, ended)
		}

		return changed
	}

	lock := cache.Lock(name, holdOwnerFor)
	if err := takeLock(ctx, lock, name, waitForOwner); err != nil {
		// Laravel answers its own lock timeout with a 423, which a Keyring
		// client reads as a step-up the request needs.
		if timeout, ok := errors.AsType[*cache.LockTimeoutError](err); ok {
			return fmt.Errorf("keyring: the lock on the user's sessions wasn't free within %s: %s", waitForOwner, timeout.Name)
		}

		return err
	}

	var ended []endedRecord
	changed := func() error {
		// Once the change has run, its own result stands, as the session
		// lock's route does (sessionLock): what it changed is done, and a
		// lock that wasn't let go expires. Taken for the change failing, a
		// sign in would answer 500 with its record left open, and a move
		// would end the session it had just moved.
		defer func() {
			if _, err := lock.Release(ctx); err != nil {
				laravel.Report(ctx, fmt.Errorf("keyring: couldn't let go of the lock on the user's sessions: %w", err))
			}
		}()
		// Taken a moment before this, so it lapses a moment sooner than
		// this says: well inside the leeway a password action leaves
		// (actionLeeway).
		held := &heldLock{own: &ended, lapses: date.Now(ctx).Add(holdOwnerFor)}
		defer held.release()

		return change(context.WithValue(ctx, heldOwnerLock{name}, held), &ended)
	}()
	announce(ctx, ended)

	return changed
}

// heldOwnerLock is the context key holding marks the owner's lock with, by
// its name, for what the change it holds the lock for runs.
type heldOwnerLock struct{ name string }

// heldLock is the owner's lock a change holds, and what the changes nested
// in it have ended. It's released once the change returns, even by a
// panic, so a goroutine the change left running with its context takes the
// lock again. A nested change notes what it ended here rather than on the
// change's own list, which only the change's goroutine touches, so one run
// from another goroutine doesn't race it.
type heldLock struct {
	mu       sync.Mutex
	own      *[]endedRecord
	nested   []endedRecord
	released bool
	// lapses is when the cache lock expires, by the application's clock,
	// which the lock's store keeps time by.
	lapses time.Time
}

// isReleased says whether the change that holds the lock has returned.
func (h *heldLock) isReleased() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.released
}

// holds says whether the lock is still the holder's at now: it hasn't
// returned, and the lock hasn't lapsed.
func (h *heldLock) holds(now time.Time) bool {
	return !h.isReleased() && now.Before(h.lapses)
}

// add notes what a nested change ended, for the holder to announce, and
// says false when the holder has let go already, leaving the nested change
// to announce it.
func (h *heldLock) add(ended []endedRecord) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.released {
		return false
	}
	h.nested = append(h.nested, ended...)

	return true
}

// mark is how much nested changes have ended so far, for rollBack.
func (h *heldLock) mark() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return len(h.nested)
}

// rollBack forgets what nested changes ended since mark, whose ends rolled
// back with the holder's transaction.
func (h *heldLock) rollBack(mark int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nested = h.nested[:min(mark, len(h.nested))]
}

// release marks the lock let go and adds what the nested changes ended to
// the holder's own list, to be announced with it.
func (h *heldLock) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.released = true
	*h.own = append(*h.own, h.nested...)
}

// ownerLockName is the name of the lock on the owner's sessions.
func ownerLockName(owner account) string {
	sum := sha256.Sum256([]byte(owner.sessionKind + "|" + owner.sessionUserID()))

	return "keyring:sessions:" + hex.EncodeToString(sum[:])
}

// waitForUserRow is how long holdingUserRow waits for the user's row at
// most: well within holdOwnerFor, so the change still has time to run under
// the owner's lock once it has the row. Whole seconds, as MySQL counts
// them.
var waitForUserRow = 5 * time.Second

// holdingUserRow runs change in a transaction that first locks the user's
// row for update, as the PHP package's RowLock::hold($user) does under
// Sessions::holding(). holding's cache lock keeps Keyring for Go's own
// changes apart; only the row lock keeps them apart from the PHP side's,
// when the two serve the same users on one database. Without it, a session
// moving to a new record here while the PHP side signs out everywhere could
// end up open on PostgreSQL: the PHP side's locking read waits on the old
// record, skips it once it has moved, and never sees the new one.
//
// The row is the one Config.SessionUserType names, as connection:table:
// the user's ID in the id column of that table, on ctx's connection (see
// lockUserRow for how it's locked), and waited for waitForUserRow at most:
// past that, the change fails without running, rather than going ahead
// without the lock. The PHP package waits as long as the database lets it
// (no limit on PostgreSQL unless lock_timeout is set, 50 seconds on MySQL),
// but here a request that waits past holdOwnerFor would carry on after the
// owner's lock has expired under it, so it gives up first and answers with
// a server error. SQLite has no row locks (its
// writers take turns on the whole database), and a table that isn't there
// is one the PHP side can't lock either, so on either change runs as it is,
// with no transaction of its own (userTable).
//
// What change ends is announced once the owner's lock goes (holding), after
// the commit. When the transaction rolls back, the records change noted as
// ended are taken off ended again, as their ends rolled back with it, and
// so are those changes nested in it noted.
func holdingUserRow(ctx context.Context, owner account, ended *[]endedRecord, change func(ctx context.Context) error) error {
	table, err := userTable(ctx, owner)
	if err != nil {
		return err
	}
	if table == "" {
		return change(ctx)
	}

	// What changes nested in this one ended rolls back with it too, when
	// this is the change holding the owner's lock.
	held, _ := ctx.Value(heldOwnerLock{ownerLockName(owner)}).(*heldLock)
	if held != nil && held.own != ended {
		held = nil
	}
	before, nestedBefore := len(*ended), 0
	if held != nil {
		nestedBefore = held.mark()
	}
	err = db.Transaction(ctx, func(ctx context.Context) error {
		if err := lockUserRow(ctx, table, owner.id); err != nil {
			return err
		}

		return change(context.WithValue(ctx, userRowHeld{}, true))
	})
	if err != nil {
		*ended = (*ended)[:before]
		if held != nil {
			held.rollBack(nestedBefore)
		}
	}

	return err
}

// userRowHeld marks the context holdingUserRow gives a change it runs in
// the transaction holding the user's row.
type userRowHeld struct{}

// holdsUserRow says whether ctx is a change's that holdingUserRow runs in
// the transaction holding the user's row, so its writes roll back with it.
func holdsUserRow(ctx context.Context) bool {
	held, _ := ctx.Value(userRowHeld{}).(bool)

	return held
}

// lockUserRow locks the user's row in table, in the transaction that's
// open, waiting waitForUserRow at most: PostgreSQL's lock_timeout for the
// transaction, or MySQL's innodb_lock_wait_timeout for the connection, put
// back as it was once the row is locked.
//
// On PostgreSQL the lock is FOR NO KEY UPDATE, which Laravel for Go's query
// builder can't write, so it's raw SQL. It waits for the PHP package's
// lockForUpdate() (FOR UPDATE) and for Keyring's own, as they wait for it,
// but not for the FOR KEY SHARE that inserting a row with a foreign key to
// the user takes: with FOR UPDATE, a long import of the user's rows still
// open would hold up a sign in or a confirm until the wait ran out, and the
// confirm would sign the user out, unable to move their session. MySQL has
// nothing between, so there FOR UPDATE waits for such an insert as the PHP
// package's does.
func lockUserRow(ctx context.Context, table string, id int64) error {
	wait := waitForUserRow
	timedOut := func(err error) error {
		return fmt.Errorf("keyring: couldn't lock user %d's row in %s, waiting %s at most: %w", id, table, wait, err)
	}

	if dialect := db.From(ctx).Dialect(); dialect == db.Postgres {
		locking := func() error {
			_, err := db.Exec(ctx, "select id from "+dialect.Quote(table)+" where id = ? for no key update", id)

			return err
		}
		was, err := db.SelectOne[string](ctx, "select current_setting('lock_timeout')")
		if err != nil {
			return err
		}
		if _, err := db.Exec(ctx, "select set_config('lock_timeout', ?, true)", strconv.FormatInt(wait.Milliseconds(), 10)); err != nil {
			return err
		}
		// A lock that timed out aborts the transaction, which rolls back the
		// setting with it.
		if err := locking(); err != nil {
			return timedOut(err)
		}
		_, err = db.Exec(ctx, "select set_config('lock_timeout', ?, true)", was)

		return err
	}

	locking := func() error {
		_, err := db.Table(table).Where("id", "=", id).LockForUpdate().Pluck[int64](ctx, "id")

		return err
	}
	was, err := db.SelectOne[int64](ctx, "select cast(@@session.innodb_lock_wait_timeout as signed)")
	if err != nil {
		return err
	}
	if _, err := db.Exec(ctx, "set session innodb_lock_wait_timeout = "+strconv.FormatInt(max(int64(wait/time.Second), 1), 10)); err != nil {
		return err
	}
	// A lock that timed out leaves the transaction open, and the setting
	// outlives it, so it's put back either way, even if the request's
	// context was canceled while waiting for the lock.
	locked := locking()
	restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, putBack := db.Exec(restore, "set session innodb_lock_wait_timeout = "+strconv.FormatInt(was, 10))
	if locked != nil {
		return timedOut(locked)
	}

	return putBack
}

// userTableKey names a table userTable has looked for: the table, on one
// pool of connections.
type userTableKey struct {
	pool  *sql.DB
	table string
}

// userTables are the tables userTable has found, for the whole process. A
// table that wasn't there is looked for again each time, so one made after
// the application started is locked from then on. missingTables are those
// it has warned were missing, so each is warned of once a process.
var userTables, missingTables sync.Map

// userTable is the table holdingUserRow locks the user's row in, or "" when
// it locks none: on SQLite, for a Config.SessionUserType that names no
// table, or for a table that isn't there, which is warned of once, the
// first time it's found missing.
func userTable(ctx context.Context, owner account) (string, error) {
	_, table, ok := strings.Cut(owner.sessionKind, ":")
	if !ok || table == "" {
		return "", nil
	}
	conn := db.From(ctx)
	if conn.Dialect() == db.SQLite {
		return "", nil
	}

	key := userTableKey{pool: conn.Pool(), table: table}
	if _, found := userTables.Load(key); found {
		return table, nil
	}

	exists, err := conn.Schema().HasTable(ctx, table)
	if err != nil {
		return "", err
	}
	if !exists {
		if _, warned := missingTables.LoadOrStore(key, true); !warned {
			slog.Default().WarnContext(ctx, fmt.Sprintf("Keyring found no table %s on the database, which Config.SessionUserType %q names, so it doesn't lock the user's row as the PHP package does: if the PHP package serves these users on this database, its changes to their sessions won't wait for Keyring's.", table, owner.sessionKind),
				slog.Group(logGroup, slog.String("table", table)))
		}

		return "", nil
	}
	userTables.Store(key, true)

	return table, nil
}

// startSession records a session that just signed in, and returns the
// record's ID, keeping the account to Sessions.Max sessions as the PHP
// package's Sessions::register() does: past that, whichever has gone unused
// longest ends, for session_limit. Two sign ins at once take turns under
// the owner's lock, so neither counts the sessions without the other's.
//
// With Sessions.Max on, the record is stored and the others counted
// holding the user's row too (holdingUserRow), as the PHP package's
// register() does, so a sign in on each side at once can't each count the
// sessions without the other's. Without a limit, the PHP package stores the
// record as it is, and so does this.
//
// A revocation that fails takes the whole sign in with it. Holding the
// row, the transaction rolls back, the new record and the revocations
// included, and nothing is announced. Without it (SQLite, or a user table
// that isn't there) the record is taken back, so it doesn't count toward
// the limit, and the sessions ended before the failure stay ended and are
// announced.
func startSession(ctx context.Context, started startedSession) (string, error) {
	if err := ensureOneUserType(ctx, started.owner, started.now); err != nil {
		return "", err
	}

	id := newRecordID()
	err := holding(ctx, started.owner, func(ctx context.Context, ended *[]endedRecord) error {
		if started.max <= 0 {
			return insertSession(ctx, id, started)
		}

		return holdingUserRow(ctx, started.owner, ended, func(ctx context.Context) error {
			if err := insertSession(ctx, id, started); err != nil {
				return err
			}

			if err := keepTo(ctx, started.owner, id, started.max, started.idle, started.now, ended); err != nil {
				// A failure here is left to the one already being returned.
				_, _ = db.Table("keyring_sessions").Where("id", "=", id).Delete(ctx)

				return err
			}

			return nil
		})
	})
	if err != nil {
		return "", err
	}

	return id, nil
}

// insertSession stores a new record with this ID for a session that just
// signed in.
func insertSession(ctx context.Context, id string, started startedSession) error {
	return db.Table("keyring_sessions").Insert(ctx, db.Values{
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

// tableOf is the table a connection:table user type names: what's after
// the last colon, as the Rust crate's provider_table() reads it, so a
// connection name with a colon in it still names its table.
func tableOf(userType string) string {
	if at := strings.LastIndex(userType, ":"); at >= 0 {
		return userType[at+1:]
	}

	return userType
}

// keepTo ends the owner's sessions past the max most recently used, but
// kept (the one just started) and any someone is impersonating the user in,
// for session_limit. One that has idled out is over already, so it goes
// first.
func keepTo(ctx context.Context, owner account, kept string, max int, idle idleLimits, now int64, ended *[]endedRecord) error {
	return endWhileFound(ctx, func(ctx context.Context) ([]string, error) {
		// Lock the records as we count. A sign-out can otherwise leave us
		// trying to end a stale row, which MariaDB's snapshot isolation refuses.
		others, err := db.Table("keyring_sessions").SelectRaw(recordColumns).
			Where("user_type", "=", owner.sessionKind).Where("user_id", "=", owner.sessionUserID()).
			WhereNull("revoked_at").WhereNull("replaced_by").Where("expires_at", ">", now).
			WhereNull("impersonator_id").Where("id", "!=", kept).
			OrderBy("id").LockForUpdate().Get[sessionRecord](ctx)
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
// It's read from the writer, never a read replica, as the PHP package's
// registry reads with useWritePdo(): a replica a moment behind would have
// a session that just ended carry on, or a record that just moved not
// found. A check that a session is still signed in can be after another
// read in the user's transaction, so it mustn't lock a row that an
// activity update might have changed since that read.
func findSession(ctx context.Context, id string) (*sessionRecord, error) {
	return sessionByID(ctx, id, false)
}

// sessionByID locks the record when a change may end it next.
func sessionByID(ctx context.Context, id string, forUpdate bool) (*sessionRecord, error) {
	query := db.Table("keyring_sessions").SelectRaw(recordColumns).Where("id", "=", id)
	if forUpdate {
		query = query.LockForUpdate()
	}
	record, err := query.First[sessionRecord](db.Writer(ctx))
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

// openSessions are the owner's records that haven't ended, moved on or
// expired, most recently active first, as the PHP package's
// SessionRegistry::forUser(): one that has idled out is among them, as its
// record doesn't say so until something comes across it. Read from the
// writer, as findSession reads, so a replica a moment behind doesn't show
// a session that just ended.
func openSessions(ctx context.Context, owner account, now int64) ([]sessionRecord, error) {
	return db.Select[sessionRecord](db.Writer(ctx), "select "+recordColumns+` from keyring_sessions
		where user_type = ? and user_id = ? and revoked_at is null and replaced_by is null and expires_at > ?
		order by last_activity_at desc`,
		owner.sessionKind, owner.sessionUserID(), now)
}

// activeSessions are the owner's records that can still be carried on,
// most recently active first: the open ones (openSessions) that haven't
// idled out. One that has is over, though its record only says so once
// something comes across it.
func activeSessions(ctx context.Context, owner account, now int64, idle idleLimits) ([]sessionRecord, error) {
	records, err := openSessions(ctx, owner, now)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(records, func(record sessionRecord) bool { return record.idledOut(now, idle) }), nil
}

// endOnDevices ends the owner's open sessions on the devices given, for
// reason, holding the user's row as the PHP package's revokeDevice() does,
// and says whether it ended any.
//
// With signedInThere, it also ends every session that was on one of them
// in any record before the one it's on now, as the PHP package's
// Sessions::revokeDevice() does when a device is revoked or reported. A
// "remember me" cookie brought back without the device's cookie moves its
// session to the browser it came from, or to no device at the limit
// (resume), so a stolen copy never counts as the owner's device; revoking
// or reporting the device it was taken from still ends it. Every record a
// session moves to keeps the ID of the one it started on (origin), and the
// records it moved from are kept until it expires, so its records on the
// device say which session it is. Making room under Devices.Limit leaves
// it be: that's the owner's device going, not a copy's.
func endOnDevices(ctx context.Context, owner account, devices []string, reason endReason, now int64, signedInThere bool) (bool, error) {
	if len(devices) == 0 {
		return false, nil
	}

	endedAny := false
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		err := holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			return endWhileFound(ctx, func(ctx context.Context) ([]string, error) {
				ids, err := db.Table("keyring_sessions").
					Where("user_id", "=", owner.sessionUserID()).
					WhereIn("device_id", devices).
					WhereNull("revoked_at").
					WhereNull("replaced_by").
					OrderBy("id").LockForUpdate().
					Pluck[string](ctx, "id")
				if err != nil || !signedInThere {
					return ids, err
				}

				moved, err := openStartedOn(ctx, owner, devices, now)
				if err != nil {
					return nil, err
				}
				ids = append(ids, moved...)
				slices.Sort(ids)

				return slices.Compact(ids), nil
			}, reason, now, ended)
		})
		endedAny = err == nil && len(*ended) > 0

		return err
	})

	return endedAny && err == nil, err
}

// openStartedOn are the IDs of the owner's open records whose session has
// a record on one of the devices, open, moved on or ended
// (sessionsOnDevices). It's a statement of its own, led by the owner's
// user_type and user_id, which are indexed together: shared with the
// devices' own records, an OR across columns would keep it from any index
// on MySQL or an older PostgreSQL. Each statement names a chunk of
// sessions, so a device with a great many records stays inside a
// database's limit on bound values.
func openStartedOn(ctx context.Context, owner account, devices []string, now int64) ([]string, error) {
	started, err := sessionsOnDevices(ctx, owner, devices, now)
	if err != nil {
		return nil, err
	}

	var ids []string
	// Each statement names its chunk twice, by origin and by ID.
	for chunk := range slices.Chunk(started, sweepChunk/2) {
		found, err := db.Table("keyring_sessions").
			Where("user_type", "=", owner.sessionKind).
			Where("user_id", "=", owner.sessionUserID()).
			WhereNull("revoked_at").
			WhereNull("replaced_by").
			WhereGroup(func(q *db.Query) *db.Query {
				return q.WhereIn("origin", chunk).OrWhereGroup(func(q *db.Query) *db.Query { return q.WhereIn("id", chunk) })
			}).
			OrderBy("id").LockForUpdate().
			Pluck[string](ctx, "id")
		if err != nil {
			return nil, err
		}
		ids = append(ids, found...)
	}

	return ids, nil
}

// sessionStart is a record's ID and the record its session started on.
type sessionStart struct {
	ID     string  `db:"id"`
	Origin *string `db:"origin"`
}

// sessionsOnDevices are the sessions, each by the ID of the record it
// started on (origin), that the owner has any record of on one of the
// devices: open, moved on or ended. Every record of a session keeps the
// expiry it started with, so one that has expired is of a session that's
// over.
func sessionsOnDevices(ctx context.Context, owner account, devices []string, now int64) ([]string, error) {
	records, err := db.Table("keyring_sessions").
		Select("id", "origin").
		Where("user_type", "=", owner.sessionKind).
		Where("user_id", "=", owner.sessionUserID()).
		WhereIn("device_id", devices).
		Where("expires_at", ">", now).
		OrderBy("id").LockForUpdate().
		Get[sessionStart](ctx)
	if err != nil {
		return nil, err
	}

	started := make([]string, 0, len(records))
	for _, record := range records {
		started = append(started, sessionRecord{ID: record.ID, Origin: record.Origin}.origin())
	}
	slices.Sort(started)

	return slices.Compact(started), nil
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
	// One whose end rolled back isn't ended, and one that moved carried on
	// where it went. Both are read from the writer (findSession), as an
	// announcement goes out after the row's transaction from a request as
	// well as from the sweep: a replica may not have the end yet.
	record, err := findSession(ctx, ended.id)
	if err != nil || record == nil || record.RevokedAt == nil || record.ReplacedBy != nil {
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
	if tried, readErr := db.Table("keyring_sessions").Where("id", "=", ended.id).Value[int64](db.Writer(ctx), "announce_attempts"); readErr == nil {
		attempts = tried + 1
	}
	_, _ = db.Table("keyring_sessions").Where("id", "=", ended.id).Update(ctx, db.Values{
		"announce_attempts": attempts,
		"announce_after":    now + announceRetryAfter(attempts),
	})

	return err
}

// announceRetryAfter is how many seconds to wait before trying a failed
// announcement again, after its attempts-th try: sweepGrace, then
// doubling, until the day is out, as the PHP package's Sweep::retryAfter().
func announceRetryAfter(attempts int64) int64 {
	return min(sweepGiveUpAfter, sweepGrace<<min(20, max(0, attempts-1)))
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
// The swap holds the user's row as well (holdingUserRow), as the PHP
// package's reregister() does, so a sign out everywhere on the PHP side
// either ends the old record before it moves, or waits and ends the new
// one.
//
// When the record had ended or moved on without this request, another
// request holding the same session swapped or ended it first. Nothing says
// which of the two is the owner's, so wherever the record went ends, with
// contested, and so does the one this request was on, and neither carries
// on (the PHP package's contested()). It returns the new record's ID, or
// the record the contest ended, if it ended one.
//
// Only a record of the owner's moves or ends, whatever ID it's handed.
func moveRecord(ctx context.Context, owner account, id string, now int64) (string, *sessionRecord, error) {
	var moved string
	var contested *sessionRecord

	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		next := newRecordID()
		var swapped bool
		err := holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			var err error
			swapped, err = db.TransactionValue(ctx, func(ctx context.Context) (bool, error) {
				result, err := db.Exec(ctx, `update keyring_sessions set replaced_by = ?, replaced_at = ?, revoked_at = ?
					where id = ? and user_id = ? and user_type = ? and revoked_at is null and replaced_by is null`,
					next, now, now, id, owner.sessionUserID(), owner.sessionKind)
				if err != nil {
					return false, err
				}
				if rows, err := result.RowsAffected(); err != nil || rows != 1 {
					return false, err
				}

				movingRecord(ctx)

				_, err = db.Exec(ctx, `insert into keyring_sessions (id, origin, user_id, user_type, guard, device_id,
						assurance, ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered,
						impersonator_id, impersonator_type, impersonator_session)
					select ?, coalesce(origin, id), user_id, user_type, guard, device_id, assurance, ip, user_agent,
						authenticated_at, last_activity_at, expires_at, remembered, impersonator_id, impersonator_type,
						impersonator_session
					from keyring_sessions where id = ?`, next, id)

				return err == nil, err
			})

			return err
		})
		if err != nil {
			return err
		}
		if swapped {
			moved = next

			return nil
		}

		// Holding the user's row again, as the PHP package's contested()
		// does in endLatest(), so a move on the PHP side can't land between
		// finding where the record went and ending it.
		contestingRecord(ctx)

		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			contested = nil

			// Someone else's record is none of this request's to end.
			latest, err := latestRecord(ctx, id)
			if err != nil || latest == nil || !latest.belongsTo(owner) {
				return err
			}
			done, err := endContested(ctx, latest.ID, now, ended)
			if err != nil || !done {
				return err
			}

			// The record this request was on too, when "remember me" carried
			// it on rather than ending it: left open, its browser's next
			// request would be taken for a used cookie.
			if latest.ID != id {
				if _, err := endContested(ctx, id, now, ended); err != nil {
					return err
				}
			}
			contested = latest

			return nil
		})
	})
	if err != nil {
		contested = nil
	}

	return moved, contested, err
}

// movingRecord runs in moveRecord once the old record names the new one,
// before the new one is stored, for a test to act meanwhile.
var movingRecord = func(context.Context) {}

// contestingRecord runs in moveRecord when the record had moved on without
// it, before it holds the user's row to end where it went, for a test to
// act meanwhile.
var contestingRecord = func(context.Context) {}

// endContested ends a record as contested, noting it for holding to
// announce.
func endContested(ctx context.Context, id string, now int64, ended *[]endedRecord) (bool, error) {
	done, err := endRecord(ctx, id, reasonContested, now)
	if done {
		*ended = append(*ended, endedRecord{id: id, reason: reasonContested, at: now})
	}

	return done, err
}

// errMovesLoop is latestRecord's error for a chain of moves that leads back
// onto itself: a table someone wrote a loop into, which no retry gets past.
var errMovesLoop = errors.New("keyring: a session record's moves lead back onto it")

// latestRecord is the record a replaced one became, however many times it
// has moved since, or nil when that record is gone, as the PHP package's
// Sessions::latest(). However long the chain, it's found in one query:
// every record a session moves to keeps the one it started on (origin), and
// only the last hasn't moved on. Only when that doesn't find exactly one, a
// record moved before origins were written say, is the chain walked a
// record at a time, as far as it goes: no count of moves stops it, as
// someone holding a copy of the "remember me" cookies could move it as
// often as they liked, and a lookup that gave up would let them past the
// reuse it's there to catch. Only a chain that leads back onto itself, a
// table someone wrote a loop into, is an error: errMovesLoop.
func latestRecord(ctx context.Context, id string) (*sessionRecord, error) {
	forUpdate := holdsUserRow(ctx)
	record, err := sessionByID(ctx, id, forUpdate)
	if err != nil || record == nil || record.ReplacedBy == nil {
		return record, err
	}

	// A change must lock the successor as well as the original. Otherwise
	// a touch can leave the transaction with a stale snapshot before it
	// gets to end the session.
	query := db.Table("keyring_sessions").SelectRaw(recordColumns).
		Where("user_type", "=", record.UserType).Where("user_id", "=", record.UserID).
		WhereRaw("coalesce(origin, id) = ?", record.origin()).WhereNull("replaced_by")
	if forUpdate {
		query = query.OrderBy("id").LockForUpdate()
	}
	ends, err := query.Get[sessionRecord](db.Writer(ctx))
	if err != nil {
		return nil, err
	}
	if len(ends) == 1 {
		return &ends[0], nil
	}

	seen := map[string]bool{record.ID: true}
	for record.ReplacedBy != nil {
		next := *record.ReplacedBy
		if seen[next] {
			return nil, errMovesLoop
		}
		seen[next] = true

		record, err = sessionByID(ctx, next, forUpdate)
		if err != nil || record == nil {
			return record, err
		}
	}

	return record, nil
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
// Holding the owner's lock and the user's row, as the PHP package's
// revoke() holds the row, none of Keyring's moves, nor the PHP side's, can
// land between finding the latest record and ending it. One that moved
// anyway, from a process whose cache doesn't share the lock, is followed:
// only a record that's still open and hasn't moved on is ended, so the
// latest is looked for again. A record that isn't the owner's is never
// ended.
func revokeSession(ctx context.Context, owner account, id string, reason endReason, now int64) (bool, error) {
	revoked := false
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			revoked = false
			for range rounds {
				latest, err := latestRecord(ctx, id)
				if err != nil || latest == nil || !latest.belongsTo(owner) {
					return err
				}
				if latest.RevokedAt != nil && latest.ReplacedBy == nil {
					return nil
				}

				revokingLatest(ctx)

				done, err := endOpen(ctx, latest.ID, reason, now)
				if err != nil {
					return err
				}
				if done {
					*ended = append(*ended, endedRecord{id: latest.ID, reason: reason, at: now})
					revoked = true

					return nil
				}
			}

			return fmt.Errorf("keyring: the session still moved on after ending it %d times over", rounds)
		})
	})

	return revoked && err == nil, err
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
// Under the owner's lock, and holding the user's row as the PHP package's
// signOutEverywhere() does, so a move to a new record, here or on the PHP
// side, can't slip in between finding a record and ending it; what moves
// anyway is found again where it went (endWhileFound). Holding the row, a
// failure part way rolls back what ended before it, as the PHP package's
// database registry does.
func revokeOthers(ctx context.Context, owner account, except string, reason endReason, now int64) (int, error) {
	return revokeSessions(ctx, owner, except, nil, reason, now)
}

// revokeStartedBefore keeps sessions started at or after the cutoff, even
// when a notice about an earlier grant arrives after the next sign-in.
func revokeStartedBefore(ctx context.Context, owner account, cutoff int64, reason endReason, now int64) (int, error) {
	return revokeSessions(ctx, owner, "", &cutoff, reason, now)
}

func revokeSessions(ctx context.Context, owner account, except string, cutoff *int64, reason endReason, now int64) (int, error) {
	count := 0
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		before := len(*ended)
		defer func() { count = len(*ended) - before }()

		revoke := func(ctx context.Context) error {
			return endWhileFound(ctx, func(ctx context.Context) ([]string, error) {
				ids, err := openSessionIDs(ctx, owner, except, cutoff, now)
				revokingFound(ctx)

				return ids, err
			}, reason, now, ended)
		}

		// Finding other user types scans the index across accounts. FOR
		// UPDATE there would block unrelated users. If a touch changed a
		// record after the snapshot, retry just this rolled-back transaction
		// once. It has no listeners, and holdingUserRow withdrew its notices.
		// A savepoint can't renew a caller's snapshot. A failed rollback
		// returns a joined error, so match only the query error itself.
		err := holdingUserRow(ctx, owner, ended, revoke)
		if query, ok := err.(*db.QueryError); ok && query.Code == "1020" && db.From(ctx).Dialect() == db.MariaDB && !db.InTransaction(ctx) {
			return holdingUserRow(ctx, owner, ended, revoke)
		}

		return err
	})

	return count, err
}

// openSessionIDs are the IDs of the owner's open records but except, by
// ID, those under another user type for the same table included. They're
// read from the writer, as findSession reads: a replica a moment behind
// would miss a session that just opened, and leave it signed in.
func openSessionIDs(ctx context.Context, owner account, except string, cutoff *int64, now int64) ([]string, error) {
	type found struct {
		ID       string `db:"id"`
		UserType string `db:"user_type"`
	}

	// Two ranges either side of the owner's own type, so each reads the
	// (user_type, user_id) index.
	query := `select id, user_type from keyring_sessions
		where ((user_type = ? and user_id = ?) or (user_type < ? and user_id = ?) or (user_type > ? and user_id = ?))
			and revoked_at is null and replaced_by is null and id != ?`
	args := []any{owner.sessionKind, owner.sessionUserID(), owner.sessionKind, owner.sessionUserID(),
		owner.sessionKind, owner.sessionUserID(), except}
	if cutoff != nil {
		query += " and authenticated_at < ? and expires_at > ?"
		args = append(args, *cutoff, now)
	}
	rows, err := db.Select[found](db.Writer(ctx), query+" order by id", args...)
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
