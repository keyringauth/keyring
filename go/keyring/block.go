package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// How long the session lock is held at most, and how long a request waits
// for it: Laravel's block() defaults, session.block_lock_seconds and
// session.block_wait_seconds, but for a second more of waiting. The
// database cache store rounds a lock's expiry up to DB_TIME_PRECISION, a
// whole second at its coarsest, so a lock nobody let go of (its process
// died) can outlive a 10 second wait by up to a second, and the request
// after it would fail where waiting a moment longer finds it free.
const lockSessionFor = 10 * time.Second

var waitForSession = lockSessionFor + time.Second

// How often a request waiting for a lock (takeLock) tries it again, as
// Laravel for Go's Block does.
const retryLock = 250 * time.Millisecond

// BlockSession is the PHP package's ->block() on a route: two requests
// with the same session ID run one after the other on it, so they can't
// each spend the same state, or one write back a stale copy over the
// other's. Keyring lists it on the routes the PHP package blocks (POST
// /login, the challenge and confirm pages, signing out everywhere else),
// and an application can list it on routes of its own:
//
//	route.Post("/settings/email", settings.UpdateEmail).Middleware(keyring.BlockSession{})
//
// On the route it does nothing itself: it marks the route for the lock
// Keyring places ahead of the web group's StartSession, which takes it
// before the session is read, so the second request reads it only once the
// first has saved it. So it works on routes in the web group alone. The
// lock is a cache lock keyed on the session's ID, in the default cache
// store, which has to support locks every server shares; the memory store
// is one process's alone.
//
// With the cookie session driver two requests sent with the same cookie
// still take turns, but each carries its own copy of the session, so the
// second doesn't see what the first wrote: the record each moves to is what
// stops a copy carrying on.
//
// The lock alone doesn't keep a double click from signing the browser out:
// the second request comes with the ID the first replaced, and its answer
// arrives last. [Sessions.OverlappingRequests] keeps it from saving the old
// session or sending its cookie.
//
// A request that can't take the lock within 11 seconds (a second past the
// lock's 10, which a lock's expiry rounded up to the database's time
// precision can run over) fails with a server error, as the PHP package's
// does unless the application renders Laravel's LockTimeoutException
// itself: Laravel for Go answers its own lock timeout with a 423, which a
// Keyring client reads as a step-up the request needs.
//
// A route that lists it where the lock can't be taken (outside the web
// group, in an application that built the web group again without
// Keyring's lock, or for a request whose session cookie holds no ID Keyring
// can read) fails with a server error rather than running unlocked.
type BlockSession struct{}

// errNoSessionLock is the error for a route that lists BlockSession where
// sessionLock didn't run.
var errNoSessionLock = errors.New("keyring: a route that blocks the session runs without the session lock")

// sessionLockedKey marks a request sessionLock has seen through, for
// BlockSession to check.
type sessionLockedKey struct{}

// Handle runs the route once the lock was taken before the session started,
// or fails closed when nothing took it.
func (BlockSession) Handle(r *web.Request, next web.Next) *web.Response {
	if locked, _ := r.Context().Value(sessionLockedKey{}).(bool); !locked {
		return web.Fail(fmt.Errorf("%w: put the route in the web group, where Keyring places the lock ahead of StartSession", errNoSessionLock))
	}

	return next(r)
}

// blockSessionName is BlockSession as a route lists its middleware.
var blockSessionName = func() string {
	t := reflect.TypeFor[BlockSession]()

	return t.PkgPath() + "." + t.Name()
}()

// sessionLock takes the session lock for a route that lists BlockSession,
// around the session's start and save. Register places it in the web group
// just ahead of StartSession, after EncryptCookies, so it reads the
// session's ID as StartSession will.
type sessionLock struct{}

func (sessionLock) Handle(r *web.Request, next web.Next) *web.Response {
	if !slices.Contains(r.Route().Middleware, blockSessionName) {
		return next(r)
	}
	sent := sessionIDOf(r)
	// A cookie no ID could be read from: the route runs without the lock,
	// and BlockSession fails it rather than let it run unlocked.
	if sent.id == "" && sent.cookie {
		return next(r)
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionLockedKey{}, true))
	// A browser with no session yet gets one with a new random ID, which
	// nothing else can be using.
	id := sent.id
	if id == "" {
		return next(r)
	}

	name := "session:" + id
	lock := cache.Lock(name, lockSessionFor)
	if err := takeLock(r, lock, name, waitForSession); err != nil {
		if _, timedOut := errors.AsType[*cache.LockTimeoutError](err); timedOut {
			return web.Fail(fmt.Errorf("keyring: the session lock wasn't free within %s", waitForSession))
		}

		return web.Fail(err)
	}
	// Once the route has run, its response stands: the session it saved
	// and what it changed are done, and a lock that wasn't let go expires.
	defer func() {
		if _, err := lock.Release(r); err != nil {
			laravel.Report(r, fmt.Errorf("keyring: couldn't let go of the session lock: %w", err))
		}
	}()

	return next(r)
}

// takeLock waits up to wait for lock, named name, as Laravel for Go's Block
// does, but each try runs on a context the client going away doesn't
// cancel. A store can take the lock and still report the cancellation
// (modernc.org/sqlite answers an insert that committed as its context ended
// with context.Canceled), and Block would return that error with the lock
// held, for the next request to wait out. A client that goes away still
// stops the wait between tries. A try that fails lets go of the lock, in
// case the store took it anyway (letGo): Release only removes this lock's
// own owner, so a lock another request holds is left alone.
func takeLock(ctx context.Context, lock *cache.AtomicLock, name string, wait time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	deadline := time.Now().Add(wait)
	for {
		held, err := tryLock(ctx, lock, min(wait, tryLockFor))
		if err != nil {
			letGo(ctx, lock, tryLockFor)

			return err
		}
		if held {
			return nil
		}
		if !time.Now().Before(deadline) {
			return &cache.LockTimeoutError{Name: name}
		}

		timer := time.NewTimer(min(retryLock, time.Until(deadline)))
		select {
		case <-ctx.Done():
			timer.Stop()

			return ctx.Err()
		case <-timer.C:
		}
	}
}

// tryLockFor is how long one try for a lock (tryLock), or letting go of one
// after a failed try (letGo), may take at most: well inside the lock's 10
// seconds, so a try that took it leaves the lock most of its time, and a
// store that hangs holds the request up for the wait and this at most.
const tryLockFor = 5 * time.Second

// tryLock tries the lock once, on ctx without its cancellation, for limit
// at most. It isn't cut to what's left of the wait: the try at the end of
// the wait is the one that finds a lock nobody let go of expired. The lock
// finds its store through the context each call is given, which keeps
// ctx's values, the application among them.
func tryLock(ctx context.Context, lock *cache.AtomicLock, limit time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()

	return lock.Acquire(ctx)
}

// letGo releases lock, waiting limit at most: Release detaches from ctx
// altogether, its deadline too, so a store that hangs would otherwise hold
// the request up. One that's still going when limit passes carries on
// without it.
func letGo(ctx context.Context, lock *cache.AtomicLock, limit time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = lock.Release(ctx)
	}()

	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// sentSession is what a request's session cookie says of its session.
type sentSession struct {
	// id is the session's ID, or "" when the request came with no session
	// cookie, or with one no ID could be read from.
	id string
	// cookie is whether the request came with the session cookie.
	cookie bool
	// plain is whether the cookie is the ID itself, as StartSession with a
	// store keeps it, rather than the cookie driver's payload.
	plain bool
}

// sessionIDOf is the session's ID from its cookie, as StartSession reads
// it: the cookie itself with a store, or the id in the session the cookie
// driver keeps in it. Which of the two StartSession does goes by whether it
// has a store, not by SESSION_DRIVER: an application can replace the web
// group's StartSession with one that has a store of its own while
// SESSION_DRIVER says cookie. So both are tried, and can't be taken for
// each other: an ID is letters and digits alone, and the cookie driver's
// payload is a JSON object.
func sessionIDOf(r *web.Request) sentSession {
	cookie, err := r.Cookie(config.From(r).Session.Cookie)
	if err != nil {
		return sentSession{}
	}
	if session.ValidID(cookie.Value) {
		return sentSession{id: cookie.Value, cookie: true, plain: true}
	}

	var payload struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(cookie.Value), &payload) != nil || !session.ValidID(payload.ID) {
		return sentSession{cookie: true}
	}

	return sentSession{id: payload.ID, cookie: true}
}

// placeSessionLock puts sessionLock in the web group just ahead of
// StartSession, or after EncryptCookies when the group has no StartSession
// yet, or first. With overlapping, StartSession is watched for requests that
// overlap a new session ID too (watchSessionStart), with the lock between
// noteSessionStart and StartSession, so a request is noted as it arrives,
// before it waits for the lock.
func placeSessionLock(stack *web.Stack, overlapping bool, rememberCookie string) {
	if overlapping {
		if at := watchSessionStart(stack, rememberCookie); at >= 0 {
			*stack = slices.Insert(*stack, at, web.Middleware(sessionLock{}))

			return
		}
	}

	at := slices.IndexFunc(*stack, startsSession)
	if at < 0 {
		at = slices.IndexFunc(*stack, func(m web.Middleware) bool {
			_, encrypts := m.(middleware.EncryptCookies)

			return encrypts
		}) + 1
	}

	*stack = slices.Insert(*stack, at, web.Middleware(sessionLock{}))
}
