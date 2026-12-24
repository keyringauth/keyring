package keyring

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// Requests that overlap a new session ID, as the PHP package's
// ReplacedSessions and its StartSession (SkipsReplacedSessions) handle them.
//
// A browser sends requests together: a form pressed twice, the login page's
// own requests while the password form signs in. Signing in, stepping up and
// signing out everywhere else give the session a new ID and destroy the old
// one. A request that came with the old ID and finishes later would save its
// copy of the session under that ID again and send the browser its cookie,
// putting the browser back in the session from before: signed out, with the
// record the first request moved it to left open and listed until it idles
// out. Laravel for Go saves the session at the end of every request, whatever it
// did, as Laravel does.
//
// So the ID the browser sent is remembered when it's replaced, in the
// default cache store, hashed, for five minutes (replacedRememberFor), with
// when, whether Keyring replaced it, and whether the request replacing it
// still runs. A request sent with it while that request runs, or within 10
// seconds of its answer (replacedSentWithin), doesn't save the session or
// send the session's cookie, its XSRF-TOKEN or the remember cookie, so the
// browser keeps the new ID, and a remember cookie doesn't sign it in. One
// sent later, by a browser that never got the new cookie, starts on a fresh,
// empty session. An ID changed without Keyring, by the application's own
// Regenerate or auth.Login, is remembered as that request ends.
//
// Laravel for Go's StartSession is the framework's, and a package can't stand
// in for it as the PHP package's does for Laravel's, so Keyring works around
// it in the web group (watchSessionStart): noteSessionStart before the
// session lock notes when the request arrived and takes the cookies off a
// request that isn't saved; StartSession keeps its place, with its store
// wrapped (skippingStore) so a request that isn't saved writes and destroys
// nothing; and lookUpReplacedSession, just inside it, looks the ID up as the
// session starts and decides, once the rest of the request is done, whether
// it's saved.
//
// Where Laravel for Go differs from PHP:
//
//   - Laravel for Go's ValidateCSRFToken lets a request through on its
//     Sec-Fetch-Site header alone, where Laravel's checks the session's token.
//     A request whose session was destroyed on its way, or emptied as one
//     sent too late, holds no token the session knows, so in PHP its form
//     posts get a 419, and with a session store a second press of the sign
//     in button can't sign in a second time. Keyring takes Sec-Fetch-Site
//     off such a request so the token decides, as in PHP: it gets
//     ValidateCSRFToken's 403 with X-CSRF-Error: token-mismatch. With
//     ValidateCSRFToken{OriginOnly: true}, which checks nothing but that
//     header, a request without it is refused with a plain 403 instead.
//     With the cookie driver the second press carries a whole copy of the
//     guest session, token and all, and nothing destroyed it on its way, so
//     it can still sign in a second time, as in PHP.
//   - A web.Response has no way to take a cookie off. Middleware may replace
//     the cookies Response.Cookies returns in place, so Keyring replaces each
//     one it takes off with a cookie with no name, which net/http never
//     writes. A Response.WithoutCookieSet(name), or Cookies a middleware may
//     shorten, would make that plain.
//   - Laravel for Go has no logoutCurrentDevice, so a copy of a cookie session
//     that is signed out on its way (its record ended under it) is signed
//     out as any session that ended is (signOutThisBrowser): emptied
//     without auth.Logout, which would give the user a new remember token
//     and sign out their other remembered browsers. Its answer isn't kept,
//     so nothing of the guard's is written.
//   - The PHP package keeps the IDs in the rate limiter's store
//     (cache.limiter). Laravel for Go has no store of its own for that, so they go
//     in the default cache store, as Keyring's rate limits and session lock
//     do, which every server has to share.
//   - A store that's down is reported once per request rather than once a
//     minute per process, and the session saved as Laravel for Go would save it.
//   - Only the web group's StartSession is covered, where Laravel for Go starts
//     the session, with the store it was given when Keyring registered. An
//     application with a session store of its own registers it by name
//     (laravel.Options.SessionStores, or a package's
//     Registrar.SessionStore) and names it in SESSION_DRIVER, which is
//     covered. One that replaces the web group's StartSession with one
//     holding its store (m.Web.Replace(middleware.StartSession{Store: ...})
//     in laravel.Options.Middleware) keeps the session lock and the
//     remembered IDs, but Keyring can't wrap that store, so a request sent
//     alongside still writes and destroys its session: that's reported
//     once (errStoreUnwatched). A StartSession the application adds to the
//     API group, or lists on a route, isn't covered, and isn't warned
//     about: Laravel for Go runs a package's middleware changes before the
//     application's (laravel.go, newMiddleware), so Keyring never sees it. A StartSession that took a hook around its
//     load and save, or a middleware change a package could run after the
//     application's, would let Keyring cover it, and stand in for the store
//     wrapping and the cookies taken off below. A default cache store that's
//     one process's alone, the memory store, is warned about once a process
//     (warnOfPerProcessCache), as the PHP package warns of an array store.

// How long a replaced ID is remembered (REMEMBER_FOR), how long after the
// request that replaced it answered a request sent with it still counts as
// one sent before then (SENT_WITHIN), and how long a record Keyring opened
// counts as open at most, in case the request that opened it never closes
// it (OPEN_FOR): the PHP package's ReplacedSessions constants.
const (
	replacedRememberFor = 300 * time.Second
	replacedSentWithin  = 10
	replacedOpenFor     = 60
)

// replacedRecord is what the cache keeps for a replaced ID, as the PHP
// package writes it: when it was replaced, or closed, in Unix seconds,
// whether Keyring replaced it, whether the request that did still runs, and
// the nonce that says which request wrote it.
type replacedRecord struct {
	At      int64  `json:"at"`
	Keyring bool   `json:"keyring"`
	Open    bool   `json:"open"`
	Nonce   string `json:"nonce"`
}

// notedReplacement is what a request noted of an ID it remembered: whether
// it was the first to, and what it wrote.
type notedReplacement struct {
	first  bool
	record replacedRecord
}

// overlap is what Keyring notes of a request whose session it watches, as
// the PHP package's request attributes do. noteSessionStart puts one on the
// request's context, before StartSession, so the store StartSession saves
// through sees it too.
type overlap struct {
	mu sync.Mutex
	// started is when the request arrived, before it waited for the session
	// lock, in Unix seconds.
	started int64
	// sent is the session ID the browser sent, as the session started with
	// it or with a new one in its place, the store having nothing under it,
	// or "".
	sent string
	// startedAs is the ID the session started with: sent, or the new one
	// StartSession gave in its place when the store had nothing under sent.
	startedAs string
	// signedIn is whether someone was signed in as the session started.
	signedIn bool
	// found is the record of the sent ID as the session started, if it had
	// been replaced.
	found *replacedRecord
	// stored is, for each ID the session store was asked for, whether it
	// had a session under it.
	stored map[string]bool
	// replaced are the IDs this request remembered.
	replaced map[string]notedReplacement
	// skipped is whether the session isn't saved.
	skipped bool
	// reported is whether a store that's down has been reported.
	reported bool
}

type overlapKey struct{}

// overlapOf is the request's overlap, or nil where Keyring doesn't watch its
// session.
func overlapOf(ctx context.Context) *overlap {
	o, _ := ctx.Value(overlapKey{}).(*overlap)

	return o
}

// isSkipped reports whether the request's session isn't saved.
func (o *overlap) isSkipped() bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.skipped
}

// noteStored notes whether the session store had a session under id.
func (o *overlap) noteStored(id string, found bool) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.stored == nil {
		o.stored = map[string]bool{}
	}
	o.stored[id] = found
}

// askedFor reports whether the session store was asked for id.
func (o *overlap) askedFor(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	_, asked := o.stored[id]

	return asked
}

// storedNothing reports whether the session store was asked for id and had
// no session under it: it was destroyed, or never was.
func (o *overlap) storedNothing(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	found, asked := o.stored[id]

	return asked && !found
}

// noteSessionStart notes when a request arrived, ahead of the session lock,
// and takes off the cookies of one whose session isn't saved: the session's,
// its XSRF-TOKEN and the remember cookie, any of which would put the browser
// back in the session from before.
type noteSessionStart struct {
	// rememberCookie is Sessions.RememberCookie.
	rememberCookie string
}

func (n noteSessionStart) Handle(r *web.Request, next web.Next) *web.Response {
	o := &overlap{started: unixNow(r)}
	res := next(r.WithContext(context.WithValue(r.Context(), overlapKey{}, o)))
	if o.isSkipped() {
		takeOffCookies(res, sessionCookies(r, n.rememberCookie))
	}

	return res
}

// sessionCookies are the cookies an answer to a request sent with a replaced
// session mustn't give the browser, as the PHP package's
// ReplacedSessions::cookies(): the session's own, its XSRF-TOKEN,
// auth.Session's remember cookie, and Keyring's (named by configured,
// Sessions.RememberCookie), under today's name and the one from before the
// application was served over HTTPS.
func sessionCookies(r *web.Request, configured string) []string {
	cfg := config.From(r)
	keyrings := keyringRememberCookie(cfg, configured)

	return slices.Compact([]string{cfg.Session.Cookie, "XSRF-TOKEN", rememberCookie, keyrings, unprefixed(keyrings)})
}

// rememberCookie is auth.Session's remember cookie, which package auth
// keeps unexported.
const rememberCookie = "remember_web"

// takeOffCookies takes the cookies named off res. A web.Response can't drop
// a cookie, but its middleware may replace those Cookies returns in place,
// so each is replaced with a cookie with no name, which net/http doesn't
// write.
func takeOffCookies(res *web.Response, names []string) {
	cookies := res.Cookies()
	for i, c := range cookies {
		if c != nil && slices.Contains(names, c.Name) {
			cookies[i] = &http.Cookie{}
		}
	}
}

// lookUpReplacedSession runs just inside StartSession. As the session
// starts, it looks up the ID the browser sent: one replaced a few seconds or
// more before the request arrived, by a browser that never got the new one,
// is given a fresh, empty session; one replaced just before, or while it
// ran, isn't saved, and a remember cookie doesn't sign it in. Once the rest
// of the request is done, it decides whether the session is saved
// (shouldSave), and remembers an ID that changed without Keyring.
type lookUpReplacedSession struct {
	// unwatched is whether a StartSession whose store Keyring didn't wrap
	// has been reported, once for the application.
	unwatched *atomic.Bool
	// storeless is whether the web group's StartSession had no store when
	// Keyring wrapped it: the cookie driver, unless the application put one
	// of its own with a store in its place.
	storeless bool
}

// errStoreUnwatched is reported once when the web group's StartSession
// reads sessions through a store Keyring didn't wrap.
var errStoreUnwatched = errors.New("keyring: the web group's StartSession reads sessions through a store Keyring didn't wrap, so a request sent before its session got a new ID can still save that session again: register the store by name (laravel.Options.SessionStores, or Registrar.SessionStore) and name it in SESSION_DRIVER, rather than replacing StartSession")

func (l lookUpReplacedSession) Handle(r *web.Request, next web.Next) *web.Response {
	o := overlapOf(r)
	if o == nil || !r.HasSession() {
		return next(r)
	}

	s := r.Session()
	// StartSession gives a new ID in place of one the store has nothing
	// under, destroyed on its way or never there, where Laravel's adopts it
	// with an empty session: that ID is still the one the browser sent,
	// looked up as replaced. A store of the application's own, which
	// Keyring didn't wrap, is never seen asked, but a plain ID is only
	// refused when it has nothing under it. The cookie driver refuses a
	// plain ID too, one left from a store the application kept sessions in
	// before SESSION_DRIVER became cookie, without a store to ask, so with
	// no store of Keyring's to see asked, a plain ID it refused is taken as
	// the cookie driver's. One StartSession refused for any other reason,
	// such as one that isn't an ID, is no one's.
	cookie := sessionIDOf(r)
	sent := cookie.id
	gotNew := sent != s.ID()
	if gotNew && !o.storedNothing(sent) && (!cookie.plain || l.storeless || o.askedFor(sent)) {
		sent = ""
	}

	// StartSession with a store reads the ID the cookie holds, through
	// skippingStore. One that didn't was put in the web group after
	// Keyring wrapped it, with a store of the application's own.
	if cookie.plain && sent != "" && !o.askedFor(sent) && l.unwatched != nil && l.unwatched.CompareAndSwap(false, true) {
		laravel.Report(r, errStoreUnwatched)
	}

	o.mu.Lock()
	o.sent = sent
	o.startedAs = s.ID()
	o.signedIn = s.Has(session.UserIDKey)
	o.mu.Unlock()

	if sent != "" {
		if found := findReplaced(r, o, sent); found != nil {
			o.mu.Lock()
			o.found = found
			o.mu.Unlock()

			if sentBefore(r, o, *found) {
				// Its session was destroyed on its way, or is a copy that
				// will be saved nowhere: a remember cookie mustn't sign it
				// in under an ID of its own.
				ignoreRememberCookie(r)
				// Destroyed on its way, it holds no token of the session's.
				if gotNew {
					checkTheToken(r)
				}
			} else {
				// Sent later, by a browser that never got the new ID: a
				// fresh, empty session, so nothing the old one held comes
				// back, the browser's own copy of a cookie session
				// included. Invalidate gives it a new CSRF token too.
				s.Invalidate()
				checkTheToken(r)
			}
		}
	}

	res := next(r)

	if !shouldSave(r, o) {
		o.mu.Lock()
		o.skipped = true
		o.mu.Unlock()
	}

	return res
}

// ignoreRememberCookie keeps auth.Session's remember cookie from signing
// the request in.
func ignoreRememberCookie(r *web.Request) {
	r.SetCookies(slices.DeleteFunc(slices.Clone(r.Cookies()), func(c *http.Cookie) bool {
		return c.Name == rememberCookie
	}))
}

// checkTheToken has ValidateCSRFToken check the request's CSRF token rather
// than let it through on Sec-Fetch-Site, which Laravel's check doesn't look
// at: the session the request started with isn't the one its token came
// from, so a form post or a sign in sent with it fails as a token
// mismatch (a 403 with X-CSRF-Error: token-mismatch), as it does in PHP
// with a 419. ValidateCSRFToken{OriginOnly: true} checks nothing but that
// header, so it refuses such a request with a plain 403 instead.
func checkTheToken(r *web.Request) {
	r.Header.Del("Sec-Fetch-Site")
}

// shouldSave decides, last, whether the request's session is saved, as the
// PHP package's SkipsReplacedSessions::shouldSave().
func shouldSave(r *web.Request, o *overlap) bool {
	// Another request hands the browser its session. Its answer may reach
	// the browser first, so this one's cookies would replace it.
	if impersonationLeft(r) {
		return false
	}

	o.mu.Lock()
	sent, startedAs, signedIn := o.sent, o.startedAs, o.signedIn
	o.mu.Unlock()
	if sent == "" {
		return true
	}
	current := r.Session().ID()

	// An ID changed without Keyring. One Keyring replaced is remembered
	// already.
	if current != startedAs {
		rememberReplaced(r, o, sent, false)
	}

	// This request replaced it.
	if settleReplaced(r, o, sent, current) {
		return true
	}

	// Looked up again: a rotation that failed may have forgotten it since.
	found := findReplaced(r, o, sent)
	if found == nil {
		return true
	}

	// Replaced by another request: never saved under the old ID again, or
	// as the new one StartSession gave in its place.
	if current == startedAs {
		return false
	}

	// A new ID of its own, which nothing else has. Unless Keyring replaced
	// the session from under a signed-in copy, which then signed itself
	// out, say, which would sign the browser out.
	return !(found.Keyring && signedIn && sentBefore(r, o, *found))
}

// sentBefore reports whether the request was sent before its session ID
// was replaced, as the record says: while the request replacing it still
// runs, or within a few seconds of its answer.
func sentBefore(ctx context.Context, o *overlap, replaced replacedRecord) bool {
	if o.started == 0 {
		return false
	}

	return replaced.Open && unixNow(ctx) < replaced.At+replacedOpenFor || o.started < replaced.At+replacedSentWithin
}

// replaceSession remembers the ID the browser sent with this request as
// replaced by Keyring, ahead of anything that gives the session a new ID,
// so no request can find the session gone without finding it remembered,
// as the PHP package's ReplacedSessions::replace(). The session may have had
// another since, but no other request knows that one.
func replaceSession(r *web.Request) {
	o := overlapOf(r)
	if o == nil {
		return
	}

	o.mu.Lock()
	sent := o.sent
	o.mu.Unlock()
	if sent != "" {
		rememberReplaced(r, o, sent, true)
	}
}

// regenerateSession gives the session a new ID and token, as Regenerate
// does, remembering the ID the browser sent first.
func regenerateSession(r *web.Request) {
	replaceSession(r)
	r.Session().Regenerate()
}

// rememberReplaced remembers id as replaced, once for the request. The
// first request to remember an ID is the one that replaced it. Any other
// that tries later, such as one sent alongside that signs the browser out
// again, came with a session that had already been replaced. Keyring's are
// open until the request that replaced the ID answers (settleReplaced); one
// the application made is remembered as its request answers, so it's closed
// from the start.
func rememberReplaced(ctx context.Context, o *overlap, id string, byKeyring bool) {
	o.mu.Lock()
	_, done := o.replaced[id]
	o.mu.Unlock()
	if done {
		return
	}

	record := replacedRecord{At: unixNow(ctx), Keyring: byKeyring, Open: byKeyring, Nonce: newNonce()}
	first, err := cache.Add(ctx, replacedKey(id), record, replacedRememberFor)
	if err != nil {
		reportStore(ctx, o, err)
	}

	o.mu.Lock()
	if o.replaced == nil {
		o.replaced = map[string]notedReplacement{}
	}
	o.replaced[id] = notedReplacement{first: first && err == nil, record: record}
	o.mu.Unlock()
}

// settleReplaced reports, as the request ends, whether it was the one that
// replaced id, which is current now. If it was, the record is closed: the
// few seconds a request sent alongside counts as such run from now, as its
// answer leaves with the new cookie. One that ran out while the request did
// is written again, closed. An ID it remembered that didn't change after
// all stays remembered, closed, and the request isn't saved: another may
// have destroyed that session meanwhile. A record written since by another
// request is left alone. A record this request wrote counts as its own even
// when the store didn't say it was written: its nonce says whose it is.
func settleReplaced(ctx context.Context, o *overlap, id, current string) bool {
	o.mu.Lock()
	noted, ok := o.replaced[id]
	o.mu.Unlock()
	if !ok {
		return false
	}

	key := replacedKey(id)
	stored, present := readReplaced(ctx, o, key)
	ours := present && stored.Nonce == noted.record.Nonce
	if !noted.first && !ours {
		return false
	}

	record := replacedRecord{At: unixNow(ctx), Keyring: noted.record.Keyring, Open: false, Nonce: noted.record.Nonce}

	if current == id {
		if ours {
			if err := cache.Put(ctx, key, record, replacedRememberFor); err != nil {
				reportStore(ctx, o, err)
			}
		}

		return false
	}

	switch {
	case !present:
		if _, err := cache.Add(ctx, key, record, replacedRememberFor); err != nil {
			reportStore(ctx, o, err)
		}
	case ours && stored.Open:
		if err := cache.Put(ctx, key, record, replacedRememberFor); err != nil {
			reportStore(ctx, o, err)
		}
	}

	return true
}

// findReplaced is the record of id, if it was replaced in the last few
// minutes, or nil. A store that's down is reported, and the session saved
// as Laravel for Go would save it.
func findReplaced(ctx context.Context, o *overlap, id string) *replacedRecord {
	record, present := readReplaced(ctx, o, replacedKey(id))
	if !present {
		return nil
	}

	return &record
}

// readReplaced reads the record under key. Anything there that isn't one,
// with when it was replaced, is no record.
func readReplaced(ctx context.Context, o *overlap, key string) (replacedRecord, bool) {
	raw, found, err := cache.Get[jsontext.Value](ctx, key)
	if err != nil {
		reportStore(ctx, o, err)

		return replacedRecord{}, false
	}
	if !found {
		return replacedRecord{}, false
	}

	var read struct {
		At      *int64 `json:"at"`
		Keyring bool   `json:"keyring"`
		Open    bool   `json:"open"`
		Nonce   string `json:"nonce"`
	}
	if json.Unmarshal(raw, &read) != nil || read.At == nil {
		return replacedRecord{}, false
	}

	return replacedRecord{At: *read.At, Keyring: read.Keyring, Open: read.Open, Nonce: read.Nonce}, true
}

// reportStore reports a cache store that's down, once for the request.
func reportStore(ctx context.Context, o *overlap, err error) {
	o.mu.Lock()
	reported := o.reported
	o.reported = true
	o.mu.Unlock()

	if !reported {
		laravel.Report(ctx, fmt.Errorf("keyring: the replaced session IDs couldn't be read or written, so sessions are saved as Laravel for Go saves them: %w", err))
	}
}

// replacedKey is the cache key of a replaced ID, as the PHP package's:
// hashed, so the cache holds no session IDs.
func replacedKey(id string) string {
	sum := sha256.Sum256([]byte(id))

	return "keyring:replaced-session:" + hex.EncodeToString(sum[:])
}

// newNonce is 16 hex characters, as the PHP package's bin2hex(random_bytes(8)).
func newNonce() string {
	var b [8]byte
	_, _ = rand.Read(b[:])

	return hex.EncodeToString(b[:])
}

// skippingStore is the session store StartSession saves through, which
// writes and destroys nothing for a request whose session isn't saved, and
// notes, for each session asked for, whether it had one.
type skippingStore struct {
	session.Store
}

func (s skippingStore) Read(ctx context.Context, id string) ([]byte, error) {
	payload, err := s.Store.Read(ctx, id)
	if o := overlapOf(ctx); o != nil && err == nil {
		o.noteStored(id, payload != nil)
	}

	return payload, err
}

func (s skippingStore) Write(ctx context.Context, id string, payload []byte, write session.Write) error {
	if skipping(ctx) {
		return nil
	}

	return s.Store.Write(ctx, id, payload, write)
}

func (s skippingStore) Destroy(ctx context.Context, id string) error {
	// One that left the browser's session to another request still ends
	// the session it was sent with, as it would have saved: its old ID.
	if skipping(ctx) && !impersonationLeft(ctx) {
		return nil
	}

	return s.Store.Destroy(ctx, id)
}

// DestroyOthers passes on to the store, if it ends a user's other sessions.
func (s skippingStore) DestroyOthers(ctx context.Context, userID, except string) error {
	sessions, ok := s.Store.(session.UserSessions)
	if !ok || skipping(ctx) {
		return nil
	}

	return sessions.DestroyOthers(ctx, userID, except)
}

// CollectGarbage passes on to the store, if it collects garbage.
func (s skippingStore) CollectGarbage(ctx context.Context) error {
	collector, ok := s.Store.(session.GarbageCollector)
	if !ok {
		return nil
	}

	return collector.CollectGarbage(ctx)
}

// skipping reports whether the request's session isn't saved.
func skipping(ctx context.Context) bool {
	o := overlapOf(ctx)

	return o != nil && o.isSkipped()
}

// watchSessionStart wraps the web group's StartSession, if it has one, for
// requests that overlap a new session ID: noteSessionStart before it, then
// where the session lock goes, StartSession's store
// wrapped (a cookie session has none: not sending its cookie is not saving
// it), and lookUpReplacedSession just after it. It reports where
// StartSession now is, or -1.
func watchSessionStart(stack *web.Stack, rememberCookie string) int {
	at := slices.IndexFunc(*stack, startsSession)
	if at < 0 {
		return -1
	}

	storeless := false
	switch start := (*stack)[at].(type) {
	case middleware.StartSession:
		storeless = start.Store == nil
		if !storeless {
			start.Store = skippingStore{start.Store}
		}
		(*stack)[at] = start
	case *middleware.StartSession:
		wrapped := *start
		storeless = wrapped.Store == nil
		if !storeless {
			wrapped.Store = skippingStore{wrapped.Store}
		}
		(*stack)[at] = &wrapped
	}

	*stack = slices.Insert(*stack, at+1, web.Middleware(lookUpReplacedSession{unwatched: &atomic.Bool{}, storeless: storeless}))
	*stack = slices.Insert(*stack, at, web.Middleware(noteSessionStart{rememberCookie: rememberCookie}))

	return at + 1
}

// startsSession reports whether m is Laravel for Go's StartSession.
func startsSession(m web.Middleware) bool {
	switch m.(type) {
	case middleware.StartSession, *middleware.StartSession:
		return true
	}

	return false
}
