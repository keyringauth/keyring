package keyring

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"
)

// endUnsavedSignIns ends a sign in's record when the request fails after it
// was written without its session being saved, as when the session store
// can't be written, as the Rust crate's EndUnsavedSignIns does (the PHP
// package has none). The session is saved after the handler returns, and
// a session that wasn't saved never reaches the browser, so the record
// would otherwise be left listed with nobody on it. It runs ahead of
// StartSession to see that, ahead of noteSessionStart and the session lock,
// in the web group (placeEndUnsavedSignIns).
// A 5xx whose session was saved (savesSession) ends nothing, where the
// crate ends the record on any 5xx.
//
// What it ends is the record a sign in Keyring completed started, or the
// one a confirm, a change of password or sign-in methods, or a sign out
// everywhere else moved the session to (rotateSession), as the Rust crate
// notes them. "Remember me" bringing a session back isn't noted, as in
// the crate: the page the browser came back to may fail for reasons of its
// own, and a session that isn't saved leaves the browser with the cookie
// it came with, which finds the record as the one its record moved on to.
// Nor is a sign in of the application's own (auth.Login), which
// AuthenticateSession records once the handler is done.
type endUnsavedSignIns struct{}

// signInNote is where a request's sign in notes the record it wrote.
type signInNote struct {
	mu sync.Mutex
	id string
}

type signInNoteKey struct{}

func (endUnsavedSignIns) Handle(r *web.Request, next web.Next) (res *web.Response) {
	note := &signInNote{}
	r = r.WithContext(context.WithValue(r.Context(), signInNoteKey{}, note))

	// A panic is a 5xx too, once something above it answers it. Laravel for Go
	// answers a handler's or a middleware's panic with a 500 in the layer
	// it happens in (Handler.Respond), so StartSession saves the session as
	// for any 5xx and the status below decides: this is only for a panic
	// that gets past that.
	defer func() {
		if p := recover(); p != nil {
			endUnsaved(r, note)
			panic(p)
		}
	}()

	res = next(r)
	if res != nil && res.Status >= 500 && !savesSession(r, res) {
		endUnsaved(r, note)
	}

	return res
}

// savesSession reports whether res carries the session's cookie, which
// StartSession attaches once it has saved the session. Laravel for Go saves
// the session whatever the handler answered, so a 5xx from a change that
// moved the session and then failed (signing out the others part way,
// say) still leaves the browser on its new record, where the Rust crate's
// framework doesn't save it: only a session that couldn't be saved, or a
// panic, leaves its record with nobody on it.
func savesSession(r *web.Request, res *web.Response) bool {
	name := config.From(r).Session.Cookie

	return slices.ContainsFunc(res.Cookies(), func(c *http.Cookie) bool {
		return c.Name == name && c.MaxAge >= 0
	})
}

// endUnsavedFor is how long ending an unsaved sign in's record, and
// announcing it, may take.
const endUnsavedFor = 10 * time.Second

// endUnsaved ends the record the request's sign in noted, if it noted one,
// as revoked, and announces it. Not on the request's context, which a
// client that hung up has cancelled, and which would leave the record
// open: on one that isn't cancelled with it, for a short while.
func endUnsaved(ctx context.Context, note *signInNote) {
	note.mu.Lock()
	id := note.id
	note.id = ""
	note.mu.Unlock()

	if id == "" {
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endUnsavedFor)
	defer cancel()
	if _, err := endSession(ctx, id, reasonRevoked, unixNow(ctx)); err != nil {
		laravel.Report(ctx, err)
	}
}

// noteSignInRecord notes the record a sign in wrote, or moved the session
// to, for endUnsavedSignIns to end if the request then fails.
func noteSignInRecord(ctx context.Context, id string) {
	if note, ok := ctx.Value(signInNoteKey{}).(*signInNote); ok {
		note.mu.Lock()
		note.id = id
		note.mu.Unlock()
	}
}

// placeEndUnsavedSignIns puts endUnsavedSignIns just ahead of
// noteSessionStart, with overlapping requests on, or else of the session
// lock (placeSessionLock), both of which run ahead of StartSession, so it
// sees a session that couldn't be saved. Ahead of noteSessionStart, it sees
// the answer once the cookies of a session the overlap left unsaved are
// taken off, which leaves that session's record with nobody on it too.
func placeEndUnsavedSignIns(stack *web.Stack) {
	at := slices.IndexFunc(*stack, func(m web.Middleware) bool {
		_, notes := m.(noteSessionStart)

		return notes
	})
	if at < 0 {
		at = slices.IndexFunc(*stack, func(m web.Middleware) bool {
			_, locks := m.(sessionLock)

			return locks
		})
	}
	if at < 0 {
		at = slices.IndexFunc(*stack, startsSession)
	}
	if at < 0 {
		at = 0
	}

	*stack = slices.Insert(*stack, at, web.Middleware(endUnsavedSignIns{}))
}
