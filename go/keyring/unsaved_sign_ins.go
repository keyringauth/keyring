package keyring

import (
	"context"
	"net/http"
	"slices"
	"sync"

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
// StartSession to see that, next to the session lock, in the web group.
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

	// A panic is a 5xx too, once something above it answers it.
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
// StartSession attaches once it has saved the session. Laravel Go saves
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

// endUnsaved ends the record the request's sign in noted, if it noted one,
// as revoked, and announces it.
func endUnsaved(ctx context.Context, note *signInNote) {
	note.mu.Lock()
	id := note.id
	note.id = ""
	note.mu.Unlock()

	if id == "" {
		return
	}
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

// placeEndUnsavedSignIns puts endUnsavedSignIns just ahead of the session
// lock (placeSessionLock), which runs ahead of StartSession, so it sees a
// session that couldn't be saved.
func placeEndUnsavedSignIns(stack *web.Stack) {
	at := slices.IndexFunc(*stack, func(m web.Middleware) bool {
		_, locks := m.(sessionLock)

		return locks
	})
	if at < 0 {
		at = slices.IndexFunc(*stack, startsSession)
	}
	if at < 0 {
		at = 0
	}

	*stack = slices.Insert(*stack, at, web.Middleware(endUnsavedSignIns{}))
}
