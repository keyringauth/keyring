package keyring

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/middleware"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// Bearer session tokens ([Features.BearerTokens]), as the PHP package's
// BearerTokens: the session cookie, carried in a header by a client that
// can't keep cookies, such as a frontend on another site or a mobile app.
//
// A token is the session's ID, encrypted with the application's key, so it
// names the same session a cookie would, and everything Keyring does with
// sessions works on it as it is: the registry record, rotating the ID,
// signing out, the replaced IDs and the session lock. The server keeps
// nothing new.
//
// bearerSessions, just inside EncryptCookies in the web group, reads the
// token from the Authorization header alone, never the query string, the
// body or a cookie, and stands its ID in for the session cookie, which
// StartSession, the session lock and the replaced IDs all read. The answer
// carries no session cookies, and a new token whenever the session it
// leaves has a new ID. bearerCSRF, just inside StartSession, passes
// ValidateCSRFToken, as the PHP package sets X-CSRF-TOKEN.

const (
	// bearerAsk is the request header a client without a token yet sends,
	// as "Keyring-Session: bearer", to be given one.
	bearerAsk = "Keyring-Session"
	// bearerHeader is the response header a new token comes back in.
	bearerHeader = "Keyring-Session-Token"
	// bearerPrefix is what every token's plaintext starts with, so nothing
	// else Keyring or the application encrypts is taken for one.
	bearerPrefix = "keyring-bearer|"
)

// bearerToken is the PHP package's pattern for the Authorization header.
var bearerToken = regexp.MustCompile(`(?i)^Bearer +(\S+)\s*$`)

// errBearerCookieDriver is the error for a bearer request where sessions
// are kept in their cookie.
var errBearerCookieDriver = errors.New("keyring: bearer session tokens need a session driver that keeps sessions on the server: the cookie driver keeps them in the cookie a bearer client doesn't send. Set SESSION_DRIVER to database, redis or another server-side store")

// bearerKey marks a request that came with a token or asked for one.
type bearerKey struct{}

// carriesBearer reports whether the request came with a bearer token or
// asked for one, as the PHP package's BearerTokens::carries().
func carriesBearer(ctx context.Context) bool {
	carries, _ := ctx.Value(bearerKey{}).(bool)

	return carries
}

// bearerTokenOf is the token in the Authorization header, the only place one is
// read from, or "".
func bearerTokenOf(r *web.Request) string {
	if found := bearerToken.FindStringSubmatch(r.Header.Get("Authorization")); found != nil {
		return found[1]
	}

	return ""
}

// wantsBearer reports whether the request came with a token or asked for
// one.
func wantsBearer(r *web.Request, token string) bool {
	return token != "" || strings.EqualFold(r.Header.Get(bearerAsk), "bearer")
}

// issueBearer is the token for a session ID.
func issueBearer(encrypter *crypt.Encrypter, id string) string {
	return encrypter.EncryptString(bearerPrefix + id)
}

// sessionIDOfToken is the session ID a token names, or "" for one that
// isn't the application's, under its key or a previous one.
func sessionIDOfToken(encrypter *crypt.Encrypter, token string) string {
	plain, err := encrypter.DecryptString(token)
	if err != nil {
		return ""
	}
	id, ok := strings.CutPrefix(plain, bearerPrefix)
	if !ok || !session.ValidID(id) {
		return ""
	}

	return id
}

// bearerSessions puts the session a token names where StartSession looks
// for the session cookie, and takes away the request's own cookies that
// would put it in another session: the session's, its XSRF-TOKEN and both
// "remember me" cookies. The device cookie stays, so a client that keeps
// cookies keeps device trust. A token that isn't one of the application's
// leaves no session ID, and StartSession starts a new session, as for a
// browser with no cookie.
//
// On the way out it takes the same cookies off the answer, queued ones
// too, and gives the client a new token when the session the answer leaves
// has a new ID and was saved. A session the replaced IDs left unsaved has
// its cookie taken off by then (noteSessionStart), so it gets none.
type bearerSessions struct {
	// rememberCookie is Sessions.RememberCookie.
	rememberCookie string
	// cookieSessions is whether the web group's StartSession keeps
	// sessions in their cookie.
	cookieSessions bool
}

func (b bearerSessions) Handle(r *web.Request, next web.Next) *web.Response {
	token := bearerTokenOf(r)
	if !wantsBearer(r, token) {
		return next(r)
	}
	if b.cookieSessions {
		return web.Fail(errBearerCookieDriver)
	}
	encrypter, err := crypt.From(r)
	if err != nil {
		return web.Fail(err)
	}

	name := config.From(r).Session.Cookie
	cookies := bearerCookies(r, b.rememberCookie)
	kept := slices.DeleteFunc(slices.Clone(r.Cookies()), func(c *http.Cookie) bool {
		return slices.Contains(cookies, c.Name)
	})
	sent := ""
	if token != "" {
		sent = sessionIDOfToken(encrypter, token)
	}
	if sent != "" {
		kept = append(kept, &http.Cookie{Name: name, Value: sent})
	}
	r = r.WithContext(context.WithValue(r.Context(), bearerKey{}, true))
	r.SetCookies(kept)

	res := next(r)

	saved := savedSessionID(res, name)
	takeOffCookies(res, cookies)
	if saved != "" && saved != sent {
		res.WithHeader(bearerHeader, issueBearer(encrypter, saved)).WithHeader("Cache-Control", "no-store, private")
	}

	return res
}

// bearerCookies are the cookies a bearer request ignores and its answer
// never sets: those an answer to a request sent with a replaced session
// mustn't give the browser (sessionCookies), each under the name it had
// before the application was served over HTTPS too.
func bearerCookies(r *web.Request, rememberCookie string) []string {
	names := sessionCookies(r, rememberCookie)
	for _, name := range names {
		names = append(names, unprefixed(name))
	}
	slices.Sort(names)

	return slices.Compact(names)
}

// savedSessionID is the session ID StartSession saved and set the cookie
// of on res, or "".
func savedSessionID(res *web.Response, name string) string {
	for _, c := range res.Cookies() {
		if c != nil && c.Name == name && c.MaxAge >= 0 && session.ValidID(c.Value) {
			return c.Value
		}
	}

	return ""
}

// bearerCSRF passes ValidateCSRFToken for a bearer request, as the PHP
// package sets X-CSRF-TOKEN to the session's token once the session has
// started: the request proved the session with its token, and a browser
// can't add Authorization or Keyring-Session to another site's request
// without asking first (CORS). It runs just inside StartSession, after the
// replaced IDs, which may give the session a new token.
type bearerCSRF struct{}

func (bearerCSRF) Handle(r *web.Request, next web.Next) *web.Response {
	if carriesBearer(r) && r.HasSession() {
		r.Header.Set("X-CSRF-TOKEN", r.Session().Token())
	}

	return next(r)
}

// placeBearerTokens puts bearerSessions in the web group just inside
// EncryptCookies, ahead of everything else Keyring places there, so they
// read the token's session as the session cookie, and bearerCSRF just
// inside StartSession and what looks up the replaced IDs. Whether
// StartSession keeps sessions in their cookie is read from the group as
// Keyring sees it: an application that replaces it later, in its own
// middleware change, isn't seen.
func placeBearerTokens(stack *web.Stack, rememberCookie string) {
	cookieSessions := false
	if at := slices.IndexFunc(*stack, startsSession); at >= 0 {
		switch start := (*stack)[at].(type) {
		case middleware.StartSession:
			cookieSessions = start.Store == nil
		case *middleware.StartSession:
			cookieSessions = start.Store == nil
		}
		at++
		if at < len(*stack) {
			if _, looksUp := (*stack)[at].(lookUpReplacedSession); looksUp {
				at++
			}
		}
		*stack = slices.Insert(*stack, at, web.Middleware(bearerCSRF{}))
	}

	at := slices.IndexFunc(*stack, func(m web.Middleware) bool {
		switch m.(type) {
		case middleware.EncryptCookies, *middleware.EncryptCookies:
			return true
		}

		return false
	}) + 1
	*stack = slices.Insert(*stack, at, web.Middleware(bearerSessions{rememberCookie: rememberCookie, cookieSessions: cookieSessions}))
}
