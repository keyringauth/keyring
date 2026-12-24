package keyring

import (
	"context"
	"crypto/hmac"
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
// A token is the session's ID, signed with a key derived from the
// application's (the keyed hash's "bearer-tokens" purpose) and encrypted
// with it, so it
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
// ValidateCSRFToken, with OriginOnly too, as the PHP package does.
//
// An Authorization header that holds no token of the application's, such
// as a gateway's JWT, leaves the request alone: its cookies, the CSRF check
// and its answer are a cookie request's, unless it also asks for a token
// with "Keyring-Session: bearer".

const (
	// bearerAsk is the request header a client without a token yet sends,
	// as "Keyring-Session: bearer", to be given one.
	bearerAsk = "Keyring-Session"
	// bearerHeader is the response header a new token comes back in.
	bearerHeader = "Keyring-Session-Token"
	// bearerPurpose is the keyed hash's purpose a token's ID is signed
	// for, as the PHP package's KeyedHash::BEARER_TOKENS.
	bearerPurpose = "bearer-tokens"
)

// bearerToken is the PHP package's pattern for the Authorization header.
var bearerToken = regexp.MustCompile(`(?i)^Bearer +(\S+)\s*$`)

// errBearerCookieDriver is the error for a bearer request where sessions
// are kept in their cookie.
var errBearerCookieDriver = errors.New("keyring: bearer session tokens need a session driver that keeps sessions on the server: the cookie driver keeps them in the cookie a bearer client doesn't send. Set SESSION_DRIVER to database, redis or another server-side store")

// bearerKey marks a request that came with one of the application's
// tokens or asked for one.
type bearerKey struct{}

// carriesBearer reports whether the request came with one of the
// application's bearer tokens or asked for one, as the PHP package's
// BearerTokens::carries().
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

// asksForBearer reports whether the request asked for a token, with
// "Keyring-Session: bearer".
func asksForBearer(r *web.Request) bool {
	return strings.EqualFold(r.Header.Get(bearerAsk), "bearer")
}

// issueBearer is the token for a session ID: "<mac>|<id>", encrypted,
// where mac is the ID's keyed hash under the current key.
func issueBearer(encrypter *crypt.Encrypter, id string) (string, error) {
	mac, err := keyedHash(encrypter.Keys()[0], bearerPurpose, id)
	if err != nil {
		return "", err
	}

	return encrypter.EncryptString(mac + "|" + id), nil
}

// sessionIDOfToken is the session ID a token names, or "" for one that
// isn't the application's, under its key or a previous one. The ID is
// signed with a key of its own, so a value the application encrypts for
// anyone who asks, such as one put in a form, is never a token, and can't
// fix a browser to a session ID of someone else's choosing.
func sessionIDOfToken(encrypter *crypt.Encrypter, token string) string {
	plain, err := encrypter.DecryptString(token)
	if err != nil {
		return ""
	}
	mac, id, _ := strings.Cut(plain, "|")
	if !session.ValidID(id) {
		return ""
	}
	for _, key := range encrypter.Keys() {
		expected, err := keyedHash(key, bearerPurpose, id)
		if err == nil && hmac.Equal([]byte(mac), []byte(expected)) {
			return id
		}
	}

	return ""
}

// bearerSessions puts the session a token names where StartSession looks
// for the session cookie, and takes away the request's own cookies that
// would put it in another session: the session's, its XSRF-TOKEN and both
// "remember me" cookies. The device cookie stays, so a client that keeps
// cookies keeps device trust. Only a token of the application's, or asking
// for one, makes a bearer request: another Authorization header, a
// gateway's or another package's, leaves the request to its cookies. A
// request that asked and sent a token that isn't the application's has no
// session ID left, and StartSession starts a new session, as for a browser
// with no cookie.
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
	asked := asksForBearer(r)
	if token == "" && !asked {
		return next(r)
	}
	encrypter, err := crypt.From(r)
	if err != nil {
		return web.Fail(err)
	}
	sent := ""
	if token != "" {
		sent = sessionIDOfToken(encrypter, token)
	}
	if sent == "" && !asked {
		return next(r)
	}
	if b.cookieSessions {
		return web.Fail(errBearerCookieDriver)
	}

	name := config.From(r).Session.Cookie
	cookies := bearerCookies(r, b.rememberCookie)
	kept := slices.DeleteFunc(slices.Clone(r.Cookies()), func(c *http.Cookie) bool {
		return slices.Contains(cookies, c.Name)
	})
	// First, as a request reads the first cookie with a name, though every
	// other with its name is gone by now. Names are compared as net/http
	// and the request read them: not percent-decoded.
	if sent != "" {
		kept = slices.Insert(kept, 0, &http.Cookie{Name: name, Value: sent})
	}
	r = r.WithContext(context.WithValue(r.Context(), bearerKey{}, true))
	r.SetCookies(kept)

	res := next(r)

	saved := savedSessionID(res, name)
	takeOffCookies(res, cookies)
	if saved != "" && saved != sent {
		issued, err := issueBearer(encrypter, saved)
		if err != nil {
			return web.Fail(err)
		}
		res.WithHeader(bearerHeader, issued).WithHeader("Cache-Control", "no-store, private")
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
// package does once the session has started: the request proved the
// session with its token, carries none of the cookies a forged request
// would ride on, and a browser can't add Authorization or Keyring-Session
// to another site's request without asking first (CORS). X-CSRF-TOKEN gets
// the session's token, for the token check, and Sec-Fetch-Site
// "same-origin", for OriginOnly, which a client on another site or an app
// never sends. It runs just inside StartSession, after the replaced IDs,
// which may give the session a new token or take Sec-Fetch-Site away.
// Requests with cookies, a foreign Authorization header's included, are
// checked as ever.
type bearerCSRF struct{}

func (bearerCSRF) Handle(r *web.Request, next web.Next) *web.Response {
	if carriesBearer(r) && r.HasSession() {
		r.Header.Set("X-CSRF-TOKEN", r.Session().Token())
		r.Header.Set("Sec-Fetch-Site", "same-origin")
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
