package keyring

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/web"
)

// Keyring's own cookies, as the PHP package's Cookies makes them: the
// device cookie (known_device, or Devices.Cookie), the browser's proof of
// a sign in while devices are off (known_browser), "remember me"'s record
// (remembered_session, or Sessions.RememberCookie), and the last login
// method's (last_login_method, or LastLoginMethod.Cookie). Each is
// SameSite=Lax, HttpOnly unless queued otherwise, with the session cookie's path and domain.
// Wherever the application is served over HTTPS they're Secure too, and,
// unless the application named them, named with the prefix that has the
// browser hold them to it. auth.Session's remember cookie isn't Keyring's:
// the guard takes it back itself (auth.LogoutCurrentDevice), and when
// Keyring has the browser keep it, it's made as the guard makes it
// (keepGuardsCookie).

// cookieJar holds the cookies Keyring gives the browser during a request,
// for the response: Keyring decides them deep in a sign in, which has no
// response of its own to set them on.
type cookieJar struct {
	mu      sync.Mutex
	cookies []*http.Cookie
	// raw are cookies sent exactly as they are, in their own Set-Cookie
	// headers, as the application's settings would otherwise give an
	// unset Domain the session cookie's: a provider's binding cookie
	// (sso_bindings.go), which is this host's alone.
	raw []*http.Cookie
}

type cookieJarKey struct{}

// queue gives the browser the cookie, in place of one queued under its
// name before.
func (j *cookieJar) queue(c *http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()

	for i, queued := range j.cookies {
		if queued.Name == c.Name {
			j.cookies[i] = c

			return
		}
	}
	j.cookies = append(j.cookies, c)
}

// queueRaw gives the browser the cookie exactly as it is, in place of one
// queued under its name and path before.
func (j *cookieJar) queueRaw(c *http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.raw = slices.DeleteFunc(j.raw, func(queued *http.Cookie) bool { return queued.Name == c.Name && queued.Path == c.Path })
	j.raw = append(j.raw, c)
}

// unqueue takes back a cookie queued under the name, if one was.
func (j *cookieJar) unqueue(name string) {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.cookies = slices.DeleteFunc(j.cookies, func(c *http.Cookie) bool { return c.Name == name })
}

// attach sets the cookies queued on res.
func (j *cookieJar) attach(res *web.Response) *web.Response {
	j.mu.Lock()
	defer j.mu.Unlock()

	for _, c := range j.cookies {
		res.WithCookie(c)
	}
	j.cookies = nil
	for _, c := range j.raw {
		res.Header.Add("Set-Cookie", c.String())
	}
	j.raw = nil

	return res
}

// withCookieJar runs next with a jar for Keyring's cookies, and sets what
// it queued on the response. A request that has one already keeps it, for
// whatever put it there to set.
func withCookieJar(r *web.Request, next web.Next) *web.Response {
	if _, ok := r.Context().Value(cookieJarKey{}).(*cookieJar); ok {
		return next(r)
	}

	jar := &cookieJar{}

	return jar.attach(next(r.WithContext(context.WithValue(r.Context(), cookieJarKey{}, jar))))
}

// queueCookie gives the browser a cookie of Keyring's, as the PHP package's
// Cookies::queue(), and takes back the one it held under the name's
// earlier form. It fails rather than drop the cookie on a request that has
// no jar: the browser would keep a value the tables no longer have.
func queueCookie(r *web.Request, name, value string, lifetime time.Duration) error {
	return queueMadeCookie(r, makeCookie(r, name, value, lifetime))
}

// queueReadableCookie is queueCookie for a cookie the page's scripts may
// read, unless httpOnly says otherwise.
func queueReadableCookie(r *web.Request, name, value string, lifetime time.Duration, httpOnly bool) error {
	c := makeCookie(r, name, value, lifetime)
	c.HttpOnly = httpOnly

	return queueMadeCookie(r, c)
}

func queueMadeCookie(r *web.Request, c *http.Cookie) error {
	jar, ok := r.Context().Value(cookieJarKey{}).(*cookieJar)
	if !ok {
		return errNoCookieJar
	}

	name := c.Name
	jar.queue(c)
	if earlier := unprefixed(name); earlier != name && r.CookieValue(earlier) != "" {
		jar.queue(cookie.Forget(earlier))
	}

	return nil
}

// forgetCookie has the browser drop a cookie of Keyring's, under whichever
// names it sent it, as the PHP package's Cookies::forget(): one queued
// earlier in the request is taken back, and one the browser holds is
// expired, made as the one that set it was, since a prefixed cookie is
// only dropped by a response as Secure as that one. Like queueCookie, it
// fails on a request with no jar, unless there's nothing to forget.
func forgetCookie(r *web.Request, name string) error {
	earlier := unprefixed(name)
	held := r.CookieValue(name) != ""
	heldEarlier := earlier != name && r.CookieValue(earlier) != ""

	jar, ok := r.Context().Value(cookieJarKey{}).(*cookieJar)
	if !ok {
		if held || heldEarlier {
			return errNoCookieJar
		}

		return nil
	}

	jar.unqueue(name)
	if held {
		jar.queue(expired(makeCookie(r, name, "", 0)))
	}
	if heldEarlier {
		jar.queue(cookie.Forget(earlier))
	}

	return nil
}

// expired is c, made to be dropped at once.
func expired(c *http.Cookie) *http.Cookie {
	c.MaxAge = -1

	return c
}

var errNoCookieJar = web.Errorf(http.StatusInternalServerError, "keyring: Keyring's cookies can't be given to the browser: AuthenticateSession isn't running on this route, so add it to the web group")

// cookieName is a cookie's name: the application's own, exactly as it set
// it, or else Keyring's with the prefix the application's setup allows, as
// the PHP package's Cookies::name() gives it. A browser only takes a
// __Host- cookie that's Secure, for the whole site and from this host
// alone. One shared with subdomains, or kept to a path, can only be
// __Secure-. Over plain HTTP it keeps its plain name.
func cookieName(cfg *config.Config, configured, fallback string) string {
	switch {
	case configured != "":
		return configured
	case !servedSecurely(cfg):
		return fallback
	case cfg.Session.Domain == "" && cookiePath(cfg) == "/":
		return "__Host-" + fallback
	}

	return "__Secure-" + fallback
}

// servedSecurely reports whether the application is served over HTTPS, as
// its settings say rather than the request: a cookie's name depends on it,
// so it has to be the same every time.
func servedSecurely(cfg *config.Config) bool {
	return cfg.Session.Secure == config.SecureAlways || strings.HasPrefix(strings.ToLower(cfg.App.URL), "https://")
}

// cookiePath is the path the session cookie is kept to, / when it's left
// empty.
func cookiePath(cfg *config.Config) string {
	if cfg.Session.Path == "" {
		return "/"
	}

	return cfg.Session.Path
}

// makeCookie makes a cookie as the PHP package's Cookies::make() does:
// HttpOnly, SameSite=Lax, with the session cookie's path and domain, and
// Secure wherever the application is served over HTTPS. Where the settings
// don't say so, Secure is left to the session's setting.
func makeCookie(r *web.Request, name, value string, lifetime time.Duration) *http.Cookie {
	cfg := config.From(r)
	c := cookie.New(name, value, lifetime)
	c.Path = cookiePath(cfg)
	c.Domain = cfg.Session.Domain
	c.SameSite = http.SameSiteLaxMode
	c.Secure = servedSecurely(cfg)

	return c
}

// unprefixed is a cookie's name without its prefix: the name it had before
// the application was served over HTTPS.
func unprefixed(name string) string {
	if rest, ok := strings.CutPrefix(name, "__Host-"); ok {
		return rest
	}
	if rest, ok := strings.CutPrefix(name, "__Secure-"); ok {
		return rest
	}

	return name
}

// earlierCookie is what the browser holds under the name without its
// prefix, when it holds nothing under the name itself: the cookie it was
// given before the application was served over HTTPS, as the PHP package's
// Cookies::earlier(). Another subdomain, or anyone on the network back
// then, could have set that one, so it only finds what's already there,
// and whatever it finds moves to today's name.
func earlierCookie(r *web.Request, name string) string {
	earlier := unprefixed(name)
	if earlier == name || r.CookieValue(name) != "" {
		return ""
	}

	return r.CookieValue(earlier)
}
