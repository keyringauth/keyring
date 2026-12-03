package keyring

import (
	"net/http"
	"strings"

	"go.laravel.com/inertia"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// render answers with one of Keyring's pages, as the PHP package's
// RendersPages does: the page's name and props for a request that wants
// JSON, else the Inertia page auth/{name}. With [Config.Pages] off, for an
// application whose pages are all in a frontend of its own, anything but
// JSON is a 404.
func (k *Keyring[U]) render(r *web.Request, name string, props map[string]any) *web.Response {
	if props == nil {
		props = map[string]any{}
	}

	if wantsJSON(r) {
		return web.JSON(map[string]any{"page": name, "props": props})
	}

	// Nothing renders, so there's no page to come back to either.
	if !k.config.Pages {
		return web.Abort(http.StatusNotFound)
	}

	rememberPage(r)

	return inertia.Render("auth/"+name, inertia.Props(props))
}

// rememberPage notes the page being rendered as the one a failed form goes
// back to, as the PHP package's RendersPages::rememberPage(). The pages
// emailed links open send no Referer (their URLs carry a token), and
// neither Laravel nor Laravel Go notes an Inertia visit, an XMLHttpRequest,
// as the last page seen, so "back" would otherwise be whichever page was
// last loaded in full. A JSON client keeps its own place, and a prefetch
// isn't a page the browser is on.
func rememberPage(r *web.Request) {
	if r.Method == http.MethodGet && r.HasSession() && !isPrefetch(r) {
		r.Session().SetPreviousURL(r.FullURL())
	}
}

// wantsJSON reports whether r is answered with JSON: a request that
// expects JSON, but not an Inertia visit, which is answered as a page
// visit is.
func wantsJSON(r *web.Request) bool {
	return r.ExpectsJSON() && len(r.Header.Values("X-Inertia")) == 0
}

// loginURL is the login page's URL, by its route's name, as the PHP
// package's route('login'): wherever the application placed Keyring's
// routes, under a prefix of its own too. Without a route of that name,
// the path Keyring's own would have under [Config.Prefix].
func (k *Keyring[U]) loginURL(r *web.Request) string {
	if url, err := urls.Route(r, "login"); err == nil {
		return url
	}

	return urls.To(r, k.config.Prefix+"/login")
}

// challengeURL is the challenge page's URL, by its route's name, as the
// PHP package's route('keyring.login.challenge'), or, without a route of
// that name, the one it would have next to the login page.
func (k *Keyring[U]) challengeURL(r *web.Request) string {
	if url, err := urls.Route(r, "keyring.login.challenge"); err == nil {
		return url
	}

	return strings.TrimSuffix(k.loginURL(r), "/") + "/challenge"
}

// siteRoot is this site's root URL without a trailing slash, as Laravel's
// url('/') writes it.
func siteRoot(r *web.Request) string {
	return strings.TrimSuffix(urls.To(r, "/"), "/")
}

// siteURL is a path on this site as an absolute URL, as Laravel's
// url()->to() writes it, which Laravel Go's urls.To doesn't quite: without
// a trailing slash on the path, so the root is the bare origin
// (http://localhost, not http://localhost/), and with its query string as
// given. A URL that's absolute already is left as it is.
func siteURL(r *web.Request, path string) string {
	if absolute := urls.To(r, path); absolute == path {
		return path
	}

	path, query, hasQuery := strings.Cut(path, "?")
	url := siteRoot(r)
	if trimmed := strings.Trim(path, "/"); trimmed != "" {
		url += "/" + trimmed
	}
	if hasQuery {
		url += "?" + query
	}

	return url
}

// onSite reports whether an absolute URL is on this site, as the PHP
// package's Url::isOwnOrigin(): the root itself, or the root followed by a
// path or a query string. Never just anything starting with the root, which
// would take http://localhost.evil.example or http://localhost@evil.example
// for http://localhost's. With no root nothing is, as every URL would
// start with it, //evil.example too. A request always has one in Laravel
// Go, which takes a request with no Host, or one that isn't a plain host,
// as localhost's (web/proxy.go), so that's a guard against a change there.
func onSite(r *web.Request, url string) bool {
	root := siteRoot(r)
	if root == "" {
		return false
	}

	return url == root || strings.HasPrefix(url, root+"/") || strings.HasPrefix(url, root+"?")
}

// intendedURL is where to come back to once signed in, as the PHP
// package's ChoosesFormat::intendedUrl(): a page visit comes back to
// itself, and anything else to the page it came from (Laravel's
// url()->previous(): the Referer, else the session's previous URL), when
// that's on this site, or else Home. Read it before the session is
// emptied.
func (k *Keyring[U]) intendedURL(r *web.Request) string {
	if r.Method == http.MethodGet && !r.ExpectsJSON() {
		return r.FullURL()
	}

	previous := r.Header.Get("Referer")
	if previous == "" {
		previous = r.Session().PreviousURL()
	}
	if previous == "" {
		previous = "/"
	}
	if previous = siteURL(r, previous); onSite(r, previous) {
		return previous
	}

	return siteURL(r, k.config.Home)
}
