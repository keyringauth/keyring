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

	if !k.config.Pages {
		return web.Abort(http.StatusNotFound)
	}

	return inertia.Render("auth/"+name, inertia.Props(props))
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
// PHP package's route('keyring.login.challenge'). The page comes with step
// 5 of the port; until it has its route, the URL is the one it will have,
// next to the login page.
func (k *Keyring[U]) challengeURL(r *web.Request) string {
	if url, err := urls.Route(r, "keyring.login.challenge"); err == nil {
		return url
	}

	return strings.TrimSuffix(k.loginURL(r), "/") + "/challenge"
}

// onSite reports whether an absolute URL is on this site.
func onSite(r *web.Request, url string) bool {
	return strings.HasPrefix(url, strings.TrimSuffix(urls.To(r, "/"), "/")+"/")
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
	if previous = urls.To(r, previous); onSite(r, previous) {
		return previous
	}

	return urls.To(r, k.config.Home)
}
