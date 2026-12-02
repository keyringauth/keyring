package keyring

import (
	"net/http"

	"go.laravel.com/inertia"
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
