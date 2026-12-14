package keyring_test

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// withInertia adds Inertia's middleware to the web group, sharing nothing
// of the application's own, as the contract apps have it.
var withInertia = laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
	options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
		m.Web.Append(inertia.Middleware{})
	}
})

// inertiaVisit is a browser's Inertia visits: X-Inertia, asking for HTML
// as an XMLHttpRequest, redirects not followed.
func inertiaVisit(b *laraveltest.Client) *laraveltest.Client {
	return b.WithHeader("Accept", "text/html, application/xhtml+xml").WithHeader("X-Inertia", "true").
		WithHeader("X-Requested-With", "XMLHttpRequest").WithoutRedirects()
}

// pageVisit is a browser's page visits, as one without JavaScript makes
// them, redirects not followed.
func pageVisit(b *laraveltest.Client) *laraveltest.Client {
	return b.WithHeader("Accept", "text/html,application/xhtml+xml").WithoutRedirects()
}

// guestPages are an application's pages that also serve guests, as the
// contract app's: who is signed in, and the status flashed to the page.
func guestPages(route *routing.Router) {
	welcome := func(r *web.Request) *web.Response {
		var id any
		if u := auth.User[user](r); u != nil {
			id = u.ID
		}

		return web.JSON(map[string]any{"user": id, "status": r.Session().Get("status")})
	}
	route.Get("/welcome", welcome).Name("contract.welcome")
	route.Get("/docs/{page}", welcome).Name("contract.docs.page")
	route.Post("/welcome", welcome).Name("contract.welcome.store")
	route.Get("/elsewhere", welcome).Name("contract.elsewhere")
}

// servingGuests is Keyring with the guest pages listed, the docs by a
// pattern.
func servingGuests() *keyring.Keyring[user] {
	return quick(func(cfg *keyring.Config) {
		cfg.Sessions.ContinueAsGuest = []string{"contract.welcome", "contract.docs.*"}
	})
}

// endSessions ends every session's record, as signing out everywhere
// from another browser would.
func endSessions(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	if _, err := db.Table("keyring_sessions").Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
}

func TestAnInertiaVisitGetsThePageAsAuthNameWithTheJSONProps(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), withInertia)
	b := browser(client, "Browser 1")

	json := b.GetJSON("/login").AssertOK().JSON[map[string]any]()
	page := inertiaVisit(b).Get("/login").AssertOK().AssertHeader("X-Inertia", "true").JSON[map[string]any]()

	if page["component"] != "auth/login" || page["url"] != "/login" {
		t.Errorf("the page is %v at %v, want auth/login at /login", page["component"], page["url"])
	}
	props, _ := page["props"].(map[string]any)
	delete(props, "head")
	want := json["props"].(map[string]any)
	want["errors"] = map[string]any{}
	if len(props) != len(want) {
		t.Errorf("the props are %v, want %v", props, want)
	}
	for key, value := range want {
		if got, ok := props[key]; !ok || !reflect.DeepEqual(got, value) {
			t.Errorf("the prop %s is %v, want %v", key, got, value)
		}
	}
}

func TestAPageAnInertiaVisitRendersIsWhereItsFailedFormGoesBack(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}), withInertia)
	b := browser(client, "Browser 1")
	visit := inertiaVisit(b)

	// Laravel for Go notes no XMLHttpRequest as the last page seen; Keyring
	// notes its own page, so the form goes back to it with no Referer.
	visit.Get("/forgot-password?from=email").AssertOK()
	visit.Post("/forgot-password", url.Values{"email": {"not an address"}}).
		AssertRedirect(site("/forgot-password?from=email"))
	visit.Get("/forgot-password").AssertOK().
		AssertJSONPath("props.errors.email", "The email field must be a valid email address.")
}

func TestAPrefetchOrAJSONRequestForAPageIsntWhereAFormGoesBack(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}), withInertia)
	b := browser(client, "Browser 1")
	visit := inertiaVisit(b)

	visit.Get("/forgot-password").AssertOK()
	visit.WithHeader("Sec-Purpose", "prefetch;prerender").Get("/login").AssertOK()
	// An XMLHttpRequest, as a frontend sends one: Laravel notes a JSON
	// request that isn't one itself, as Laravel for Go does.
	b.WithHeader("X-Requested-With", "XMLHttpRequest").GetJSON("/login").AssertOK()

	visit.Post("/forgot-password", url.Values{"email": {"not an address"}}).
		AssertRedirect(site("/forgot-password"))
}

func TestThePagesEmailedLinksOpenSendNoRefererToAnInertiaVisit(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}), withInertia)
	visit := inertiaVisit(browser(client, "Browser 1"))

	visit.Get("/reset-password/a-token?email=nobody%40example.test").AssertOK().
		AssertHeader("Referrer-Policy", "no-referrer").
		AssertJSONPath("component", "auth/reset-password")
	visit.Get("/forgot-password").AssertOK().AssertHeader("Referrer-Policy", "same-origin")
}

func TestAPageVisitToAPageThatAlsoServesGuestsIsAskedForAgainSignedOut(t *testing.T) {
	parallel(t)

	client := newApp(t, servingGuests(), webRoutes(guestPages))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	pageVisit(b).Get("/welcome").AssertOK().AssertJSONPath("status", nil)
	endSessions(t, client)

	pageVisit(b).Get("/welcome?from=email").
		AssertRedirect(site("/welcome?from=email")).
		AssertHeader("Clear-Site-Data", `"cache", "storage"`).
		AssertHeader("Cache-Control", "no-store, private").
		AssertSessionMissing("url.intended")

	pageVisit(b).Get("/welcome?from=email").AssertOK().
		AssertExactJSON(map[string]any{"user": nil, "status": "signed-out"})
	// The status was for that one page.
	pageVisit(b).Get("/welcome").AssertOK().AssertExactJSON(map[string]any{"user": nil, "status": nil})

	// No intended URL was kept: the next sign in goes Home.
	signIn(b, "taylor@example.test", password).AssertOK().AssertJSONPath("redirect", site("/dashboard"))
}

func TestAnInertiaVisitToAPageThatAlsoServesGuestsLoadsItInFull(t *testing.T) {
	parallel(t)

	client := newApp(t, servingGuests(), webRoutes(guestPages), withInertia)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	endSessions(t, client)

	res := inertiaVisit(b).Get("/docs/install").
		AssertConflict().
		AssertHeader("X-Inertia-Location", site("/docs/install")).
		AssertHeader("Clear-Site-Data", `"cache", "storage"`).
		AssertHeader("Cache-Control", "no-store, private").
		AssertHeaderMissing("Location")
	if res.Body != "" {
		t.Errorf("the 409 has a body: %q", res.Body)
	}

	pageVisit(b).Get("/docs/install").AssertOK().
		AssertExactJSON(map[string]any{"user": nil, "status": "signed-out"})
}

func TestAnEmptyXInertiaHeaderIsAnInertiaVisit(t *testing.T) {
	parallel(t)

	client := newApp(t, servingGuests(), webRoutes(guestPages), withInertia)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	endSessions(t, client)

	// There at all, as PHP's hasHeader() and wantsJSON read it.
	pageVisit(b).WithHeader("X-Inertia", "").Get("/docs/install").
		AssertConflict().
		AssertHeader("X-Inertia-Location", site("/docs/install"))
}

func TestARememberedBrowserAtAPageThatAlsoServesGuestsIsAskedForAgainSignedOut(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name string
		// lost signs the browser in with "remember me", then makes its
		// session end, and returns the browser.
		lost func(t *testing.T, client *laraveltest.Client) *laraveltest.Client
		// keyrings is whether the browser holds Keyring's remember cookie
		// as well as the guard's.
		keyrings bool
	}{
		{"its record ended", func(t *testing.T, client *laraveltest.Client) *laraveltest.Client {
			held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
			endSessions(t, client)

			return lostSession(t, client, held, "Browser 1")
		}, true},
		{"the guard's cookie alone", func(t *testing.T, client *laraveltest.Client) *laraveltest.Client {
			held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
			delete(held.cookies, rememberedSession)

			return lostSession(t, client, held, "Browser 1")
		}, false},
		{"its password changed elsewhere", func(t *testing.T, client *laraveltest.Client) *laraveltest.Client {
			// Its session still there: auth.Session lets it go.
			b := browser(client, "Browser 1")
			rememberMe(t, b)
			if _, err := db.Table("users").Update(client.Context(), db.Values{"password": "$2y$04$" + strings.Repeat("a", 53)}); err != nil {
				t.Fatal(err)
			}

			return b
		}, true},
		{"its cookies used again", func(t *testing.T, client *laraveltest.Client) *laraveltest.Client {
			held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
			if !signedIn(t, lostSession(t, client, held, "Browser 1")) {
				t.Fatal("the owner's browser didn't come back")
			}

			return lostSession(t, client, held, "Somewhere else")
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, servingGuests(), webRoutes(guestPages))
			createUser(t, client, "taylor@example.test")
			b := c.lost(t, client)

			res := pageVisit(b).Get("/welcome").
				AssertRedirect(site("/welcome")).
				AssertHeader("Clear-Site-Data", `"cache", "storage"`)
			// Every remember cookie the browser holds is taken back.
			for _, name := range []string{rememberedSession, "remember_web"} {
				if name == rememberedSession && !c.keyrings {
					continue
				}
				if set := res.Cookie(name); set == nil || set.MaxAge >= 0 {
					t.Errorf("the %s cookie was answered with %+v, want it taken back", name, set)
				}
			}

			// Once: the page, as a guest, with nothing to bring back.
			pageVisit(b).Get("/welcome").AssertOK().
				AssertExactJSON(map[string]any{"user": nil, "status": "signed-out"})
		})
	}
}

func TestOnlyAPageVisitToAListedPageCarriesOnAsAGuest(t *testing.T) {
	parallel(t)

	client := newApp(t, servingGuests(), webRoutes(guestPages))
	createUser(t, client, "taylor@example.test")

	// A JSON request still gets the signed-out 401.
	b := signedInBrowser(t, client, "Browser 1")
	endSessions(t, client)
	res := b.GetJSON("/welcome")
	assertSignedOut(t, res)
	res.AssertHeader("Cache-Control", "no-store, private")

	// A page not listed is sent to log in, keeping where it was going.
	b = signedInBrowser(t, client, "Browser 2")
	endSessions(t, client)
	pageVisit(b).Get("/elsewhere").
		AssertRedirect(site("/login")).
		AssertHeader("Cache-Control", "no-store, private").
		AssertSessionHas("url.intended", site("/elsewhere"))

	// So is anything but a GET, a listed route's too.
	b = signedInBrowser(t, client, "Browser 3")
	endSessions(t, client)
	pageVisit(b).Post("/welcome", url.Values{}).AssertRedirect(site("/login"))
}

func TestWithNoPagesListedEveryPageVisitIsSentToLogIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(guestPages))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	endSessions(t, client)

	pageVisit(b).Get("/welcome").AssertRedirect(site("/login")).AssertSessionHas("url.intended", site("/welcome"))
}

func TestASessionTheGuardLetGoOfCarriesOnAsAGuestToo(t *testing.T) {
	parallel(t)

	client := newApp(t, servingGuests(), webRoutes(guestPages))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	// A new password stored elsewhere: auth.Session lets the browser go
	// before Keyring looks at its record.
	if _, err := db.Table("users").Update(client.Context(), db.Values{"password": "$2y$04$" + strings.Repeat("a", 53)}); err != nil {
		t.Fatal(err)
	}

	pageVisit(b).Get("/welcome").AssertRedirect(site("/welcome"))
	pageVisit(b).Get("/welcome").AssertOK().AssertExactJSON(map[string]any{"user": nil, "status": "signed-out"})
}

func TestASignedInBrowserAtAGuestPageGoesWhereLaravelsGuestMiddlewareSendsIt(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name   string
		routes func(route *routing.Router)
		want   string
	}{
		{"the site's root", func(*routing.Router) {}, site("")},
		{"the dashboard route", func(route *routing.Router) {
			route.Get("/home", ok).Name("home")
			route.Get("/app/dashboard", ok).Name("dashboard")
		}, site("/app/dashboard")},
		{"the home route", func(route *routing.Router) { route.Get("/start", ok).Name("home") }, site("/start")},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(), webRoutes(c.routes))
			createUser(t, client, "taylor@example.test")
			b := signedInBrowser(t, client, "Browser 1")

			pageVisit(b).Get("/login").AssertRedirect(c.want)
			// A JSON request too, as Laravel's.
			b.WithoutRedirects().GetJSON("/login").AssertRedirect(c.want)
		})
	}
}
