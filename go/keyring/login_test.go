package keyring_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

func TestTheLoginPageAnswersJSONWithItsNameAndProps(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user]())

	client.GetJSON("/login").
		AssertOK().
		AssertHeaderContains("Content-Type", "application/json").
		AssertExactJSON(map[string]any{
			"page": "login",
			"props": map[string]any{
				"canResetPassword":      false,
				"canRegister":           false,
				"canSignInWithPassword": true,
				"emailSignIn":           nil,
				"status":                nil,
				"providers":             []any{},
			},
		})
}

func TestTheLoginPageShowsAFlashedStatusAsItsMessage(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user](), webRoutes(func(route *routing.Router) {
		route.Get("/flash", func(r *web.Request) *web.Response {
			return web.Redirect("/login").With("status", r.URL.Query().Get("status"))
		})
		route.Get("/flash-number", func(r *web.Request) *web.Response {
			return web.Redirect("/login").With("status", 7)
		})
	}))

	for status, message := range map[string]string{
		"signed-out":      "You've been signed out. Please sign in again.",
		"device-reported": "We've signed that device out. We recommend changing your password now.",
		"device-revoked":  "That device has been signed out.",
		"enroll-first":    "Set up another way to sign in, like an authenticator app or a passkey, before going on.",
		// A status that isn't Keyring's, like the password broker's, is
		// already a message.
		"Your password has been reset.": "Your password has been reset.",
	} {
		// The client follows the redirect to the login page.
		b := client.NewBrowser()
		b.GetJSON("/flash?status="+url.QueryEscape(status)).AssertOK().AssertJSONPath("props.status", message)
		// Flashed for the one page.
		b.GetJSON("/login").AssertJSONPath("props.status", nil)
	}

	// A status the app flashed for itself that isn't text is no message.
	client.NewBrowser().GetJSON("/flash-number").AssertOK().AssertJSONPath("props.status", nil)
}

func TestTheLoginPageOffersWhatTheApplicationHasRoutesFor(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user](), webRoutes(func(route *routing.Router) {
		route.Get("/register", ok).Name("register")
		route.Get("/forgot-password", ok).Name("password.request")
	}))

	client.GetJSON("/login").
		AssertOK().
		AssertJSONPath("props.canRegister", true).
		AssertJSONPath("props.canResetPassword", true)
}

func TestKeyringsAnswersAreKeptOutOfCachesAndFrames(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user]())

	client.GetJSON("/login").
		AssertHeaderContains("Cache-Control", "no-store").
		AssertHeader("X-Frame-Options", "DENY").
		AssertHeader("Referrer-Policy", "same-origin").
		AssertHeader("X-Content-Type-Options", "nosniff").
		AssertHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
}

func TestAnAnswerThatSaysHowItMayBeFramedKeepsItsSay(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user](), webRoutes(func(route *routing.Router) {
		route.Middleware(keyring.SecurityHeaders{}).Group(func(route *routing.Router) {
			route.Get("/own-frame-options", func(r *web.Request) *web.Response {
				return web.Text("ok").WithHeader("X-Frame-Options", "SAMEORIGIN")
			})
			route.Get("/frame-ancestors", func(r *web.Request) *web.Response {
				return web.Text("ok").WithHeader("Content-Security-Policy", "default-src 'self'; Frame-Ancestors https://example.com")
			})
			route.Get("/report-only", func(r *web.Request) *web.Response {
				return web.Text("ok").WithHeader("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")
			})
			route.Get("/opener", func(r *web.Request) *web.Response {
				return web.Text("ok").WithHeader("Cross-Origin-Opener-Policy", "same-origin")
			})
		})
	}))

	client.Get("/own-frame-options").AssertHeader("X-Frame-Options", "SAMEORIGIN")
	// Laravel's own SecurityHeaders still adds SAMEORIGIN where Keyring
	// left none, and the policy's frame-ancestors is what browsers follow.
	client.Get("/frame-ancestors").AssertHeader("X-Frame-Options", "SAMEORIGIN")
	client.Get("/report-only").AssertHeader("X-Frame-Options", "DENY")
	client.Get("/opener").AssertHeader("Cross-Origin-Opener-Policy", "same-origin")
}

func TestAnInertiaAppLeavingAnEmailedLinksPageForAnotherSiteIsRedirectedAsUsual(t *testing.T) {
	parallel(t)

	// An application's own reset form, under Keyring's headers, sending
	// the browser on wherever it's told.
	client := newApp(t, keyring.New[user](), webRoutes(func(route *routing.Router) {
		route.Middleware(keyring.SecurityHeaders{}).Group(func(route *routing.Router) {
			route.Post("/reset-password", func(r *web.Request) *web.Response {
				return web.Redirect(r.URL.Query().Get("to"))
			}).Name("password.update")
		})
	}))
	inertia := client.WithHeader("Accept", "text/html").WithHeader("X-Inertia", "true").WithoutRedirects()

	// Inertia would put X-Inertia-Location in window.location, where a
	// javascript: URL runs, so anywhere but this site stays a redirect.
	for _, to := range []string{"javascript:alert(document.cookie)", "https://evil.example/", "http://example.com.evil.example/", "//evil.example/"} {
		res := inertia.Post("/reset-password?to="+url.QueryEscape(to), url.Values{}).AssertStatus(302).AssertHeader("Location", to)
		if got := res.Header.Get("X-Inertia-Location"); got != "" {
			t.Errorf("a redirect to %q was sent as X-Inertia-Location %q", to, got)
		}
	}

	for _, to := range []string{"http://example.com/login", "/login"} {
		inertia.Post("/reset-password?to="+url.QueryEscape(to), url.Values{}).AssertStatus(409).AssertHeader("X-Inertia-Location", to)
	}
}

func TestAPageForAFrontendOfItsOwnIsA404WithPagesOff(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) {
		cfg.Pages = false
	}))

	client.WithHeader("Accept", "text/html").Get("/login").AssertNotFound()
	client.GetJSON("/login").AssertOK().AssertJSONPath("page", "login")
}

func TestTheRoutesGoUnderThePrefix(t *testing.T) {
	parallel(t)

	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) {
		cfg.Prefix = "/account"
	}))

	client.GetJSON("/account/login").AssertOK().AssertJSONPath("page", "login")
	client.GetJSON("/login").AssertNotFound()
}

func TestAnApplicationCanPlaceTheRoutesItself(t *testing.T) {
	parallel(t)

	k := keyring.New[user](func(cfg *keyring.Config) {
		cfg.Routes = false
	})
	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Prefix("/auth").Group(k.Routes)
	}))

	client.GetJSON("/auth/login").AssertOK().AssertHeader("X-Frame-Options", "DENY")
	client.GetJSON("/login").AssertNotFound()
}

func TestTheLoginAndChallengeURLsAreWhereTheApplicationPlacedTheRoutes(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Routes = false
	})
	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Prefix("/auth").Group(k.Routes)
	}))
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	b.PostJSON("/auth/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertOK()

	if _, err := db.Table("keyring_sessions").Update(client.Context(), db.Values{"revoked_at": client.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	b.GetJSON("/auth/user/sessions").AssertUnauthorized().AssertJSONPath("redirect", site("/auth/login"))

	addTotp(t, client, id, 30)
	browser(client, "Browser 2").PostJSON("/auth/login", map[string]any{"email": "taylor@example.test", "password": password}).
		AssertStatus(202).
		AssertJSONPath("redirect", site("/auth/login/challenge"))
}

func TestFromReturnsTheInstalledKeyring(t *testing.T) {
	parallel(t)

	k := keyring.New[user]()
	client := newApp(t, k)

	if got := keyring.From[user](client.Context()); got != k {
		t.Errorf("From returned %p, want the installed %p", got, k)
	}
}

// webRoutes adds routes of the application's own to its web group.
func webRoutes(routes func(route *routing.Router)) laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Web = func(route *routing.Router, _ *config.Config) {
			routes(route)
		}
	})
}

func ok(r *web.Request) *web.Response {
	return web.Text("ok")
}

// intending is a route putting where to come back to once signed in in
// the session, as an application's own setIntendedUrl would.
func intending(route *routing.Router) {
	route.Post("/intend", func(r *web.Request) *web.Response {
		input, err := r.Bind[map[string]string]()
		if err != nil {
			return web.Fail(err)
		}
		r.Session().Put("url.intended", input["url"])

		return web.NoContent()
	})
}

// cameBackTo is where a sign in sends the browser once url.intended holds
// intended.
func cameBackTo(t testing.TB, client *laraveltest.Client, intended string) string {
	t.Helper()

	b := browser(client, "Browser 1")
	b.PostJSON("/intend", map[string]any{"url": intended}).AssertNoContent()
	res := signIn(b, "taylor@example.test", password).AssertOK()

	return res.JSON[struct {
		Redirect string `json:"redirect"`
	}]().Redirect
}

func TestARequestWithNoHostTakesNoOtherSitesIntendedURL(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(intending))
	createUser(t, client, "taylor@example.test")

	for _, intended := range []string{"//evil.example", "http://evil.example/dashboard"} {
		b := browser(client, "Browser 1")
		b.PostJSON("/intend", map[string]any{"url": intended}).AssertNoContent()

		// An HTTP/1.0 request may come with no Host. Laravel for Go takes it
		// as localhost's, so the site still has a root of its own, and
		// onSite refuses one it hasn't.
		body, _ := json.Marshal(map[string]any{"email": "taylor@example.test", "password": password})
		req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
		req.Host = ""
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		redirect := b.Do(req).AssertOK().JSON[struct {
			Redirect string `json:"redirect"`
		}]().Redirect

		if redirect != "http://localhost/dashboard" {
			t.Errorf("url.intended %q sent the browser to %q, want Home", intended, redirect)
		}
	}
}

func TestAnIntendedPathOfTheApplicationsOwnIsMadeAFullURL(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(intending))
	createUser(t, client, "taylor@example.test")

	for intended, want := range map[string]string{
		"/billing":               site("/billing"),
		"/billing?tab=invoices":  site("/billing?tab=invoices"),
		"billing":                site("/billing"),
		"billing/invoices?x=1":   site("/billing/invoices?x=1"),
		"/":                      site(""),
		site("/billing"):         site("/billing"),
		"//evil.example":         site("/dashboard"),
		"//evil.example/billing": site("/dashboard"),
		"/\\evil.example":        site("/dashboard"),
		"\\\\evil.example":       site("/dashboard"),
		"\\/evil.example":        site("/dashboard"),
		"https://evil.example":   site("/dashboard"),
		"javascript:alert(1)":    site("/dashboard"),
		"evil.example:80/x":      site("/dashboard"),
		"/billing\nSet-Cookie:x": site("/dashboard"),
		"/\tevil.example":        site("/dashboard"),
	} {
		if redirect := cameBackTo(t, client, intended); redirect != want {
			t.Errorf("url.intended %q sent the browser to %q, want %q", intended, redirect, want)
		}
	}
}
