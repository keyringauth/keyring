package keyring_test

import (
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
)

func TestTheLoginPageAnswersJSONWithItsNameAndProps(t *testing.T) {
	client := newApp(t, keyring.New[user]())

	client.GetJSON("/login").
		AssertOK().
		AssertHeaderContains("Content-Type", "application/json").
		AssertExactJSON(map[string]any{
			"page": "login",
			"props": map[string]any{
				"canResetPassword": false,
				"canRegister":      false,
				"status":           nil,
				"providers":        []any{},
			},
		})
}

func TestTheLoginPageOffersWhatTheApplicationHasRoutesFor(t *testing.T) {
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
	client := newApp(t, keyring.New[user]())

	client.GetJSON("/login").
		AssertHeaderContains("Cache-Control", "no-store").
		AssertHeader("X-Frame-Options", "DENY").
		AssertHeader("Referrer-Policy", "same-origin").
		AssertHeader("X-Content-Type-Options", "nosniff").
		AssertHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
}

func TestAnAnswerThatSaysHowItMayBeFramedKeepsItsSay(t *testing.T) {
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

func TestAPageForAFrontendOfItsOwnIsA404WithPagesOff(t *testing.T) {
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) {
		cfg.Pages = false
	}))

	client.WithHeader("Accept", "text/html").Get("/login").AssertNotFound()
	client.GetJSON("/login").AssertOK().AssertJSONPath("page", "login")
}

func TestTheRoutesGoUnderThePrefix(t *testing.T) {
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) {
		cfg.Prefix = "/account"
	}))

	client.GetJSON("/account/login").AssertOK().AssertJSONPath("page", "login")
	client.GetJSON("/login").AssertNotFound()
}

func TestAnApplicationCanPlaceTheRoutesItself(t *testing.T) {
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
