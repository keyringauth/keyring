package keyring_test

import (
	"net/url"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

func TestAPageGivenAnotherComponentRendersAsItAndKeepsItsNameForJSON(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Page("login", "Auth/Login")
		cfg.Page("forgot-password", "Auth/ForgotPassword")
	}), withInertia)
	b := browser(client, "Browser 1")

	inertiaVisit(b).Get("/login").AssertOK().AssertJSONPath("component", "Auth/Login")
	inertiaVisit(b).Get("/forgot-password").AssertOK().AssertJSONPath("component", "Auth/ForgotPassword")
	// A page given nothing is still auth/{name}.
	inertiaVisit(b).Get("/reset-password/a-token?email=nobody%40example.test").AssertOK().AssertJSONPath("component", "auth/reset-password")
	b.GetJSON("/login").AssertOK().AssertJSONPath("page", "login")
}

func TestAPageGivenAnotherComponentIsStillA404WithPagesOff(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Pages = false
		cfg.Page("login", "Auth/Login")
	}), withInertia)

	pageVisit(client).Get("/login").AssertNotFound()
	client.GetJSON("/login").AssertOK().AssertJSONPath("page", "login")
}

func TestAPageTheApplicationRendersItselfAnswersEveryRequestWithItsProps(t *testing.T) {
	parallel(t)

	var given map[string]any
	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Pages = false
		cfg.RenderPage("forgot-password", func(r *web.Request, props map[string]any) *web.Response {
			given = props

			return web.JSON(map[string]any{"own": "forgot-password", "json": r.ExpectsJSON()})
		})
	}), withInertia)
	b := browser(client, "Browser 1")

	b.GetJSON("/forgot-password").AssertOK().AssertJSONPath("own", "forgot-password").AssertJSONPath("json", true)
	if _, ok := given["status"]; !ok {
		t.Errorf("the application's answer was given the props %v, want the page's status among them", given)
	}
	// With pages off, a page visit gets it too, not a 404.
	pageVisit(b).Get("/forgot-password").AssertOK().
		AssertJSONPath("own", "forgot-password").AssertJSONPath("json", false)
	// Another page is answered as before.
	pageVisit(b).Get("/login").AssertNotFound()
}

func TestAPageTheApplicationRendersItselfIsWhereItsFailedFormGoesBack(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.RenderPage("forgot-password", func(*web.Request, map[string]any) *web.Response {
			return web.JSON(map[string]any{"own": "forgot-password"})
		})
	}), withInertia)
	b := browser(client, "Browser 1")
	visit := inertiaVisit(b)

	// Laravel for Go notes no XMLHttpRequest as the last page seen; Keyring
	// notes the page it answered with the application's own response.
	visit.Get("/forgot-password?from=email").AssertOK().AssertJSONPath("own", "forgot-password")
	// A JSON request for it, as a frontend sends one, keeps its own place.
	b.WithHeader("X-Requested-With", "XMLHttpRequest").GetJSON("/forgot-password?from=json").AssertOK()

	visit.Post("/forgot-password", url.Values{"email": {"not an address"}}).
		AssertRedirect(site("/forgot-password?from=email"))
}

func TestAPageThatIsntKeyringsOrAnEmptyComponentStopsTheApplicationStarting(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name, want string
		change     func(cfg *keyring.Config)
	}{
		{"unknown page", `page "logn" isn't one of Keyring's pages`, func(cfg *keyring.Config) { cfg.Page("logn", "Auth/Login") }},
		{"unknown page rendered itself", `page "Login" isn't one of Keyring's pages`, func(cfg *keyring.Config) {
			cfg.RenderPage("Login", func(*web.Request, map[string]any) *web.Response { return nil })
		}},
		{"empty component", `Page("login") is given an empty component`, func(cfg *keyring.Config) { cfg.Page("login", " ") }},
		{"nil render", `RenderPage("challenge") is given no function`, func(cfg *keyring.Config) { cfg.RenderPage("challenge", nil) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](c.change)}})
			if err == nil || !strings.Contains(err.Error(), "keyring: "+c.want) {
				t.Errorf("the application started with %v, want Keyring to refuse it with %s", err, c.want)
			}
		})
	}
}

func TestEveryOneOfKeyringsPagesCanBeGivenAComponent(t *testing.T) {
	parallel(t)

	k := keyring.New[user](func(cfg *keyring.Config) {
		for _, name := range []string{
			"login", "challenge", "confirm", "register", "forgot-password", "reset-password",
			"verify-email", "email-verification", "email-change", "sign-in-link", "device-report",
		} {
			cfg.Page(name, "Auth/"+name)
		}
	})
	if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}}); err != nil {
		t.Errorf("Keyring refused one of its own pages: %v", err)
	}
}
