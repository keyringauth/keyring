package keyring_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

// Sign in with Apple against the fake Apple, as the PHP package's
// AppleTest: its form post, the cookie that ties the post to the browser,
// the one-time key, and what Apple says of who signed in.

const appleSubject = "001234.8f2b1c9e0d7a4b6c.0921"

// appleApp is an application with Apple as "apple", and the fake Apple
// answering for it.
func appleApp(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *keyringtest.FakeIdentityProvider, *httpclienttest.Fake) {
	t.Helper()

	apple := keyringtest.AppleIdentityProvider()
	client := newApp(t, quick(append([]func(cfg *keyring.Config){apple.Register("apple"), func(cfg *keyring.Config) {
		cfg.Features.ManageAuthenticators = true
	}}, configure...)...))
	fake := apple.Serve(t, client).PreventStrayRequests()

	return client, apple, fake
}

// appleLink links the Apple account to the user, as linking it would.
func appleLink(t testing.TB, client *laraveltest.Client, id int64) string {
	t.Helper()

	link := strings.ToLower(rand32())
	now := time.Now().UTC().Truncate(time.Second)
	err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": link, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "sso", "name": "Apple (taylor@example.com)", "credential_id": ssoCredential("https://appleid.apple.com", appleSubject),
		"meta":         `{"provider":"apple","issuer":"https:\/\/appleid.apple.com","subject":"` + appleSubject + `","email":"taylor@example.com"}`,
		"confirmed_at": now, "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}

	return link
}

func rand32() string {
	return strings.ReplaceAll(strings.ToLower(base64.RawURLEncoding.EncodeToString([]byte(time.Now().String()))), "-", "")[:26]
}

// bindingOf is the binding cookie a response gave the browser.
func bindingOf(t testing.TB, res *webtest.Response) *http.Cookie {
	t.Helper()

	for _, header := range res.Header.Values("Set-Cookie") {
		name, _, _ := strings.Cut(header, "=")
		if strings.Contains(name, "sso_binding_") {
			return res.Cookie(name)
		}
	}
	t.Fatalf("the response gave no binding cookie: %v", res.Header.Values("Set-Cookie"))

	return nil
}

// startApple sends the browser to Apple: the URL, and the binding cookie.
func startApple(t testing.TB, b *laraveltest.Client, path string) (string, *http.Cookie) {
	t.Helper()

	res := b.GetJSON(path).AssertOK()

	return res.JSON[map[string]any]()["url"].(string), bindingOf(t, res)
}

// postFromApple is Apple's site posting what Approve or Deny gave, from a
// browser that holds only these cookies, none of them the session's.
func postFromApple(t testing.TB, client *laraveltest.Client, callback string, cookies ...*http.Cookie) *webtest.Response {
	t.Helper()

	to := mustParse(t, callback)
	poster := client.NewBrowser().WithoutRedirects()
	for _, c := range cookies {
		poster = poster.WithCookie(c.Name, c.Value)
	}

	return poster.Post(to.Path, to.Query())
}

// resumeAt follows the post's 303 from the browser, with the cookie.
func resumeAt(t testing.TB, b *laraveltest.Client, location string, cookies ...*http.Cookie) *webtest.Response {
	t.Helper()

	to := mustParse(t, location)
	for _, c := range cookies {
		b = b.WithCookie(c.Name, c.Value)
	}

	return b.GetJSON(to.Path + "?" + to.RawQuery)
}

// held is where the 303 sends the browser.
func held(t testing.TB, res *webtest.Response) string {
	t.Helper()

	res.AssertStatus(http.StatusSeeOther)

	return res.Header.Get("Location")
}

// signInAtApple signs the browser in at Apple, through the post and back.
func signInAtApple(t testing.TB, client *laraveltest.Client, apple *keyringtest.FakeIdentityProvider, b *laraveltest.Client) *webtest.Response {
	t.Helper()

	authorize, cookie := startApple(t, b, "/auth/apple/redirect")

	return resumeAt(t, b, held(t, postFromApple(t, client, apple.Approve(authorize), cookie)), cookie)
}

var resumePattern = regexp.MustCompile(`^\?resume=[A-Za-z0-9_-]{43}$`)

func TestSigningInWithAppleGoesThroughThePostAndBack(t *testing.T) {
	client, apple, _ := appleApp(t)
	id := createUser(t, client, "taylor@example.test")
	appleLink(t, client, id)
	b := browser(client, "Apple")

	authorize, cookie := startApple(t, b, "/auth/apple/redirect")
	query := mustParse(t, authorize).Query()
	if !strings.HasPrefix(authorize, "https://appleid.apple.com/auth/authorize?") || query.Get("response_mode") != "form_post" ||
		query.Get("scope") != "name email" || query.Has("code_challenge") || query.Has("login_hint") || len(query.Get("state")) != 43 || len(query.Get("nonce")) != 43 {
		t.Errorf("authorize %s", authorize)
	}
	if !regexp.MustCompile(`^sso_binding_[0-9a-f]{16}$`).MatchString(cookie.Name) || cookie.Name != "sso_binding_"+sha256Of(query.Get("state"))[:16] ||
		!cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteNoneMode || cookie.Path != "/auth/apple/callback" || cookie.Domain != "" ||
		cookie.MaxAge <= 0 || cookie.MaxAge > 600 || len(cookie.Value) != 43 {
		t.Errorf("cookie %+v", cookie)
	}

	callback := apple.Approve(authorize)
	post := postFromApple(t, client, callback, cookie)
	location := held(t, post)
	if !resumePattern.MatchString(strings.TrimPrefix(location, query.Get("redirect_uri"))) || strings.Contains(location, mustParse(t, callback).Query().Get("code")) {
		t.Errorf("location %s", location)
	}
	if set := post.Header.Values("Set-Cookie"); len(set) != 0 {
		t.Errorf("the post set %v", set)
	}

	back := resumeAt(t, b, location, cookie).AssertOK().AssertJSONPath("status", "authenticated")
	if removed := back.Cookie(cookie.Name); removed == nil || removed.MaxAge >= 0 {
		t.Errorf("the binding cookie stays: %+v", removed)
	}
	if !signedIn(t, b) {
		t.Error("not signed in")
	}
}

func TestApplesPostIsTiedToTheBrowserThatStartedIt(t *testing.T) {
	refused := func(t *testing.T, res *webtest.Response) {
		t.Helper()
		res.AssertUnprocessable().AssertJSONPath("errors.email.0", "We couldn't sign you in with Apple. Please try again.")
	}

	t.Run("refusing a post without the cookie, or with another browser's", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")
		_, theirs := startApple(t, browser(client, "Theirs"), "/auth/apple/redirect")
		callback := apple.Approve(authorize)

		for _, cookies := range [][]*http.Cookie{nil, {{Name: cookie.Name, Value: theirs.Value}}} {
			if location := held(t, postFromApple(t, client, callback, cookies...)); !strings.HasSuffix(location, "/auth/apple/callback") {
				t.Errorf("location %s", location)
			}
		}
		refused(t, resumeAt(t, b, "/auth/apple/callback", cookie))
		if signedIn(t, b) {
			t.Error("signed in")
		}
	})
	t.Run("refusing a key brought back with another browser's cookie, or none", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")
		_, theirs := startApple(t, b, "/auth/apple/redirect")

		location := held(t, postFromApple(t, client, apple.Approve(authorize), cookie))
		refused(t, resumeAt(t, b, location, &http.Cookie{Name: cookie.Name, Value: theirs.Value}))
	})
	t.Run("taking a key once, and a state's post once", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")
		callback := apple.Approve(authorize)
		location := held(t, postFromApple(t, client, callback, cookie))

		resumeAt(t, b, location, cookie).AssertOK()
		b.PostJSON("/logout", nil)
		refused(t, resumeAt(t, b, location, cookie))
		if again := held(t, postFromApple(t, client, callback, cookie)); !strings.HasSuffix(again, "/auth/apple/callback") {
			t.Errorf("held twice: %s", again)
		}
	})
	t.Run("refusing a key that expired", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")
		location := held(t, postFromApple(t, client, apple.Approve(authorize), cookie))
		client.Travel(61 * time.Second)
		defer client.TravelBack()

		refused(t, resumeAt(t, b, location, cookie))
	})
	t.Run("refusing a key it never gave, or one too long, and writing nothing for it", func(t *testing.T) {
		client, _, _ := appleApp(t)
		b := browser(client, "Apple")
		_, cookie := startApple(t, b, "/auth/apple/redirect")
		key := strings.Repeat("b", 43)

		refused(t, resumeAt(t, b, "/auth/apple/callback?resume="+key, cookie))
		refused(t, resumeAt(t, b, "/auth/apple/callback?resume="+strings.Repeat("a", 65), cookie))
		if claimed, err := cache.Has(client.Context(), "keyring:sso:held:"+sha256Of(key)+":claimed"); err != nil || claimed {
			t.Errorf("claimed %v %v", claimed, err)
		}
	})
	t.Run("leaving the cookie alone on a callback without a key", func(t *testing.T) {
		client, _, _ := appleApp(t)
		b := browser(client, "Apple")
		_, cookie := startApple(t, b, "/auth/apple/redirect")

		if res := resumeAt(t, b, "/auth/apple/callback", cookie); res.Cookie(cookie.Name) != nil {
			t.Error("took the cookie back")
		}
	})
	t.Run("refusing a code and state sent straight to the callback", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")

		refused(t, resumeAt(t, b, apple.Approve(authorize), cookie))
	})
	t.Run("never finishing an attacker's sign in in another browser, their cookie planted", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		attacker := browser(client, "Attacker")
		authorize, theirs := startApple(t, attacker, "/auth/apple/redirect")
		victim := browser(client, "Victim")
		victim.GetJSON("/login").AssertOK()

		refused(t, resumeAt(t, victim, held(t, postFromApple(t, client, apple.Approve(authorize), theirs)), theirs))
		if signedIn(t, victim) {
			t.Error("the victim is signed in")
		}
	})
	t.Run("refusing a code from another sign in, even with the state and cookie", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")
		other, _ := startApple(t, b, "/auth/apple/redirect")
		code := mustParse(t, apple.Approve(other)).Query().Get("code")
		callback := mustParse(t, apple.Approve(authorize))
		query := callback.Query()
		query.Set("code", code)
		callback.RawQuery = query.Encode()

		refused(t, resumeAt(t, b, held(t, postFromApple(t, client, callback.String(), cookie)), cookie))
	})
	t.Run("having several sign ins going at once", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		first, firstCookie := startApple(t, b, "/auth/apple/redirect")
		_, secondCookie := startApple(t, b, "/auth/apple/redirect")
		if firstCookie.Name == secondCookie.Name {
			t.Error("one cookie for both")
		}

		resumeAt(t, b, held(t, postFromApple(t, client, apple.Approve(first), firstCookie)), firstCookie).AssertOK()
	})
	t.Run("keeping the cookie to this host when the session's is shared with subdomains", func(t *testing.T) {
		client, _, _ := appleApp(t)
		config.From(client.Context()).Session.Domain = ".example.com"
		defer func() { config.From(client.Context()).Session.Domain = "" }()

		if _, cookie := startApple(t, browser(client, "Apple"), "/auth/apple/redirect"); cookie.Domain != "" {
			t.Errorf("domain %q", cookie.Domain)
		}
	})
	t.Run("going back to the login page quietly when the user cancelled at Apple", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")

		resumeAt(t, b, held(t, postFromApple(t, client, apple.Deny(authorize, ""), cookie)), cookie).AssertOK().AssertJSONPath("status", "sso-cancelled")
	})
}

func TestApplesPostRoutes(t *testing.T) {
	t.Run("taking the post without the session or the csrf token, under the per-address limit", func(t *testing.T) {
		client, _, _ := appleApp(t, func(cfg *keyring.Config) { cfg.Limits.LoginOptions = 3 })

		for range 3 {
			res := client.NewBrowser().WithoutRedirects().Post("/auth/apple/callback", url.Values{"state": {"x"}})
			res.AssertStatus(http.StatusSeeOther)
			if set := res.Header.Values("Set-Cookie"); len(set) != 0 {
				t.Errorf("set %v", set)
			}
		}
		refused := client.NewBrowser().WithoutRedirects().Post("/auth/apple/callback", url.Values{"state": {"x"}}).AssertStatus(429)
		if set := refused.Header.Values("Set-Cookie"); len(set) != 0 {
			t.Errorf("set %v", set)
		}
	})
	t.Run("limiting the post by the client IP the application works out", func(t *testing.T) {
		client, _, _ := appleApp(t, fromFlyClientIP, func(cfg *keyring.Config) { cfg.Limits.LoginOptions = 1 })
		post := func(ip string) *webtest.Response {
			return client.NewBrowser().WithoutRedirects().WithHeader("Fly-Client-IP", ip).Post("/auth/apple/callback", url.Values{"state": {"x"}})
		}

		post("198.51.100.7").AssertStatus(http.StatusSeeOther)
		post("198.51.100.7").AssertStatus(429)
		post("203.0.113.9").AssertStatus(http.StatusSeeOther)
	})
	t.Run("leaving out a StartSession the application gave a config of its own", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple")), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Middleware = func(m *laravel.Middleware, _ *config.Config) {
				if !m.Web.Replace(&middleware.StartSession{Store: session.NewMemoryStore(2 * time.Hour)}) {
					t.Fatal("no StartSession to replace")
				}
			}
		}))
		apple.Serve(t, client)
		b := browser(client, "Apple")
		b.GetJSON("/login").AssertOK()
		if b.GetJSON("/login").Cookie(sessionCookie(client)) == nil {
			t.Fatal("the application's own StartSession started no session")
		}

		for _, res := range []*webtest.Response{
			client.NewBrowser().WithoutRedirects().Post("/auth/apple/callback", url.Values{"state": {"x"}}).AssertStatus(http.StatusSeeOther),
			client.NewBrowser().WithHeader("Accept", "application/json").PostJSON("/auth/apple/notifications", apple.Notification(keyring.NotificationEmailEnabled, nil, nil)).AssertOK(),
		} {
			if set := res.Header.Values("Set-Cookie"); len(set) != 0 {
				t.Errorf("set %v", set)
			}
		}
	})
	t.Run("answering 404 for a provider that gets back with a GET, and 405 for one that isn't configured", func(t *testing.T) {
		client, _, _ := appleApp(t, keyringtest.NewFakeIdentityProvider("", "").Register("fake"))

		client.NewBrowser().Post("/auth/fake/callback", url.Values{}).AssertNotFound()
		client.NewBrowser().Post("/auth/nobody/callback", url.Values{}).AssertStatus(http.StatusMethodNotAllowed)
	})
	t.Run("leaving an application's own POST under /auth for a name Keyring doesn't configure", func(t *testing.T) {
		apple := keyringtest.NewFakeIdentityProvider("", "")
		client := newApp(t, quick(apple.Register("fake")), webRoutes(func(route *routing.Router) {
			route.Post("/auth/apple/callback", func(*web.Request) *web.Response { return web.Text("mine") }).
				Without(sessionlessForApp()...)
		}))

		client.NewBrowser().Post("/auth/apple/callback", url.Values{}).AssertOK().AssertSee("mine")
	})
	t.Run("holding and completing at an application's own routes", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple")), webRoutes(func(route *routing.Router) {
			route.Get("/own/apple/start", func(r *web.Request) *web.Response {
				to, err := keyring.From[user](r).StartSSO(r, "apple", "sign-up", "http://example.com/own/apple/callback", keyring.SSOStart{})
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(map[string]any{"url": to})
			})
			route.Post("/own/apple/callback", func(r *web.Request) *web.Response {
				to, err := keyring.From[user](r).HoldSSO(r, "apple")
				if err != nil {
					return web.Fail(err)
				}

				return web.Redirect(to).WithStatus(http.StatusSeeOther)
			}).Without(sessionlessForApp()...)
			route.Get("/own/apple/callback", func(r *web.Request) *web.Response {
				identity, err := keyring.From[user](r).CompleteSSO(r, "apple")
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(map[string]any{"name": identity.Name, "purpose": identity.Request.Purpose})
			})
		}))
		apple.Serve(t, client)
		b := browser(client, "Own")

		authorize, cookie := startApple(t, b, "/own/apple/start")
		post := postFromApple(t, client, apple.Approve(authorize), cookie)
		location := held(t, post)
		if !strings.HasPrefix(location, "http://example.com/own/apple/callback?resume=") || len(post.Header.Values("Set-Cookie")) != 0 {
			t.Errorf("location %s, set %v", location, post.Header.Values("Set-Cookie"))
		}
		resumeAt(t, b, location, cookie).AssertOK().AssertJSONPath("name", "Taylor Otwell").AssertJSONPath("purpose", "sign-up")

		if _, err := keyring.From[user](client.Context()).HoldSSO(nil, "nobody"); err == nil {
			t.Error("held for nobody")
		}
	})
}

// sessionlessForApp is what an application's own POST route for a
// provider leaves off: Laravel for Go's session and CSRF middleware.
func sessionlessForApp() []web.Middleware {
	return keyring.SessionlessMiddleware[user]()
}

func TestAppleComesBackToTheSameURLAfterADetour(t *testing.T) {
	t.Run("finishing a link once the user has confirmed it's them", func(t *testing.T) {
		client, apple, _ := appleApp(t, func(cfg *keyring.Config) {
			cfg.ChangesMiddleware = []web.Middleware{keyring.RequireFreshVerification[user]{Within: 5 * time.Minute}}
		})
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Apple")
		signIn(b, "taylor@example.test", password).AssertOK()
		begun := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "apple", "password": password}).AssertOK()
		authorize := begun.JSON[map[string]any]()["enrollment"].(map[string]any)["url"].(string)
		cookie := bindingOf(t, begun)
		client.Travel(6 * time.Minute)
		defer client.TravelBack()
		location := held(t, postFromApple(t, client, apple.Approve(authorize), cookie))

		assertConfirmRequired(t, resumeAt(t, b, location, cookie))
		b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
		resumeAt(t, b, location).AssertOK().AssertJSONPath("status", "authenticator-added")

		// Done with, it's gone from the session too.
		resumeAt(t, b, location).AssertUnprocessable()
	})
	t.Run("confirming a step-up at Apple", func(t *testing.T) {
		client, apple, _ := appleApp(t, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Freshness = keyring.RoundTrip })
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		signInAtApple(t, client, apple, b).AssertOK()
		client.Travel(stale)
		defer client.TravelBack()

		assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
		challenge := b.GetJSON("/confirm/sso").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)
		link := mustParse(t, challenge["url"].(string))
		authorize, cookie := startApple(t, b, link.Path+"?"+link.RawQuery)

		resumeAt(t, b, held(t, postFromApple(t, client, apple.Approve(authorize), cookie)), cookie).AssertOK().AssertJSONPath("status", "authenticated")
		b.DeleteJSON("/user/sessions", nil).AssertOK()
	})
	t.Run("letting a user held for a new password confirm at Apple", func(t *testing.T) {
		client, apple, _ := appleApp(t, func(cfg *keyring.Config) {
			cfg.SSO.Providers[0].Freshness = keyring.RoundTrip
			cfg.PasswordChangeURL = "/settings/password"
		})
		id := createUser(t, client, "taylor@example.test")
		appleLink(t, client, id)
		b := browser(client, "Apple")
		signInAtApple(t, client, apple, b).AssertOK()
		if _, err := keyring.From[user](client.Context()).RequirePasswordChange(client.Context(), loadUser(t, client, id), ""); err != nil {
			t.Fatal(err)
		}
		client.Travel(stale)
		defer client.TravelBack()

		b.DeleteJSON("/user/sessions", nil)
		challenge := b.GetJSON("/confirm/sso").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)
		link := mustParse(t, challenge["url"].(string))
		authorize, cookie := startApple(t, b, link.Path+"?"+link.RawQuery)

		resumeAt(t, b, held(t, postFromApple(t, client, apple.Approve(authorize), cookie)), cookie).AssertOK().AssertJSONPath("status", "authenticated")
	})
	t.Run("keeping a redeemed key in the session only until request_for runs out", func(t *testing.T) {
		client, apple, _ := appleApp(t, func(cfg *keyring.Config) {
			cfg.ChangesMiddleware = []web.Middleware{keyring.RequireFreshVerification[user]{Within: 5 * time.Minute}}
		})
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Apple")
		signIn(b, "taylor@example.test", password).AssertOK()
		begun := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "apple", "password": password}).AssertOK()
		authorize := begun.JSON[map[string]any]()["enrollment"].(map[string]any)["url"].(string)
		cookie := bindingOf(t, begun)
		client.Travel(6 * time.Minute)
		defer client.TravelBack()
		location := held(t, postFromApple(t, client, apple.Approve(authorize), cookie))
		assertConfirmRequired(t, resumeAt(t, b, location, cookie))

		// Ten minutes after it was redeemed, the key holds nothing, so the
		// callback names no sign in at all, not one that expired.
		client.Travel(16*time.Minute + time.Second)
		resumeAt(t, b, location).AssertUnprocessable().
			AssertJSONPath("errors.provider.0", "We couldn't sign you in with Apple. Please try again.")
		if len(ssoRows(t, client)) != 0 {
			t.Errorf("rows %v", ssoRows(t, client))
		}
	})
	t.Run("forgetting a redeemed key when the user signs out and in again before coming back", func(t *testing.T) {
		client, apple, _ := appleApp(t, func(cfg *keyring.Config) {
			cfg.ChangesMiddleware = []web.Middleware{keyring.RequireFreshVerification[user]{Within: 5 * time.Minute}}
		})
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Apple")
		signIn(b, "taylor@example.test", password).AssertOK()
		begun := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "apple", "password": password}).AssertOK()
		authorize := begun.JSON[map[string]any]()["enrollment"].(map[string]any)["url"].(string)
		cookie := bindingOf(t, begun)
		client.Travel(6 * time.Minute)
		defer client.TravelBack()
		location := held(t, postFromApple(t, client, apple.Approve(authorize), cookie))
		assertConfirmRequired(t, resumeAt(t, b, location, cookie))

		b.PostJSON("/logout", nil).AssertNoContent()
		signIn(b, "taylor@example.test", password).AssertOK()

		resumeAt(t, b, location).AssertUnprocessable()
		if len(ssoRows(t, client)) != 0 {
			t.Errorf("rows %v", ssoRows(t, client))
		}
	})
	t.Run("signing in after a 429, at the same url", func(t *testing.T) {
		client, apple, _ := appleApp(t, func(cfg *keyring.Config) { cfg.Limits.LoginOptions = 2 })
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")
		authorize, cookie := startApple(t, b, "/auth/apple/redirect")
		location := held(t, postFromApple(t, client, apple.Approve(authorize), cookie))

		resumeAt(t, b, location, cookie).AssertStatus(429)
		client.Travel(time.Minute + time.Second)
		defer client.TravelBack()
		resumeAt(t, b, location).AssertOK().AssertJSONPath("status", "authenticated")
	})
}

// appleIdentityOf signs in at Apple at the application's own routes, and
// answers who came back, as the own routes give it.
func appleIdentityOf(t testing.TB, apple *keyringtest.FakeIdentityProvider, configure ...func(cfg *keyring.Config)) (map[string]any, *webtest.Response) {
	t.Helper()

	client := newApp(t, quick(append([]func(cfg *keyring.Config){apple.Register("apple")}, configure...)...), webRoutes(func(route *routing.Router) {
		route.Get("/own/apple/start", func(r *web.Request) *web.Response {
			to, err := keyring.From[user](r).StartSSO(r, "apple", "own", "http://example.com/own/apple/callback", keyring.SSOStart{})
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{"url": to})
		})
		route.Post("/own/apple/callback", func(r *web.Request) *web.Response {
			to, err := keyring.From[user](r).HoldSSO(r, "apple")
			if err != nil {
				return web.Fail(err)
			}

			return web.Redirect(to).WithStatus(http.StatusSeeOther)
		}).Without(sessionlessForApp()...)
		route.Get("/own/apple/callback", func(r *web.Request) *web.Response {
			identity, err := keyring.From[user](r).CompleteSSO(r, "apple")
			if failed, ok := errors.AsType[*keyring.SSOFailed](err); ok {
				return web.JSON(map[string]any{"reason": failed.Reason, "message": failed.Error()}).WithStatus(422)
			}
			if err != nil {
				return web.Fail(err)
			}
			_, hasUser := identity.Claims["user"]

			return web.JSON(map[string]any{
				"issuer": identity.Issuer, "subject": identity.Subject, "email": identity.Email, "emailVerified": identity.EmailVerified,
				"name": identity.Name, "private": identity.Claims["is_private_email"], "verifiedClaim": identity.Claims["email_verified"],
				"hasUser": hasUser, "user": identity.Claims["user"], "authTime": identity.AuthTime,
			})
		})
	}))
	apple.Serve(t, client)
	b := browser(client, "Own")
	authorize, cookie := startApple(t, b, "/own/apple/start")
	res := resumeAt(t, b, held(t, postFromApple(t, client, apple.Approve(authorize), cookie)), cookie)
	if res.Status != 200 {
		return nil, res
	}

	return res.JSON[map[string]any](), res
}

func TestWhoAppleSaysSignedIn(t *testing.T) {
	t.Run("a sign in without an address, linked by the subject alone", func(t *testing.T) {
		identity, _ := appleIdentityOf(t, keyringtest.AppleIdentityProvider().SignIn(map[string]any{"email": nil}))
		if identity["subject"] != appleSubject || identity["email"] != nil || identity["emailVerified"] != false || identity["private"] != false {
			t.Errorf("identity %v", identity)
		}

		client, apple, _ := appleApp(t)
		apple.SignIn(map[string]any{"email": nil})
		appleLink(t, client, createUser(t, client, "taylor@example.test"))
		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK().AssertJSONPath("status", "authenticated")
	})
	t.Run("the subject, the address and, the first time only, the name", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		var first, second map[string]any
		t.Run("first", func(t *testing.T) { first, _ = appleIdentityOf(t, apple) })
		if first["issuer"] != "https://appleid.apple.com" || first["subject"] != appleSubject || first["email"] != "taylor@example.com" ||
			first["emailVerified"] != true || first["name"] != "Taylor Otwell" || first["verifiedClaim"] != true || first["private"] != false ||
			first["authTime"] != nil {
			t.Errorf("first %v", first)
		}
		user, _ := json.Marshal(first["user"])
		if string(user) != `{"email":"taylor@example.com","name":{"firstName":"Taylor","lastName":"Otwell"}}` {
			t.Errorf("user %s", user)
		}

		t.Run("second", func(t *testing.T) { second, _ = appleIdentityOf(t, apple) })
		if second["subject"] != appleSubject || second["name"] != "" || second["hasUser"] != false {
			t.Errorf("second %v", second)
		}
	})
	t.Run("a name trimmed, with one part, or none that's blank or empty", func(t *testing.T) {
		for _, c := range []struct {
			apple *keyringtest.FakeIdentityProvider
			want  string
		}{
			{keyringtest.AppleIdentityProvider().Named("  Taylor ", " Otwell  "), "Taylor Otwell"},
			{keyringtest.AppleIdentityProvider().Named("Taylor", " "), "Taylor"},
			{keyringtest.AppleIdentityProvider().Named("", ""), ""},
			{keyringtest.AppleIdentityProvider().PostsUser("{}"), ""},
		} {
			t.Run(c.want, func(t *testing.T) {
				got, _ := appleIdentityOf(t, c.apple)
				if got["name"] != c.want {
					t.Errorf("name %q, want %q", got["name"], c.want)
				}
			})
		}
		t.Run("empty", func(t *testing.T) {
			if got, _ := appleIdentityOf(t, keyringtest.AppleIdentityProvider().PostsUser("{}")); got["hasUser"] != false {
				t.Errorf("an empty user is kept: %v", got)
			}
		})
	})
	t.Run("a private relay address as verified and private", func(t *testing.T) {
		for _, private := range []any{"true", true, nil} {
			t.Run("", func(t *testing.T) {
				got, _ := appleIdentityOf(t, keyringtest.AppleIdentityProvider().SignIn(map[string]any{"email": "x7kq2m9p4d@privaterelay.appleid.com", "is_private_email": private}))
				if got["emailVerified"] != true || got["private"] != true {
					t.Errorf("%v: %v", private, got)
				}
			})
		}
	})
	t.Run("email_verified as a boolean or a string of one", func(t *testing.T) {
		for verified, want := range map[any]bool{true: true, "true": true, false: false, "false": false} {
			t.Run("", func(t *testing.T) {
				got, _ := appleIdentityOf(t, keyringtest.AppleIdentityProvider().SignIn(map[string]any{"email_verified": verified}))
				if got["emailVerified"] != want {
					t.Errorf("%v: %v", verified, got)
				}
			})
		}
	})
	t.Run("refusing ID tokens that fail a check", func(t *testing.T) {
		for name, tamper := range map[string]func(p *keyringtest.FakeIdentityProvider){
			"another nonce": func(p *keyringtest.FakeIdentityProvider) {
				p.WithClaims(map[string]any{"nonce": strings.Repeat("a", 43)})
			},
			"another audience": func(p *keyringtest.FakeIdentityProvider) { p.WithClaims(map[string]any{"aud": "com.example.other"}) },
			"another issuer":   func(p *keyringtest.FakeIdentityProvider) { p.WithClaims(map[string]any{"iss": "https://idp.test"}) },
			"expired":          func(p *keyringtest.FakeIdentityProvider) { p.WithClaims(map[string]any{"exp": 1_000_000_000}) },
			"unpublished key":  func(p *keyringtest.FakeIdentityProvider) { p.SignedWithUnpublishedKey() },
		} {
			t.Run(name, func(t *testing.T) {
				apple := keyringtest.AppleIdentityProvider()
				tamper(apple)
				_, res := appleIdentityOf(t, apple)
				res.AssertStatus(422).AssertJSONPath("reason", "invalid_token")
			})
		}
	})
	t.Run("a secret signed with another key, which Apple won't take", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		other := keyringtest.AppleIdentityProvider().PrivateKey()
		_, res := appleIdentityOf(t, apple, func(cfg *keyring.Config) { cfg.SSO.Providers[0].PrivateKey = other })
		res.AssertStatus(422).AssertJSONPath("reason", "exchange_failed")
	})
	t.Run("a key from the .p8 file, or with its line breaks escaped", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		path := filepath.Join(t.TempDir(), "AuthKey_ABC123.p8")
		if err := os.WriteFile(path, []byte(apple.PrivateKey()), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Run("path", func(t *testing.T) {
			if got, _ := appleIdentityOf(t, apple, func(cfg *keyring.Config) { cfg.SSO.Providers[0].PrivateKey = path }); got["subject"] != appleSubject {
				t.Errorf("path: %v", got)
			}
		})
		escaped := strings.ReplaceAll(apple.PrivateKey(), "\n", `\n`)
		t.Run("escaped", func(t *testing.T) {
			if got, _ := appleIdentityOf(t, apple, func(cfg *keyring.Config) { cfg.SSO.Providers[0].PrivateKey = escaped }); got["subject"] != appleSubject {
				t.Errorf("escaped: %v", got)
			}
		})
	})
}

func TestApplesClientSecretIsSignedForEachCode(t *testing.T) {
	client, apple, fake := appleApp(t)
	appleLink(t, client, createUser(t, client, "taylor@example.test"))
	signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()

	var form url.Values
	for _, req := range fake.Sent() {
		if req.URL == "https://appleid.apple.com/auth/token" {
			form, _ = url.ParseQuery(string(req.Body))
		}
	}
	parts := strings.Split(form.Get("client_secret"), ".")
	if len(parts) != 3 || form.Has("code_verifier") || form.Get("client_id") != keyringtest.ClientID {
		t.Fatalf("form %v", form)
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var decoded map[string]any
	_ = json.Unmarshal(claims, &decoded)
	if string(header) != `{"alg":"ES256","kid":"KEYRINGKY1"}` || decoded["iss"] != keyringtest.AppleTeamID || decoded["sub"] != keyringtest.ClientID ||
		decoded["aud"] != "https://appleid.apple.com" || decoded["exp"].(float64)-decoded["iat"].(float64) != 300 {
		t.Errorf("header %s, claims %s", header, claims)
	}
}

func TestConfiguringApple(t *testing.T) {
	for name, c := range map[string]struct {
		freshness keyring.SSOFreshness
		offered   bool
	}{
		"never fresh by default":  {"", true},
		"refusing reauthenticate": {keyring.Reauthenticate, false},
		"taking a round trip":     {keyring.RoundTrip, true},
	} {
		t.Run(name, func(t *testing.T) {
			client, _, _ := appleApp(t, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Freshness = c.freshness })
			providers := client.WithHeader("Accept", "application/json").Get("/login").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["providers"].([]any)
			if offered := len(providers) == 1 && providers[0].(map[string]any)["label"] == "Apple"; offered != c.offered {
				t.Errorf("providers %v", providers)
			}
		})
	}
	t.Run("needing the team, the key and its ID, and a key that's Apple's", func(t *testing.T) {
		for name, change := range map[string]func(p *keyring.SSOProvider){
			"team":   func(p *keyring.SSOProvider) { p.TeamID = "" },
			"key id": func(p *keyring.SSOProvider) { p.KeyID = "" },
			"key":    func(p *keyring.SSOProvider) { p.PrivateKey = "" },
			"not a key": func(p *keyring.SSOProvider) {
				p.PrivateKey = "-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----"
			},
			"no file": func(p *keyring.SSOProvider) { p.PrivateKey = "/nowhere/AuthKey_ABC123.p8" },
		} {
			t.Run(name, func(t *testing.T) {
				client, _, _ := appleApp(t, func(cfg *keyring.Config) { change(&cfg.SSO.Providers[0]) })
				client.GetJSON("/auth/apple/redirect").AssertStatus(500)
			})
		}
	})
	t.Run("taking an issuer of a stand-in for Apple only in the local and testing environments", func(t *testing.T) {
		for env, taken := range map[string]bool{"testing": true, "local": true, "staging": false, "production": false} {
			t.Run(env, func(t *testing.T) {
				for _, issuer := range []string{"https://apple.stand-in.test", "https://appleid.apple.com"} {
					apple := keyringtest.AppleIdentityProvider()
					client := newApp(t, quick(apple.Register("apple"), func(cfg *keyring.Config) {
						cfg.SSO.Providers[0].Issuer = issuer
					}), laraveltest.Env(map[string]string{"APP_ENV": env, "APP_URL": "http://example.com"}))
					apple.Serve(t, client).PreventStrayRequests()

					res := client.GetJSON("/auth/apple/redirect")
					refused := slices.ContainsFunc(res.Reported, func(err error) bool {
						return strings.Contains(err.Error(), "names an issuer other than Apple's")
					})
					if want := issuer != "https://appleid.apple.com" && !taken; refused != want {
						t.Errorf("%s: refused %v, reported %v", issuer, refused, res.Reported)
					}
					if issuer == "https://appleid.apple.com" {
						res.AssertOK()
					}
				}
			})
		}
	})
	t.Run("taking scopes of its own, without openid", func(t *testing.T) {
		client, _, _ := appleApp(t, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Scopes = []string{"email"} })
		authorize, _ := startApple(t, browser(client, "Apple"), "/auth/apple/redirect")
		if scope := mustParse(t, authorize).Query().Get("scope"); scope != "email" {
			t.Errorf("scope %q", scope)
		}
	})
	t.Run("keeping the key out of what's printed", func(t *testing.T) {
		provider := keyring.AppleProvider("apple", "com.example.web", keyring.AppleKey{TeamID: "TEAM", KeyID: "KEY", PrivateKey: "secret-key"})
		if printed := provider.String(); strings.Contains(printed, "secret-key") {
			t.Errorf("printed %s", printed)
		}
	})
}

// sha256Of is the text's SHA-256, in hex.
func sha256Of(text string) string {
	sum := sha256.Sum256([]byte(text))

	return hex.EncodeToString(sum[:])
}

// ssoCredential is a link's credential ID, as Keyring stores it.
func ssoCredential(issuer, subject string) string {
	return "sso:" + sha256Of(issuer+"\x00"+subject)
}
