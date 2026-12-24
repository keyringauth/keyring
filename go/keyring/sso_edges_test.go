package keyring_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/httpclient"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// The edges of single sign-on: what a provider answers with and how
// Keyring calls it, labels, freshness across two providers on one issuer,
// callbacks a signed-in browser has no request for, and what the PHP
// package's tests check that the others don't.

// quickToo adds "quick", a second provider on the fake's issuer whose sign
// ins count as a round trip.
func quickToo(cfg *keyring.Config) {
	quick := keyring.OIDCProvider("quick", idpIssuer, idpClient, idpSecret)
	quick.Label, quick.Freshness = "Quick", keyring.SSORoundTrip
	cfg.SSO.Providers = append(cfg.SSO.Providers, quick)
}

// asPage is the browser asking for pages, not JSON, and left where a
// redirect sends it.
func asPage(b *laraveltest.Client) *laraveltest.Client {
	return b.WithHeader("Accept", "text/html").WithoutRedirects()
}

// providerOfLink sets the only link's provider in its meta, as a config
// that renamed or removed it leaves it.
func providerOfLink(t testing.TB, client *laraveltest.Client, provider string) {
	t.Helper()

	meta := `{"provider":"` + provider + `","issuer":"https:\/\/idp.example.test","subject":"sub-1","email":null}`
	if _, err := db.Table("keyring_authenticators").Where("factor", "=", "sso").Update(client.Context(), db.Values{"meta": meta}); err != nil {
		t.Fatal(err)
	}
}

// 1. A driver's own freshness, and the label a provider without one gets.

func TestAProviderWithoutALabelIsNamedAsStrHeadlineNamesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
		cfg.SSO.Providers = nil
		for _, name := range []string{"OKTA", "AzureAD", "b2c", "my_IDP"} {
			cfg.SSO.Providers = append(cfg.SSO.Providers, keyring.OIDCProvider(name, idpIssuer, idpClient, idpSecret))
		}
	}))
	p := newIdP(t, client)

	res := client.WithHeader("Accept", "application/json").Get("/login").AssertOK()
	var labels []string
	for _, provider := range res.JSON[map[string]any]()["props"].(map[string]any)["providers"].([]any) {
		labels = append(labels, provider.(map[string]any)["label"].(string))
	}
	if got := strings.Join(labels, "|"); got != "O K T A|Azure A D|B2C|My I D P" {
		t.Errorf("labels %s", got)
	}

	linkedAt(t, client, p, "AzureAD", "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})
	if rows := ssoRows(t, client); len(rows) != 1 || rows[0].Name != "Azure A D (taylor@idp.test)" {
		t.Errorf("rows %+v", rows)
	}
	if added := loggedOf(t, client, "authenticator_added"); len(added) != 1 || added[0].Meta == nil || *added[0].Meta != `{"name":"Azure A D (taylor@idp.test)"}` {
		t.Errorf("logged %+v", added)
	}
}

// 2. How Keyring calls a provider.

// recordingIdP is a provider on a real server on this machine, recording
// every request it gets, which answers the token endpoint with a 503.
type recordingIdP struct {
	*httptest.Server
	mu          sync.Mutex
	got         []*http.Request
	connections int
}

func newRecordingIdP(t *testing.T) *recordingIdP {
	t.Helper()

	p := &recordingIdP{}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.got = append(p.got, r)
		p.mu.Unlock()

		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 p.URL,
				"authorization_endpoint": p.URL + "/authorize",
				"token_endpoint":         p.URL + "/token",
				"jwks_uri":               p.URL + "/jwks",
			})
		default:
			http.Error(w, `{"error":"temporarily_unavailable"}`, http.StatusServiceUnavailable)
		}
	}))
	p.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			p.mu.Lock()
			p.connections++
			p.mu.Unlock()
		}
	}
	p.Start()
	t.Cleanup(p.Close)

	return p
}

func TestTheApplicationsOwnHTTPClientSettingsNeverReachAProvider(t *testing.T) {
	parallel(t)

	p := newRecordingIdP(t)
	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
		cfg.SSO.Providers = []keyring.SSOProvider{keyring.OIDCProvider("idp", p.URL, idpClient, idpSecret)}
	}), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.HTTP = func(c *httpclient.Client) *httpclient.Client {
			return c.Token("the application's own token").Header("X-Application", "yes").QueryParam("application", "1").Retry(3, time.Millisecond)
		}
	}))
	b := browser(client, "Browser")

	authorize := mustParse(t, startSSO(t, b, ""))
	callback := "/auth/idp/callback?" + url.Values{"code": {"abc"}, "state": {authorize.Query().Get("state")}, "iss": {p.URL}}.Encode()
	res := b.GetJSON(callback).AssertUnprocessable()

	assertSSOFailed(t, res, keyring.SSOExchangeFailed, "refused the code (503)")
	p.mu.Lock()
	defer p.mu.Unlock()
	var paths []string
	for _, req := range p.got {
		paths = append(paths, req.Method+" "+req.URL.Path)
		if req.Header.Get("X-Application") != "" || strings.HasPrefix(req.Header.Get("Authorization"), "Bearer") || req.URL.Query().Has("application") {
			t.Errorf("%s %s came with the application's own settings: %v %s", req.Method, req.URL.Path, req.Header, req.URL.RawQuery)
		}
		if req.Header.Get("Accept") != "application/json" {
			t.Errorf("%s %s asked for %q", req.Method, req.URL.Path, req.Header.Get("Accept"))
		}
	}
	// Read once, and a refused code isn't sent again.
	if got := strings.Join(paths, ", "); got != "GET /.well-known/openid-configuration, POST /token" {
		t.Errorf("sent %s", got)
	}
	if !strings.HasPrefix(p.got[1].Header.Get("Authorization"), "Basic ") {
		t.Errorf("the token endpoint got %v", p.got[1].Header)
	}
	// One transport, so the second request goes over the first's
	// connection.
	if p.connections != 1 {
		t.Errorf("connected %d times", p.connections)
	}
}

func TestOnlyAProvidersOwn2xxAnswerCounts(t *testing.T) {
	parallel(t)

	discovery := map[string]any{
		"issuer":                 idpIssuer,
		"authorization_endpoint": idpIssuer + "/authorize",
		"token_endpoint":         idpIssuer + "/token",
		"jwks_uri":               idpIssuer + "/jwks",
	}

	t.Run("a redirect from discovery isn't followed", func(t *testing.T) {
		client := newApp(t, quick(ssoOn))
		fake := httpclienttest.New(client).PreventStrayRequests().
			Respond(idpIssuer+"/.well-known/openid-configuration", httpclienttest.JSON(discovery).WithStatus(http.StatusFound).WithHeader("Location", "https://evil.test/discovery")).
			Respond("https://evil.test/*", httpclienttest.JSON(discovery))

		res := browser(client, "Browser").GetJSON("/auth/idp/redirect").AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOUnavailable, "could not be read")
		fake.AssertNotSent(func(req *httpclienttest.Request) bool { return strings.HasPrefix(req.URL, "https://evil.test") })
	})
	t.Run("tokens with a redirect", func(t *testing.T) {
		client := newApp(t, quick(ssoOn))
		p := newIdP(t, client)
		linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		b := browser(client, "Browser")
		callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
		p.exchange = func(req *httpclienttest.Request) httpclienttest.Answer {
			return p.granting(req).(httpclienttest.Response).WithStatus(http.StatusMovedPermanently).WithHeader("Location", "https://evil.test/token")
		}

		res := b.GetJSON(callback).AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOExchangeFailed, "refused the code (301)")
		if signedIn(t, b) {
			t.Error("signed in")
		}
	})
	t.Run("keys with a redirect", func(t *testing.T) {
		client := newApp(t, quick(ssoOn))
		p := newIdP(t, client)
		linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		_ = cache.Flush(client.Context())
		p.mu.Lock()
		p.discovery["jwks_uri"] = idpIssuer + "/moved/keys"
		p.mu.Unlock()
		p.fake.Respond(idpIssuer+"/moved/keys", httpclienttest.JSON(map[string]any{"keys": p.keys}).WithStatus(http.StatusTemporaryRedirect).WithHeader("Location", idpIssuer+"/jwks"))
		reads := p.keyReads

		b := browser(client, "Browser")
		res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOUnavailable, "could not be read")
		if p.keyReads != reads {
			t.Errorf("followed the redirect to the keys")
		}
	})
	t.Run("more than a mebibyte", func(t *testing.T) {
		client := newApp(t, quick(ssoOn))
		p := newIdP(t, client)
		p.discovery["padding"] = strings.Repeat("a", 1<<20)

		res := browser(client, "Browser").GetJSON("/auth/idp/redirect").AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOUnavailable, "could not be read")
	})
}

func TestOneCallbackReadsDiscoveryAndLooksEachHostUpOnceWithNothingCached(t *testing.T) {
	var mu sync.Mutex
	lookUps := map[string]int{}
	client := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
		cfg.SSO.CacheFor = 0
		cfg.SSO.ResolveHosts = func(_ context.Context, host string) []string {
			mu.Lock()
			defer mu.Unlock()
			lookUps[host]++

			return []string{"93.184.216.34"}
		}
	}))
	p := newIdP(t, client)
	p.discovery["token_endpoint"] = "https://tokens.example.test/token"
	p.discovery["jwks_uri"] = "https://keys.example.test/jwks"
	p.fake.Respond("https://tokens.example.test/token", httpclienttest.AnswerFunc(p.token))
	p.fake.Respond("https://keys.example.test/jwks", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer {
		return httpclienttest.JSON(map[string]any{"keys": p.keys})
	}))
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	discovery := idpIssuer + "/.well-known/openid-configuration"

	b := browser(client, "Browser")
	authorize := startSSO(t, b, "")
	read := p.sent(discovery)
	mu.Lock()
	clear(lookUps)
	mu.Unlock()
	b.GetJSON(p.signIn(authorize, account{subject: "sub-1"})).AssertOK().AssertJSONPath("status", "authenticated")

	if n := p.sent(discovery) - read; n != 1 {
		t.Errorf("the callback read discovery %d times", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if lookUps["tokens.example.test"] != 1 || lookUps["keys.example.test"] != 1 {
		t.Errorf("looked up %v", lookUps)
	}
}

// 3. A failure a driver of the application's own wraps.

// downCorp is corp, unreachable.
type downCorp struct {
	corp
}

func (downCorp) AuthorizationURL(context.Context, keyring.AuthorizationRequest) (string, error) {
	return "", fmt.Errorf("corp: %w", keyring.NewSSOFailed(keyring.SSOUnavailable, "[corp] is down."))
}

func TestALinkToAProviderThatsDownIsAnsweredAsAFailure(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Factors.SingleSignOn = true
		cfg.Features.ManageAuthenticators = true
		cfg.SSO.Providers = []keyring.SSOProvider{{Name: "corp", Driver: "corp"}}
		cfg.SSO.Extend("corp", func(keyring.SSOProvider) (keyring.IdentityProvider, error) {
			return downCorp{corp{name: "corp", freshness: keyring.SSONever}}, nil
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser")
	signIn(b, "taylor@example.test", password).AssertOK()

	res := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "corp", "password": password}).AssertUnprocessable()

	res.AssertJSONPath("errors.provider.0", "We couldn't sign you in with Corp. Please try again.")
	assertSSOFailed(t, res, keyring.SSOUnavailable, "[corp] is down.")
}

// 4. A callback a signed-in browser has no live request for.

func TestASignedInCallbackWithNoLiveRequest(t *testing.T) {
	parallel(t)

	t.Run("a link that expired goes back to the page it was started from", func(t *testing.T) {
		client := newApp(t, quick(ssoOn))
		p := newIdP(t, client)
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Browser")
		signIn(b, "taylor@example.test", password).AssertOK()
		begin := func() string {
			begun := b.WithHeader("Referer", site("/settings/security")).PostJSON("/user/authenticators/sso", map[string]any{"provider": "idp", "password": password}).AssertOK()

			return p.signIn(begun.JSON[map[string]any]()["enrollment"].(map[string]any)["url"].(string), account{subject: "sub-1"})
		}
		callback, other := begin(), begin()
		client.Travel(11 * time.Minute)
		defer client.TravelBack()

		res := asPage(b).Get(callback).AssertFound()

		if res.Header.Get("Location") != site("/settings/security") {
			t.Errorf("sent to %s", res.Header.Get("Location"))
		}
		b.GetJSON(other).AssertUnprocessable().AssertJSONPath("errors.provider.0", "Setting this up took too long. Please start again.")
		// Taken, it's gone: sent again, nothing says what it was for.
		b.GetJSON(callback).AssertUnprocessable().AssertJSONPath("errors.provider.0", ssoFailedOnIdP)
		if rows := ssoRows(t, client); len(rows) != 0 {
			t.Errorf("rows %+v", rows)
		}
		if types := loggedTypes(t, client); count(types, "enrollment_refused") != 0 {
			t.Errorf("logged %v", types)
		}
	})
	t.Run("a confirm that expired goes back to the confirm page", func(t *testing.T) {
		client, p, b, _ := confirming(t)
		authorize := confirmAt(t, b, "")
		other := confirmAt(t, b, "")
		client.Travel(11 * time.Minute)

		res := asPage(b).Get(p.signIn(authorize, account{subject: "sub-1"})).AssertFound()

		if res.Header.Get("Location") != site("/confirm") {
			t.Errorf("sent to %s", res.Header.Get("Location"))
		}
		b.GetJSON(p.signIn(other, account{subject: "sub-1"})).AssertUnprocessable().
			AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
		if failures := loggedOf(t, client, "factor_failed"); len(failures) != 0 {
			t.Errorf("%+v", failures)
		}
	})
	t.Run("an unknown state with a confirm in progress goes back to the confirm page", func(t *testing.T) {
		_, _, b, _ := confirming(t)
		confirmAt(t, b, "")

		for _, query := range []string{"?code=abc&state=nope", "?code=abc"} {
			res := asPage(b).Get("/auth/idp/callback" + query).AssertFound()
			if res.Header.Get("Location") != site("/confirm") {
				t.Errorf("%s sent to %s", query, res.Header.Get("Location"))
			}
			b.GetJSON("/auth/idp/callback"+query).AssertUnprocessable().AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
		}
	})
	t.Run("an unknown state with nothing in progress goes home", func(t *testing.T) {
		client := newApp(t, quick(ssoOn))
		_, b := linkedUser(t, client, newIdP(t, client), "taylor@example.test", account{subject: "sub-1"})

		res := asPage(b).Get("/auth/idp/callback?code=abc&state=nope").AssertFound()

		if res.Header.Get("Location") != site("/dashboard") {
			t.Errorf("sent to %s", res.Header.Get("Location"))
		}
		b.GetJSON("/auth/idp/callback?code=abc&state=nope").AssertUnprocessable().AssertJSONPath("errors.provider.0", ssoFailedOnIdP)
	})
	t.Run("an expired request of the application's own goes home", func(t *testing.T) {
		client := newApp(t, quick(ssoOn), owning())
		newIdP(t, client)
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Browser")
		signIn(b, "taylor@example.test", password).AssertOK()
		state := ownStart(t, b, "idp", "").Query().Get("state")
		client.Travel(11 * time.Minute)
		defer client.TravelBack()
		callback := "/auth/idp/callback?" + url.Values{"code": {"abc"}, "state": {state}}.Encode()

		res := asPage(b).Get(callback).AssertFound()

		if res.Header.Get("Location") != site("/dashboard") {
			t.Errorf("sent to %s", res.Header.Get("Location"))
		}
		b.GetJSON(callback).AssertUnprocessable().AssertJSONPath("errors.provider.0", ssoFailedOnIdP)
	})
}

// 5. Freshness across two providers on one issuer.

func TestASignInCountsForTheStrictestOfTheLinksProviderAndTheOneItCameThrough(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name, linkedWith, through string
		fresh                     bool
	}{
		{"linked with one that reauthenticates, through a round trip", "idp", "quick", false},
		{"linked with a round trip, through one that reauthenticates", "quick", "idp", false},
		{"a round trip both ways", "quick", "quick", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(ssoOn, quickToo, unlimited))
			p := newIdP(t, client)
			linkedAt(t, client, p, c.linkedWith, "taylor@example.test", account{subject: "sub-1"})

			b := browser(client, "Elsewhere")
			b.GetJSON(p.signIn(startSSOAt(t, b, c.through), account{subject: "sub-1", authTime: unix(nowOf(client) - 3600)})).AssertOK()

			res := b.DeleteJSON("/user/sessions", nil)
			if c.fresh {
				res.AssertOK()
			} else {
				assertConfirmRequired(t, res)
			}
		})
	}
}

func TestALinkWhoseProviderWasRenamedOrRemoved(t *testing.T) {
	parallel(t)

	t.Run("goes by the provider it came through, and moves to it", func(t *testing.T) {
		for name, authTime := range map[string]*int64{"an hour ago": nil, "not said": unix(-1)} {
			t.Run(name, func(t *testing.T) {
				client := newApp(t, quick(ssoOn, unlimited))
				p := newIdP(t, client)
				linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
				if _, err := db.Table("users").Update(client.Context(), db.Values{"password": nil}); err != nil {
					t.Fatal(err)
				}
				providerOfLink(t, client, "renamed")
				if authTime == nil {
					authTime = unix(nowOf(client) - 3600)
				}

				b := browser(client, "Elsewhere")
				b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", authTime: authTime})).AssertOK()

				assertConfirmRequired(t, b.PostJSON("/user/authenticators/totp", map[string]any{}))
				if got := lastLinkMeta(t, client); !strings.Contains(got, `"provider":"idp"`) {
					t.Errorf("meta %s", got)
				}
				b.GetJSON("/confirm").AssertOK().AssertJSONPath("props.factor", "sso").AssertJSONPath("props.challenge.provider", "idp")
			})
		}
	})
	t.Run("isn't offered to confirm with until it moves", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, unlimited))
		p := newIdP(t, client)
		_, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		providerOfLink(t, client, "renamed")
		client.Travel(stale)
		defer client.TravelBack()

		assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
		b.GetJSON("/confirm").AssertOK().AssertJSONPath("props.factor", "password")
	})
	t.Run("loosens nothing, nor tightens anything", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, quickToo, unlimited))
		p := newIdP(t, client)
		linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		providerOfLink(t, client, "gone")

		b := browser(client, "Elsewhere")
		b.GetJSON(p.signIn(startSSOAt(t, b, "quick"), account{subject: "sub-1", authTime: unix(nowOf(client) - 3600)})).AssertOK()

		b.DeleteJSON("/user/sessions", nil).AssertOK()
	})
}

func TestLinkingAgainBringsALinkUpToDate(t *testing.T) {
	parallel(t)

	t.Run("moving it to the provider it came through once its own is gone", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, unlimited))
		p := newIdP(t, client)
		_, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})
		providerOfLink(t, client, "renamed")

		b.GetJSON(p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1", email: "taylor@new.example.test"})).AssertOK().AssertJSONPath("status", "authenticator-updated")

		if got := lastLinkMeta(t, client); !sameJSON(client.Context(), got, `{"provider":"idp","issuer":"https:\/\/idp.example.test","subject":"sub-1","email":"taylor@new.example.test"}`) {
			t.Errorf("meta %s", got)
		}
		if rows := ssoRows(t, client); len(rows) != 1 {
			t.Errorf("rows %+v", rows)
		}
	})
	t.Run("keeping it on its own provider through another on the same issuer", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, quickToo, unlimited))
		p := newIdP(t, client)
		_, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})

		b.GetJSON(p.signIn(beginLink(t, b, "quick"), account{subject: "sub-1", email: "taylor@new.example.test"})).AssertOK().AssertJSONPath("status", "authenticator-updated")

		if got := lastLinkMeta(t, client); !sameJSON(client.Context(), got, `{"provider":"idp","issuer":"https:\/\/idp.example.test","subject":"sub-1","email":"taylor@new.example.test"}`) {
			t.Errorf("meta %s", got)
		}
	})
}

// 6. Confirming.

func TestAConfirmOutOfGuessesStillCounts(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited), owning(func(route *routing.Router) {
		route.Post("/exhaust", func(r *web.Request) *web.Response {
			if err := keyring.ExhaustConfirmForTest(r, auth.User[user](r)); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	client.FreezeSecond()
	p := newIdP(t, client)
	_, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	client.Travel(stale)
	defer client.TravelBack()
	authorize := confirmAt(t, b, "")
	b.PostJSON("/exhaust", nil).AssertNoContent()

	b.GetJSON(p.signIn(authorize, account{subject: "sub-1"})).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "Too many wrong codes. Please start again.").
		AssertJSONPath("reason", "too_many_codes")

	if failures := loggedOf(t, client, "factor_failed"); len(failures) != 1 || *failures[0].Factor != "sso" || failures[0].AuthenticatableID == nil {
		t.Errorf("%+v", failures)
	}
	assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
}

// 7. The ID token, the authorization URL and the callback.

func TestATokenWithoutAKeyIDIsCheckedAgainstEveryKey(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.keys = []map[string]any{jwkOf(other, "other-key"), jwkOf(p.key, "key-1")}
	p.mu.Unlock()
	_ = cache.Flush(client.Context())
	noKeyID := map[string]any{"kid": nil}

	b := browser(client, "Browser")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", header: noKeyID})).AssertOK().AssertJSONPath("status", "authenticated")

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reads := p.keyReads
	b = browser(client, "Stranger")
	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", header: noKeyID, signWith: stranger})).AssertUnprocessable()
	assertSSOFailed(t, res, keyring.SSOInvalidToken, "not signed by any")
	// Without a key ID, there's no new key to read the keys again for.
	if p.keyReads != reads {
		t.Errorf("read the keys again")
	}
}

func TestTheAuthorizationURLsClaimsAndScopes(t *testing.T) {
	parallel(t)

	asked := func(t *testing.T, configure ...func(cfg *keyring.Config)) url.Values {
		t.Helper()

		client := newApp(t, quick(append([]func(cfg *keyring.Config){ssoOn}, configure...)...))
		newIdP(t, client)

		return mustParse(t, startSSO(t, browser(client, "Browser"), "")).Query()
	}
	parameter := func(value string) func(cfg *keyring.Config) {
		return func(cfg *keyring.Config) {
			cfg.SSO.Providers[0].Parameters = []keyring.SSOParameter{{Name: "claims", Value: value}}
		}
	}

	t.Run("the config's claims, with auth_time", func(t *testing.T) {
		query := asked(t, parameter(`{"userinfo":{"email":null},"id_token":{"acr":{"essential":true,"values":["urn:a/b"]}}}`))

		if got := query.Get("claims"); got != `{"userinfo":{"email":null},"id_token":{"acr":{"essential":true,"values":["urn:a/b"]},"auth_time":{"essential":true}}}` {
			t.Errorf("claims %s", got)
		}
	})
	t.Run("claims that aren't JSON", func(t *testing.T) {
		if got := asked(t, parameter("not json")).Get("claims"); got != `{"id_token":{"auth_time":{"essential":true}}}` {
			t.Errorf("claims %s", got)
		}
	})
	t.Run("a provider that doesn't take the claims parameter", func(t *testing.T) {
		for name, supported := range map[string]any{"false": false, "not said": nil, "a string": "true"} {
			t.Run(name, func(t *testing.T) {
				client := newApp(t, quick(ssoOn))
				p := newIdP(t, client)
				p.discovery["claims_parameter_supported"] = supported
				if supported == nil {
					delete(p.discovery, "claims_parameter_supported")
				}

				if query := mustParse(t, startSSO(t, browser(client, "Browser"), "")).Query(); query.Has("claims") {
					t.Errorf("asked %v", query)
				}
			})
		}
	})
	for name, c := range map[string]struct {
		scopes []string
		want   string
	}{
		"the driver's":             {nil, "openid email profile"},
		"the config's":             {[]string{"email", "groups"}, "openid email groups"},
		"without what's left out":  {[]string{"email", "", "groups", ""}, "openid email groups"},
		"none but openid":          {[]string{}, "openid"},
		"openid first, and once":   {[]string{"profile", "openid", "profile"}, "openid profile"},
		"left out, all but openid": {[]string{""}, "openid"},
	} {
		t.Run("scopes, "+name, func(t *testing.T) {
			query := asked(t, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Scopes = c.scopes })
			if got := query.Get("scope"); got != c.want {
				t.Errorf("scope %q, want %q", got, c.want)
			}
		})
	}
	t.Run("scopes, GitHub's own", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
			github := keyring.GitHubProvider("gh", "gh-client", "gh-secret")
			github.Scopes = []string{"read:user", ""}
			cfg.SSO.Providers = append(cfg.SSO.Providers, github)
		}))

		if got := mustParse(t, startSSOAt(t, browser(client, "Browser"), "gh")).Query().Get("scope"); got != "read:user" {
			t.Errorf("scope %q", got)
		}
	})
}

func TestACallbackWithAnArrayForAStringIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	t.Run("state", func(t *testing.T) {
		b := browser(client, "Browser")
		callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
		state := mustParse(t, callback).Query().Get("state")

		res := b.GetJSON(withQuery(callback, "state", nil) + "&state[]=" + state).AssertUnprocessable()

		res.AssertJSONPath("errors.email.0", ssoFailedOnIdP)
		if len(res.Reported) != 0 {
			t.Errorf("reported %v", res.Reported)
		}
		// Its request is still there for the callback with the state.
		b.GetJSON(callback).AssertOK().AssertJSONPath("status", "authenticated")
	})
	t.Run("code", func(t *testing.T) {
		b := browser(client, "Browser")
		callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
		code := mustParse(t, callback).Query().Get("code")

		res := b.GetJSON(withQuery(callback, "code", nil) + "&code[]=" + code).AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOInvalidResponse, "has no code")
		// Spent, the state can't be used again.
		b.GetJSON(callback).AssertUnprocessable()
	})
	t.Run("error", func(t *testing.T) {
		b := browser(client, "Browser")
		callback := withQuery(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}), "code", nil) + "&error[]=access_denied"

		res := b.GetJSON(callback).AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOProviderError, "the error [unreadable]")
	})
}

func TestAnInertiaVisitLoadsTheProviderInFull(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	newIdP(t, client)

	res := client.NewBrowser().WithHeader("X-Inertia", "true").WithoutRedirects().Get("/auth/idp/redirect").AssertStatus(http.StatusConflict)

	if location := res.Header.Get("X-Inertia-Location"); !strings.HasPrefix(location, idpIssuer+"/authorize?") || res.Header.Get("Location") != "" {
		t.Errorf("sent to %q", location)
	}
}

// 8. The identity accepted event.

func TestTheIdentityAcceptedCarriesNoSecrets(t *testing.T) {
	var accepted []keyring.ProviderIdentityAccepted[user]
	client := newApp(t, quick(ssoOn, unlimited), listening(&accepted), owning())
	client.FreezeSecond()
	p := newIdP(t, client)
	as := account{subject: "sub-1", claims: map[string]any{"at_hash": "a", "c_hash": "c", "groups": []string{"staff"}}}
	_, b := linkedUser(t, client, p, "taylor@example.test", as)

	other := browser(client, "Elsewhere")
	other.GetJSON(p.signIn(startSSO(t, other, ""), as)).AssertOK()
	client.Travel(stale)
	defer client.TravelBack()
	b.GetJSON(p.signIn(confirmAt(t, b, ""), as)).AssertOK()

	if len(accepted) != 3 || accepted[0].Purpose != "link" || accepted[1].Purpose != "login" || accepted[2].Purpose != "confirm" {
		t.Fatalf("accepted %+v", accepted)
	}
	for _, event := range accepted {
		identity := event.Identity
		request := identity.Request
		if request.State != "" || request.Nonce != "" || request.CodeVerifier != "" {
			t.Errorf("%s kept the request's secrets: %+v", event.Purpose, request)
		}
		if request.Provider != "idp" || request.Purpose != event.Purpose || request.ExpiresAt == 0 || identity.Subject != "sub-1" {
			t.Errorf("%s lost the request: %+v", event.Purpose, identity)
		}
		for _, secret := range []string{"nonce", "at_hash", "c_hash"} {
			if _, kept := identity.Claims[secret]; kept {
				t.Errorf("%s kept the claim %s", event.Purpose, secret)
			}
		}
		if groups, _ := json.Marshal(identity.Claims["groups"]); string(groups) != `["staff"]` || identity.Claims["sub"] != "sub-1" {
			t.Errorf("%s lost the claims: %v", event.Purpose, identity.Claims)
		}
	}
}
