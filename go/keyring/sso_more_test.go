package keyring_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// More of single sign-on, against the PHP package's Sso tests: the ID
// token's checks, the token endpoint, discovery and keys, the drivers,
// the application's own drivers, freshness, confirming, linking, the
// sign-in pipeline, the pending requests and the config's checks.

// ssoFailedOnIdP is what a sign in with the fake provider that failed says.
const ssoFailedOnIdP = "We couldn't sign you in with IdP. Please try again."

// unlimited lifts the per-minute limits, for a test that signs in often.
func unlimited(cfg *keyring.Config) {
	cfg.Limits.LoginOptions, cfg.Limits.PerIP, cfg.Limits.Forms, cfg.Limits.GuestForms = 0, 0, 0, 0
}

// unix is a pointer to a time in Unix seconds, for an account's authTime.
func unix(at int64) *int64 {
	return &at
}

// nowOf is the application's clock, in Unix seconds.
func nowOf(client *laraveltest.Client) int64 {
	return date.Now(client.Context()).Unix()
}

// ssoFailure is the single sign-on failure the response reported, or nil.
func ssoFailure(res *webtest.Response) *keyring.SSOFailed {
	for _, err := range res.Reported {
		if failed, ok := errors.AsType[*keyring.SSOFailed](err); ok {
			return failed
		}
	}

	return nil
}

// assertSSOFailed checks the response reported a failure for the reason,
// saying why.
func assertSSOFailed(t testing.TB, res *webtest.Response, reason keyring.SSOFailure, why string) {
	t.Helper()

	failed := ssoFailure(res)
	if failed == nil || failed.Reason != reason || !strings.Contains(failed.Error(), why) {
		t.Errorf("reported %v, want %s saying %q", res.Reported, reason, why)
	}
}

// withQuery is the callback with the parameter set to value, or left out
// for nil.
func withQuery(callback, name string, value *string) string {
	to, err := url.Parse(callback)
	if err != nil {
		panic(err)
	}
	query := to.Query()
	query.Del(name)
	if value != nil {
		query.Set(name, *value)
	}

	return to.Path + "?" + query.Encode()
}

// sent is how many requests went to the URL.
func (p *idp) sent(to string) int {
	n := 0
	for _, req := range p.fake.Sent() {
		if req.URL == to {
			n++
		}
	}

	return n
}

// at is another provider on the same fake, whose issuer and discovery
// document live at issuer, signing with keys of its own.
func (p *idp) at(issuer string) *idp {
	p.t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	other := &idp{t: p.t, client: p.client, issuer: issuer, key: key, kid: "other-key-1", grants: map[string]grant{}, fake: p.fake}
	other.discovery = map[string]any{
		"issuer":                 issuer,
		"authorization_endpoint": issuer + "/authorize",
		"token_endpoint":         issuer + "/token",
		"jwks_uri":               issuer + "/jwks",
	}
	other.keys = []map[string]any{jwkOf(key, other.kid)}
	p.fake.Respond(issuer+"/.well-known/openid-configuration", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer {
		other.mu.Lock()
		defer other.mu.Unlock()

		return httpclienttest.JSON(other.discovery)
	}))
	p.fake.Respond(issuer+"/jwks", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer {
		other.mu.Lock()
		defer other.mu.Unlock()
		other.keyReads++

		return httpclienttest.JSON(map[string]any{"keys": other.keys})
	}))
	p.fake.Respond(issuer+"/token", httpclienttest.AnswerFunc(other.token))

	return other
}

// granting answers the token endpoint with the tokens for the code,
// whoever the client says it is.
func (p *idp) granting(req *httpclienttest.Request) httpclienttest.Answer {
	form, _ := url.ParseQuery(string(req.Body))

	p.mu.Lock()
	defer p.mu.Unlock()
	given, ok := p.grants[form.Get("code")]
	if !ok || given.used {
		return httpclienttest.JSON(map[string]any{"error": "invalid_grant"}).WithStatus(400)
	}
	given.used = true
	p.grants[form.Get("code")] = given

	header := map[string]any{"alg": "ES256", "typ": "JWT", "kid": p.kid}
	for name, value := range given.header {
		header[name] = value
	}

	return httpclienttest.JSON(map[string]any{
		"access_token": "access", "token_type": "Bearer",
		"id_token": signJWT(p.t, given.key, header, given.claims),
	})
}

// 1. The ID token's checks.

func TestAnIDTokenThatFailsACheckSignsNobodyIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	client.FreezeSecond()
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := nowOf(client)

	for _, c := range []struct {
		name string
		as   account
		why  string
	}{
		{"signed by another key", account{signWith: stranger}, "not signed by any of the provider's keys"},
		{"alg none", account{header: map[string]any{"alg": "none"}}, "signed with [none]"},
		{"HS256", account{header: map[string]any{"alg": "HS256"}}, "signed with [HS256]"},
		{"RS384", account{header: map[string]any{"alg": "RS384"}}, "signed with [RS384]"},
		{"another iss", account{claims: map[string]any{"iss": "https://evil.test"}}, "from another issuer"},
		{"no aud", account{claims: map[string]any{"aud": nil}}, "for another app"},
		{"another aud", account{claims: map[string]any{"aud": "someone-else"}}, "for another app"},
		{"a list of auds without this client", account{claims: map[string]any{"aud": []string{"a", "b"}}}, "for another app"},
		{"another azp", account{claims: map[string]any{"azp": "other"}}, "issued to another app"},
		{"two auds without azp", account{claims: map[string]any{"aud": []string{idpClient, "other"}}}, "issued to another app"},
		{"expired past the leeway", account{claims: map[string]any{"exp": now - 60}}, "has expired"},
		{"issued in the future", account{claims: map[string]any{"iat": now + 61}}, "one in the future"},
		{"not valid yet", account{claims: map[string]any{"nbf": now + 61}}, "not valid yet"},
		{"another nonce", account{claims: map[string]any{"nonce": strings.Repeat("a", 43)}}, "another sign in"},
		{"no nonce", account{claims: map[string]any{"nonce": nil}}, "another sign in"},
		{"no sub", account{claims: map[string]any{"sub": nil}}, "names no subject"},
		{"an empty sub", account{claims: map[string]any{"sub": ""}}, "names no subject"},
		{"a sub of 256 bytes", account{subject: strings.Repeat("a", 256)}, "names no subject"},
		{"crit", account{header: map[string]any{"crit": []string{"exp"}}}, "critical header"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.as.subject == "" {
				c.as.subject = "sub-1"
			}
			before := len(loggedOf(t, client, "factor_failed"))
			b := browser(client, c.name)

			res := b.GetJSON(p.signIn(startSSO(t, b, ""), c.as)).AssertUnprocessable()

			res.AssertJSONPath("errors.email.0", ssoFailedOnIdP)
			assertSSOFailed(t, res, keyring.SSOInvalidToken, c.why)
			if signedIn(t, b) {
				t.Error("signed in")
			}
			if after := len(loggedOf(t, client, "factor_failed")); after != before+1 {
				t.Errorf("factor_failed logged %d times, want once", after-before)
			}
		})
	}
}

func TestAnIDTokenWithinTheLeewayOrNamingThisAppAsItsPartySignsIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	client.FreezeSecond()
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	now := nowOf(client)

	for name, claims := range map[string]map[string]any{
		"expired within the leeway":    {"exp": now - 59},
		"issued within the leeway":     {"iat": now + 60},
		"valid within the leeway":      {"nbf": now + 60},
		"two auds with this azp":       {"aud": []string{idpClient, "other"}, "azp": idpClient},
		"this azp":                     {"azp": idpClient},
		"a list of auds with this one": {"aud": []string{idpClient}},
	} {
		t.Run(name, func(t *testing.T) {
			b := browser(client, name)
			b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", claims: claims})).AssertOK().AssertJSONPath("status", "authenticated")
		})
	}

	t.Run("a sub of 255 bytes", func(t *testing.T) {
		b := browser(client, "Long")
		res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: strings.Repeat("a", 255)})).AssertUnprocessable()

		// Nobody linked it, which only a token that passed says.
		res.AssertJSONPath("errors.email.0", "These credentials do not match our records.")
		if failed := ssoFailure(res); failed != nil {
			t.Errorf("reported %v", failed)
		}
	})
}

func TestTheCallbacksIssHasToBeTheProviders(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	t.Run("another issuer", func(t *testing.T) {
		b := browser(client, "Evil")
		callback := withQuery(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}), "iss", ptr("https://evil.test"))

		res := b.GetJSON(callback).AssertUnprocessable().AssertJSONPath("errors.email.0", ssoFailedOnIdP)
		assertSSOFailed(t, res, keyring.SSOInvalidResponse, "came from another issuer")
		if n := p.sent(idpIssuer + "/token"); n != 1 {
			t.Errorf("the code was sent %d times, only the link's", n)
		}
	})
	t.Run("an array", func(t *testing.T) {
		b := browser(client, "Array")
		callback := withQuery(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}), "iss", nil) + "&iss[]=x"

		res := b.GetJSON(callback).AssertUnprocessable()
		assertSSOFailed(t, res, keyring.SSOInvalidResponse, "came from another issuer")
	})
	t.Run("none, from a provider that doesn't say it sends one", func(t *testing.T) {
		b := browser(client, "None")
		b.GetJSON(withQuery(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}), "iss", nil)).AssertOK()
	})
}

func TestACallbackWithoutTheIssItsDiscoverySaysItSendsIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	p.discovery["authorization_response_iss_parameter_supported"] = true
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	b := browser(client, "Browser")
	res := b.GetJSON(withQuery(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}), "iss", nil)).AssertUnprocessable()

	assertSSOFailed(t, res, keyring.SSOInvalidResponse, "has no iss, which its discovery says it sends")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertOK()
}

// 2. The token endpoint.

func TestWhatTheTokenEndpointRefusesOrDoesntSendFailsTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	for _, c := range []struct {
		name   string
		answer httpclienttest.Answer
		reason keyring.SSOFailure
		why    string
	}{
		{"refused", httpclienttest.JSON(map[string]any{"error": "invalid_grant"}).WithStatus(400), keyring.SSOExchangeFailed, "[idp]'s token endpoint refused the code (400) with the error [invalid_grant]."},
		{"an error with a 200", httpclienttest.JSON(map[string]any{"error": "invalid_grant"}), keyring.SSOExchangeFailed, "refused the code (200) with the error [invalid_grant]."},
		{"HTML", httpclienttest.Text("<html>Bad gateway</html>").WithStatus(502), keyring.SSOExchangeFailed, "refused the code (502)."},
		{"no access token", httpclienttest.JSON(map[string]any{"token_type": "Bearer", "id_token": "x"}), keyring.SSOExchangeFailed, "sent no access token."},
		{"no ID token", httpclienttest.JSON(map[string]any{"access_token": "x"}), keyring.SSOInvalidToken, "sent no ID token."},
		{"unreachable", httpclienttest.FailedConnection(), keyring.SSOExchangeFailed, "could not be reached."},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := browser(client, c.name)
			callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
			p.exchange = func(*httpclienttest.Request) httpclienttest.Answer { return c.answer }
			defer func() { p.exchange = nil }()

			res := b.GetJSON(callback).AssertUnprocessable().AssertJSONPath("errors.email.0", ssoFailedOnIdP)

			assertSSOFailed(t, res, c.reason, c.why)
			if strings.Contains(res.Reported[0].Error(), "access") && c.name != "no access token" {
				t.Errorf("said %v", res.Reported)
			}
		})
	}
}

// exchanged signs in once with the fake provider configured and its
// discovery document changed, and answers the request that exchanged the
// code and the URL the browser was sent to.
func exchanged(t *testing.T, configure func(provider *keyring.SSOProvider), discovery func(document map[string]any)) (*httpclienttest.Request, *url.URL) {
	t.Helper()

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) { configure(&cfg.SSO.Providers[0]) }))
	p := newIdP(t, client)
	discovery(p.discovery)
	var exchange *httpclienttest.Request
	p.exchange = func(req *httpclienttest.Request) httpclienttest.Answer {
		exchange = req

		return p.granting(req)
	}

	b := browser(client, "Browser")
	authorize := startSSO(t, b, "")
	to, err := url.Parse(authorize)
	if err != nil {
		t.Fatal(err)
	}
	clientID := to.Query().Get("client_id")
	res := b.GetJSON(p.signIn(authorize, account{subject: "sub-1", claims: map[string]any{"aud": clientID}})).AssertUnprocessable()
	// Nobody linked it, which only a token that passed says.
	res.AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	if exchange == nil {
		t.Fatal("the code wasn't exchanged")
	}

	return exchange, to
}

func TestTheCodeIsExchangedWithTheVerifierAndTheClientsCredentials(t *testing.T) {
	parallel(t)

	keep := func(map[string]any) {}

	t.Run("client_secret_basic, each half form-encoded", func(t *testing.T) {
		req, to := exchanged(t, func(provider *keyring.SSOProvider) {
			provider.ClientID, provider.ClientSecret = "id:with space~", "s:e c~ret/+"
		}, keep)

		form, _ := url.ParseQuery(string(req.Body))
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("id%3Awith+space%7E:s%3Ae+c%7Eret%2F%2B"))
		if got := req.Header.Get("Authorization"); got != want {
			t.Errorf("Authorization is %q, want %q", got, want)
		}
		if form.Has("client_secret") || form.Has("client_id") {
			t.Errorf("the form has %v", form)
		}
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if form.Get("grant_type") != "authorization_code" || base64.RawURLEncoding.EncodeToString(sum[:]) != to.Query().Get("code_challenge") ||
			form.Get("redirect_uri") != "http://localhost/auth/idp/callback" || len(form.Get("code_verifier")) != 43 {
			t.Errorf("the form is %v", form)
		}
	})
	t.Run("client_secret_post when discovery lists only that", func(t *testing.T) {
		req, _ := exchanged(t, func(*keyring.SSOProvider) {}, func(document map[string]any) {
			document["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"}
		})

		form, _ := url.ParseQuery(string(req.Body))
		if req.Header.Get("Authorization") != "" || form.Get("client_id") != idpClient || form.Get("client_secret") != idpSecret {
			t.Errorf("sent %v with %v", form, req.Header)
		}
	})
	t.Run("client_secret_post as the provider says", func(t *testing.T) {
		req, _ := exchanged(t, func(provider *keyring.SSOProvider) { provider.TokenEndpointAuthMethod = "client_secret_post" }, keep)

		form, _ := url.ParseQuery(string(req.Body))
		if req.Header.Get("Authorization") != "" || form.Get("client_secret") != idpSecret {
			t.Errorf("sent %v with %v", form, req.Header)
		}
	})
	for name, configure := range map[string]func(provider *keyring.SSOProvider){
		"a public client": func(provider *keyring.SSOProvider) { provider.ClientSecret = "" },
		"none":            func(provider *keyring.SSOProvider) { provider.TokenEndpointAuthMethod = "none" },
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := exchanged(t, configure, keep)

			form, _ := url.ParseQuery(string(req.Body))
			if req.Header.Get("Authorization") != "" || form.Get("client_id") != idpClient || form.Has("client_secret") || form.Get("code_verifier") == "" {
				t.Errorf("sent %v with %v", form, req.Header)
			}
		})
	}
}

// 3. Discovery and keys.

func TestADiscoveryDocumentForAnotherIssuerIsRefusedAndNotKept(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	client.FreezeSecond()
	p := newIdP(t, client)
	p.discovery["issuer"] = "https://evil.test"
	b := browser(client, "Browser")

	res := b.GetJSON("/auth/idp/redirect").AssertUnprocessable().AssertJSONPath("errors.email.0", ssoFailedOnIdP)
	assertSSOFailed(t, res, keyring.SSOUnavailable, "discovery document is for another issuer")
	// Not asked again for half a minute.
	res = b.GetJSON("/auth/idp/redirect").AssertUnprocessable().AssertJSONPath("errors.email.0", ssoFailedOnIdP)
	assertSSOFailed(t, res, keyring.SSOUnavailable, "could not be read in the last 30 seconds")
	discovery := idpIssuer + "/.well-known/openid-configuration"
	if n := p.sent(discovery); n != 1 {
		t.Errorf("discovery was read %d times, want 1", n)
	}

	client.Travel(31 * time.Second)
	defer client.TravelBack()
	p.mu.Lock()
	p.discovery["issuer"] = idpIssuer
	p.mu.Unlock()
	startSSO(t, b, "")
	startSSO(t, b, "")
	if n := p.sent(discovery); n != 2 {
		t.Errorf("discovery was read %d times, want 2", n)
	}
}

func TestEndpointsTheServerShouldntCallAreRefused(t *testing.T) {
	parallel(t)

	inside := func(cfg *keyring.Config) {
		cfg.SSO.ResolveHosts = func(_ context.Context, host string) []string {
			if host == "inside.example.test" {
				return []string{"10.0.0.1"}
			}

			return []string{"93.184.216.34"}
		}
	}

	for _, c := range []struct {
		name, key, endpoint, why string
	}{
		{"a plain HTTP token endpoint", "token_endpoint", "http://idp.example.test/token", "has no HTTPS token_endpoint"},
		{"a plain HTTP key set", "jwks_uri", "http://idp.example.test/jwks", "has no HTTPS jwks_uri"},
		{"a token endpoint inside the network", "token_endpoint", "https://inside.example.test/token", "names token_endpoint on a private or local address"},
		{"a key set inside the network", "jwks_uri", "https://inside.example.test/jwks", "names jwks_uri on a private or local address"},
		{"a token endpoint on this machine", "token_endpoint", "https://127.0.0.1/token", "names token_endpoint on a private or local address"},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(ssoOn, inside))
			p := newIdP(t, client)
			p.discovery[c.key] = c.endpoint

			res := browser(client, "Browser").GetJSON("/auth/idp/redirect").AssertUnprocessable()

			assertSSOFailed(t, res, keyring.SSOUnavailable, c.why)
			p.fake.AssertNotSent(func(req *httpclienttest.Request) bool { return !strings.HasPrefix(req.URL, idpIssuer+"/") })
		})
	}

	t.Run("allowed with PrivateEndpoints", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, inside, func(cfg *keyring.Config) { cfg.SSO.Providers[0].PrivateEndpoints = true }))
		p := newIdP(t, client)
		p.discovery["token_endpoint"] = "https://inside.example.test/token"
		p.discovery["jwks_uri"] = "https://inside.example.test/jwks"
		p.fake.Respond("https://inside.example.test/token", httpclienttest.AnswerFunc(p.token))
		p.fake.Respond("https://inside.example.test/jwks", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer {
			return httpclienttest.JSON(map[string]any{"keys": p.keys})
		}))
		linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

		if p.sent("https://inside.example.test/token") != 1 || p.sent("https://inside.example.test/jwks") != 1 {
			t.Errorf("sent %d", len(p.fake.Sent()))
		}
	})
	t.Run("allowed on the issuer's own host and port", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
			cfg.SSO.ResolveHosts = func(context.Context, string) []string { return []string{"10.0.0.1"} }
		}))
		p := newIdP(t, client)
		linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

		p.mu.Lock()
		p.discovery["jwks_uri"] = "https://idp.example.test:8443/jwks"
		p.mu.Unlock()
		_ = cache.Flush(client.Context())
		res := browser(client, "Other").GetJSON("/auth/idp/redirect").AssertUnprocessable()
		assertSSOFailed(t, res, keyring.SSOUnavailable, "names jwks_uri on a private or local address")
	})
}

func TestDiscoveryAndKeysAreKeptForCacheFor(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	discovery := idpIssuer + "/.well-known/openid-configuration"

	b := browser(client, "Browser")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertOK()
	if p.sent(discovery) != 1 || p.keyReads != 1 {
		t.Fatalf("read discovery %d times and the keys %d", p.sent(discovery), p.keyReads)
	}

	client.Travel(61 * time.Minute)
	defer client.TravelBack()
	other := browser(client, "Later")
	other.GetJSON(p.signIn(startSSO(t, other, ""), account{subject: "sub-1"})).AssertOK()
	if p.sent(discovery) != 2 || p.keyReads != 2 {
		t.Errorf("read discovery %d times and the keys %d", p.sent(discovery), p.keyReads)
	}
}

func TestANewKeyIsReadOnceAndMadeUpKeyIDsAtMostOnceAMinute(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	client.FreezeSecond()
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	signInWith := func(as account) *webtest.Response {
		b := browser(client, "Browser")

		return b.GetJSON(p.signIn(startSSO(t, b, ""), as))
	}
	if p.keyReads != 1 {
		t.Fatalf("read the keys %d times", p.keyReads)
	}

	// The provider rotates, retiring the old key.
	rotated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.keys = []map[string]any{jwkOf(rotated, "key-2")}
	p.mu.Unlock()
	newKey := account{subject: "sub-1", signWith: rotated, header: map[string]any{"kid": "key-2"}}
	signInWith(newKey).AssertOK()
	signInWith(newKey).AssertOK()
	if p.keyReads != 2 {
		t.Errorf("read the keys %d times, want 2", p.keyReads)
	}

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	madeUp := account{subject: "sub-1", signWith: stranger, header: map[string]any{"kid": "made-up"}}
	// Within the minute the keys aren't read again, so it can't be
	// checked yet.
	assertSSOFailed(t, signInWith(madeUp).AssertUnprocessable(), keyring.SSOUnavailable, "read again too recently")
	if p.keyReads != 2 {
		t.Errorf("read the keys %d times within the minute", p.keyReads)
	}

	// A minute on they are, and haven't got it.
	client.Travel(61 * time.Second)
	defer client.TravelBack()
	assertSSOFailed(t, signInWith(madeUp).AssertUnprocessable(), keyring.SSOInvalidToken, "not signed by any")
	signInWith(madeUp).AssertUnprocessable()
	if p.keyReads != 3 {
		t.Errorf("read the keys %d times, want 3", p.keyReads)
	}
}

func TestAKeySetWithoutKeysIsRefusedAndNotKept(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	_ = cache.Flush(client.Context())
	kept := p.keys
	p.mu.Lock()
	p.keys = []map[string]any{}
	p.mu.Unlock()

	b := browser(client, "Browser")
	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable()
	assertSSOFailed(t, res, keyring.SSOUnavailable, "did not list any keys")

	p.mu.Lock()
	p.keys = kept
	p.mu.Unlock()
	// Not asked again for half a minute, and then read afresh.
	res = b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable()
	assertSSOFailed(t, res, keyring.SSOUnavailable, "could not be read in the last 30 seconds")
	client.Travel(31 * time.Second)
	defer client.TravelBack()
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertOK()
}

// 4. The drivers.

const (
	contoso         = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	otherTenant     = "11111111-2222-3333-4444-555555555555"
	consumersTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	msAuthority     = "https://login.microsoftonline.com"
)

// msIssuer is a Microsoft tenant's issuer.
func msIssuer(tenant string) string {
	return msAuthority + "/" + tenant + "/v2.0"
}

// owning adds routes of the application's own that start and finish a
// sign in with keyring.StartSSO and CompleteSSO for a purpose of their own,
// with the max_age the query asks for: GET /own/{provider}/start answers
// the URL, and GET /own/{provider}/callback who signed in, or the
// failure's reason. More are a test's own.
func owning(more ...func(route *routing.Router)) laraveltest.Option {
	return webRoutes(func(route *routing.Router) {
		for _, add := range more {
			add(route)
		}
		route.Get("/own/{provider}/start", func(r *web.Request) *web.Response {
			provider := r.PathValue("provider")
			start := keyring.SSOStart{Data: map[string]any{"mine": "yes"}, LoginHint: r.URL.Query().Get("hint")}
			if age := r.URL.Query().Get("max_age"); age != "" {
				n, _ := strconv.ParseInt(age, 10, 64)
				start.MaxAge = &n
			}
			to, err := keyring.From[user](r).StartSSO(r, provider, "own", "http://localhost/own/"+provider+"/callback", start)
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{"url": to})
		})
		route.Get("/own/{provider}/callback", func(r *web.Request) *web.Response {
			identity, err := keyring.From[user](r).CompleteSSO(r, r.PathValue("provider"))
			if failed, ok := errors.AsType[*keyring.SSOFailed](err); ok {
				return web.JSON(map[string]any{"reason": failed.Reason, "message": failed.Error()}).WithStatus(422)
			}
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{
				"issuer": identity.Issuer, "subject": identity.Subject, "purpose": identity.Request.Purpose,
				"data": identity.Request.Data, "authTime": identity.AuthTime, "emailVerified": identity.EmailVerified,
			})
		})
	})
}

// ownStart starts a sign in with the application's own route, and answers
// the URL the browser was sent to.
func ownStart(t testing.TB, b *laraveltest.Client, provider, query string) *url.URL {
	t.Helper()

	to, err := url.Parse(b.GetJSON("/own/" + provider + "/start" + query).AssertOK().JSON[map[string]any]()["url"].(string))
	if err != nil {
		t.Fatal(err)
	}

	return to
}

// beginLink begins linking an account at the provider for the signed-in
// browser, and answers the URL it sends the browser to.
func beginLink(t testing.TB, b *laraveltest.Client, provider string) string {
	t.Helper()

	begun := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": provider, "password": password}).AssertOK()

	return begun.JSON[map[string]any]()["enrollment"].(map[string]any)["url"].(string)
}

// linkedAt signs a new user in with the password and links the account at
// the provider to them, answering the response and the browser. Each
// change is made to the callback first.
func linkedAt(t testing.TB, client *laraveltest.Client, p *idp, provider, email string, as account, changes ...func(callback string) string) (*webtest.Response, *laraveltest.Client) {
	t.Helper()

	createUser(t, client, email)
	b := browser(client, "Linking "+email)
	signIn(b, email, password).AssertOK()
	callback := p.signIn(beginLink(t, b, provider), as)
	for _, change := range changes {
		callback = change(callback)
	}

	return b.GetJSON(callback), b
}

// answered is the response a link answered with.
func answered(res *webtest.Response, _ *laraveltest.Client) *webtest.Response {
	return res
}

// lastLinkMeta is the last link's meta.
func lastLinkMeta(t testing.TB, client *laraveltest.Client) string {
	t.Helper()

	rows := ssoRows(t, client)
	if len(rows) == 0 || rows[len(rows)-1].Meta == nil {
		t.Fatalf("rows %+v", rows)
	}

	return *rows[len(rows)-1].Meta
}

func TestGoogle(t *testing.T) {
	var accepted []keyring.ProviderIdentityAccepted[user]
	setUp := func(t *testing.T, configure ...func(provider *keyring.SSOProvider)) (*laraveltest.Client, *idp) {
		client := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
			google := keyring.GoogleProvider("google", idpClient, idpSecret)
			for _, change := range configure {
				change(&google)
			}
			cfg.SSO.Providers = []keyring.SSOProvider{google}
		}), listening(&accepted), owning())
		p := newIdP(t, client)

		return client, p.at("https://accounts.google.com")
	}

	t.Run("keeps its issuer with the scheme however the token names it", func(t *testing.T) {
		client, google := setUp(t)

		answered(linkedAt(t, client, google, "google", "taylor@example.test", account{subject: "42", email: "taylor@gmail.test", claims: map[string]any{"iss": "accounts.google.com"}})).AssertOK()
		if got := lastLinkMeta(t, client); !sameJSON(client.Context(), got, `{"provider":"google","issuer":"https:\/\/accounts.google.com","subject":"42","email":"taylor@gmail.test"}`) {
			t.Errorf("meta %s", got)
		}
		b := browser(client, "Elsewhere")
		b.GetJSON(google.signIn(startSSOAt(t, b, "google"), account{subject: "42"})).AssertOK().AssertJSONPath("status", "authenticated")

		other := browser(client, "Evil")
		res := other.GetJSON(google.signIn(startSSOAt(t, other, "google"), account{subject: "42", claims: map[string]any{"iss": "https://accounts.google.com.evil.test"}})).AssertUnprocessable()
		assertSSOFailed(t, res, keyring.SSOInvalidToken, "from another issuer")
	})
	t.Run("is labelled Google", func(t *testing.T) {
		client, _ := setUp(t)

		providers := client.WithHeader("Accept", "application/json").Get("/login").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["providers"].([]any)
		if len(providers) != 1 || providers[0].(map[string]any)["label"] != "Google" {
			t.Errorf("%v", providers)
		}
	})
	t.Run("is never fresh by default, and asks for auth_time only when it's to be", func(t *testing.T) {
		client, google := setUp(t)
		answered(linkedAt(t, client, google, "google", "taylor@example.test", account{subject: "42"})).AssertOK()

		b := browser(client, "Elsewhere")
		authorize := startSSOAt(t, b, "google")
		if query := mustParse(t, authorize).Query(); query.Has("claims") || query.Has("max_age") {
			t.Errorf("asked %s", authorize)
		}
		b.GetJSON(google.signIn(authorize, account{subject: "42", authTime: unix(nowOf(client))})).AssertOK()
		assertConfirmRequired(t, b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}))
	})
	t.Run("always takes the claims parameter", func(t *testing.T) {
		client, _ := setUp(t, func(provider *keyring.SSOProvider) { provider.Freshness = keyring.Reauthenticate })

		query := mustParse(t, startSSOAt(t, browser(client, "Browser"), "google")).Query()
		if query.Get("claims") != `{"id_token":{"auth_time":{"essential":true}}}` {
			t.Errorf("asked %v", query)
		}
	})
	t.Run("sends max_age alone for a new sign in", func(t *testing.T) {
		client, _ := setUp(t)

		query := ownStart(t, browser(client, "Browser"), "google", "?max_age=0").Query()
		if query.Get("max_age") != "0" || query.Has("prompt") || query.Get("claims") == "" {
			t.Errorf("asked %v", query)
		}
	})
}

// startSSOAt sends the browser to the provider to sign in, and answers
// the URL it was sent to.
func startSSOAt(t testing.TB, b *laraveltest.Client, provider string) string {
	t.Helper()

	return b.GetJSON("/auth/" + provider + "/redirect").AssertOK().JSON[map[string]any]()["url"].(string)
}

func mustParse(t testing.TB, raw string) *url.URL {
	t.Helper()

	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

// microsoftAt is Microsoft's provider for the tenant, whose tokens come
// from contoso's tenant, with the callback's iss its own.
func microsoftAt(p *idp, tenant string) *idp {
	ms := p.at(msIssuer(tenant))
	if tenant == "common" || tenant == "organizations" {
		ms.discovery["issuer"] = msAuthority + "/{tenantid}/v2.0"
	}

	return ms
}

// asTenant is an account at Microsoft in the tenant.
func asTenant(subject, tenant string, claims map[string]any) account {
	as := account{subject: subject, email: "taylor@contoso.test", claims: map[string]any{"iss": msIssuer(tenant), "tid": tenant}}
	for name, value := range claims {
		as.claims[name] = value
	}

	return as
}

// inContoso is the callback from contoso's tenant.
func inContoso(callback string) string {
	return fromTenant(callback, contoso)
}

// fromTenant is the callback with the tenant's iss.
func fromTenant(callback, tenant string) string {
	return withQuery(callback, "iss", ptr(msIssuer(tenant)))
}

func TestMicrosoft(t *testing.T) {
	var accepted []keyring.ProviderIdentityAccepted[user]
	setUp := func(t *testing.T, tenant string) (*laraveltest.Client, *idp) {
		accepted = nil
		client := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
			cfg.SSO.Providers = []keyring.SSOProvider{keyring.MicrosoftProvider("ms", tenant, idpClient, idpSecret)}
		}), listening(&accepted), owning())
		lookup := tenant
		if lookup == "" {
			lookup = "common"
		}

		return client, microsoftAt(newIdP(t, client), lookup)
	}
	signInAs := func(t *testing.T, client *laraveltest.Client, ms *idp, as account, tenant string) *webtest.Response {
		t.Helper()
		b := browser(client, "Elsewhere")

		return b.GetJSON(fromTenant(ms.signIn(startSSOAt(t, b, "ms"), as), tenant))
	}

	t.Run("common takes each tenant's token as its own issuer", func(t *testing.T) {
		client, ms := setUp(t, "")
		answered(linkedAt(t, client, ms, "ms", "taylor@example.test", asTenant("42", contoso, nil), inContoso)).AssertOK()

		if got := lastLinkMeta(t, client); !sameJSON(client.Context(), got, `{"provider":"ms","issuer":"https:\/\/login.microsoftonline.com\/`+contoso+`\/v2.0","subject":"42","email":"taylor@contoso.test"}`) {
			t.Errorf("meta %s", got)
		}
		signInAs(t, client, ms, asTenant("42", contoso, nil), contoso).AssertOK()

		for name, claims := range map[string]map[string]any{
			"another tenant's iss": {"iss": msIssuer(otherTenant)},
			"another tenant's tid": {"tid": otherTenant},
			"the template":         {"iss": msAuthority + "/{tenantid}/v2.0"},
			"no tid":               {"tid": nil},
		} {
			res := signInAs(t, client, ms, asTenant("42", contoso, claims), contoso).AssertUnprocessable()
			if failed := ssoFailure(res); failed == nil || (failed.Reason != keyring.SSOInvalidToken && failed.Reason != keyring.SSOInvalidResponse) {
				t.Errorf("%s: reported %v", name, res.Reported)
			}
		}
		// The callback's iss is held to the token's tenant.
		res := signInAs(t, client, ms, asTenant("42", contoso, nil), otherTenant).AssertUnprocessable()
		assertSSOFailed(t, res, keyring.SSOInvalidResponse, "came from another issuer")
	})
	t.Run("never takes an address as verified unless the tenant owns its domain", func(t *testing.T) {
		client, ms := setUp(t, "")
		answered(linkedAt(t, client, ms, "ms", "taylor@example.test", asTenant("42", contoso, nil), inContoso)).AssertOK()

		signInAs(t, client, ms, asTenant("42", contoso, nil), contoso).AssertOK()
		signInAs(t, client, ms, asTenant("42", contoso, map[string]any{"xms_edov": 1}), contoso).AssertOK()
		signInAs(t, client, ms, asTenant("42", contoso, map[string]any{"xms_edov": true}), contoso).AssertOK()

		var verified []bool
		for _, e := range accepted {
			if e.Purpose == "login" {
				verified = append(verified, e.Identity.EmailVerified)
			}
		}
		if len(verified) != 3 || verified[0] || verified[1] || !verified[2] {
			t.Errorf("verified %v", verified)
		}
	})
	t.Run("organizations refuses personal accounts", func(t *testing.T) {
		client, ms := setUp(t, "organizations")
		b := browser(client, "Personal")

		res := b.GetJSON(fromTenant(ms.signIn(startSSOAt(t, b, "ms"), asTenant("42", consumersTenant, nil)), consumersTenant)).AssertUnprocessable()
		assertSSOFailed(t, res, keyring.SSOInvalidToken, "from another issuer")
	})
	t.Run("a key naming an issuer only vouches for that issuer's tokens", func(t *testing.T) {
		for template, signs := range map[string]bool{
			msAuthority + "/{tenantid}/v2.0":      true,
			msIssuer(contoso):                     true,
			msIssuer(otherTenant):                 false,
			"https://sts.windows.net/{tenantid}/": false,
		} {
			client, ms := setUp(t, "")
			ms.keys[0]["issuer"] = template
			b := browser(client, "Browser")
			callback := fromTenant(ms.signIn(startSSOAt(t, b, "ms"), asTenant("42", contoso, nil)), contoso)

			res := b.GetJSON(callback).AssertUnprocessable()
			if signs {
				// Nobody linked it, which only a token that passed says.
				res.AssertJSONPath("errors.email.0", "These credentials do not match our records.")
			} else {
				assertSSOFailed(t, res, keyring.SSOInvalidToken, "not signed by any")
			}
		}
	})
	t.Run("asks for a new sign in with prompt=login alone", func(t *testing.T) {
		client, _ := setUp(t, "")

		query := ownStart(t, browser(client, "Browser"), "ms", "?max_age=0").Query()
		if query.Get("prompt") != "login" || query.Has("max_age") {
			t.Errorf("asked %v", query)
		}
		query = ownStart(t, browser(client, "Browser"), "ms", "?max_age=300").Query()
		if query.Get("max_age") != "300" || query.Has("prompt") {
			t.Errorf("asked %v", query)
		}
	})
	t.Run("a confirm without auth_time says what to add to the app registration", func(t *testing.T) {
		client, ms := setUp(t, "")
		res, b := linkedAt(t, client, ms, "ms", "taylor@example.test", asTenant("42", contoso, nil), inContoso)
		res.AssertOK()
		client.Travel(stale)
		defer client.TravelBack()

		authorize := confirmAt(t, b, "")
		res = b.GetJSON(fromTenant(ms.signIn(authorize, asTenant("42", contoso, map[string]any{"auth_time": nil})), contoso)).AssertUnprocessable()

		res.AssertJSONPath("errors.email.0", "We couldn't sign you in with Microsoft. Please try again.")
		assertSSOFailed(t, res, keyring.SSOStaleAuthentication, "Token configuration, Add optional claim")
		assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
	})
	t.Run("a tenant that can't be part of a URL can't be built", func(t *testing.T) {
		client, _ := setUp(t, "../common")

		res := client.WithHeader("Accept", "application/json").Get("/login").AssertOK()
		if providers := res.JSON[map[string]any]()["props"].(map[string]any)["providers"].([]any); len(providers) != 0 {
			t.Errorf("offered %v", providers)
		}
		if len(res.Reported) != 1 || !strings.Contains(res.Reported[0].Error(), "invalid tenant") {
			t.Errorf("reported %v", res.Reported)
		}
		browser(client, "Browser").GetJSON("/auth/ms/redirect").AssertStatus(500)
	})
}

// confirmAt asks for a fresh verification by ending the other sessions,
// opens the confirm page and follows its link to the provider, the one
// with the ID given or the only one: the URL the browser is sent to.
func confirmAt(t testing.TB, b *laraveltest.Client, id string) string {
	t.Helper()

	assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
	challenge := b.GetJSON("/confirm/sso").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)
	link := mustParse(t, challenge["url"].(string))
	if id != "" {
		link.RawQuery = "authenticator=" + url.QueryEscape(id)
	}

	return b.GetJSON(link.Path + "?" + link.RawQuery).AssertOK().JSON[map[string]any]()["url"].(string)
}

// gitHub is GitHub's OAuth 2.0 API, faked on the provider's fake: its
// token endpoint hands out a token for the scope given, and its API
// answers with the user and addresses given.
type gitHub struct {
	t      testing.TB
	user   map[string]any
	emails []any
	scope  string
}

func (p *idp) gitHub() *gitHub {
	gh := &gitHub{
		t:     p.t,
		user:  map[string]any{"id": 583231, "login": "taylor", "name": "Taylor Otwell", "email": "public@example.test"},
		scope: "read:user,user:email",
		emails: []any{
			map[string]any{"email": "old@example.test", "primary": false, "verified": true},
			map[string]any{"email": "taylor@example.test", "primary": true, "verified": true},
			"junk",
		},
	}
	p.fake.Respond("https://github.com/login/oauth/access_token", httpclienttest.AnswerFunc(func(req *httpclienttest.Request) httpclienttest.Answer {
		form, _ := url.ParseQuery(string(req.Body))
		if form.Get("client_id") != "gh-client" || form.Get("client_secret") != "gh-secret" || form.Get("code") != "gh-code" || form.Get("code_verifier") == "" {
			return httpclienttest.JSON(map[string]any{"error": "bad_verification_code"})
		}

		return httpclienttest.JSON(map[string]any{"access_token": "gho_token", "token_type": "bearer", "scope": gh.scope})
	}))
	answer := func(body func() any) httpclienttest.Answer {
		return httpclienttest.AnswerFunc(func(req *httpclienttest.Request) httpclienttest.Answer {
			if req.Header.Get("Authorization") != "Bearer gho_token" || req.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
				return httpclienttest.Status(401)
			}

			return httpclienttest.JSON(body())
		})
	}
	p.fake.Respond("https://api.github.com/user/emails", answer(func() any { return gh.emails }))
	p.fake.Respond("https://api.github.com/user", answer(func() any { return gh.user }))

	return gh
}

// signIn approves the sign in at GitHub, and answers the callback.
func (gh *gitHub) signIn(authorize string) string {
	gh.t.Helper()

	to, err := url.Parse(authorize)
	if err != nil || to.Scheme+"://"+to.Host+to.Path != "https://github.com/login/oauth/authorize" {
		gh.t.Fatalf("the application sent the browser to %s", authorize)
	}
	callback, err := url.Parse(to.Query().Get("redirect_uri"))
	if err != nil {
		gh.t.Fatal(err)
	}

	return callback.Path + "?" + url.Values{"code": {"gh-code"}, "state": {to.Query().Get("state")}}.Encode()
}

func TestGitHub(t *testing.T) {
	parallel(t)

	setUp := func(t *testing.T, configure ...func(provider *keyring.SSOProvider)) (*laraveltest.Client, *idp, *gitHub) {
		client := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
			github := keyring.GitHubProvider("gh", "gh-client", "gh-secret")
			for _, change := range configure {
				change(&github)
			}
			cfg.SSO.Providers = append(cfg.SSO.Providers, github)
		}))
		p := newIdP(t, client)

		return client, p, p.gitHub()
	}
	link := func(t *testing.T, client *laraveltest.Client, gh *gitHub) (*webtest.Response, *laraveltest.Client) {
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Linking")
		signIn(b, "taylor@example.test", password).AssertOK()

		return b.GetJSON(gh.signIn(beginLink(t, b, "gh"))), b
	}

	t.Run("signs in as its numeric ID with its verified primary address", func(t *testing.T) {
		client, p, gh := setUp(t)
		authorize := mustParse(t, startSSOAt(t, browser(client, "Browser"), "gh"))
		if query := authorize.Query(); query.Get("scope") != "read:user user:email" || query.Get("code_challenge_method") != "S256" || query.Has("nonce") || query.Has("claims") {
			t.Errorf("asked %v", query)
		}

		res, _ := link(t, client, gh)
		res.AssertOK()
		if got := lastLinkMeta(t, client); !sameJSON(client.Context(), got, `{"provider":"gh","issuer":"https:\/\/github.com","subject":"583231","email":"taylor@example.test"}`) {
			t.Errorf("meta %s", got)
		}
		p.fake.AssertSent(func(req *httpclienttest.Request) bool {
			form, _ := url.ParseQuery(string(req.Body))

			return req.URL == "https://github.com/login/oauth/access_token" && req.Header.Get("Authorization") == "" && form.Get("client_secret") == "gh-secret"
		})

		b := browser(client, "Elsewhere")
		b.GetJSON(gh.signIn(startSSOAt(t, b, "gh"))).AssertOK().AssertJSONPath("status", "authenticated")
		// Its sign ins are never fresh.
		assertConfirmRequired(t, b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}))
	})
	t.Run("keeps the public address without user:email", func(t *testing.T) {
		client, p, gh := setUp(t)
		gh.scope = "read:user"

		res, _ := link(t, client, gh)
		res.AssertOK()
		if got := lastLinkMeta(t, client); !strings.Contains(got, `"email":"public@example.test"`) {
			t.Errorf("meta %s", got)
		}
		if n := p.sent("https://api.github.com/user/emails"); n != 0 {
			t.Errorf("read the addresses %d times", n)
		}
	})
	t.Run("reads the addresses with the user scope", func(t *testing.T) {
		client, p, gh := setUp(t)
		gh.scope = "user"

		res, _ := link(t, client, gh)
		res.AssertOK()
		if n := p.sent("https://api.github.com/user/emails"); n != 1 {
			t.Errorf("read the addresses %d times", n)
		}
	})
	for name, id := range map[string]any{"no ID": nil, "an ID that's a string": "583231", "an ID that isn't whole": 1.5} {
		t.Run("refuses "+name, func(t *testing.T) {
			client, _, gh := setUp(t)
			if id == nil {
				delete(gh.user, "id")
			} else {
				gh.user["id"] = id
			}

			res, _ := link(t, client, gh)
			res.AssertUnprocessable().AssertJSONPath("errors.provider.0", "That GitHub account couldn't be linked. Please try again, or use another account.")
			assertSSOFailed(t, res, keyring.SSOUnavailable, "named no account")
		})
	}
	t.Run("can't be made to reauthenticate", func(t *testing.T) {
		client, _, _ := setUp(t, func(provider *keyring.SSOProvider) { provider.Freshness = keyring.Reauthenticate })

		res := client.WithHeader("Accept", "application/json").Get("/login").AssertOK()
		if providers := res.JSON[map[string]any]()["props"].(map[string]any)["providers"].([]any); len(providers) != 1 {
			t.Errorf("offered %v", providers)
		}
		if len(res.Reported) != 1 || !strings.Contains(res.Reported[0].Error(), `so its "freshness" can't be reauthenticate`) {
			t.Errorf("reported %v", res.Reported)
		}
	})
}

// 5. Drivers of the application's own.

// corp is a driver of a test's own, at https://corp.test, whose user is
// the callback's "user", unless identify says otherwise.
type corp struct {
	name      string
	freshness keyring.SSOFreshness
	reauth    bool
	identify  func(request keyring.AuthorizationRequest, query keyring.CallbackQuery) *keyring.Identity
}

func (c corp) Name() string                    { return c.name }
func (c corp) Label() string                   { return "Corp" }
func (c corp) SupportsReauthentication() bool  { return c.reauth }
func (c corp) Freshness() keyring.SSOFreshness { return c.freshness }
func (c corp) AuthorizationURL(_ context.Context, request keyring.AuthorizationRequest) (string, error) {
	return "https://corp.test/login?" + url.Values{"state": {request.State}, "redirect_uri": {request.RedirectURI}}.Encode(), nil
}

func (c corp) Identify(_ context.Context, request keyring.AuthorizationRequest, query keyring.CallbackQuery) (*keyring.Identity, error) {
	if c.identify != nil {
		return c.identify(request, query), nil
	}
	subject, _ := query.String("user")

	return &keyring.Identity{Request: request, Provider: c.name, Issuer: "https://corp.test", Subject: subject}, nil
}

// corpOn configures the provider "corp" with the driver built as given.
func corpOn(built corp, configure ...func(provider *keyring.SSOProvider)) func(cfg *keyring.Config) {
	return func(cfg *keyring.Config) {
		cfg.Factors.SingleSignOn = true
		cfg.Features.ManageAuthenticators = true
		provider := keyring.SSOProvider{Name: "corp", Driver: "corp"}
		for _, change := range configure {
			change(&provider)
		}
		cfg.SSO.Providers = []keyring.SSOProvider{provider}
		cfg.SSO.Extend("corp", func(keyring.SSOProvider) (keyring.IdentityProvider, error) { return built, nil })
	}
}

// corpSignIn is the callback corp sends the user back to, as the user.
func corpSignIn(t testing.TB, authorize, as string) string {
	t.Helper()

	to := mustParse(t, authorize)
	callback := mustParse(t, to.Query().Get("redirect_uri"))

	return callback.Path + "?" + url.Values{"user": {as}, "state": {to.Query().Get("state")}}.Encode()
}

// corpLinked is a user linked to the account at corp, signed in on a
// browser of their own.
func corpLinked(t testing.TB, client *laraveltest.Client, as string) *laraveltest.Client {
	t.Helper()

	createUser(t, client, "taylor@example.test")
	b := browser(client, "Linking")
	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON(corpSignIn(t, beginLink(t, b, "corp"), as)).AssertOK()

	return b
}

func TestWhatAnApplicationsDriverSaysIsHeldToWhatKeyringKnows(t *testing.T) {
	var accepted []keyring.ProviderIdentityAccepted[user]
	forging := corp{name: "corp", freshness: keyring.RoundTrip, identify: func(_ keyring.AuthorizationRequest, query keyring.CallbackQuery) *keyring.Identity {
		subject, _ := query.String("user")

		return &keyring.Identity{
			Request:  keyring.AuthorizationRequest{Provider: "other", Purpose: "login", Data: map[string]any{"user": "999"}},
			Provider: "other", Issuer: "https://corp.test", Subject: subject,
		}
	}}
	client := newApp(t, quick(corpOn(forging)), listening(&accepted))
	corpLinked(t, client, "ada")

	if got := lastLinkMeta(t, client); !sameJSON(client.Context(), got, `{"provider":"corp","issuer":"https:\/\/corp.test","subject":"ada","email":null}`) {
		t.Errorf("meta %s", got)
	}
	b := browser(client, "Elsewhere")
	b.GetJSON(corpSignIn(t, startSSOAt(t, b, "corp"), "ada")).AssertOK().AssertJSONPath("status", "authenticated")

	if len(accepted) != 2 || accepted[0].Purpose != "link" || accepted[0].Identity.Provider != "corp" || accepted[0].Identity.Request.Purpose != "link" ||
		accepted[0].Identity.Request.Provider != "corp" || accepted[1].Identity.Request.Purpose != "login" || accepted[1].Identity.Provider != "corp" {
		t.Errorf("accepted %+v", accepted)
	}
}

func TestAnApplicationsDriverHasToNameTheAccount(t *testing.T) {
	parallel(t)

	for name, identity := range map[string]keyring.Identity{
		"no issuer":  {Provider: "corp", Subject: "ada"},
		"no subject": {Provider: "corp", Issuer: "https://corp.test"},
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, quick(corpOn(corp{name: "corp", freshness: keyring.Never, identify: func(request keyring.AuthorizationRequest, _ keyring.CallbackQuery) *keyring.Identity {
				identity.Request = request

				return &identity
			}})))
			b := browser(client, "Browser")

			res := b.GetJSON(corpSignIn(t, startSSOAt(t, b, "corp"), "ada")).AssertUnprocessable()

			res.AssertJSONPath("errors.email.0", "We couldn't sign you in with Corp. Please try again.")
			assertSSOFailed(t, res, keyring.SSOInvalidResponse, "without an issuer or a subject")
		})
	}
}

func TestAnApplicationsDriverThatCantBeBuiltIsLeftOff(t *testing.T) {
	parallel(t)

	for name, c := range map[string]struct {
		built     corp
		configure func(provider *keyring.SSOProvider)
		why       string
	}{
		"under another name":            {corp{name: "elsewhere", freshness: keyring.Never}, func(*keyring.SSOProvider) {}, "reports the name [elsewhere]"},
		"reauthenticate it can't do":    {corp{name: "corp"}, func(provider *keyring.SSOProvider) { provider.Freshness = keyring.Reauthenticate }, `so its "freshness" can't be reauthenticate`},
		"its own reauthenticate either": {corp{name: "corp", freshness: keyring.Reauthenticate}, func(*keyring.SSOProvider) {}, `so its "freshness" can't be reauthenticate`},
		"its own freshness there isn't": {corp{name: "corp", freshness: "roundtrip"}, func(*keyring.SSOProvider) {}, `has a "freshness" that isn't reauthenticate, round_trip or never`},
		"none of its own":               {corp{name: "corp"}, func(*keyring.SSOProvider) {}, `has a "freshness" that isn't reauthenticate, round_trip or never`},
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, quick(corpOn(c.built, c.configure)))

			res := client.WithHeader("Accept", "application/json").Get("/login").AssertOK()
			if providers := res.JSON[map[string]any]()["props"].(map[string]any)["providers"].([]any); len(providers) != 0 {
				t.Errorf("offered %v", providers)
			}
			if len(res.Reported) != 1 || !strings.Contains(res.Reported[0].Error(), c.why) {
				t.Errorf("reported %v", res.Reported)
			}
			browser(client, "Browser").GetJSON("/auth/corp/redirect").AssertStatus(500)
		})
	}
}

func TestAnApplicationsDriversFreshnessCountsUnlessTheProviderSaysOtherwise(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name      string
		driver    keyring.SSOFreshness
		configure func(provider *keyring.SSOProvider)
		fresh     bool
	}{
		{"the driver's round trip", keyring.RoundTrip, func(*keyring.SSOProvider) {}, true},
		{"the driver's never", keyring.Never, func(*keyring.SSOProvider) {}, false},
		{"the provider's never over the driver's round trip", keyring.RoundTrip, func(provider *keyring.SSOProvider) { provider.Freshness = keyring.Never }, false},
		{"the provider's round trip over the driver's never", keyring.Never, func(provider *keyring.SSOProvider) { provider.Freshness = keyring.RoundTrip }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(corpOn(corp{name: "corp", freshness: c.driver}, c.configure)))
			corpLinked(t, client, "ada")

			b := browser(client, "Elsewhere")
			b.GetJSON(corpSignIn(t, startSSOAt(t, b, "corp"), "ada")).AssertOK()

			res := b.PostJSON("/user/authenticators/totp", map[string]any{"password": password})
			if c.fresh {
				res.AssertOK()
			} else {
				assertConfirmRequired(t, res)
			}
		})
	}
}

// 6. Freshness.

func TestASignInsFreshnessIsTheProvidersSay(t *testing.T) {
	parallel(t)

	hourAgo := func(client *laraveltest.Client) *int64 { return unix(nowOf(client) - 3600) }
	justNow := func(client *laraveltest.Client) *int64 { return unix(nowOf(client)) }

	for _, c := range []struct {
		name      string
		freshness keyring.SSOFreshness
		authTime  func(client *laraveltest.Client) *int64
		fresh     bool
	}{
		{"reauthenticate, an hour ago", "", hourAgo, false},
		{"reauthenticate, now", "", justNow, true},
		{"reauthenticate, without auth_time", "", func(*laraveltest.Client) *int64 { return unix(-1) }, false},
		{"a round trip, an hour ago", keyring.RoundTrip, hourAgo, true},
		{"never, now", keyring.Never, justNow, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Freshness = c.freshness }))
			p := newIdP(t, client)
			linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

			b := browser(client, "Elsewhere")
			b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", authTime: c.authTime(client)})).AssertOK()

			res := b.PostJSON("/user/authenticators/totp", map[string]any{"password": password})
			if c.fresh {
				res.AssertOK()
			} else {
				assertConfirmRequired(t, res)
			}
		})
	}
}

func TestALinkThatsNeverFreshIsOnlyOfferedTowardALevel(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Freshness = keyring.Never }), webRoutes(func(route *routing.Router) {
		route.Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL1}).Get("/aal1", noContent)
		route.Post("/own-sign-in", ownSignIn)
	}))
	p := newIdP(t, client)
	_, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	client.Travel(stale)
	defer client.TravelBack()

	// A fresh verification: the password, not the link.
	assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
	page := b.GetJSON("/confirm").AssertOK().JSON[map[string]any]()["props"].(map[string]any)
	if page["factor"] != "password" || len(page["alternatives"].([]any)) != 0 {
		t.Errorf("offered %v", page)
	}
	// Asked for, it's back to the password.
	b.GetJSON("/confirm/sso").AssertOK().AssertJSONPath("props.factor", "password")
	b.GetJSON("/confirm/sso/redirect").AssertNotFound()

	// A level: the link too.
	level := browser(client, "Level")
	level.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()
	assertConfirmRequired(t, level.GetJSON("/aal1"))
	factors := []string{}
	page = level.GetJSON("/confirm").AssertOK().JSON[map[string]any]()["props"].(map[string]any)
	factors = append(factors, page["factor"].(string))
	for _, alternative := range page["alternatives"].([]any) {
		factors = append(factors, alternative.(map[string]any)["factor"].(string))
	}
	if !slices.Contains(factors, "sso") || !slices.Contains(factors, "password") {
		t.Errorf("offered %v", factors)
	}
	authorize := mustParse(t, level.GetJSON("/confirm/sso/redirect").AssertOK().JSON[map[string]any]()["url"].(string))
	if query := authorize.Query(); query.Has("max_age") || query.Has("prompt") {
		t.Errorf("asked %v", query)
	}
	level.GetJSON(p.signIn(authorize.String(), account{subject: "sub-1"})).AssertOK().AssertJSONPath("status", "authenticated")
	level.GetJSON("/aal1").AssertNoContent()
}

// 7. Confirming.

// confirming is an application with the fake provider, a route that signs
// another user in on the browser keeping the rest of its session, as an
// application's own might, and taylor@example.test signed in with the
// password long enough ago that ending the other sessions needs a confirm,
// with the account at the provider linked: the browser and the link's ID.
func confirming(t *testing.T, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *idp, *laraveltest.Client, string) {
	t.Helper()

	client := newApp(t, quick(append([]func(cfg *keyring.Config){ssoOn, unlimited}, configure...)...), owning(func(route *routing.Router) {
		route.Post("/switch", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, r.URL.Query().Get("email"))
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, found); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	client.FreezeSecond()
	p := newIdP(t, client)
	_, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})
	client.Travel(stale)
	t.Cleanup(func() { client.TravelBack() })

	return client, p, b, ssoRows(t, client)[0].ID
}

func TestTheConfirmPageOffersTheLink(t *testing.T) {
	parallel(t)

	_, _, b, link := confirming(t)
	assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))

	b.GetJSON("/confirm/sso").AssertOK().
		AssertJSONPath("props.factor", "sso").
		AssertJSONPath("props.authenticator.provider", "idp").
		AssertJSONPath("props.authenticator.email", "taylor@idp.test").
		AssertJSONPath("props.challenge", map[string]any{"provider": "idp", "label": "IdP", "url": site("/confirm/sso/redirect?authenticator=" + link)})
}

func TestConfirmingSignsInAgainAtTheProvider(t *testing.T) {
	parallel(t)

	client, p, b, _ := confirming(t)

	authorize := confirmAt(t, b, "")
	query := mustParse(t, authorize).Query()
	if query.Get("max_age") != "0" || query.Get("prompt") != "login" || query.Get("login_hint") != "taylor@idp.test" ||
		query.Get("claims") != `{"id_token":{"auth_time":{"essential":true}}}` {
		t.Errorf("asked %v", query)
	}

	b.GetJSON(p.signIn(authorize, account{subject: "sub-1"})).AssertOK().AssertJSONPath("status", "authenticated")
	b.DeleteJSON("/user/sessions", nil).AssertOK()
	if rows := ssoRows(t, client); rows[0].LastUsedAt == nil {
		t.Errorf("rows %+v", rows)
	}
}

func TestARoundTripConfirmAsksForNoNewSignIn(t *testing.T) {
	parallel(t)

	client, p, b, _ := confirming(t, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Freshness = keyring.RoundTrip })

	authorize := confirmAt(t, b, "")
	if query := mustParse(t, authorize).Query(); query.Has("max_age") || query.Has("prompt") || query.Get("login_hint") != "taylor@idp.test" {
		t.Errorf("asked %v", query)
	}

	b.GetJSON(p.signIn(authorize, account{subject: "sub-1", authTime: unix(nowOf(client) - 86400)})).AssertOK().AssertJSONPath("status", "authenticated")
	b.DeleteJSON("/user/sessions", nil).AssertOK()
}

func TestAConfirmIsRefused(t *testing.T) {
	parallel(t)

	t.Run("a sign in at the provider from before the request", func(t *testing.T) {
		client, p, b, _ := confirming(t)

		res := b.GetJSON(p.signIn(confirmAt(t, b, ""), account{subject: "sub-1", authTime: unix(nowOf(client) - 61)})).AssertUnprocessable()

		res.AssertJSONPath("errors.email.0", ssoFailedOnIdP)
		assertSSOFailed(t, res, keyring.SSOStaleAuthentication, "longer ago than the request's max_age")
		assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
	})
	t.Run("a sign in at the provider from the future", func(t *testing.T) {
		client, p, b, _ := confirming(t)

		res := b.GetJSON(p.signIn(confirmAt(t, b, ""), account{subject: "sub-1", authTime: unix(nowOf(client) + 3600)})).AssertUnprocessable()

		assertSSOFailed(t, res, keyring.SSOStaleAuthentication, "")
		assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
	})
	t.Run("just before the request, within the leeway", func(t *testing.T) {
		client, p, b, _ := confirming(t)

		b.GetJSON(p.signIn(confirmAt(t, b, ""), account{subject: "sub-1", authTime: unix(nowOf(client) - 50)})).AssertOK()
	})
	t.Run("another account at the provider", func(t *testing.T) {
		client, p, b, _ := confirming(t)

		b.GetJSON(p.signIn(confirmAt(t, b, ""), account{subject: "sub-2"})).AssertUnprocessable().
			AssertJSONPath("errors.email.0", "That didn't work. Check it and try again.")
		assertConfirmRequired(t, b.DeleteJSON("/user/sessions", nil))
		if failures := loggedOf(t, client, "factor_failed"); len(failures) != 1 || *failures[0].Factor != "sso" {
			t.Errorf("%+v", failures)
		}
	})
	t.Run("another user's", func(t *testing.T) {
		client, p, b, _ := confirming(t)
		authorize := confirmAt(t, b, "")
		createUser(t, client, "abigail@example.test")
		b.PostJSON("/switch?email=abigail@example.test", nil).AssertNoContent()

		b.GetJSON(p.signIn(authorize, account{subject: "sub-1"})).AssertUnprocessable().
			AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
	})
	t.Run("with no confirm in progress", func(t *testing.T) {
		_, _, b, link := confirming(t)

		b.GetJSON("/confirm/sso/redirect?authenticator="+link).AssertUnprocessable().
			AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
	})
	t.Run("said no at the provider", func(t *testing.T) {
		client, p, b, _ := confirming(t)

		b.GetJSON(p.signIn(confirmAt(t, b, ""), account{subject: "sub-1", deny: true})).AssertOK().AssertExactJSON(map[string]any{
			"status": "sso-cancelled", "message": "Signing in was cancelled.", "page": "confirm", "redirect": site("/confirm"),
		})
		if failures := loggedOf(t, client, "factor_failed"); len(failures) != 0 {
			t.Errorf("%+v", failures)
		}
	})
}

func TestAHeldUserConfirmsAtTheProviderButCantLink(t *testing.T) {
	parallel(t)

	client, p, b, _ := confirming(t, func(cfg *keyring.Config) { cfg.SSO.RequestFor = time.Hour })
	client.TravelBack()
	linking := beginLink(t, b, "idp")
	client.Travel(stale)
	authorize := confirmAt(t, b, "")
	hold(t, client, "Found in a breach")
	// Past the minute a session goes without looking for a hold again.
	client.Travel(time.Minute)

	b.GetJSON(p.signIn(authorize, account{subject: "sub-1"})).AssertOK().AssertJSONPath("status", "authenticated")
	b.GetJSON(p.signIn(linking, account{subject: "sub-2"})).AssertForbidden().AssertJSONPath("status", "change-password")
	if rows := ssoRows(t, client); len(rows) != 1 {
		t.Errorf("rows %+v", rows)
	}
}

// 8. Linking.

// switching is a route that signs another user in on the browser,
// keeping the rest of its session, as an application's own might.
func switching(route *routing.Router) {
	route.Post("/switch", func(r *web.Request) *web.Response {
		found, err := auth.ModelUsers[user]{}.FindForLogin(r, r.URL.Query().Get("email"))
		if err != nil {
			return web.Fail(err)
		}
		if err := keyring.SignInForTest(r, found); err != nil {
			return web.Fail(err)
		}

		return web.NoContent()
	})
}

// linkingApp is an application with the fake provider and
// taylor@example.test signed in with the password on a browser.
func linkingApp(t *testing.T) (*laraveltest.Client, *idp, *laraveltest.Client) {
	t.Helper()

	client := newApp(t, quick(ssoOn, unlimited), owning(switching))
	p := newIdP(t, client)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Linking")
	signIn(b, "taylor@example.test", password).AssertOK()

	return client, p, b
}

const linkFailedOnIdP = "That IdP account couldn't be linked. Please try again, or use another account."

func TestBeginningALinkTakesAProviderAndThePassword(t *testing.T) {
	parallel(t)

	_, _, b := linkingApp(t)

	for _, c := range []struct {
		name          string
		body          map[string]any
		field, saying string
	}{
		{"without the password", map[string]any{"provider": "idp"}, "password", ""},
		{"with a wrong password", map[string]any{"provider": "idp", "password": wrong}, "password", ""},
		{"without a provider", map[string]any{"password": password}, "provider", "The provider field is required."},
		{"with an unknown provider", map[string]any{"provider": "nope", "password": password}, "provider", "The selected provider is invalid."},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := b.PostJSON("/user/authenticators/sso", c.body).AssertUnprocessable()
			errs := res.JSON[map[string]any]()["errors"].(map[string]any)
			messages, ok := errs[c.field].([]any)
			if !ok || c.saying != "" && messages[0] != c.saying {
				t.Errorf("%s", res.Body)
			}
		})
	}
}

func TestAnAccountLinkedToSomeoneElseIsRefusedWithoutSayingWhose(t *testing.T) {
	parallel(t)

	client, p, b := linkingApp(t)
	linkedUser(t, client, p, "abigail@example.test", account{subject: "sub-1"})

	res := b.GetJSON(p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1"})).AssertUnprocessable()

	res.AssertJSONPath("errors.provider.0", linkFailedOnIdP)
	if strings.Contains(res.Body, "abigail") {
		t.Errorf("%s", res.Body)
	}
	refused := loggedOf(t, client, "enrollment_refused")
	if len(refused) != 1 || text(refused[0].Meta) != `{"reason":"invalid"}` {
		t.Errorf("%+v", refused)
	}
	if rows := ssoRows(t, client); len(rows) != 1 {
		t.Errorf("rows %+v", rows)
	}
}

func TestLinkingTheSameAccountAgainBringsItUpToDate(t *testing.T) {
	parallel(t)

	client, p, b := linkingApp(t)
	b.GetJSON(p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1", email: "old@idp.test"})).AssertOK()

	res := b.GetJSON(p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1", email: "new@idp.test"})).AssertOK()

	res.AssertJSONPath("status", "authenticator-updated").AssertJSONPath("authenticator.email", "new@idp.test")
	rows := ssoRows(t, client)
	if len(rows) != 1 || !strings.Contains(text(rows[0].Meta), `"email":"new@idp.test"`) {
		t.Errorf("rows %+v", rows)
	}
}

func TestAnUnconfirmedRowOfTheAccountKeepsItFromBeingLinked(t *testing.T) {
	parallel(t)

	client, p, b := linkingApp(t)
	other := createUser(t, client, "abigail@example.test")
	sum := sha256.Sum256([]byte(idpIssuer + "\x00sub-1"))
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": strings.ToLower(str.ULID()), "authenticatable_type": `App\Models\User`, "authenticatable_id": other,
		"factor": "sso", "name": "IdP", "credential_id": "sso:" + hexOf(sum[:]), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	b.GetJSON(p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1"})).AssertUnprocessable().AssertJSONPath("errors.provider.0", linkFailedOnIdP)

	if rows := ssoRows(t, client); len(rows) != 1 {
		t.Errorf("rows %+v", rows)
	}
	if types := loggedTypes(t, client); count(types, "enrollment_refused") != 1 || count(types, "authenticator_added") != 0 {
		t.Errorf("%v", types)
	}
}

func TestALinkSomeoneElseFinishesIsRefused(t *testing.T) {
	parallel(t)

	client, p, b := linkingApp(t)
	callback := p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1"})
	createUser(t, client, "abigail@example.test")
	b.PostJSON("/switch?email=abigail@example.test", nil).AssertNoContent()

	b.GetJSON(callback).AssertUnprocessable().AssertJSONPath("errors.provider.0", linkFailedOnIdP)

	if rows := ssoRows(t, client); len(rows) != 0 {
		t.Errorf("rows %+v", rows)
	}
	if refused := loggedOf(t, client, "enrollment_refused"); len(refused) != 1 {
		t.Errorf("%+v", refused)
	}
}

func TestALinkWhoseEnrollmentWasReplacedIsRefused(t *testing.T) {
	parallel(t)

	client, p, b := linkingApp(t)
	first := p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1"})
	second := p.signIn(beginLink(t, b, "idp"), account{subject: "sub-2"})

	b.GetJSON(first).AssertUnprocessable().AssertJSONPath("errors.provider.0", "Setting this up took too long. Please start again.")
	b.GetJSON(second).AssertOK().AssertJSONPath("status", "authenticator-added")

	if rows := ssoRows(t, client); len(rows) != 1 || !strings.Contains(*rows[0].Meta, `"subject":"sub-2"`) {
		t.Errorf("rows %+v", rows)
	}
}

func TestALinkIsOnlyConfirmedByItsCallback(t *testing.T) {
	parallel(t)

	client, _, b := linkingApp(t)
	beginLink(t, b, "idp")

	b.PostJSON("/user/authenticators/sso/confirm", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "That didn't work. Check it and try again.")

	if rows := ssoRows(t, client); len(rows) != 0 {
		t.Errorf("rows %+v", rows)
	}
}

func TestALinkIsASignInMethodButNeverTheDefaultNorAsked(t *testing.T) {
	parallel(t)

	client, p, b := linkingApp(t)
	res := b.GetJSON(p.signIn(beginLink(t, b, "idp"), account{subject: "sub-1", email: "taylor@idp.test"})).AssertOK()
	if strings.Contains(res.Body, "recoveryCodes") || strings.Contains(res.Body, `"codes"`) {
		t.Errorf("handed out codes: %s", res.Body)
	}
	link := ssoRows(t, client)[0].ID

	b.PatchJSON("/user/authenticators/"+link, map[string]any{"default": true}).AssertUnprocessable().
		AssertJSONPath("errors.default.0", "The default field is prohibited.")
	b.PatchJSON("/user/authenticators/"+link, map[string]any{"name": "Work IdP"}).AssertOK()

	methods, err := keyring.From[user](client.Context()).SignInMethods(client.Context(), taylor(t, client))
	if err != nil {
		t.Fatal(err)
	}
	if len(methods.Authenticators) != 1 || methods.Authenticators[0].Factor != "sso" || methods.Authenticators[0].Name != "Work IdP" || !slices.Contains(methods.Enrollable, "sso") {
		t.Errorf("%+v", methods)
	}
	if types := loggedTypes(t, client); count(types, "recovery_codes_generated") != 0 {
		t.Errorf("%v", types)
	}

	b.DeleteJSON("/user/authenticators/"+link, nil).AssertOK().AssertJSONPath("status", "authenticator-removed")
	if rows := ssoRows(t, client); len(rows) != 0 {
		t.Errorf("rows %+v", rows)
	}
}

func TestTheChallengeNeverAsksForALink(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	addTotp(t, client, id, 30)

	b := browser(client, "Elsewhere")
	signIn(b, "taylor@example.test", password).AssertAccepted()

	page := b.GetJSON("/login/challenge").AssertOK().JSON[map[string]any]()["props"].(map[string]any)
	if page["factor"] != "totp" || len(page["alternatives"].([]any)) != 0 {
		t.Errorf("offered %v", page)
	}
	b.GetJSON("/login/challenge/sso").AssertOK().AssertJSONPath("props.factor", "totp")
}

// 9. The sign-in pipeline.

func TestThePolicyAndTheStepsSeeASignInWithAProvider(t *testing.T) {
	var mu sync.Mutex
	var policies, steps []keyring.Attempt
	var factors []string
	k := quick(ssoOn).Require(func(_ context.Context, _ *user, attempt keyring.Attempt) keyring.Requirement {
		mu.Lock()
		defer mu.Unlock()
		policies = append(policies, attempt)

		return keyring.AAL1.Requirement()
	}).Pipeline(func(s keyring.Steps[user]) keyring.Steps[user] {
		return s.Before("DetermineRequirement", stepFunc{name: "Watching", handle: func(c *keyring.StepContext[user]) {
			mu.Lock()
			defer mu.Unlock()
			factors = append(factors, c.Factor)
			steps = append(steps, c.Attempt)
		}})
	})
	client := newApp(t, k)
	client.FreezeSecond()
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	link := ssoRows(t, client)[0].ID
	signedInAt := nowOf(client) - 30

	b := browser(client, "Elsewhere")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", authTime: unix(signedInAt), claims: map[string]any{"amr": []string{"pwd", "mfa"}, "acr": "urn:example:strong"}})).AssertOK()

	mu.Lock()
	defer mu.Unlock()
	if len(factors) != 2 || factors[1] != "sso" {
		t.Fatalf("the steps saw %v", factors)
	}
	for name, attempts := range map[string][]keyring.Attempt{"the policy": policies, "the step": steps} {
		last := attempts[len(attempts)-1]
		if len(last.Verifications) != 1 {
			t.Fatalf("%s saw %+v", name, last)
		}
		v := last.Verifications[0]
		if v.Factor != "sso" || v.AuthenticatorID != link || v.AuthenticatedAt == nil || v.AuthenticatedAt.Unix() != signedInAt ||
			!slices.Equal(v.ProviderAMR, []string{"pwd", "mfa"}) || v.ProviderACR != "urn:example:strong" || !slices.Equal(v.Categories, []string{"knowledge"}) {
			t.Errorf("%s saw %+v", name, v)
		}
	}
}

func TestAStepThatFailsASignInWithAProviderRefusesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(s keyring.Steps[user]) keyring.Steps[user] {
		return s.Before("DetermineRequirement", refusing(func(c *keyring.StepContext[user]) bool { return c.Factor == "sso" }))
	}, ssoOn))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	b := browser(client, "Elsewhere")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	if signedIn(t, b) {
		t.Error("signed in")
	}
	if failures := loggedOf(t, client, "factor_failed"); len(failures) != 0 {
		t.Errorf("%+v", failures)
	}
}

func TestRiskIsAssessedAtASignInWithAProvider(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn).RiskSignals(found{signal: "critical", score: 90, asked: true}))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	b := browser(client, "Risky").WithHeader(asking, "critical")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	if signedIn(t, b) {
		t.Error("signed in")
	}
	if entries := riskEntries(t, client); len(entries) != 1 || entries[0].Type != "risk_denied" {
		t.Errorf("%v", typesOf(entries))
	}
}

func TestARiskLockRefusesASignInWithAProvider(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	lockOut(t, client, id)

	b := browser(client, "Elsewhere")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	if signedIn(t, b) {
		t.Error("signed in")
	}
}

func TestSomeoneTheApplicationKeepsOutIsNobodyAtAProvider(t *testing.T) {
	parallel(t)

	allowed := true
	client := newApp(t, quick(ssoOn).AllowSignInWhen(func(context.Context, *user) bool { return allowed }))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	allowed = false

	b := browser(client, "Elsewhere")
	b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	failures := loggedOf(t, client, "factor_failed")
	if len(failures) != 1 || failures[0].AuthenticatableID != nil {
		t.Errorf("%+v", failures)
	}
}

func TestSignInsWithAProviderCountAgainstTheAddresssLimit(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) { cfg.Limits.PerIP = 2 }))
	client.FreezeSecond()
	p := newIdP(t, client)
	b := browser(client, "Browser")

	for range 2 {
		b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "nobody"})).AssertUnprocessable().
			AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	}
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertStatus(429)
	if messages := res.JSON[map[string]any]()["errors"].(map[string]any)["email"].([]any); len(messages) != 1 || messages[0] == "These credentials do not match our records." {
		t.Errorf("%s", res.Body)
	}
	if signedIn(t, b) {
		t.Error("signed in")
	}
	if types := loggedTypes(t, client); count(types, "locked_out") != 1 {
		t.Errorf("%v", types)
	}
}

// 10. The pending requests.

func TestABrowserKeepsFiveSignInsGoingAndDropsTheOldest(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	b := browser(client, "Browser")

	var callbacks []string
	for range 6 {
		callbacks = append(callbacks, p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}))
	}

	res := b.GetJSON(callbacks[0]).AssertUnprocessable().AssertJSONPath("errors.email.0", ssoFailedOnIdP)
	if len(res.Reported) != 0 {
		t.Errorf("reported %v", res.Reported)
	}
	b.GetJSON(callbacks[1]).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestARequestTheApplicationStartedIsntKeyringsToFinish(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn), owning())
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	b := browser(client, "Browser")

	callback := p.signIn(ownStart(t, b, "idp", "").String(), account{subject: "sub-1"})
	if !strings.HasPrefix(callback, "/own/idp/callback?") {
		t.Fatalf("sent back to %s", callback)
	}

	b.GetJSON(strings.Replace(callback, "/own/", "/auth/", 1)).AssertNotFound()
	if signedIn(t, b) {
		t.Error("signed in")
	}
	// It's spent.
	b.GetJSON(callback).AssertUnprocessable().AssertJSONPath("reason", "invalid_state")

	// One that comes back to the application's own callback finishes there.
	b.GetJSON(p.signIn(ownStart(t, b, "idp", "").String(), account{subject: "sub-1"})).AssertOK().
		AssertJSONPath("purpose", "own").AssertJSONPath("subject", "sub-1").AssertJSONPath("data", map[string]any{"mine": "yes"})
}

func TestAMaxAgeHoldsTheSignInToWhenTheUserWasSent(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, unlimited), owning())
	client.FreezeSecond()
	p := newIdP(t, client)
	b := browser(client, "Browser")
	sentAt := nowOf(client)

	for _, c := range []struct {
		name     string
		authTime int64
		ok       bool
	}{
		{"within max_age", sentAt - 300, true},
		{"within max_age, give or take a minute", sentAt - 360, true},
		{"older", sentAt - 361, false},
		{"just now", sentAt, true},
		{"a minute ahead", sentAt + 60, true},
		{"in the future", sentAt + 61, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			authorize := ownStart(t, b, "idp", "?max_age=300&hint=taylor@idp.test")
			if query := authorize.Query(); query.Get("max_age") != "300" || query.Has("prompt") || query.Get("login_hint") != "taylor@idp.test" {
				t.Errorf("asked %v", query)
			}

			res := b.GetJSON(p.signIn(authorize.String(), account{subject: "sub-1", authTime: unix(c.authTime)}))
			if c.ok {
				res.AssertOK().AssertJSONPath("authTime", float64(c.authTime))
			} else {
				res.AssertUnprocessable().AssertJSONPath("reason", "stale_authentication")
			}
		})
	}

	t.Run("without auth_time", func(t *testing.T) {
		res := b.GetJSON(p.signIn(ownStart(t, b, "idp", "?max_age=300").String(), account{subject: "sub-1", authTime: unix(-1)})).AssertUnprocessable()
		res.AssertJSONPath("reason", "stale_authentication")
		if message := res.JSON[map[string]any]()["message"].(string); !strings.Contains(message, `didn't say when the user signed in`) {
			t.Errorf("%s", message)
		}
	})
	t.Run("measured from when the user was sent", func(t *testing.T) {
		authorize := ownStart(t, b, "idp", "?max_age=0")
		client.Travel(5 * time.Minute)
		defer client.Travel(-5 * time.Minute)

		b.GetJSON(p.signIn(authorize.String(), account{subject: "sub-1", authTime: unix(sentAt + 10)})).AssertOK()
	})
}

// 11. The config's checks.

func TestSingleSignOnSettingsThatCantWorkStopTheApplicationStarting(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name, saying string
		change       func(cfg *keyring.Config)
	}{
		{"SSO.RequestFor under a second", "keyring: SSO.RequestFor is 500ms", func(cfg *keyring.Config) { cfg.SSO.RequestFor = 500 * time.Millisecond }},
		{"SSO.CacheFor negative", "keyring: SSO.CacheFor is -1s", func(cfg *keyring.Config) { cfg.SSO.CacheFor = -time.Second }},
		{"a provider twice", `keyring: SSO.Providers has "idp" twice`, func(cfg *keyring.Config) {
			cfg.SSO.Providers = append(cfg.SSO.Providers, keyring.GoogleProvider("idp", "client", "secret"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](ssoOn, c.change)}})
			if err == nil || !strings.Contains(err.Error(), c.saying) {
				t.Errorf("the application started with %v, want %q", err, c.saying)
			}
		})
	}

	t.Run("not checked with the factor off", func(t *testing.T) {
		k := keyring.New[user](ssoOn, func(cfg *keyring.Config) {
			cfg.Factors.SingleSignOn = false
			cfg.SSO.RequestFor, cfg.SSO.CacheFor = 0, -time.Second
		})
		if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}}); err != nil && strings.Contains(err.Error(), "keyring:") {
			t.Errorf("Keyring refused to start: %v", err)
		}
	})
}
