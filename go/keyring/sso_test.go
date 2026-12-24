package keyring_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// The fake identity provider the single sign-on tests sign in with, as the
// contract suite's src/idp.ts: discovery, an ES256 key set and a token
// endpoint that checks the client's secret, the redirect URI and the PKCE
// verifier, all answered through Laravel for Go's HTTP client fake, so nothing
// leaves the test. Its issuer resolves to a public address (ssoOn's
// resolver), as a provider on the internet would.

const (
	idpIssuer = "https://idp.example.test"
	idpClient = "keyring-client"
	idpSecret = "client secret: with a colon"
)

// idp is the fake provider.
type idp struct {
	t        testing.TB
	client   *laraveltest.Client
	issuer   string
	key      *ecdsa.PrivateKey
	kid      string
	mu       sync.Mutex
	grants   map[string]grant
	fake     *httpclienttest.Fake
	exchange func(req *httpclienttest.Request) httpclienttest.Answer
	// discovery is what its discovery document says, which a test may
	// change before the first sign in reads it.
	discovery map[string]any
	// keys is its key set, which a test may change.
	keys []map[string]any
	// keyReads counts how often its key set was read.
	keyReads int
}

// grant is a code the provider handed out.
type grant struct {
	redirectURI string
	challenge   string
	claims      map[string]any
	header      map[string]any
	key         *ecdsa.PrivateKey
	used        bool
}

// account is who signs in at the provider, and how it answers.
type account struct {
	subject string
	email   string
	// authTime is when they signed in there; nil for now when asked for a
	// new sign in and a minute before otherwise, and a pointer to -1 to
	// leave it out.
	authTime *int64
	deny     bool
	// claims replace Keyring's in the ID token; nil values are left out.
	claims map[string]any
	// header replaces the ID token's header fields.
	header map[string]any
	// signWith is a key other than the provider's to sign with.
	signWith *ecdsa.PrivateKey
}

// ssoOn turns single sign-on on with the fake provider as "idp".
func ssoOn(cfg *keyring.Config) {
	cfg.Factors.SingleSignOn = true
	cfg.Features.ManageAuthenticators = true
	provider := keyring.OIDCProvider("idp", idpIssuer, idpClient, idpSecret)
	provider.Label = "IdP"
	cfg.SSO.Providers = []keyring.SSOProvider{provider}
	cfg.SSO.ResolveHosts = func(context.Context, string) []string { return []string{"93.184.216.34"} }
}

// newIdP starts the fake provider at its issuer for the application.
func newIdP(t testing.TB, client *laraveltest.Client) *idp {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{t: t, client: client, issuer: idpIssuer, key: key, kid: "key-1", grants: map[string]grant{}}
	p.discovery = map[string]any{
		"issuer":                                idpIssuer,
		"authorization_endpoint":                idpIssuer + "/authorize",
		"token_endpoint":                        idpIssuer + "/token",
		"jwks_uri":                              idpIssuer + "/jwks",
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"claims_parameter_supported":            true,
	}
	p.keys = []map[string]any{jwkOf(key, p.kid)}
	p.fake = httpclienttest.New(client).PreventStrayRequests()
	p.fake.Respond(idpIssuer+"/.well-known/openid-configuration", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer {
		p.mu.Lock()
		defer p.mu.Unlock()

		return httpclienttest.JSON(p.discovery)
	}))
	p.fake.Respond(idpIssuer+"/jwks", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.keyReads++

		return httpclienttest.JSON(map[string]any{"keys": p.keys})
	}))
	p.fake.Respond(idpIssuer+"/token", httpclienttest.AnswerFunc(p.token))

	return p
}

// jwkOf is a P-256 key as a JSON Web Key.
func jwkOf(key *ecdsa.PrivateKey, kid string) map[string]any {
	encoded := func(n *big.Int) string {
		return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32)))
	}

	return map[string]any{"kty": "EC", "crv": "P-256", "x": encoded(key.X), "y": encoded(key.Y), "kid": kid, "alg": "ES256", "use": "sig"}
}

// signJWT signs the claims with the key, ES256, the header given over
// Keyring's.
func signJWT(t testing.TB, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()

	encode := func(value map[string]any) string {
		kept := map[string]any{}
		for name, v := range value {
			if v != nil {
				kept[name] = v
			}
		}
		raw, err := json.Marshal(kept)
		if err != nil {
			t.Fatal(err)
		}

		return base64.RawURLEncoding.EncodeToString(raw)
	}
	signed := encode(header) + "." + encode(claims)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}

	return signed + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// token answers the token endpoint as the contract's provider does.
func (p *idp) token(req *httpclienttest.Request) httpclienttest.Answer {
	if p.exchange != nil {
		return p.exchange(req)
	}

	form, _ := url.ParseQuery(string(req.Body))
	clientID, secret := form.Get("client_id"), form.Get("client_secret")
	if basic := req.Header.Get("Authorization"); strings.HasPrefix(basic, "Basic ") {
		decoded, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(basic, "Basic "))
		id, password, _ := strings.Cut(string(decoded), ":")
		clientID, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(password)
	}
	if clientID != idpClient || secret != idpSecret {
		return httpclienttest.JSON(map[string]any{"error": "invalid_client"}).WithStatus(401)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	given, ok := p.grants[form.Get("code")]
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	if form.Get("grant_type") != "authorization_code" || !ok || given.used || given.redirectURI != form.Get("redirect_uri") ||
		given.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
		return httpclienttest.JSON(map[string]any{"error": "invalid_grant"}).WithStatus(400)
	}
	given.used = true
	p.grants[form.Get("code")] = given

	header := map[string]any{"alg": "ES256", "typ": "JWT", "kid": p.kid}
	for name, value := range given.header {
		header[name] = value
	}

	return httpclienttest.JSON(map[string]any{
		"access_token": "access", "token_type": "Bearer", "expires_in": 300,
		"id_token": signJWT(p.t, given.key, header, given.claims),
	})
}

// signIn signs in at the provider from the URL an application sent the
// browser to, as the account, and answers with the path and query of the
// callback the provider sends the browser back to.
func (p *idp) signIn(authorize string, as account) string {
	p.t.Helper()

	to, err := url.Parse(authorize)
	if err != nil || to.Scheme+"://"+to.Host+to.Path != p.issuer+"/authorize" {
		p.t.Fatalf("the application sent the browser to %s", authorize)
	}
	query := to.Query()
	callback, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		p.t.Fatal(err)
	}
	state := query.Get("state")
	if as.deny {
		callback.RawQuery = url.Values{"error": {"access_denied"}, "state": {state}, "iss": {p.issuer}}.Encode()

		return callback.Path + "?" + callback.RawQuery
	}

	now := date.Now(p.client.Context()).Unix()
	fresh := query.Get("max_age") == "0" || query.Get("prompt") == "login"
	claims := map[string]any{
		"iss": p.issuer, "sub": as.subject, "aud": idpClient, "iat": now, "exp": now + 300,
		"nonce": query.Get("nonce"), "amr": []string{"pwd"},
	}
	switch {
	case as.authTime == nil && fresh:
		claims["auth_time"] = now
	case as.authTime == nil:
		claims["auth_time"] = now - 60
	case *as.authTime >= 0:
		claims["auth_time"] = *as.authTime
	}
	if as.email != "" {
		claims["email"], claims["email_verified"] = as.email, true
	}
	for name, value := range as.claims {
		claims[name] = value
	}
	key := p.key
	if as.signWith != nil {
		key = as.signWith
	}

	code := strings.ToLower(rand.Text())
	p.mu.Lock()
	p.grants[code] = grant{redirectURI: query.Get("redirect_uri"), challenge: query.Get("code_challenge"), claims: claims, header: as.header, key: key}
	p.mu.Unlock()

	callback.RawQuery = url.Values{"code": {code}, "state": {state}, "iss": {p.issuer}}.Encode()

	return callback.Path + "?" + callback.RawQuery
}

// startSSO sends the browser to the provider to sign in, and answers the
// URL it was sent to.
func startSSO(t testing.TB, b *laraveltest.Client, query string) string {
	t.Helper()

	res := b.GetJSON("/auth/idp/redirect" + query).AssertOK()

	return res.JSON[map[string]any]()["url"].(string)
}

// linkSSO links the account to the signed-in browser's user.
func linkSSO(t testing.TB, p *idp, b *laraveltest.Client, as account) *webtest.Response {
	t.Helper()

	begun := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "idp", "password": password}).AssertOK()
	enrollment := begun.JSON[map[string]any]()["enrollment"].(map[string]any)

	return b.GetJSON(p.signIn(enrollment["url"].(string), as))
}

// ssoRow is a link's row.
type ssoRow struct {
	ID           string  `db:"id"`
	Name         string  `db:"name"`
	Meta         *string `db:"meta"`
	CredentialID *string `db:"credential_id"`
	IsDefault    bool    `db:"is_default"`
	LastUsedAt   *string `db:"last_used_at"`
}

func ssoRows(t testing.TB, client *laraveltest.Client) []ssoRow {
	t.Helper()

	rows, err := db.Table("keyring_authenticators").Where("factor", "=", "sso").OrderBy("id").Get[ssoRow](client.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		rows[i].Meta = compactJSON(client.Context(), rows[i].Meta)
	}

	return rows
}

// linkedUser is a user signed in on a browser of their own, with the
// account linked.
func linkedUser(t testing.TB, client *laraveltest.Client, p *idp, email string, as account) (int64, *laraveltest.Client) {
	t.Helper()

	id := createUser(t, client, email)
	b := browser(client, "Linking")
	signIn(b, email, password).AssertOK()
	linkSSO(t, p, b, as).AssertOK()

	return id, b
}

func TestTheLoginPageOffersEachProviderThatCanBeBuilt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
		broken := keyring.OIDCProvider("broken", "http://idp.example.test", "client", "")
		cfg.SSO.Providers = append(cfg.SSO.Providers, broken, keyring.GitHubProvider("octo", "client", "secret"))
	}))

	res := client.WithHeader("Accept", "application/json").Get("/login").AssertOK()
	props := res.JSON[map[string]any]()["props"].(map[string]any)

	got, _ := json.Marshal(props["providers"])
	want := `[{"label":"IdP","name":"idp","url":"http://example.com/auth/idp/redirect"},{"label":"GitHub","name":"octo","url":"http://example.com/auth/octo/redirect"}]`
	if string(got) != want {
		t.Errorf("providers %s", got)
	}
	if len(res.Reported) != 1 || !strings.Contains(res.Reported[0].Error(), "needs an HTTPS issuer") {
		t.Errorf("reported %v", res.Reported)
	}
}

func TestTheRedirectSendsTheBrowserWithAStateANonceAndAPKCEChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
		cfg.SSO.Providers[0].Parameters = []keyring.SSOParameter{{Name: "prompt", Value: "consent"}, {Name: "ui_locales", Value: "en fr"}}
	}))
	newIdP(t, client)

	to, err := url.Parse(startSSO(t, browser(client, "Browser"), ""))
	if err != nil {
		t.Fatal(err)
	}
	query := to.Query()

	for name, want := range map[string]string{
		"response_type": "code", "client_id": idpClient, "redirect_uri": "http://localhost/auth/idp/callback",
		"scope": "openid email profile", "code_challenge_method": "S256", "prompt": "consent", "ui_locales": "en fr",
		"claims": `{"id_token":{"auth_time":{"essential":true}}}`,
	} {
		if got := query.Get(name); got != want {
			t.Errorf("%s is %q, not %q", name, got, want)
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if len(query.Get(name)) != 43 {
			t.Errorf("%s is %q", name, query.Get(name))
		}
	}
	if query.Has("max_age") || query.Has("login_hint") {
		t.Errorf("asked for more: %s", to.RawQuery)
	}
	// In PHP's http_build_query() order, written as rawurlencode() writes,
	// the config's parameters first.
	if !strings.HasPrefix(to.RawQuery, "prompt=consent&ui_locales=en%20fr&response_type=code&client_id=keyring-client&redirect_uri=http%3A%2F%2Flocalhost%2Fauth%2Fidp%2Fcallback&scope=openid%20email%20profile&state=") {
		t.Errorf("query %s", to.RawQuery)
	}
}

func TestAProviderThatIsntConfiguredIsntThere(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	b := browser(client, "Browser")

	b.GetJSON("/auth/nobody/redirect").AssertNotFound()
	b.GetJSON("/auth/nobody/callback?state=x&code=y").AssertNotFound()
}

func TestWithoutTheFactorTheRoutesArentThere(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) { cfg.Factors.SingleSignOn = false }))
	b := browser(client, "Browser")

	b.GetJSON("/auth/idp/redirect").AssertNotFound()
	createUser(t, client, "taylor@example.test")
	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "idp", "password": password}).AssertNotFound()
}

func TestALinkedAccountSignsItsUserIn(t *testing.T) {
	var accepted []keyring.ProviderIdentityAccepted[user]
	client := newApp(t, quick(ssoOn), listening(&accepted))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})

	b := browser(client, "Elsewhere")
	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", email: "taylor@idp.test", claims: map[string]any{"acr": "urn:mace:incommon:iap:silver", "amr": []string{"pwd", "mfa", "pwd", "not ok"}}})).AssertOK()

	body := res.JSON[map[string]any]()
	if body["status"] != "authenticated" || !signedIn(t, b) {
		t.Fatalf("%s", res.Body)
	}
	signedIns := loggedOf(t, client, "signed_in")
	if got := signedIns[len(signedIns)-1]; got.Meta == nil || *got.Meta != `{"factors":["sso"]}` || got.AuthenticatableID == nil || *got.AuthenticatableID != id {
		t.Errorf("signed_in %+v", got)
	}
	rows := ssoRows(t, client)
	if len(rows) != 1 || rows[0].LastUsedAt == nil {
		t.Errorf("rows %+v", rows)
	}
	if len(accepted) != 2 || accepted[1].Purpose != "login" || accepted[1].Identity.Request.State != "" || accepted[1].Identity.Request.Nonce != "" ||
		accepted[1].Identity.Request.CodeVerifier != "" || accepted[1].Identity.Claims["nonce"] != nil || accepted[1].Identity.ACR != "urn:mace:incommon:iap:silver" {
		t.Errorf("accepted %+v", accepted)
	}
}

func TestLinkingStoresThePHPPackagesRow(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Linking")
	signIn(b, "taylor@example.test", password).AssertOK()

	res := linkSSO(t, p, b, account{subject: "sub-1", email: "taylor/1@idp.test"}).AssertOK()

	body := res.JSON[map[string]any]()
	authenticator := body["authenticator"].(map[string]any)
	if body["status"] != "authenticator-added" || authenticator["name"] != "IdP (taylor/1@idp.test)" || authenticator["provider"] != "idp" ||
		authenticator["email"] != "taylor/1@idp.test" || authenticator["lastUsedAt"] != nil {
		t.Errorf("%s", res.Body)
	}
	if !strings.HasPrefix(res.Body, `{"status":"authenticator-added","message":"Sign-in method added.","redirect":`) {
		t.Errorf("key order %s", res.Body)
	}

	rows := ssoRows(t, client)
	sum := sha256.Sum256([]byte(idpIssuer + "\x00sub-1"))
	if len(rows) != 1 || rows[0].IsDefault || *rows[0].CredentialID != "sso:"+hexOf(sum[:]) ||
		!sameJSON(client.Context(), text(rows[0].Meta), `{"provider":"idp","issuer":"https:\/\/idp.example.test","subject":"sub-1","email":"taylor\/1@idp.test"}`) {
		t.Errorf("rows %+v", rows)
	}
	if types := loggedTypes(t, client); count(types, "authenticator_added") != 1 {
		t.Errorf("%v", types)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}

	return string(out)
}

func TestAnAccountNobodyLinkedSignsNobodyIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	b := browser(client, "Browser")

	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "nobody"})).AssertUnprocessable()

	if !strings.Contains(res.Body, `"errors":{"email":["These credentials do not match our records."]}`) || signedIn(t, b) {
		t.Errorf("%s", res.Body)
	}
	if failures := loggedOf(t, client, "factor_failed"); len(failures) != 1 || failures[0].AuthenticatableID != nil || *failures[0].Factor != "sso" {
		t.Errorf("%+v", failures)
	}
}

func TestAUserWithASecondFactorIsStillAskedForIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
	addTotp(t, client, id, 30)

	b := browser(client, "Elsewhere")
	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertAccepted()

	if body := res.JSON[map[string]any](); body["status"] != "challenge" || signedIn(t, b) {
		t.Errorf("%s", res.Body)
	}
	if page := b.GetJSON("/login/challenge").AssertOK().JSON[map[string]any]()["props"].(map[string]any); page["factor"] != "totp" {
		t.Errorf("%v", page)
	}
}

func TestRememberOnTheRedirectRemembersTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	remembering := browser(client, "Remembering")
	remembering.GetJSON(p.signIn(startSSO(t, remembering, "?remember=on"), account{subject: "sub-1"})).AssertOK()
	forgetful := browser(client, "Forgetful")
	res := forgetful.GetJSON(p.signIn(startSSO(t, forgetful, ""), account{subject: "sub-1"})).AssertOK()

	if res.Cookie("remembered_session") != nil {
		t.Error("remembered without being asked")
	}
	remembered := false
	for _, row := range sessionRows(t, client) {
		remembered = remembered || row.Remembered
	}
	if !remembered {
		t.Error("nothing remembered")
	}
}

func TestSayingNoAtTheProviderIsNoFailure(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	b := browser(client, "Browser")

	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", deny: true})).AssertOK()

	if res.Body != `{"status":"sso-cancelled","message":"Signing in was cancelled.","page":"login","redirect":"http://example.com/login"}` {
		t.Errorf("%s", res.Body)
	}
	if types := loggedTypes(t, client); len(types) != 0 {
		t.Errorf("logged %v", types)
	}
	if len(res.Reported) != 0 {
		t.Errorf("reported %v", res.Reported)
	}
}

func TestABrowserIsSentBackToTheLoginPageWithTheError(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	b := client.NewBrowser().WithoutRedirects()

	res := b.Get(p.signIn(startSSO(t, browser(client, "Other"), ""), account{subject: "sub-1"})).AssertFound()

	if res.Header.Get("Location") != site("/login") {
		t.Errorf("sent to %s", res.Header.Get("Location"))
	}
}

func TestTheCallbacksState(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

	t.Run("another browser's", func(t *testing.T) {
		callback := p.signIn(startSSO(t, browser(client, "Started"), ""), account{subject: "sub-1"})
		browser(client, "Other").GetJSON(callback).AssertUnprocessable()
	})
	t.Run("none", func(t *testing.T) {
		b := browser(client, "Browser")
		callback, _ := url.Parse(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"}))
		query := callback.Query()
		query.Del("state")
		b.GetJSON(callback.Path + "?" + query.Encode()).AssertUnprocessable()
	})
	t.Run("once", func(t *testing.T) {
		b := browser(client, "Browser")
		callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
		copied := copyOf(t, client, b.GetJSON("/login").Cookie(sessionCookie(client)), "Copy")
		b.GetJSON(callback).AssertOK()

		again := b.GetJSON(callback).AssertUnprocessable()
		if !strings.Contains(again.Body, `"provider"`) {
			t.Errorf("%s", again.Body)
		}
		copied.GetJSON(callback).AssertUnprocessable()
		if signedIn(t, copied) {
			t.Error("the copy signed in")
		}
	})
	t.Run("expired", func(t *testing.T) {
		b := browser(client, "Browser")
		callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
		client.Travel(11 * time.Minute)
		defer client.TravelBack()
		b.GetJSON(callback).AssertUnprocessable()
	})
	t.Run("another provider's", func(t *testing.T) {
		b := browser(client, "Browser")
		callback := p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})
		b.GetJSON(strings.Replace(callback, "/auth/idp/", "/auth/other/", 1)).AssertNotFound()
	})
}

func TestSSOProvidersReturnsBuildableProvidersInOrder(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Factors.SingleSignOn = true
		cfg.SSO.Providers = []keyring.SSOProvider{
			keyring.GoogleProvider("google", "google-client", "google-secret"),
			// Missing ClientID: cannot be built, reported and left out.
			keyring.GitHubProvider("broken", "", "github-secret"),
			keyring.GitHubProvider("github", "github-client", "github-secret"),
		}
	}))

	providers := keyring.From[user](client.Context()).SSOProviders(client.Context())
	if len(providers) != 2 {
		t.Fatalf("got %d providers (%+v), want 2", len(providers), providers)
	}
	if providers[0].Name != "google" || providers[0].Label != "Google" || providers[0].Freshness != keyring.SSONever {
		t.Errorf("first provider: %+v", providers[0])
	}
	if providers[1].Name != "github" || providers[1].Label != "GitHub" || providers[1].SupportsReauthentication {
		t.Errorf("second provider: %+v", providers[1])
	}
}
