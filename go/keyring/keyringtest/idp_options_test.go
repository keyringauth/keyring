package keyringtest_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/httpclient"
	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"
)

// The fake identity provider's options, read off what it answers: the
// authorization request is made here, as Keyring would make it, and the
// code is swapped for tokens through the application's HTTP client, which
// the fake answers.

// verifier is the PKCE verifier every request here is made with.
const verifier = "keyring-test-verifier-keyring-test-verifier"

// serving is an application whose HTTP client idp answers, with its clock
// still.
func serving(t *testing.T, idp *keyringtest.FakeIdentityProvider) *laraveltest.Client {
	t.Helper()

	client := newApp(t, keyring.New[user](idp.Register("fake")))
	client.FreezeSecond()
	idp.Serve(t, client)

	return client
}

// authorizationURL is a request to idp's authorization endpoint, as
// Keyring makes it, with extra added to it.
func authorizationURL(idp *keyringtest.FakeIdentityProvider, extra url.Values) string {
	endpoint := strings.TrimRight(idp.Issuer, "/") + "/authorize"
	if idp.Driver == "github" {
		endpoint = "https://github.com/login/oauth/authorize"
	}
	sum := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {keyringtest.ClientID}, "redirect_uri": {"https://app.test/callback"},
		"state": {strings.Repeat("s", 40)}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "nonce": {"a-nonce"}, "scope": {"openid email"},
	}
	maps.Copy(query, extra)

	return endpoint + "?" + query.Encode()
}

// callbackQuery is the query the provider sent the browser back with.
func callbackQuery(t *testing.T, callback string) url.Values {
	t.Helper()

	parsed, err := url.Parse(callback)
	if err != nil || callback == "" {
		t.Fatalf("the callback %q can't be read: %v", callback, err)
	}

	return parsed.Query()
}

// exchange swaps the callback's code at the token endpoint, the client
// authenticating with its secret in the Authorization header (basic) or in
// the form (post), and returns the status and the body.
func exchange(t *testing.T, client *laraveltest.Client, idp *keyringtest.FakeIdentityProvider, callback, method string) (int, map[string]any) {
	t.Helper()

	endpoint := strings.TrimRight(idp.Issuer, "/") + "/token"
	if idp.Driver == "github" {
		endpoint = "https://github.com/login/oauth/access_token"
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {callbackQuery(t, callback).Get("code")},
		"redirect_uri": {"https://app.test/callback"}, "code_verifier": {verifier},
	}
	request := httpclient.BasicAuth(keyringtest.ClientID, keyringtest.ClientSecret)
	if method == "post" {
		form.Set("client_id", keyringtest.ClientID)
		form.Set("client_secret", keyringtest.ClientSecret)
		request = httpclient.AcceptJSON()
	}

	res, err := request.Form(form).Post(client.Context(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	body, err := res.JSON[map[string]any]()
	if err != nil {
		t.Fatalf("the token endpoint answered %d: %s", res.Status, res.Text())
	}

	return res.Status, body
}

// idToken is the ID token approving the request gives.
func idToken(t *testing.T, client *laraveltest.Client, idp *keyringtest.FakeIdentityProvider, extra url.Values) string {
	t.Helper()

	status, body := exchange(t, client, idp, idp.Approve(authorizationURL(idp, extra)), "basic")
	token, _ := body["id_token"].(string)
	if status != 200 || token == "" {
		t.Fatalf("the token endpoint answered %d: %v", status, body)
	}

	return token
}

// segment is a part of a JWS, decoded: 0 for the header, 1 for the claims.
func segment(t *testing.T, token string, part int) map[string]any {
	t.Helper()

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("%q isn't a JWS", token)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[part])
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(decoded, &fields); err != nil {
		t.Fatal(err)
	}

	return fields
}

// authTime is the auth_time an ID token says, or -1 without one.
func authTime(t *testing.T, token string) int64 {
	t.Helper()

	at, ok := segment(t, token, 1)["auth_time"].(float64)
	if !ok {
		return -1
	}

	return int64(at)
}

// fetch is what the provider answers a GET for url with.
func fetch(t *testing.T, client *laraveltest.Client, url string) (int, map[string]any) {
	t.Helper()

	res, err := httpclient.Get(client.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := res.JSON[map[string]any]()

	return res.Status, body
}

func TestIDTokenIsSignedByAKeyItsKeySetLists(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")

	token := idp.IDToken(map[string]any{"sub": "42", "iss": idp.Issuer})

	header := segment(t, token, 0)
	if header["alg"] != "ES256" || header["typ"] != "JWT" {
		t.Errorf("the header is %v", header)
	}
	listed := slices.ContainsFunc(idp.JWKS(), func(key map[string]any) bool { return key["kid"] == header["kid"] })
	if !listed {
		t.Errorf("it's signed with %v, which the key set doesn't list", header["kid"])
	}
	if claims := segment(t, token, 1); claims["sub"] != "42" || claims["iss"] != idp.Issuer {
		t.Errorf("the claims are %v", claims)
	}
}

func TestWithHeaderChangesTheNextTokensHeader(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "").
		WithHeader(map[string]any{"typ": nil, "jku": "https://elsewhere.test/keys"})

	header := segment(t, idp.IDToken(map[string]any{"sub": "42"}), 0)

	if _, has := header["typ"]; has {
		t.Errorf("a nil header parameter is still there: %v", header)
	}
	if header["jku"] != "https://elsewhere.test/keys" || header["alg"] != "ES256" {
		t.Errorf("the header is %v", header)
	}
}

func TestWithDiscoveryChangesTheDiscoveryDocument(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "").
		WithDiscovery(map[string]any{"issuer": "https://elsewhere.test", "jwks_uri": nil})
	client := serving(t, idp)

	status, document := fetch(t, client, "https://idp.test/.well-known/openid-configuration")

	if status != 200 || document["issuer"] != "https://elsewhere.test" || document["token_endpoint"] != "https://idp.test/token" {
		t.Errorf("discovery answered %d: %v", status, document)
	}
	if _, has := document["jwks_uri"]; has {
		t.Errorf("a nil entry is still there: %v", document)
	}
	if idp.DiscoveryFetches() != 1 {
		t.Errorf("discovery was read %d times", idp.DiscoveryFetches())
	}
}

func TestSignedInAtIsASessionItLetsThroughUntilASignInIsAskedFor(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client := serving(t, idp)
	now := client.Now()
	earlier := now.Add(-time.Hour)
	idp.SignedInAt(earlier)

	if at := authTime(t, idToken(t, client, idp, nil)); at != earlier.Unix() {
		t.Errorf("the session from earlier signed in at %d, want %d", at, earlier.Unix())
	}
	if at := authTime(t, idToken(t, client, idp, url.Values{"max_age": {"7200"}})); at != earlier.Unix() {
		t.Errorf("a max_age the session is within signed in again, at %d", at)
	}
	if at, ok := idp.AuthenticatedAt(); !ok || !at.Equal(earlier) {
		t.Errorf("AuthenticatedAt is %v, %t, want the session from earlier", at, ok)
	}

	// Past max_age, they sign in again.
	if at := authTime(t, idToken(t, client, idp, url.Values{"max_age": {"60"}})); at != now.Unix() {
		t.Errorf("past max_age they signed in at %d, want now", at)
	}

	// As prompt=login asks them to.
	idp.SignedInAt(earlier)
	if at := authTime(t, idToken(t, client, idp, url.Values{"prompt": {"login"}})); at != now.Unix() {
		t.Errorf("asked to sign in again, they signed in at %d, want now", at)
	}
}

func TestIgnoringReauthenticationKeepsTheSession(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client := serving(t, idp)
	earlier := client.Now().Add(-time.Hour)
	idp.SignedInAt(earlier).IgnoringReauthentication()

	for _, asked := range []url.Values{{"prompt": {"login"}}, {"max_age": {"60"}}} {
		if at := authTime(t, idToken(t, client, idp, asked)); at != earlier.Unix() {
			t.Errorf("asked with %v, they signed in at %d, want the session from earlier", asked, at)
		}
	}
}

func TestMicrosoftSendsAuthTimeOnlyWithTheOptionalClaim(t *testing.T) {
	microsoft := keyringtest.MicrosoftIdentityProvider("", "")
	client := serving(t, microsoft)

	if at := authTime(t, idToken(t, client, microsoft, nil)); at != -1 {
		t.Errorf("without the optional claim, auth_time is %d", at)
	}

	microsoft.WithAuthTimeClaim()
	if at := authTime(t, idToken(t, client, microsoft, nil)); at != client.Now().Unix() {
		t.Errorf("with the optional claim, auth_time is %d, want now", at)
	}
}

func TestSendsIssuerAddsItToTheCallbackAndDiscovery(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client := serving(t, idp)

	if query := callbackQuery(t, idp.Approve(authorizationURL(idp, nil))); query.Has("iss") {
		t.Errorf("the callback sent iss without being asked: %v", query)
	}
	if _, document := fetch(t, client, "https://idp.test/.well-known/openid-configuration"); document["authorization_response_iss_parameter_supported"] != nil {
		t.Errorf("discovery says it sends iss: %v", document)
	}

	idp.SendsIssuer()
	if query := callbackQuery(t, idp.Approve(authorizationURL(idp, nil))); query.Get("iss") != idp.TokenIssuer() {
		t.Errorf("the callback is %v, want iss %s", query, idp.TokenIssuer())
	}
	if _, document := fetch(t, client, "https://idp.test/.well-known/openid-configuration"); document["authorization_response_iss_parameter_supported"] != true {
		t.Errorf("discovery doesn't say it sends iss: %v", document)
	}
}

func TestAuthMethodsAreWhatTheTokenEndpointTakes(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client := serving(t, idp)

	for _, method := range []string{"basic", "post"} {
		if status, body := exchange(t, client, idp, idp.Approve(authorizationURL(idp, nil)), method); status != 200 {
			t.Errorf("by default, client_secret_%s was refused: %d %v", method, status, body)
		}
	}

	idp.AuthMethods("client_secret_post")
	if status, body := exchange(t, client, idp, idp.Approve(authorizationURL(idp, nil)), "basic"); status != 401 || body["error"] != "invalid_client" {
		t.Errorf("client_secret_basic, not taken, answered %d %v", status, body)
	}
	if status, body := exchange(t, client, idp, idp.Approve(authorizationURL(idp, nil)), "post"); status != 200 {
		t.Errorf("client_secret_post, taken, answered %d %v", status, body)
	}
	_, document := fetch(t, client, "https://idp.test/.well-known/openid-configuration")
	if methods, _ := document["token_endpoint_auth_methods_supported"].([]any); !slices.Equal(methods, []any{"client_secret_post"}) {
		t.Errorf("discovery lists %v", document["token_endpoint_auth_methods_supported"])
	}
}

func TestWithKeyIssuerNamesWhoseTokensEachKeySigns(t *testing.T) {
	microsoft := keyringtest.MicrosoftIdentityProvider("", "")
	if issuer := microsoft.JWKS()[0]["issuer"]; issuer != "https://login.microsoftonline.com/{tenantid}/v2.0" {
		t.Errorf("Microsoft's keys name %v", issuer)
	}

	other := "https://login.microsoftonline.com/another-tenant/v2.0"
	if issuer := microsoft.WithKeyIssuer(&other).JWKS()[0]["issuer"]; issuer != other {
		t.Errorf("the keys name %v, want %s", issuer, other)
	}
	if _, has := microsoft.WithKeyIssuer(nil).JWKS()[0]["issuer"]; has {
		t.Error("the keys still name an issuer")
	}
	if _, has := keyringtest.NewFakeIdentityProvider("", "").JWKS()[0]["issuer"]; has {
		t.Error("another provider's keys name an issuer")
	}
}

func TestDownAnswersEveryReadWithA503(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client := serving(t, idp)
	idp.Down()

	for _, url := range []string{"https://idp.test/.well-known/openid-configuration", "https://idp.test/keys"} {
		if status, _ := fetch(t, client, url); status != 503 {
			t.Errorf("%s answered %d", url, status)
		}
	}

	// Keyring can't start a sign in there, and says so.
	browser(client).GetJSON("/auth/fake/redirect").AssertInvalid("email")
}

func TestGitHubsAPIAnswersWithTheEmailsGivenAndGoesDown(t *testing.T) {
	github := keyringtest.GitHubIdentityProvider()
	client := serving(t, github)
	listed := []map[string]any{
		{"email": "work@example.test", "primary": true, "verified": true, "visibility": "private"},
		{"email": "old@example.test", "primary": false, "verified": false, "visibility": nil},
	}
	github.WithEmails(listed...)

	_, body := exchange(t, client, github, github.Approve(authorizationURL(github, url.Values{"scope": {"read:user user:email"}})), "basic")
	accessToken, _ := body["access_token"].(string)
	res, err := httpclient.Token(accessToken).Get(client.Context(), "https://api.github.com/user/emails")
	if err != nil {
		t.Fatal(err)
	}
	emails, err := res.JSON[[]map[string]any]()
	if err != nil || len(emails) != 2 || emails[0]["email"] != "work@example.test" || emails[1]["verified"] != false {
		t.Errorf("the API listed %v (%v), want %v", emails, err, listed)
	}

	github.Down()
	res, err = httpclient.Token(accessToken).Get(client.Context(), "https://api.github.com/user")
	if err != nil || res.Status != 503 {
		t.Errorf("down, the API answered %v, %v", res, err)
	}
}

func TestClientIsTheClientTheHelpersWereMadeFor(t *testing.T) {
	client := newApp(t, keyring.New[user]())

	if kt := keyringtest.New[user](t, client); kt.Client() != client {
		t.Error("Client isn't the client given to New")
	}
}
