package keyringtest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/str"

	keyring "keyringauth.com/go"
)

// The client a [FakeIdentityProvider] knows, as the PHP package's
// FakeIdentityProvider::CLIENT_ID and CLIENT_SECRET.
const (
	ClientID     = "keyring-test-client"
	ClientSecret = "keyring-test-secret"
)

// Who a plain [NewFakeIdentityProvider] signs in, as the PHP package's.
const (
	defaultIssuer  = "https://idp.test"
	defaultSubject = "248289761001"
	defaultEmail   = "taylor@example.com"
)

const (
	microsoftAuthority = "https://login.microsoftonline.com"
	microsoftConsumers = "9188040d-6c67-4c5b-b112-36a304b66dad"
	microsoftTenantID  = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	googleIssuer       = "https://accounts.google.com"
	githubIssuer       = "https://github.com"
	githubAPI          = "https://api.github.com"
	appleIssuer        = "https://appleid.apple.com"
	appleSubject       = "001234.8f2b1c9e0d7a4b6c.0921"
)

// The fake Apple's team and key IDs, which its client secrets name, as the
// PHP package's FakeIdentityProvider::TEAM_ID and KEY_ID.
const (
	AppleTeamID = "KEYRINGTM1"
	AppleKeyID  = "KEYRINGKY1"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// FakeIdentityProvider is an identity provider for tests, as the PHP
// package's FakeIdentityProvider. It answers Keyring's requests through
// Laravel for Go's HTTP client fake as the real one would: discovery, signing
// keys, the token endpoint and, for GitHub, its user API. Its ID tokens are
// really signed, with keys it makes, so every check Keyring runs on them
// runs in the test.
//
//	idp := keyringtest.GoogleIdentityProvider("RS256")
//	client := laraveltest.New(t, laravel.Options{Packages: []laravel.Package{
//		keyring.New[models.User](idp.Register("google")),
//	}})
//	idp.Serve(t, client)
//
//	authorize := client.GetJSON("/auth/google/redirect").JSON[map[string]any]()["url"].(string)
//	client.Get(idp.SignIn(map[string]any{"sub": "42"}).Approve(authorize))
//
// Approve checks the authorization URL the way the provider would (its
// client ID, a PKCE S256 challenge, a state, and a nonce for OpenID
// Connect) and gives back the callback URL. The token endpoint only swaps
// the code for tokens once, with the right verifier, redirect URI and
// client credentials.
//
// Its ID tokens say when the user signed in there (auth_time): the first
// time they're approved, and again whenever a request asks for a new sign
// in (prompt=login, or a max_age they're past). In between it lets them
// straight through on that session, as a provider does. SignedInAt gives
// them a session from earlier, IgnoringReauthentication keeps using it
// when asked not to, and WithClaims(map[string]any{"auth_time": nil})
// leaves it out. As Google does, the fake Google only sends auth_time when
// the claims parameter asks for it. As Microsoft does, the fake Microsoft
// only sends it with the optional claim: WithAuthTimeClaim.
//
// The fake Apple ([AppleIdentityProvider]) is Apple's own way: Approve
// gives back the callback URL with what Apple would post to it in the
// query string, for the test to post, with the user's name ("user") only
// the first time a user is approved. It takes no PKCE, never sends
// auth_time, sends email_verified as a string, gives a refresh token, and
// its token and revocation endpoints only take a client secret signed with
// its PrivateKey for AppleTeamID and AppleKeyID.
//
// To test what Keyring refuses, change what the next tokens are:
// WithClaims(map[string]any{"aud": "someone-else"}), Expired, Unsigned,
// SignedWithPublicKeyAsSecret, SignedWithUnpublishedKey, or RotateKeys to
// sign with a key Keyring hasn't cached yet.
//
// It's safe for concurrent use.
type FakeIdentityProvider struct {
	// Issuer is the issuer as Keyring is configured with it.
	Issuer string
	// Driver is the driver it stands in for: oidc, google, microsoft or
	// github.
	Driver string
	// Algorithm is what its keys sign with: ES256, RS256, PS256 or EdDSA.
	Algorithm string
	// TenantID is the tenant a Microsoft user belongs to, as its tokens'
	// tid.
	TenantID string

	mu     sync.Mutex
	t      testing.TB
	client *laraveltest.Client

	discoveryFetches, keyFetches int
	user                         map[string]any
	emails                       []map[string]any
	keys                         map[string]crypto.Signer
	order                        []string
	published                    []string
	authenticatedAt              *int64
	ignoresReauthentication      bool
	sendsAuthTimeClaim           bool
	codes                        map[string]grant
	accessTokens                 []string
	claims, header, discovery    map[string]any
	signing                      string
	sendsIssuer                  bool
	authMethods                  []string
	keyIssuer                    *string
	exchangeFailure              *exchangeFailure
	down                         bool
	// The fake Apple's: its Sign in with Apple key, the subjects that have
	// signed in with the application before, the name and "user" it posts,
	// the refresh tokens it gave and was asked to revoke, and the status
	// its revocation endpoint answers with.
	appleKey          *ecdsa.PrivateKey
	authorized        map[string]bool
	appleName         [2]string
	postedUser        *string
	refreshTokens     []string
	revoked           []string
	revocationFailure int
}

// grant is a code handed out and not yet swapped for tokens. Its
// challenge is "" for the fake Apple, which takes no PKCE.
type grant struct {
	clientID, redirectURI, challenge, nonce, scope string
	authTime                                       *int64
}

type exchangeFailure struct {
	status int
	error  string
}

// NewFakeIdentityProvider is an OpenID Connect provider at issuer
// (https://idp.test when it's empty), whose keys sign with algorithm
// (ES256 when it's empty).
func NewFakeIdentityProvider(issuer, algorithm string) *FakeIdentityProvider {
	if issuer == "" {
		issuer = defaultIssuer
	}

	return newFakeIdentityProvider(issuer, "oidc", algorithm, microsoftTenantID)
}

// GoogleIdentityProvider is Sign in with Google, whose keys sign with
// algorithm (RS256 when it's empty).
func GoogleIdentityProvider(algorithm string) *FakeIdentityProvider {
	if algorithm == "" {
		algorithm = "RS256"
	}

	return newFakeIdentityProvider(googleIssuer, "google", algorithm, microsoftTenantID)
}

// MicrosoftIdentityProvider is Sign in with Microsoft for one tenant
// (common when it's empty, organizations, consumers, a tenant ID or a
// domain). Its users are in tenantID (Microsoft's own tenant when it's
// empty), which a tenant ID given as the tenant is.
func MicrosoftIdentityProvider(tenant, tenantID string) *FakeIdentityProvider {
	if tenant == "" {
		tenant = "common"
	}
	switch {
	case tenant == "consumers":
		tenantID = microsoftConsumers
	case uuidPattern.MatchString(tenant):
		tenantID = tenant
	case tenantID == "":
		tenantID = microsoftTenantID
	}

	return newFakeIdentityProvider(microsoftAuthority+"/"+tenant+"/v2.0", "microsoft", "RS256", tenantID)
}

// GitHubIdentityProvider is Sign in with GitHub, which says who signed in
// through its user API rather than an ID token.
func GitHubIdentityProvider() *FakeIdentityProvider {
	return newFakeIdentityProvider(githubIssuer, "github", "ES256", microsoftTenantID)
}

// AppleIdentityProvider is Sign in with Apple, as the PHP package's
// FakeIdentityProvider::apple(): its keys sign with RS256, and it has a
// Sign in with Apple key of its own for the application's client secrets.
func AppleIdentityProvider() *FakeIdentityProvider {
	return newFakeIdentityProvider(appleIssuer, "apple", "RS256", microsoftTenantID)
}

// PrivateKey is the fake Apple's Sign in with Apple key, as the .p8 file
// holds it.
func (p *FakeIdentityProvider) PrivateKey() string {
	if p.appleKey == nil {
		panic("keyringtest: only the fake Apple has a Sign in with Apple key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(p.appleKey)
	if err != nil {
		panic(err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// Named is the name the fake Apple posts on a user's first sign in with
// the application.
func (p *FakeIdentityProvider) Named(firstName, lastName string) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.appleName = [2]string{firstName, lastName}

	return p
}

// PostsUser has the fake Apple post exactly this as "user" on a user's
// first sign in with the application, in place of the JSON Apple makes.
func (p *FakeIdentityProvider) PostsUser(user string) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.postedUser = &user

	return p
}

// RefreshTokens are the refresh tokens the fake Apple gave, in order.
func (p *FakeIdentityProvider) RefreshTokens() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.refreshTokens)
}

// Revoked are the tokens the fake Apple was asked to revoke, in order.
func (p *FakeIdentityProvider) Revoked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.revoked)
}

// FailRevocation has the fake Apple's revocation endpoint answer with the
// status, or with 0, revoke again.
func (p *FakeIdentityProvider) FailRevocation(status int) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revocationFailure = status

	return p
}

// Notification is a server-to-server notification from the fake Apple, as
// the body it posts: {"payload": "<JWT>"}, signed as its ID tokens are,
// for the client, issued now, with the event of this type for the user
// who signs in next. event adds to the event or replaces part of it, and
// claims the JWT's claims (a nil value leaves one out). WithClaims and
// WithHeader don't touch it, but how tokens are signed (Unsigned,
// SignedWithUnpublishedKey) does.
func (p *FakeIdentityProvider) Notification(kind string, event, claims map[string]any) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	happened := withoutNils(map[string]any{"type": kind, "sub": p.user["sub"], "event_time": now * 1000}, event)
	encoded, err := json.Marshal(happened)
	if err != nil {
		panic(err)
	}
	kept := p.claims
	p.claims = map[string]any{}
	defer func() { p.claims = kept }()
	payload := p.idToken(withoutNils(map[string]any{
		"iss": p.TokenIssuer(), "aud": ClientID, "iat": now, "jti": str.Random(22), "events": string(encoded),
	}, claims))

	return map[string]any{"payload": payload}
}

func newFakeIdentityProvider(issuer, driver, algorithm, tenantID string) *FakeIdentityProvider {
	if algorithm == "" {
		algorithm = "ES256"
	}
	p := &FakeIdentityProvider{
		Issuer: issuer, Driver: driver, Algorithm: algorithm, TenantID: tenantID,
		keys: map[string]crypto.Signer{}, codes: map[string]grant{},
		claims: map[string]any{}, header: map[string]any{}, discovery: map[string]any{},
		signing: "key", authMethods: []string{"client_secret_basic", "client_secret_post"},
		emails: []map[string]any{{"email": defaultEmail, "primary": true, "verified": true, "visibility": "private"}},
	}
	switch driver {
	case "github":
		p.user = map[string]any{"id": 583231, "login": "taylor", "name": "Taylor Otwell", "email": nil}
	case "apple":
		p.user = map[string]any{"sub": appleSubject, "email": defaultEmail, "email_verified": "true"}
		p.authMethods = []string{"client_secret_post"}
		p.authorized = map[string]bool{}
		p.appleName = [2]string{"Taylor", "Otwell"}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		p.appleKey = key
	default:
		p.user = map[string]any{"sub": defaultSubject, "email": defaultEmail, "email_verified": true, "name": "Taylor Otwell"}
	}
	if driver == "microsoft" {
		template := microsoftAuthority + "/{tenantid}/v2.0"
		p.keyIssuer = &template
	}
	p.RotateKeys(false)

	return p
}

// Provider is its entry for [keyring.Config].SSO.Providers, named name,
// with its client's credentials.
func (p *FakeIdentityProvider) Provider(name string) keyring.SSOProvider {
	switch p.Driver {
	case "google":
		return keyring.GoogleProvider(name, ClientID, ClientSecret)
	case "microsoft":
		tenant := strings.TrimSuffix(strings.TrimPrefix(p.Issuer, microsoftAuthority+"/"), "/v2.0")

		return keyring.MicrosoftProvider(name, tenant, ClientID, ClientSecret)
	case "github":
		return keyring.GitHubProvider(name, ClientID, ClientSecret)
	case "apple":
		return keyring.AppleProvider(name, ClientID, keyring.AppleKey{TeamID: AppleTeamID, KeyID: AppleKeyID, PrivateKey: p.PrivateKey()})
	}

	return keyring.OIDCProvider(name, p.Issuer, ClientID, ClientSecret)
}

// Register is a change to Keyring's settings that adds it to
// SSO.Providers as name, as the PHP package's register(), with change
// making any change to its entry, and turns single sign-on on. Its
// endpoints are on hosts that don't resolve, or are real providers' it
// stands in for, so unless the settings resolve hosts already, no host
// resolves to anything while it does, as the PHP package's register()
// calls HostResolver::fake() with no hosts: Keyring never asks DNS, and a
// host with a dot in its name that has no address counts as outside the
// server's network, there as here:
//
//	keyring.New[models.User](idp.Register("fake"))
func (p *FakeIdentityProvider) Register(name string, change ...func(provider *keyring.SSOProvider)) func(cfg *keyring.Config) {
	return func(cfg *keyring.Config) {
		provider := p.Provider(name)
		for _, change := range change {
			change(&provider)
		}
		cfg.Factors.SingleSignOn = true
		cfg.SSO.Providers = append(slices.DeleteFunc(slices.Clone(cfg.SSO.Providers), func(kept keyring.SSOProvider) bool { return kept.Name == name }), provider)
		if cfg.SSO.ResolveHosts == nil {
			cfg.SSO.ResolveHosts = func(context.Context, string) []string { return nil }
		}
	}
}

// Serve answers the application's requests to it from now on, through a
// new HTTP client fake on client, which it returns for the test to add
// answers of its own to. A test that fakes the HTTP client itself, or has
// two providers, gives its fake to [FakeIdentityProvider.Answer] instead,
// as a client takes one fake.
func (p *FakeIdentityProvider) Serve(t testing.TB, client *laraveltest.Client) *httpclienttest.Fake {
	t.Helper()

	fake := httpclienttest.New(client)
	p.Answer(t, client, fake)

	return fake
}

// Answer has fake answer the application's requests to it, before any
// catch-all answer of the test's own, which would otherwise answer them
// first.
func (p *FakeIdentityProvider) Answer(t testing.TB, client *laraveltest.Client, fake *httpclienttest.Fake) *httpclienttest.Fake {
	p.mu.Lock()
	p.t, p.client = t, client
	p.mu.Unlock()

	endpoints := p.endpoints()
	fake.Respond(endpoints.token, httpclienttest.AnswerFunc(p.token))
	if endpoints.revocation != "" {
		fake.Respond(endpoints.revocation, httpclienttest.AnswerFunc(p.revoke))
	}
	if p.Driver == "github" {
		return fake.Respond(githubAPI+"/user*", httpclienttest.AnswerFunc(p.api))
	}

	return fake.Respond(strings.TrimRight(p.Issuer, "/")+"/.well-known/openid-configuration", httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer { return p.discover() })).
		Respond(endpoints.jwks, httpclienttest.AnswerFunc(func(*httpclienttest.Request) httpclienttest.Answer { return p.keySet() }))
}

// SignIn says who signs in next, over who it signed in before: for OpenID
// Connect the ID token's claims, for GitHub the user its API answers with.
func (p *FakeIdentityProvider) SignIn(user map[string]any) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.Copy(p.user, user)

	return p
}

// WithEmails is GitHub's list of the user's addresses.
func (p *FakeIdentityProvider) WithEmails(emails ...map[string]any) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.emails = emails

	return p
}

// SignedInAt has the user signed in at it at this moment, let straight
// through on that session until a request asks for a new sign in.
func (p *FakeIdentityProvider) SignedInAt(at time.Time) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	unix := at.Unix()
	p.authenticatedAt = &unix

	return p
}

// AuthenticatedAt is when the user last signed in at it, and false before
// they first have.
func (p *FakeIdentityProvider) AuthenticatedAt() (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.authenticatedAt == nil {
		return time.Time{}, false
	}

	return time.Unix(*p.authenticatedAt, 0), true
}

// IgnoringReauthentication lets the user through on the session they have
// even when a request asks for a new sign in, as a provider that ignores
// prompt=login and max_age would. Its auth_time then says how old the
// session is.
func (p *FakeIdentityProvider) IgnoringReauthentication() *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ignoresReauthentication = true

	return p
}

// WithAuthTimeClaim has the fake Microsoft send auth_time, as an app
// registration with the auth_time optional claim has the real one do.
func (p *FakeIdentityProvider) WithAuthTimeClaim() *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sendsAuthTimeClaim = true

	return p
}

// Approve is the callback URL for a user who signed in at the
// authorization URL Keyring sent them to: signing in there if they hadn't,
// or if it asks them to again. It fails the test for an authorization
// request the provider would refuse.
func (p *FakeIdentityProvider) Approve(authorizationURL string) string {
	query := p.authorizationRequest(authorizationURL)
	if query == nil {
		return ""
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	maxAge, hasMaxAge := int64(0), query.Has("max_age")
	if hasMaxAge {
		maxAge, _ = strconv.ParseInt(query.Get("max_age"), 10, 64)
	}
	asked := query.Get("prompt") == "login" || hasMaxAge && p.authenticatedAt != nil && now-*p.authenticatedAt > maxAge
	if p.authenticatedAt == nil || asked && !p.ignoresReauthentication {
		p.authenticatedAt = &now
	}

	code := str.Random(40)
	given := grant{
		clientID: query.Get("client_id"), redirectURI: query.Get("redirect_uri"), challenge: query.Get("code_challenge"),
		nonce: query.Get("nonce"), scope: query.Get("scope"),
	}
	if p.sendsAuthTime(query) {
		at := *p.authenticatedAt
		given.authTime = &at
	}
	p.codes[code] = given

	answer := url.Values{"code": {code}}
	if user := p.firstAuthorization(query); user != "" {
		answer.Set("user", user)
	}

	return p.callback(query, answer)
}

// firstAuthorization is the "user" the fake Apple adds the first time a
// user signs in with the application, with the name or email scope: their
// name, and their address with the email scope. Never again after.
func (p *FakeIdentityProvider) firstAuthorization(query url.Values) string {
	subject, _ := p.user["sub"].(string)
	scopes := strings.Fields(query.Get("scope"))
	if p.Driver != "apple" || p.authorized[subject] || !slices.Contains(scopes, "name") && !slices.Contains(scopes, "email") {
		return ""
	}
	p.authorized[subject] = true
	if p.postedUser != nil {
		return *p.postedUser
	}

	user := map[string]any{}
	if slices.Contains(scopes, "name") {
		user["name"] = map[string]any{"firstName": p.appleName[0], "lastName": p.appleName[1]}
	}
	if email, ok := p.user["email"]; ok && email != nil && slices.Contains(scopes, "email") {
		user["email"] = email
	}
	encoded, err := json.Marshal(user)
	if err != nil {
		panic(err)
	}

	return string(encoded)
}

// sendsAuthTime reports whether the ID token for this request says when
// the user signed in: Google's only when the claims parameter asks for it,
// Microsoft's only with the optional claim, and any other's always.
func (p *FakeIdentityProvider) sendsAuthTime(query url.Values) bool {
	switch p.Driver {
	case "google":
		var claims map[string]any
		if json.Unmarshal([]byte(query.Get("claims")), &claims) != nil {
			return false
		}
		idToken, _ := claims["id_token"].(map[string]any)
		_, asked := idToken["auth_time"]

		return asked
	case "microsoft":
		return p.sendsAuthTimeClaim
	case "apple":
		return false
	}

	return true
}

// Deny is the callback URL for a user who said no (access_denied when
// error is empty, or Apple's user_cancelled_authorize), or for another
// error.
func (p *FakeIdentityProvider) Deny(authorizationURL, error string) string {
	query := p.authorizationRequest(authorizationURL)
	if query == nil {
		return ""
	}
	switch {
	case error == "" && p.Driver == "apple":
		error = "user_cancelled_authorize"
	case error == "":
		error = "access_denied"
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.callback(query, url.Values{"error": {error}})
}

// WithClaims adds claims to the next ID tokens, or replaces them. A nil
// value leaves one out.
func (p *FakeIdentityProvider) WithClaims(claims map[string]any) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.Copy(p.claims, claims)

	return p
}

// WithHeader adds JOSE header parameters to the next ID tokens, or
// replaces them. A nil value leaves one out.
func (p *FakeIdentityProvider) WithHeader(header map[string]any) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.Copy(p.header, header)

	return p
}

// WithDiscovery adds discovery document entries, or replaces them. A nil
// value leaves one out.
func (p *FakeIdentityProvider) WithDiscovery(discovery map[string]any) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.Copy(p.discovery, discovery)

	return p
}

// Expired has the next ID tokens run out an hour ago.
func (p *FakeIdentityProvider) Expired() *FakeIdentityProvider {
	p.mu.Lock()
	now := p.now()
	p.mu.Unlock()

	return p.WithClaims(map[string]any{"iat": now - 7200, "exp": now - 3600})
}

// Unsigned has the next ID tokens say "alg": "none", with no signature.
func (p *FakeIdentityProvider) Unsigned() *FakeIdentityProvider {
	return p.signWith("none")
}

// SignedWithPublicKeyAsSecret has the next ID tokens "signed" with HS256,
// with the public key as the secret: what a verifier that lets the token
// pick its algorithm would take.
func (p *FakeIdentityProvider) SignedWithPublicKeyAsSecret() *FakeIdentityProvider {
	return p.signWith("secret")
}

// SignedWithUnpublishedKey has the next ID tokens signed with a key its
// key set doesn't list, under a key ID it doesn't either.
func (p *FakeIdentityProvider) SignedWithUnpublishedKey() *FakeIdentityProvider {
	return p.signWith("unpublished")
}

func (p *FakeIdentityProvider) signWith(signing string) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signing = signing

	return p
}

// RotateKeys signs with a new key from now on, which its key set lists
// from now on too. The old ones stay listed unless retireOld.
func (p *FakeIdentityProvider) RotateKeys(retireOld bool) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	kid := str.Random(16)
	p.keys[kid] = p.makeKey()
	p.order = append(p.order, kid)
	if retireOld {
		p.published = []string{kid}
	} else {
		p.published = append(p.published, kid)
	}

	return p
}

// WithKeyIssuer has its keys name this "issuer", as Microsoft's say which
// tenant's tokens each one signs: https://login.microsoftonline.com/{tenantid}/v2.0
// by default, or another tenant's. Nil names none.
func (p *FakeIdentityProvider) WithKeyIssuer(issuer *string) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keyIssuer = issuer

	return p
}

// SendsIssuer sends RFC 9207's "iss" with every callback, and says so in
// discovery.
func (p *FakeIdentityProvider) SendsIssuer() *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sendsIssuer = true

	return p
}

// AuthMethods are the client authentication methods its token endpoint
// takes, and discovery lists.
func (p *FakeIdentityProvider) AuthMethods(methods ...string) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.authMethods = methods

	return p
}

// FailExchange refuses every code at the token endpoint, with this status
// and error.
func (p *FakeIdentityProvider) FailExchange(status int, error string) *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.exchangeFailure = &exchangeFailure{status: status, error: error}

	return p
}

// Down answers every request for metadata, keys or the user API with a
// 503.
func (p *FakeIdentityProvider) Down() *FakeIdentityProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = true

	return p
}

// DiscoveryFetches is how often Keyring read its discovery document.
func (p *FakeIdentityProvider) DiscoveryFetches() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.discoveryFetches
}

// KeyFetches is how often Keyring read its key set.
func (p *FakeIdentityProvider) KeyFetches() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.keyFetches
}

// IDToken is an ID token for these claims, signed as the next one would
// be.
func (p *FakeIdentityProvider) IDToken(claims map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.idToken(claims)
}

func (p *FakeIdentityProvider) idToken(claims map[string]any) string {
	kid := p.order[len(p.order)-1]
	key := p.keys[kid]
	if p.signing == "unpublished" {
		kid, key = str.Random(16), p.makeKey()
	}

	algorithm := p.Algorithm
	switch p.signing {
	case "none":
		algorithm = "none"
	case "secret":
		algorithm = "HS256"
	}
	header := withoutNils(map[string]any{"alg": algorithm, "typ": "JWT", "kid": kid}, p.header)
	body := withoutNils(claims, p.claims)
	signed := encodeSegment(header) + "." + encodeSegment(body)

	var signature []byte
	switch p.signing {
	case "none":
	case "secret":
		mac := hmac.New(sha256.New, publicPEM(key))
		mac.Write([]byte(signed))
		signature = mac.Sum(nil)
	default:
		signature = p.sign([]byte(signed), key)
	}

	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// JWKS is the public keys its key set lists.
func (p *FakeIdentityProvider) JWKS() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.jwks()
}

func (p *FakeIdentityProvider) jwks() []map[string]any {
	keys := make([]map[string]any, 0, len(p.published))
	for _, kid := range p.published {
		keys = append(keys, p.jwk(kid, p.keys[kid]))
	}

	return keys
}

// TokenIssuer is the issuer its tokens come from: Microsoft's tenant's, or
// the one Keyring is configured with.
func (p *FakeIdentityProvider) TokenIssuer() string {
	if p.Driver == "microsoft" {
		return microsoftAuthority + "/" + p.TenantID + "/v2.0"
	}

	return p.Issuer
}

// now is the application's clock, in Unix seconds.
func (p *FakeIdentityProvider) now() int64 {
	if p.client == nil {
		return time.Now().Unix()
	}

	return date.Now(p.client.Context()).Unix()
}

// fail fails the test with what's wrong with the request.
func (p *FakeIdentityProvider) fail(format string, args ...any) {
	p.mu.Lock()
	t := p.t
	p.mu.Unlock()
	if t == nil {
		panic(fmt.Sprintf(format, args...))
	}
	t.Helper()
	t.Errorf(format, args...)
}

// authorizationRequest is the authorization URL's query, or nil, having
// failed the test, for one the provider refuses.
func (p *FakeIdentityProvider) authorizationRequest(authorizationURL string) url.Values {
	endpoint := p.endpoints().authorization
	if !strings.HasPrefix(authorizationURL, endpoint+"?") {
		p.fail("keyringtest: [%s] is not this provider's authorization endpoint.", authorizationURL)

		return nil
	}
	parsed, err := url.Parse(authorizationURL)
	if err != nil {
		p.fail("keyringtest: [%s] can't be read: %v", authorizationURL, err)

		return nil
	}
	query := parsed.Query()

	problem := ""
	switch {
	case query.Get("response_type") != "code":
		problem = `response_type is not "code"`
	case query.Get("client_id") != ClientID:
		problem = "the client_id is not " + ClientID
	case !query.Has("redirect_uri"):
		problem = "it has no redirect_uri"
	case len(query.Get("state")) < 32:
		problem = "it has no state"
	case p.Driver != "apple" && (query.Get("code_challenge_method") != "S256" || !query.Has("code_challenge")):
		problem = "it has no S256 code challenge"
	case p.Driver != "github" && !query.Has("nonce"):
		problem = "it has no nonce"
	case p.Driver == "apple" && query.Get("response_mode") != "form_post" && strings.TrimSpace(query.Get("scope")) != "":
		problem = "Apple only sends the name and email back with response_mode=form_post"
	case query.Has("response_mode") && query.Get("response_mode") != "query" && query.Get("response_mode") != "form_post":
		problem = "it asks for another response_mode"
	case query.Has("max_age") && !digitsOnly(query.Get("max_age")):
		problem = "its max_age is not a number of seconds"
	case p.Driver == "google" && query.Get("prompt") == "login":
		problem = "Google takes no prompt=login"
	}
	if problem != "" {
		p.fail("keyringtest: the authorization request is refused: %s.", problem)

		return nil
	}

	return query
}

func digitsOnly(value string) bool {
	return value != "" && strings.Trim(value, "0123456789") == ""
}

// callback is the redirect URI with the answer, the request's state, and
// the issuer when it sends one.
func (p *FakeIdentityProvider) callback(request url.Values, answer url.Values) string {
	answer.Set("state", request.Get("state"))
	if p.sendsIssuer {
		answer.Set("iss", p.TokenIssuer())
	}
	redirect := request.Get("redirect_uri")
	separator := "?"
	if strings.Contains(redirect, "?") {
		separator = "&"
	}

	return redirect + separator + strings.ReplaceAll(answer.Encode(), "+", "%20")
}

type endpoints struct {
	authorization, token, jwks, revocation string
}

func (p *FakeIdentityProvider) endpoints() endpoints {
	if p.Driver == "apple" {
		return endpoints{authorization: appleIssuer + "/auth/authorize", token: appleIssuer + "/auth/token", jwks: appleIssuer + "/auth/keys", revocation: appleIssuer + "/auth/revoke"}
	}
	if p.Driver == "github" {
		return endpoints{authorization: "https://github.com/login/oauth/authorize", token: "https://github.com/login/oauth/access_token"}
	}
	base := strings.TrimRight(p.Issuer, "/")

	return endpoints{authorization: base + "/authorize", token: base + "/token", jwks: base + "/keys"}
}

// discover answers its discovery document.
func (p *FakeIdentityProvider) discover() httpclienttest.Answer {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.discoveryFetches++
	if p.down {
		return httpclienttest.Status(503)
	}

	issuer := p.Issuer
	if p.Driver == "microsoft" {
		issuer = p.TokenIssuer()
		if strings.Contains(p.Issuer, "/common/") || strings.Contains(p.Issuer, "/organizations/") {
			issuer = microsoftAuthority + "/{tenantid}/v2.0"
		}
	}
	endpoints := p.endpoints()
	document := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                endpoints.authorization,
		"token_endpoint":                        endpoints.token,
		"jwks_uri":                              endpoints.jwks,
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{p.Algorithm},
		"token_endpoint_auth_methods_supported": p.authMethods,
		"code_challenge_methods_supported":      []string{"S256"},
	}
	if p.Driver == "apple" {
		delete(document, "code_challenge_methods_supported")
		document["response_modes_supported"] = []string{"query", "fragment", "form_post"}
		document["revocation_endpoint"] = endpoints.revocation
	}
	if p.sendsIssuer {
		document["authorization_response_iss_parameter_supported"] = true
	}

	return httpclienttest.JSON(withoutNils(document, p.discovery))
}

// keySet answers its key set.
func (p *FakeIdentityProvider) keySet() httpclienttest.Answer {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keyFetches++
	if p.down {
		return httpclienttest.Status(503)
	}

	return httpclienttest.JSON(map[string]any{"keys": p.jwks()})
}

// token answers the token endpoint. GitHub answers a refused code with a
// 200 and the error in the body, as the real one does.
func (p *FakeIdentityProvider) token(req *httpclienttest.Request) httpclienttest.Answer {
	p.mu.Lock()
	defer p.mu.Unlock()

	refuse := func(error string, status int) httpclienttest.Answer {
		if p.Driver == "github" {
			status = 200
		}

		return httpclienttest.JSON(map[string]any{"error": error}).WithStatus(status)
	}
	if p.exchangeFailure != nil {
		return refuse(p.exchangeFailure.error, p.exchangeFailure.status)
	}

	form, _ := url.ParseQuery(string(req.Body))
	given, ok := p.codes[form.Get("code")]
	delete(p.codes, form.Get("code"))
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	switch {
	case !ok || form.Get("grant_type") != "authorization_code",
		form.Get("redirect_uri") != given.redirectURI,
		given.challenge != "" && (!form.Has("code_verifier") || base64.RawURLEncoding.EncodeToString(sum[:]) != given.challenge):
		return refuse("invalid_grant", 400)
	case !p.authenticates(req, form, given.clientID):
		return refuse("invalid_client", 401)
	}

	accessToken := "fake-access-" + str.Random(32)
	p.accessTokens = append(p.accessTokens, accessToken)
	if p.Driver == "github" {
		return httpclienttest.JSON(map[string]any{"access_token": accessToken, "token_type": "bearer", "scope": strings.ReplaceAll(given.scope, " ", ",")})
	}

	now := p.now()
	claims := map[string]any{"iss": p.TokenIssuer(), "aud": given.clientID, "iat": now, "exp": now + 3600, "nonce": given.nonce, "auth_time": nil}
	if given.authTime != nil {
		claims["auth_time"] = *given.authTime
	}
	if p.Driver == "microsoft" {
		claims["tid"] = p.TenantID
	}
	maps.Copy(claims, p.user)

	answer := map[string]any{
		"access_token": accessToken, "token_type": "Bearer", "expires_in": 3600,
		"id_token": p.idToken(claims),
	}
	if p.Driver == "apple" {
		refresh := "fake-refresh-" + str.Random(32)
		p.refreshTokens = append(p.refreshTokens, refresh)
		answer["refresh_token"] = refresh
	}

	return httpclienttest.JSON(answer)
}

// revoke answers the fake Apple's revocation endpoint: it takes a token,
// for a client secret the team signed, and answers 200 even for one it
// doesn't know, as Apple does.
func (p *FakeIdentityProvider) revoke(req *httpclienttest.Request) httpclienttest.Answer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.revocationFailure != 0 {
		return httpclienttest.JSON(map[string]any{"error": "server_error"}).WithStatus(p.revocationFailure)
	}
	form, _ := url.ParseQuery(string(req.Body))
	if form.Get("client_id") != ClientID || !p.signedByTeam(form.Get("client_secret"), ClientID) {
		return httpclienttest.JSON(map[string]any{"error": "invalid_client"}).WithStatus(400)
	}
	p.revoked = append(p.revoked, form.Get("token"))

	return httpclienttest.Status(200)
}

// signedByTeam reports whether an Apple client secret is one the team
// signed with its key for this client, as Apple checks it: ES256 under
// AppleKeyID, from AppleTeamID, for Apple, current, and lasting no more
// than six months.
func (p *FakeIdentityProvider) signedByTeam(secret, clientID string) bool {
	parts := strings.Split(secret, ".")
	if len(parts) != 3 || p.appleKey == nil {
		return false
	}
	var header, claims map[string]any
	headerJSON, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claimsJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if json.Unmarshal(headerJSON, &header) != nil || json.Unmarshal(claimsJSON, &claims) != nil || len(signature) != 64 {
		return false
	}
	iat, iatOK := claims["iat"].(float64)
	exp, expOK := claims["exp"].(float64)
	now := float64(p.now())
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))

	return header["alg"] == "ES256" && header["kid"] == AppleKeyID &&
		claims["iss"] == AppleTeamID && claims["sub"] == clientID && claims["aud"] == appleIssuer &&
		iatOK && expOK && iat <= now+60 && exp > now && exp-iat <= 15_777_000 &&
		ecdsa.Verify(&p.appleKey.PublicKey, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

// authenticates reports whether the client proved who it is in a way the
// endpoint takes. A client sending no secret at all is a public one.
func (p *FakeIdentityProvider) authenticates(req *httpclienttest.Request, form url.Values, clientID string) bool {
	if p.Driver == "apple" {
		return form.Get("client_id") == clientID && p.signedByTeam(form.Get("client_secret"), clientID)
	}
	if basic := req.Header.Get("Authorization"); basic != "" {
		decoded, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(basic, "Basic "))
		id, secret, _ := strings.Cut(string(decoded), ":")
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)

		return slices.Contains(p.authMethods, "client_secret_basic") && id == clientID && secret == ClientSecret
	}
	if form.Has("client_secret") {
		return slices.Contains(p.authMethods, "client_secret_post") && form.Get("client_id") == clientID && form.Get("client_secret") == ClientSecret
	}

	return form.Get("client_id") == clientID
}

// api answers GitHub's user API, for an access token it handed out.
func (p *FakeIdentityProvider) api(req *httpclienttest.Request) httpclienttest.Answer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return httpclienttest.Status(503)
	}
	if !slices.Contains(p.accessTokens, strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")) {
		return httpclienttest.JSON(map[string]any{"message": "Bad credentials"}).WithStatus(401)
	}

	path := strings.TrimPrefix(strings.SplitN(req.URL, "?", 2)[0], githubAPI)
	if path == "/user/emails" {
		return httpclienttest.JSON(p.emails)
	}

	return httpclienttest.JSON(p.user)
}

// makeKey is a new key pair for its algorithm.
func (p *FakeIdentityProvider) makeKey() crypto.Signer {
	var key crypto.Signer
	var err error
	switch p.Algorithm {
	case "EdDSA":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "RS256", "PS256":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		panic(err)
	}

	return key
}

// sign signs data with key as its algorithm does: ES256's r and s, 32
// bytes each, as JWS has them.
func (p *FakeIdentityProvider) sign(data []byte, key crypto.Signer) []byte {
	var signature []byte
	var err error
	switch key := key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(key, data)
	case *rsa.PrivateKey:
		sum := sha256.Sum256(data)
		if p.Algorithm == "PS256" {
			signature, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		}
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(data)
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, key, sum[:])
		if err == nil {
			signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}
	}
	if err != nil {
		panic(err)
	}

	return signature
}

// jwk is key's public half as a JSON Web Key.
func (p *FakeIdentityProvider) jwk(kid string, key crypto.Signer) map[string]any {
	encode := base64.RawURLEncoding.EncodeToString
	jwk := map[string]any{"kid": kid, "use": "sig", "alg": p.Algorithm}
	if p.keyIssuer != nil {
		jwk["issuer"] = *p.keyIssuer
	}
	switch public := key.Public().(type) {
	case ed25519.PublicKey:
		jwk["kty"], jwk["crv"], jwk["x"] = "OKP", "Ed25519", encode(public)
	case *rsa.PublicKey:
		jwk["kty"], jwk["n"], jwk["e"] = "RSA", encode(public.N.Bytes()), encode(big.NewInt(int64(public.E)).Bytes())
	case *ecdsa.PublicKey:
		point, _ := public.Bytes()
		jwk["kty"], jwk["crv"], jwk["x"], jwk["y"] = "EC", "P-256", encode(point[1:33]), encode(point[33:65])
	}

	return jwk
}

// publicPEM is key's public half in PEM, as a verifier that confuses
// algorithms would take for an HMAC secret, or an Ed25519 key's raw bytes,
// as the PHP package's.
func publicPEM(key crypto.Signer) []byte {
	if public, ok := key.Public().(ed25519.PublicKey); ok {
		return public
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		panic(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// withoutNils is base with over it, without the nil values.
func withoutNils(base, over map[string]any) map[string]any {
	merged := maps.Clone(base)
	maps.Copy(merged, over)
	maps.DeleteFunc(merged, func(_ string, value any) bool { return value == nil })

	return merged
}

// encodeSegment is a JWS segment: the JSON, base64url without padding.
func encodeSegment(value map[string]any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}

	return base64.RawURLEncoding.EncodeToString(encoded)
}
