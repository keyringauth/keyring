package keyring

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	laravel "go.laravel.com"
)

// Single sign-on, the PHP package's Keyring\Sso: signing in with an
// identity provider, linking an account there to a user, and confirming a
// step-up by signing in there again.
//
// The providers are in [SSO.Providers], each with one of the drivers the
// PHP package ships (any OpenID Connect provider found through discovery,
// Google, Microsoft, and GitHub's OAuth 2.0 API) or a driver of the
// application's own, an [IdentityProvider] registered with [SSO.Extend].
// Each sign in is an [AuthorizationRequest] kept in the session until the
// provider sends the user back: its state ties the callback to this
// browser, its nonce ties the ID token to this request, and its PKCE
// verifier makes the code worth nothing to anyone else. The ID token is
// only believed once it's signed by one of the provider's published keys,
// from its issuer, for this app, current, and carrying the nonce.
//
// Laravel for Go's auth/social drops the ID token and checks none of that, so
// this is Keyring's own client, on Laravel for Go's httpclient.

// SSO is single sign-on's settings, the PHP package's keyring.sso. Turn
// the factor on with [Factors.SingleSignOn].
type SSO struct {
	// Providers are the identity providers users can sign in with, in the
	// order the login page offers them. Each one's Name is in its routes'
	// URLs: /auth/{name}/redirect and /auth/{name}/callback, the redirect
	// URI to register with the provider. With none, those routes aren't
	// there, so an application keeps any /auth/... routes of its own.
	Providers []SSOProvider
	// ProvidersFor, when non-nil, returns the identity providers for the
	// request's context in place of Providers: for tests that swap a
	// provider per request without mutating shared config.
	ProvidersFor func(ctx context.Context) []SSOProvider
	// RequestFor is how long a user sent to a provider has to come back,
	// ten minutes.
	RequestFor time.Duration
	// CacheFor is how long providers' discovery documents and signing keys
	// are cached, an hour.
	CacheFor time.Duration
	// Store is the cache store they're kept in, "" for the default one.
	Store string
	// Cookie names the cookie a provider that posts the user back (Apple)
	// has a browser hold for each sign in, which ties the POST to it,
	// before the part of the sign in's state that ends it: sso_binding
	// when it's empty, the PHP package's keyring.sso.cookie.
	Cookie string
	// ResolveHosts is every address a host name has, for telling whether
	// an endpoint a provider names points back inside the server's
	// network, as the PHP package's HostResolver. Nil asks DNS; a test
	// gives one of its own so it never does.
	ResolveHosts func(ctx context.Context, host string) []string
	// drivers are the drivers the application registered with Extend.
	drivers map[string]func(provider SSOProvider) (IdentityProvider, error)
	// standIns is whether an Apple entry may name an issuer other than
	// Apple's, for a stand-in for Apple: Register sets it when the
	// application runs in the local or testing environment.
	standIns bool
}

// Extend registers a driver of the application's own, or replaces one of
// Keyring's (oidc, google, microsoft, github or apple), as the PHP package's
// Keyring::sso()->extend(): a provider whose Driver is driver is built by
// resolve, given its entry in Providers. The provider it builds has to say
// it's named as it's configured, and the entry's Freshness wins over its
// own, as for Keyring's drivers. What it says of who signed in is held to
// the provider the callback came to and the request its state named.
func (s *SSO) Extend(driver string, resolve func(provider SSOProvider) (IdentityProvider, error)) {
	if s.drivers == nil {
		s.drivers = map[string]func(SSOProvider) (IdentityProvider, error){}
	}
	s.drivers[driver] = resolve
}

// SSOProvider is one identity provider, as an entry of the PHP package's
// keyring.sso.providers. Building it checks it, as the PHP drivers'
// constructors do: a provider that can't work fails its routes with a
// server error, and is left off the login page. Build one with
// [OIDCProvider], [GoogleProvider], [MicrosoftProvider], [GitHubProvider],
// [AppleProvider], or for a driver given to [SSO.Extend], set Driver to
// its name.
type SSOProvider struct {
	// Name is its name in the routes and the session: letters, digits, -
	// and _.
	Name string
	// Driver is oidc, google, microsoft, github, apple, or one registered
	// with [SSO.Extend].
	Driver string
	// ClientID is the client's ID: Apple's Services ID.
	ClientID string
	// ClientSecret is "" for a public client, which proves itself with
	// PKCE alone. Apple's driver signs a secret of its own for each
	// request, so it takes none.
	ClientSecret string
	// TeamID, KeyID and PrivateKey are Apple's: the team's ID, the ID of
	// its Sign in with Apple key, and the key, the .p8 file's contents
	// (its line breaks may be written \n) or its path. Set them with
	// [AppleProvider].
	TeamID     string
	KeyID      string
	PrivateKey string
	// PostsBack has an oidc provider post the user back
	// (response_mode=form_post), as Apple's driver does, which the PHP
	// package's drivers do by overriding OAuth2Provider::postsBack(). The
	// callback then comes as a POST, which Keyring ties to the browser
	// with a cookie of its own.
	PostsBack bool
	// Issuer is where an OpenID Connect provider's discovery document is.
	// Google and Microsoft set their own. Apple's is
	// https://appleid.apple.com, and only set it to point Apple's driver at
	// a stand-in for Apple, such as the contract suite's.
	Issuer string
	// NotificationAudiences are Apple's: the App IDs a server-to-server
	// notification may be for besides ClientID. Apple sends them for the
	// primary App ID the endpoint is registered on, so give its bundle ID,
	// such as com.example.app. Empty entries are left out.
	NotificationAudiences []string
	// Tenant is Microsoft's: a tenant's ID or domain, organizations,
	// consumers or common (the default).
	Tenant string
	// Label is what its button says, the PHP package's "name": "" for the
	// driver's own.
	Label string
	// Scopes replace the driver's. Nil keeps the driver's; an empty
	// string in it is a scope left out on purpose, and is dropped.
	Scopes []string
	// Parameters are sent with the user, in order, such as a prompt.
	// Keyring's own can't be set.
	Parameters []SSOParameter
	// TokenEndpointAuthMethod is client_secret_basic (the default),
	// client_secret_post, or none for a public client.
	TokenEndpointAuthMethod string
	// Freshness is how much its sign ins count toward a fresh
	// verification, in place of the driver's: reauthenticate for oidc and
	// microsoft, never for google and github.
	Freshness SSOFreshness
	// PrivateEndpoints lets its token endpoint and keys be on a private
	// address other than the issuer's own host.
	PrivateEndpoints bool
	// Options are anything else a driver of the application's own reads,
	// as the rest of a PHP provider's config array. Keyring's drivers read
	// none of it.
	Options map[string]any
}

// SSOParameter is a parameter sent with the user to a provider.
type SSOParameter struct {
	Name  string
	Value string
}

// OIDCProvider is any OpenID Connect provider, found from its issuer
// through discovery.
func OIDCProvider(name, issuer, clientID, clientSecret string) SSOProvider {
	return SSOProvider{Name: name, Driver: "oidc", Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret}
}

// GoogleProvider is Sign in with Google.
func GoogleProvider(name, clientID, clientSecret string) SSOProvider {
	return SSOProvider{Name: name, Driver: "google", ClientID: clientID, ClientSecret: clientSecret}
}

// MicrosoftProvider is Sign in with Microsoft, for the tenant given: an ID
// or domain, organizations, consumers, or "" for common.
func MicrosoftProvider(name, tenant, clientID, clientSecret string) SSOProvider {
	return SSOProvider{Name: name, Driver: "microsoft", Tenant: tenant, ClientID: clientID, ClientSecret: clientSecret}
}

// GitHubProvider is Sign in with GitHub, an OAuth app's or a GitHub App's
// user authorization.
func GitHubProvider(name, clientID, clientSecret string) SSOProvider {
	return SSOProvider{Name: name, Driver: "github", ClientID: clientID, ClientSecret: clientSecret}
}

// String keeps the client secret out of logs.
func (p SSOProvider) String() string {
	secret, key := "", ""
	if p.ClientSecret != "" {
		secret = "[redacted]"
	}
	if p.PrivateKey != "" {
		key = "[redacted]"
	}

	return fmt.Sprintf("SSOProvider{Name: %q, Driver: %q, ClientID: %q, ClientSecret: %q, Issuer: %q, TeamID: %q, KeyID: %q, PrivateKey: %q}", p.Name, p.Driver, p.ClientID, secret, p.Issuer, p.TeamID, p.KeyID, key)
}

// GoString keeps the client secret out of %#v.
func (p SSOProvider) GoString() string {
	return p.String()
}

// SSOFreshness is how much a sign in or a confirm through an identity
// provider counts toward a fresh verification, as the PHP package's
// SsoFreshness.
type SSOFreshness string

const (
	// Reauthenticate counts a sign in from the auth_time the provider
	// sends, never when it has none, and has a confirm sign in again there
	// (max_age=0, prompt=login), needing an auth_time from after it.
	Reauthenticate SSOFreshness = "reauthenticate"
	// RoundTrip counts a sign in, and a confirm, as proved when the user
	// comes back, however old their session there is.
	RoundTrip SSOFreshness = "round_trip"
	// Never counts no sign in as fresh, and no confirm either, which is a
	// plain round trip that counts toward the session's level alone.
	Never SSOFreshness = "never"
)

// known reports whether it's one of the three freshnesses there are.
func (f SSOFreshness) known() bool {
	return f == Reauthenticate || f == RoundTrip || f == Never
}

// strictestFreshness is the one that counts for least, as the PHP
// package's SsoFreshness::strictest(): never over reauthenticate over a
// round trip. One that isn't known ("", a provider renamed or removed)
// loosens nothing, and with none known, nothing counts. Anything else
// counts as never, so a freshness nobody checked can't count for more.
func strictestFreshness(modes ...SSOFreshness) SSOFreshness {
	var known []SSOFreshness
	for _, mode := range modes {
		switch {
		case mode == "":
		case !mode.known():
			return Never
		default:
			known = append(known, mode)
		}
	}

	switch {
	case len(known) == 0 || slices.Contains(known, Never):
		return Never
	case slices.Contains(known, Reauthenticate):
		return Reauthenticate
	}

	return RoundTrip
}

// SSOFailure is why a sign in through an identity provider didn't come
// back with someone, as the PHP package's SsoFailure. Only SSODenied is
// the user's own doing.
type SSOFailure string

const (
	// SSODenied is the user declining at the provider (access_denied).
	SSODenied SSOFailure = "denied"
	// SSOInvalidState is a callback whose state is missing, unknown,
	// already used, expired, or another provider's.
	SSOInvalidState SSOFailure = "invalid_state"
	// SSOProviderError is the provider answering with an error of its own.
	SSOProviderError SSOFailure = "provider_error"
	// SSOInvalidResponse is a callback the provider wouldn't send: no
	// code, or an iss that isn't the provider's (RFC 9207).
	SSOInvalidResponse SSOFailure = "invalid_response"
	// SSOExchangeFailed is a code that couldn't be exchanged for tokens.
	SSOExchangeFailed SSOFailure = "exchange_failed"
	// SSOInvalidToken is an ID token that failed a check: its signature,
	// issuer, audience, times or nonce.
	SSOInvalidToken SSOFailure = "invalid_token"
	// SSOUnavailable is the provider's metadata, keys or user API that
	// couldn't be read.
	SSOUnavailable SSOFailure = "unavailable"
	// SSOStaleAuthentication is a provider asked to have the user sign in
	// again (max_age) that didn't say they had.
	SSOStaleAuthentication SSOFailure = "stale_authentication"
)

// SSOFailed is every way a sign in through an identity provider can fail,
// told apart by its Reason, as the PHP package's SsoFailed. Its message
// says which check failed and never carries a code, token or secret, so
// it's safe to log.
type SSOFailed struct {
	Reason  SSOFailure
	message string
}

// ssoFailed is a failure for the reason, with what went wrong.
func ssoFailed(reason SSOFailure, detail string) *SSOFailed {
	return &SSOFailed{Reason: reason, message: "Single sign-on failed (" + string(reason) + "): " + detail}
}

// NewSSOFailed is a failure for a driver of the application's own to
// return, for the reason, with what went wrong: never a code, token or
// secret.
func NewSSOFailed(reason SSOFailure, detail string) *SSOFailed {
	return ssoFailed(reason, detail)
}

func (e *SSOFailed) Error() string {
	return e.message
}

// Expected reports whether it's a failure users bring about every day,
// which says nothing is wrong: they said no at the provider, or came back
// with a state that's spent, expired or another browser's. Keyring reports
// every other one, so a wrong secret or a clock that's off shows up in the
// application's logs.
func (e *SSOFailed) Expected() bool {
	return e.Reason == SSODenied || e.Reason == SSOInvalidState
}

// reportSSO reports a failure that was caught, unless it's an expected
// one, as the PHP package's SingleSignOn::report().
func reportSSO(ctx context.Context, err error) {
	if failed, ok := errors.AsType[*SSOFailed](err); ok && failed.Expected() {
		return
	}
	laravel.Report(ctx, err)
}

// Identity is who an identity provider says signed in, once everything it
// sent has been checked, as the PHP package's Identity. The issuer and
// subject together name the account at the provider, and are the only
// pair that does: an email address can be changed, reused or, at some
// providers, typed in unchecked.
//
// EmailVerified is only true when the provider vouches for the address
// itself: email_verified set to true in an ID token, or a primary address
// GitHub has verified.
type Identity struct {
	// Request is the request its state named, already spent.
	Request  AuthorizationRequest
	Provider string
	Issuer   string
	Subject  string
	// Email is the address the provider has for the account, or nil.
	Email         *string
	EmailVerified bool
	Name          string
	// AuthTime is when the user signed in at the provider, in Unix
	// seconds, where it says.
	AuthTime *int64
	// AMR is how the provider says the user authenticated (RFC 8176), and
	// ACR the class it says that was, where it says: its claim, which
	// counts toward nothing.
	AMR []string
	ACR string
	// Claims are everything the provider sent about the user, as it sent
	// it.
	Claims map[string]any
	// RefreshToken is the token endpoint's refresh token, which Keyring
	// keeps on the link, encrypted, for a provider that revokes
	// ([TokenRevoker]). It's never in an event, nor written out.
	RefreshToken string `json:"-"`
}

// AuthorizationRequest is a user sent to an identity provider and not back
// yet, as the PHP package's AuthorizationRequest. It's kept in the session
// under its state until the callback, which can use it once. The purpose
// and Data stay on the server, never in the URL.
type AuthorizationRequest struct {
	Provider     string `json:"provider"`
	Purpose      string `json:"purpose"`
	RedirectURI  string `json:"redirect_uri"`
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	// ExpiresAt and CreatedAt are Unix seconds. MaxAge asks for a user who
	// signed in at the provider at most that many seconds before
	// CreatedAt, 0 for a new sign in there and then; nil asks nothing.
	ExpiresAt int64          `json:"expires_at"`
	Data      map[string]any `json:"data"`
	MaxAge    *int64         `json:"max_age"`
	CreatedAt int64          `json:"created_at"`
	LoginHint *string        `json:"login_hint"`
}

// CodeChallenge is the S256 challenge sent with the user, for the
// verifier sent with the code (RFC 7636).
func (a AuthorizationRequest) CodeChallenge() string {
	sum := sha256.Sum256([]byte(a.CodeVerifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// expired reports whether it ran out before now.
func (a AuthorizationRequest) expired(now int64) bool {
	return a.ExpiresAt < now
}

// withoutSecrets is the request without its state, nonce or code
// verifier, for an event that outlives the request.
func (a AuthorizationRequest) withoutSecrets() AuthorizationRequest {
	a.State, a.Nonce, a.CodeVerifier = "", "", ""

	return a
}

// ssoSecret is 32 random bytes, base64url: 43 characters, the shortest
// code verifier RFC 7636 allows.
func ssoSecret() string {
	random := make([]byte, 32)
	_, _ = rand.Read(random)

	return base64.RawURLEncoding.EncodeToString(random)
}

// IdentityProvider is somewhere users can sign in instead, as the PHP
// package's Contracts\IdentityProvider: an OpenID Connect provider, or an
// OAuth 2.0 API that says who its user is. Keyring makes the request,
// keeps it in the session and takes it back from the callback; the
// provider only turns it into a URL to send the user to, and the callback
// into who signed in. Register one with [SSO.Extend].
type IdentityProvider interface {
	// Name is its name in Providers, as the routes and the session know it.
	Name() string
	// Label is what it's called on a "Sign in with ..." button.
	Label() string
	// SupportsReauthentication reports whether it can say when the user
	// signed in there and be asked to have them sign in again: OpenID
	// Connect's auth_time, prompt=login and max_age.
	SupportsReauthentication() bool
	// Freshness is how much a sign in or a confirm through it counts
	// toward a fresh verification by default; the provider's Freshness
	// wins over it.
	Freshness() SSOFreshness
	// AuthorizationURL is where to send the user, with the request's
	// state, nonce and PKCE challenge, its LoginHint where the provider
	// takes one, and for a request with a MaxAge, what asks for a sign in
	// that recent.
	AuthorizationURL(ctx context.Context, request AuthorizationRequest) (string, error)
	// Identify is who the callback (its query) says signed in. The request
	// is the one its state named, already taken from the session. A
	// failure is an [*SSOFailed].
	Identify(ctx context.Context, request AuthorizationRequest, query CallbackQuery) (*Identity, error)
}

// PostsBack is a provider that may send the user back with a POST from its
// own site (response_mode=form_post), as Apple does, rather than a GET.
// Keyring then gives the browser a cookie for each sign in, takes the POST
// at POST /auth/{provider}/callback without the session, and sends the
// browser on to the GET callback with a one-time key, as the PHP package's
// CallbackBindings. Keyring's oidc and apple drivers have it.
type PostsBack interface {
	PostsBack() bool
}

// TokenRevoker is a provider that can be told to forget the application's
// authorization for a user, as the PHP package's Contracts\RevokesTokens:
// Keyring keeps the refresh token it gave at each sign in on the link,
// encrypted, and revokes it from the queue whenever the link goes. Apple's
// driver is one. A failure is an [*SSOFailed].
type TokenRevoker interface {
	RevokeToken(ctx context.Context, refreshToken string) error
}

// NotificationReceiver is a provider that tells the application, server to
// server, when a user stops using it with the application or changes what
// it shares, as the PHP package's Contracts\ReceivesNotifications. Keyring
// takes them at POST /auth/{provider}/notifications. Notification is the
// one a request's parsed body holds, once it's checked to be the
// provider's, for this application and recent; a failure is an
// [*SSOFailed]. Apple's driver is one.
type NotificationReceiver interface {
	Notification(ctx context.Context, body map[string]any) (*ProviderNotification, error)
}

// CallbackQuery is a callback's query string as PHP reads it: each name
// once, the last value given for it, and a name given as an array
// (name[] or name[key]) as an array, which is no string.
type CallbackQuery map[string]any

// String is the value of a name that's a string.
func (q CallbackQuery) String(name string) (string, bool) {
	value, ok := q[name].(string)

	return value, ok
}

// Has reports whether the name was given at all.
func (q CallbackQuery) Has(name string) bool {
	_, ok := q[name]

	return ok
}

// callbackQuery reads a raw query string as PHP's parse_str() does, as
// far as a callback's names go: pairs split on &, each half decoded as
// urldecode() decodes it (+ a space, an escape that isn't one left as it
// is), a name cut at a NUL and without its leading spaces, its spaces and
// dots up to a [ written as _, and a later value winning. A name with a [
// and a ] after it is an array under the part before them, kept here as
// a list of its value, as no string; one with a [ and no ] is a plain name
// with the [ (and any space, dot or [ after it) written as _.
func callbackQuery(raw string) CallbackQuery {
	query := CallbackQuery{}
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, array := phpVariableName(phpURLDecode(rawName))
		if name == "" {
			continue
		}
		value := phpURLDecode(rawValue)
		if array {
			query[name] = []any{value}

			continue
		}
		query[name] = value
	}

	return query
}

// phpVariableName is the name parse_str() registers a decoded name under,
// and whether it's an array, as php_register_variable_ex() reads it.
func phpVariableName(name string) (string, bool) {
	name, _, _ = strings.Cut(name, "\x00")
	name = strings.TrimLeft(name, " ")

	var out strings.Builder
	for i := 0; i < len(name); i++ {
		switch c := name[i]; c {
		case ' ', '.':
			out.WriteByte('_')
		case '[':
			if strings.IndexByte(name[i+1:], ']') >= 0 {
				return out.String(), true
			}
			out.WriteByte('_')
			for _, c := range []byte(name[i+1:]) {
				if c == ' ' || c == '.' || c == '[' {
					c = '_'
				}
				out.WriteByte(c)
			}

			return out.String(), false
		default:
			out.WriteByte(c)
		}
	}

	return out.String(), false
}

// phpURLDecode is PHP's urldecode(): + is a space, %XX the byte, and a %
// that doesn't start an escape is kept as it is.
func phpURLDecode(text string) string {
	unhex := func(c byte) (byte, bool) {
		switch {
		case '0' <= c && c <= '9':
			return c - '0', true
		case 'a' <= c && c <= 'f':
			return c - 'a' + 10, true
		case 'A' <= c && c <= 'F':
			return c - 'A' + 10, true
		}

		return 0, false
	}

	var out strings.Builder
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '+':
			out.WriteByte(' ')
		case c == '%' && i+2 < len(text):
			high, highOK := unhex(text[i+1])
			low, lowOK := unhex(text[i+2])
			if !highOK || !lowOK {
				out.WriteByte(c)

				continue
			}
			out.WriteByte(high<<4 | low)
			i += 2
		default:
			out.WriteByte(c)
		}
	}

	return out.String()
}

// ssoNamePattern is what a provider's name may be: it goes in the routes'
// URLs, which take no other.
var ssoNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// errUnknownProvider is a provider that isn't configured: its routes are
// a 404, as the PHP package's UnknownSsoProvider.
var errUnknownProvider = errors.New("keyring: no identity provider is configured under that name")

// ssoProvider is a provider from the config, built and checked, as the PHP
// package's Sso::provider() builds one.
type ssoProvider struct {
	IdentityProvider
	freshness SSOFreshness
	// applications is whether the application's own driver built it, so
	// what it says is held to what Keyring knows.
	applications bool
}

// forContext returns the SSO settings for ctx, reading ProvidersFor when
// configured so per-request provider overrides stay race-free.
func (s SSO) forContext(ctx context.Context) SSO {
	if s.ProvidersFor == nil || ctx == nil {
		return s
	}
	scoped := s
	scoped.Providers = s.ProvidersFor(ctx)

	return scoped
}

// configured is the provider's entry, by name.
func (s SSO) configured(name string) (SSOProvider, bool) {
	for _, provider := range s.Providers {
		if provider.Name == name {
			return provider, true
		}
	}

	return SSOProvider{}, false
}

// has reports whether a provider is configured under the name.
func (s SSO) has(name string) bool {
	_, ok := s.configured(name)

	return ok
}

// names are every configured provider's name, in order.
func (s SSO) names() []string {
	var names []string
	for _, provider := range s.Providers {
		names = append(names, provider.Name)
	}

	return names
}

// nameOf is the name a link's provider is configured under, as the PHP
// package's Sso::nameOf(): the one it was made with, unless that's another
// provider's by now, or else the one with its issuer, for a provider that
// was renamed. "" when the app has none. Nothing is built, so one that
// can't be just now is still named.
//
// With maybe, one that might be it will do, where nothing else is: a
// Microsoft provider whose tenant is named by its domain, and then
// whatever has the name now. That's only for what an account counts on.
func (s SSO) nameOf(name string, issuer *string, maybe bool) string {
	named := ""
	if name != "" && s.has(name) {
		named = name
	}

	if issuer == nil {
		return named
	}
	if named != "" {
		if matches := s.isIssuer(named, *issuer); matches == nil || *matches {
			return named
		}
	}

	for _, configured := range s.names() {
		if matches := s.isIssuer(configured, *issuer); matches != nil && *matches {
			return configured
		}
	}

	if !maybe {
		return ""
	}
	for _, configured := range s.names() {
		if s.driverOf(configured) == "microsoft" && s.isIssuer(configured, *issuer) == nil {
			return configured
		}
	}

	return named
}

// isIssuer reports whether the provider configured under name is the
// issuer, or nil when its config can't say.
func (s SSO) isIssuer(name, issuer string) *bool {
	configured, ok := s.configured(name)
	if !ok {
		return nil
	}
	boolPtr := func(v bool) *bool { return &v }

	switch s.driverOf(name) {
	case "google":
		return boolPtr(issuer == googleIssuer)
	case "github":
		return boolPtr(issuer == githubIssuer)
	case "microsoft":
		return microsoftIssues(configured.Tenant, issuer)
	default:
		if configured.Issuer != "" {
			return boolPtr(issuer == configured.Issuer)
		}

		return nil
	}
}

// driverOf is the driver of Keyring's own that the provider has, or "" for
// one of the application's own (registered with Extend).
func (s SSO) driverOf(name string) string {
	configured, ok := s.configured(name)
	if !ok {
		return ""
	}
	if _, custom := s.drivers[configured.Driver]; custom {
		return ""
	}

	return configured.Driver
}

// provider builds the provider configured under the name: a driver the
// application registered for its driver first, else Keyring's own. It's
// built each time it's asked for, so nothing about one request is kept for
// the next. One that isn't configured is errUnknownProvider.
func (s SSO) provider(name string) (*ssoProvider, error) {
	configured, ok := s.configured(name)
	if !ok {
		return nil, errUnknownProvider
	}
	if !ssoNamePattern.MatchString(name) {
		return nil, fmt.Errorf("keyring: identity provider [%s] has a name with more than letters, digits, - and _", name)
	}

	var built IdentityProvider
	var err error
	applications := false
	if resolve, ok := s.drivers[configured.Driver]; ok {
		built, err = resolve(configured)
		applications = true
	} else {
		built, err = s.keyringDriver(configured)
	}
	if err != nil {
		return nil, err
	}
	if built == nil {
		return nil, fmt.Errorf("keyring: identity provider [%s]'s driver built nothing", name)
	}
	if built.Name() != name {
		return nil, fmt.Errorf("keyring: identity provider configured as [%s] reports the name [%s]", name, built.Name())
	}

	// The config's freshness, else the driver's, which is checked as the
	// config's is: a driver of the application's own can say anything.
	freshness := configured.Freshness
	if freshness == "" {
		freshness = built.Freshness()
	}
	if !freshness.known() {
		return nil, fmt.Errorf("keyring: identity provider [%s] has a \"freshness\" that isn't reauthenticate, round_trip or never", name)
	}
	// A provider that can't be asked for a new sign in would have every
	// confirm through it fail, and no sign in through it count.
	if freshness == Reauthenticate && !built.SupportsReauthentication() {
		return nil, fmt.Errorf("keyring: identity provider [%s] can't be asked for a new sign in, so its \"freshness\" can't be reauthenticate", name)
	}

	return &ssoProvider{IdentityProvider: built, freshness: freshness, applications: applications}, nil
}

// freshnessOf is the freshness of the provider configured under the name,
// or "" when there's none or it can't be built, as the PHP package's
// SingleSignOn::freshnessOf().
func (s SSO) freshnessOf(name string) SSOFreshness {
	provider, err := s.provider(name)
	if err != nil {
		return ""
	}

	return provider.freshness
}

// identify asks the provider who the callback is for, and holds what an
// application's driver says to what Keyring knows, as the Rust crate's
// vouched(): the provider is the one the callback came to, the request
// the one its state named, whatever the driver put there, since a link's
// provider and freshness, and what a callback was for, are read from them;
// an identity without an issuer or a subject names no account at all.
func (p *ssoProvider) identify(ctx context.Context, request AuthorizationRequest, query CallbackQuery) (*Identity, error) {
	identity, err := p.Identify(ctx, request, query)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		return nil, ssoFailed(SSOInvalidResponse, "["+p.Name()+"] said nobody signed in.")
	}
	if p.applications {
		if identity.Issuer == "" || identity.Subject == "" {
			return nil, ssoFailed(SSOInvalidResponse, "["+p.Name()+"] said who signed in without an issuer or a subject.")
		}
		vouched := *identity
		vouched.Provider, vouched.Request = p.Name(), request

		return &vouched, nil
	}

	return identity, nil
}

// headline is a provider's name as its button says it without a label of
// its own, as Laravel's Str::headline() writes it, which Laravel for Go's
// str.Headline doesn't: split before each capital letter, each piece in
// title case, and - and _ as spaces. So my_provider is "My Provider",
// AzureAD "Azure A D", OKTA "O K T A" and b2c "B2C", as in the PHP
// package, which keyring_authenticators.name keeps. A provider's name has
// no spaces, so Str::headline()'s way with several words never applies.
func headline(name string) string {
	var pieces []string
	for _, character := range name {
		if len(pieces) == 0 || unicode.IsUpper(character) {
			pieces = append(pieces, string(character))

			continue
		}
		pieces[len(pieces)-1] += string(character)
	}

	titled := make([]string, len(pieces))
	for i, piece := range pieces {
		titled[i] = titleCase(piece)
	}
	words := strings.FieldsFunc(strings.Join(titled, "_"), func(character rune) bool {
		return character == '-' || character == '_' || character == ' '
	})

	return strings.Join(words, " ")
}

// titleCase is PHP's mb_convert_case() with MB_CASE_TITLE: each word's
// first letter in capitals and the rest in lower case, a word starting
// after anything that isn't a letter.
func titleCase(piece string) string {
	var titled strings.Builder
	inWord := false
	for _, character := range piece {
		if inWord {
			titled.WriteRune(unicode.ToLower(character))
		} else {
			titled.WriteRune(unicode.ToUpper(character))
		}
		inWord = unicode.IsLetter(character)
	}

	return titled.String()
}
