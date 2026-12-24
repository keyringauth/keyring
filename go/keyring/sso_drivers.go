package keyring

import (
	"context"
	"crypto/ecdsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.laravel.com/httpclient"

	"keyringauth.com/go/hosts"
	"keyringauth.com/go/jose"
)

// Keyring's own drivers, as the PHP package's OAuth2Provider,
// OidcProvider, GoogleProvider, MicrosoftProvider, GitHubProvider and
// AppleProvider: the OAuth 2.0 authorization code flow every one signs in
// with, with a PKCE challenge (S256) on every request but Apple's, the
// callback read from the query string, or for a provider that posts back,
// from what the POST held (sso_bindings.go), and the code exchanged for
// tokens, which OpenID Connect turns into who signed in by its ID token,
// and GitHub by its user API.

// ssoReserved is what Keyring sends itself, which a provider's Parameters
// can't replace.
var ssoReserved = []string{
	"response_type", "response_mode", "client_id", "redirect_uri", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "max_age", "request", "request_uri",
}

const (
	googleIssuer       = "https://accounts.google.com"
	microsoftAuthority = "https://login.microsoftonline.com"
	// microsoftConsumers is the tenant every personal Microsoft account
	// belongs to.
	microsoftConsumers = "9188040d-6c67-4c5b-b112-36a304b66dad"
	microsoftTemplate  = microsoftAuthority + "/{tenantid}/v2.0"
	githubIssuer       = "https://github.com"
	githubAPI          = "https://api.github.com"
	appleIssuer        = "https://appleid.apple.com"
)

var (
	guidPattern               = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	guidOnly                  = regexp.MustCompile(`^` + guidPattern + `$`)
	microsoftTenantIssuer     = regexp.MustCompile(`^` + regexp.QuoteMeta(microsoftAuthority) + `/` + guidPattern + `/v2\.0$`)
	microsoftTenantIssuerGUID = regexp.MustCompile(`^` + regexp.QuoteMeta(microsoftAuthority) + `/(` + guidPattern + `)/v2\.0$`)
	microsoftTenantPattern    = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	printablePattern          = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// microsoftIssues reports whether a Microsoft provider with tenant vouches
// for identities of issuer, as the PHP package's MicrosoftProvider::issues().
// Nil when that's not known without asking Microsoft: a tenant named by its
// domain could be any of them.
func microsoftIssues(tenant, issuer string) *bool {
	boolPtr := func(v bool) *bool { return &v }
	matches := microsoftTenantIssuerGUID.FindStringSubmatch(issuer)
	if len(matches) != 2 {
		return boolPtr(false)
	}
	if tenant == "" {
		tenant = "common"
	}
	tenant = strings.ToLower(tenant)
	switch {
	case tenant == "common":
		return boolPtr(true)
	case tenant == "organizations":
		return boolPtr(matches[1] != microsoftConsumers)
	case tenant == "consumers":
		return boolPtr(matches[1] == microsoftConsumers)
	case guidOnly.MatchString(tenant):
		return boolPtr(matches[1] == tenant)
	default:
		return nil
	}
}

// oauth2 is what every one of Keyring's drivers shares: its config, its
// settings, and the authorization code flow.
type oauth2 struct {
	name   string
	config SSOProvider
	sso    SSO
	// The driver's own.
	kind string
}

// keyringDriver builds one of Keyring's own drivers, checked as the PHP
// drivers' constructors check their config.
func (s SSO) keyringDriver(configured SSOProvider) (IdentityProvider, error) {
	base := oauth2{name: configured.Name, config: configured, sso: s, kind: configured.Driver}
	if err := base.check(); err != nil {
		return nil, err
	}

	switch configured.Driver {
	case "oidc":
		return newOIDC(base, configured.Issuer)
	case "google":
		return newOIDC(base, googleIssuer)
	case "microsoft":
		tenant := configured.Tenant
		if tenant == "" {
			tenant = "common"
		}
		if !microsoftTenantPattern.MatchString(tenant) {
			return nil, fmt.Errorf("keyring: identity provider [%s] has an invalid tenant", configured.Name)
		}
		// Microsoft writes tenant IDs in lowercase, and domains are the
		// same either way.
		base.config.Tenant = strings.ToLower(tenant)

		return newOIDC(base, microsoftAuthority+"/"+base.config.Tenant+"/v2.0")
	case "github":
		return &github{oauth2: base}, nil
	case "apple":
		return newApple(base)
	}

	return nil, fmt.Errorf("keyring: identity provider [%s] has no driver Keyring knows", configured.Name)
}

// check refuses config the PHP package's OAuth2Provider refuses.
func (o oauth2) check() error {
	if o.config.ClientID == "" {
		return fmt.Errorf("keyring: identity provider [%s] needs a client_id", o.name)
	}
	if method := o.config.TokenEndpointAuthMethod; method != "" && !slices.Contains([]string{"client_secret_basic", "client_secret_post", "none"}, method) {
		return fmt.Errorf("keyring: identity provider [%s] has a \"token_endpoint_auth_method\" that isn't one of client_secret_basic, client_secret_post, none", o.name)
	}
	for _, parameter := range o.config.Parameters {
		if slices.Contains(ssoReserved, parameter.Name) {
			return fmt.Errorf("keyring: identity provider [%s] can't set the [%s] parameter: Keyring sends it", o.name, parameter.Name)
		}
	}

	return nil
}

func (o oauth2) Name() string {
	return o.name
}

func (o oauth2) Label() string {
	if o.config.Label != "" {
		return o.config.Label
	}

	switch o.kind {
	case "google":
		return "Google"
	case "microsoft":
		return "Microsoft"
	case "github":
		return "GitHub"
	case "apple":
		return "Apple"
	}

	return headline(o.name)
}

// scopes are the config's, without what's left out on purpose, or the
// driver's.
func (o oauth2) scopes(defaults []string) []string {
	if o.config.Scopes == nil {
		return defaults
	}

	return slices.DeleteFunc(slices.Clone(o.config.Scopes), func(scope string) bool { return scope == "" })
}

// configuredFreshness is the config's freshness, or the driver's.
func (o oauth2) configuredFreshness(driver SSOFreshness) SSOFreshness {
	if o.config.Freshness != "" {
		return o.config.Freshness
	}

	return driver
}

// query is parameters as http_build_query() writes them with
// PHP_QUERY_RFC3986: in order, a name given twice keeping its first place
// and its last value, as a PHP array spread does.
func buildQuery(parameters []SSOParameter) string {
	var merged []SSOParameter
	for _, parameter := range parameters {
		if at := slices.IndexFunc(merged, func(kept SSOParameter) bool { return kept.Name == parameter.Name }); at >= 0 {
			merged[at].Value = parameter.Value

			continue
		}
		merged = append(merged, parameter)
	}

	pairs := make([]string, 0, len(merged))
	for _, parameter := range merged {
		pairs = append(pairs, rawURLEncode(parameter.Name)+"="+rawURLEncode(parameter.Value))
	}

	return strings.Join(pairs, "&")
}

// authorizationURL is the endpoint with the config's parameters and the
// driver's.
func (o oauth2) authorizationURL(endpoint string, parameters []SSOParameter) string {
	separator := "?"
	if strings.Contains(endpoint, "?") {
		separator = "&"
	}

	return endpoint + separator + buildQuery(append(slices.Clone(o.config.Parameters), parameters...))
}

// authorizationParameters are what every request carries: a PKCE
// challenge but to Apple, which documents none, and response_mode for a
// provider that posts the user back.
func (o oauth2) authorizationParameters(request AuthorizationRequest, scopes []string) []SSOParameter {
	parameters := []SSOParameter{
		{"response_type", "code"},
		{"client_id", o.config.ClientID},
		{"redirect_uri", request.RedirectURI},
		{"scope", strings.Join(scopes, " ")},
		{"state", request.State},
	}
	if o.pkce() {
		parameters = append(parameters, SSOParameter{"code_challenge", request.CodeChallenge()}, SSOParameter{"code_challenge_method", "S256"})
	}
	if o.postsBack() {
		parameters = append(parameters, SSOParameter{"response_mode", "form_post"})
	}

	return parameters
}

// pkce reports whether the provider takes a PKCE challenge, and its
// verifier with the code: every one but Apple, which documents none, and
// whose ID token's nonce ties the code to the sign in.
func (o oauth2) pkce() bool {
	return o.kind != "apple"
}

// postsBack reports whether the provider sends the user back with a POST
// from its own site: Apple, and an oidc provider whose config says so.
func (o oauth2) postsBack() bool {
	return o.kind == "apple" || o.kind == "oidc" && o.config.PostsBack
}

// checkCallback refuses a callback that says the provider didn't sign
// anyone in. Apple says a user cancelled with its own error.
func (o oauth2) checkCallback(query CallbackQuery) error {
	if !query.Has("error") {
		return nil
	}
	if value, _ := query.String("error"); value == "access_denied" || o.kind == "apple" && value == appleCancelled {
		return ssoFailed(SSODenied, "The user declined to sign in with ["+o.name+"].")
	}

	return ssoFailed(SSOProviderError, "["+o.name+"] answered with the error ["+printable(query["error"])+"].")
}

// code is the callback's code.
func (o oauth2) code(query CallbackQuery) (string, error) {
	code, ok := query.String("code")
	if !ok || code == "" {
		return "", ssoFailed(SSOInvalidResponse, "The callback from ["+o.name+"] has no code.")
	}

	return code, nil
}

// exchange swaps the code for tokens, proving with the code verifier that
// this is who asked for it (where the provider takes PKCE), and with the
// secret in the way method says. A client without one (a public client),
// or whose method is none, sends only its ID.
func (o oauth2) exchange(ctx context.Context, request AuthorizationRequest, code, endpoint, method, secret string) (map[string]any, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {request.RedirectURI},
	}
	if o.pkce() {
		form.Set("code_verifier", request.CodeVerifier)
	}
	req := ssoGet(endpoint)
	req.method, req.form = http.MethodPost, form
	switch {
	case secret == "" || method == "none":
		form.Set("client_id", o.config.ClientID)
	case method == "client_secret_post":
		form.Set("client_id", o.config.ClientID)
		form.Set("client_secret", secret)
	default:
		// Each half is form-encoded first (RFC 6749, Sec. 2.3.1), so a
		// colon in the ID can't move where the secret starts.
		req.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(phpURLEncode(o.config.ClientID)+":"+phpURLEncode(secret))))
	}

	res, err := req.send(ctx)
	if err != nil {
		return nil, ssoFailed(SSOExchangeFailed, "["+o.name+"]'s token endpoint could not be reached.")
	}

	return o.tokens(res)
}

// tokens is what the token endpoint sent back, when it's tokens. Some
// providers (GitHub) answer a refused code with a 200 and an error.
func (o oauth2) tokens(res *httpclient.Response) (map[string]any, error) {
	decoded, isArray := jsonArray(res.Body)
	tokens, _ := decoded.(map[string]any)
	if tokens == nil {
		tokens = map[string]any{}
	}
	errorCode, hasError := tokens["error"]
	hasError = hasError && errorCode != nil
	if !isArray || hasError || !res.Successful() {
		said := ""
		if isArray && hasError {
			said = " with the error [" + printable(errorCode) + "]"
		}

		return nil, ssoFailed(SSOExchangeFailed, "["+o.name+"]'s token endpoint refused the code ("+strconv.Itoa(res.Status)+")"+said+".")
	}
	if _, ok := tokens["access_token"].(string); !ok {
		return nil, ssoFailed(SSOExchangeFailed, "["+o.name+"]'s token endpoint sent no access token.")
	}

	return tokens, nil
}

// printable is an error code from the provider, as far as it's safe to
// put in a message that gets logged: error codes are short ASCII words
// (RFC 6749, Sec. 4.1.2.1), and anything else was made up by whoever sent
// the callback.
func printable(value any) string {
	if text, ok := value.(string); ok && printablePattern.MatchString(text) {
		return text
	}

	return "unreadable"
}

// oidc is any OpenID Connect provider, found from its issuer through
// discovery, as the PHP package's OidcProvider, and Google's and
// Microsoft's on it. Who signed in comes from the ID token, which is only
// believed once every check OpenID Connect Core 1.0 asks for (Sec.
// 3.1.3.7) has passed. It came straight from the token endpoint over TLS,
// so strictly its signature needn't be checked; it is anyway, so a token
// endpoint that's misconfigured, or a TLS proxy in between, can't hand
// over someone else.
//
// A provider is built for each request that needs it, so what it read is
// kept on it for that request alone, as the PHP package's: the discovery
// document, read once however often a callback looks at it, even with
// SSO.CacheFor at zero, and the addresses each host it checked resolved to.
type oidc struct {
	oauth2
	issuer   string
	document map[string]any
	resolved map[string][]string
	// appleKey is Apple's Sign in with Apple key, which its client secrets
	// are signed with.
	appleKey *ecdsa.PrivateKey
}

func newOIDC(base oauth2, issuer string) (*oidc, error) {
	if !hosts.IsSecure(issuer, true) {
		return nil, fmt.Errorf("keyring: identity provider [%s] needs an HTTPS issuer", base.name)
	}

	return &oidc{oauth2: base, issuer: issuer}, nil
}

// SupportsReauthentication: OpenID Connect has auth_time, max_age and
// prompt=login. Apple's ID tokens carry auth_time, though it doesn't
// document it, but Apple takes neither prompt=login nor max_age.
func (p *oidc) SupportsReauthentication() bool {
	return p.kind != "apple"
}

// PostsBack reports whether the provider sends the user back with a POST:
// Apple, and an oidc provider whose config says so.
func (p *oidc) PostsBack() bool {
	return p.postsBack()
}

// Freshness is reauthenticate for any provider, as OpenID Connect Core 1.0
// has a provider send auth_time whenever max_age asks for it, and never
// for Google and Apple, which document no way to ask for a new sign in.
func (p *oidc) Freshness() SSOFreshness {
	if p.kind == "google" || p.kind == "apple" {
		return p.configuredFreshness(Never)
	}

	return p.configuredFreshness(Reauthenticate)
}

func (p *oidc) discoveryURL() string {
	return strings.TrimRight(p.issuer, "/") + "/.well-known/openid-configuration"
}

// discovery is the provider's discovery document, checked before it's
// cached: it has to be for the configured issuer (Discovery, Sec. 4.3),
// with every endpoint a sign in needs.
func (p *oidc) discovery(ctx context.Context) (map[string]any, error) {
	if p.document != nil {
		return p.document, nil
	}

	document, err := p.sso.discover(ctx, p.discoveryURL(), func(document map[string]any) error {
		issuer, ok := document["issuer"].(string)
		if !ok || !p.trustsDiscoveredIssuer(issuer) {
			return ssoFailed(SSOUnavailable, "["+p.name+"]'s discovery document is for another issuer.")
		}
		for _, key := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
			if _, err := p.endpointIn(ctx, document, key); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	p.document = document

	return document, nil
}

func (p *oidc) trustsDiscoveredIssuer(issuer string) bool {
	if p.kind != "microsoft" {
		return issuer == p.issuer
	}

	switch p.config.Tenant {
	case "common", "organizations":
		return issuer == microsoftTemplate
	case "consumers":
		return issuer == microsoftAuthority+"/"+microsoftConsumers+"/v2.0"
	}

	// A tenant named by its domain is only known by its ID once discovery
	// answers.
	return microsoftTenantIssuer.MatchString(issuer) && (issuer == p.issuer || !guidOnly.MatchString(p.config.Tenant))
}

// discoveredIssuer is the issuer tokens come from, as discovery gave it.
func (p *oidc) discoveredIssuer(ctx context.Context) (string, error) {
	document, err := p.discovery(ctx)
	if err != nil {
		return "", err
	}
	issuer, _ := document["issuer"].(string)

	return issuer, nil
}

func (p *oidc) endpoint(ctx context.Context, key string) (string, error) {
	document, err := p.discovery(ctx)
	if err != nil {
		return "", err
	}

	return p.endpointIn(ctx, document, key)
}

// endpointIn is an endpoint the document names, which has to be HTTPS,
// or for an issuer on this machine, may be plain HTTP there. One Keyring
// sends its own requests to also has to be somewhere mayFetch allows.
func (p *oidc) endpointIn(ctx context.Context, document map[string]any, key string) (string, error) {
	endpoint, ok := document[key].(string)
	if !ok || !hosts.IsSecure(endpoint, hosts.IsLocal(p.issuer)) {
		return "", ssoFailed(SSOUnavailable, "["+p.name+"]'s discovery document has no HTTPS "+key+".")
	}
	if slices.Contains([]string{"token_endpoint", "jwks_uri", "userinfo_endpoint", "revocation_endpoint"}, key) && !p.mayFetch(ctx, endpoint) {
		return "", ssoFailed(SSOUnavailable, "["+p.name+"]'s discovery document names "+key+" on a private or local address. Set \"private_endpoints\" if that's where it is.")
	}

	return endpoint, nil
}

// mayFetch reports whether Keyring may send its own requests to the URL,
// so a provider can't have it call the server's own services (the token
// endpoint's request carries the client secret): when it's on the public
// internet, or on the issuer's own host and port, which the application
// chose. An issuer on this machine may name anywhere, as may one whose
// config says PrivateEndpoints.
func (p *oidc) mayFetch(ctx context.Context, endpoint string) bool {
	return p.config.PrivateEndpoints ||
		hosts.IsLocal(p.issuer) ||
		hosts.SameHost(endpoint, p.issuer) ||
		!hosts.IsInward(endpoint, p.resolver(ctx))
}

// fetching is the context to send Keyring's own request to the endpoint
// in: one mayFetch only let through because it's on the public internet
// connects only to a public address (ssoPublicOnly), so a name that
// resolves elsewhere by the time it's connected to (DNS rebinding) is
// refused. One allowed for any other reason mayFetch has connects
// anywhere, as before.
func (p *oidc) fetching(ctx context.Context, endpoint string) context.Context {
	if p.config.PrivateEndpoints || hosts.IsLocal(p.issuer) || hosts.SameHost(endpoint, p.issuer) {
		return ctx
	}

	return ssoPublicOnly(ctx)
}

// resolver looks each host up once for the provider, as the PHP package's
// HostResolver keeps what it resolved.
func (p *oidc) resolver(ctx context.Context) func(host string) []string {
	lookUp := p.sso.resolver(ctx)

	return func(host string) []string {
		if addresses, ok := p.resolved[host]; ok {
			return addresses
		}
		if p.resolved == nil {
			p.resolved = map[string][]string{}
		}
		p.resolved[host] = lookUp(host)

		return p.resolved[host]
	}
}

// scopesAsked always include openid: without it the provider sends no ID
// token. Apple's are its own, name and email: it sends an ID token anyway,
// and documents only those two.
func (p *oidc) scopesAsked() []string {
	if p.kind == "apple" {
		return p.scopes([]string{"name", "email"})
	}
	scopes := []string{"openid"}
	for _, scope := range p.scopes([]string{"openid", "email", "profile"}) {
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}

	return scopes
}

// AuthorizationURL asks with the nonce, login_hint when the request names
// the account, auth_time as an essential claim where the provider takes
// the claims parameter (with every sign in when its freshness is
// reauthenticate, and otherwise with a request that has a MaxAge), and for
// a request with a MaxAge, what asks for a sign in that recent.
func (p *oidc) AuthorizationURL(ctx context.Context, request AuthorizationRequest) (string, error) {
	endpoint, err := p.endpoint(ctx, "authorization_endpoint")
	if err != nil {
		return "", err
	}

	parameters := append(p.authorizationParameters(request, p.scopesAsked()), SSOParameter{"nonce", request.Nonce})
	// Apple takes no login_hint.
	if request.LoginHint != nil && p.kind != "apple" {
		parameters = append(parameters, SSOParameter{"login_hint", *request.LoginHint})
	}
	if request.MaxAge != nil || p.Freshness() == Reauthenticate {
		takes, err := p.takesClaimsParameter(ctx)
		if err != nil {
			return "", err
		}
		if takes {
			parameters = append(parameters, SSOParameter{"claims", p.claimsParameter()})
		}
	}
	if request.MaxAge != nil {
		parameters = append(parameters, p.reauthenticationParameters(*request.MaxAge)...)
	}

	return p.authorizationURL(endpoint, parameters), nil
}

// takesClaimsParameter reports whether auth_time can be asked for with
// the claims parameter (Core, Sec. 5.5): when discovery says so, or for
// Google, whose documentation asks for it that way.
func (p *oidc) takesClaimsParameter(ctx context.Context) (bool, error) {
	if p.kind == "google" {
		return true, nil
	}
	document, err := p.discovery(ctx)
	if err != nil {
		return false, err
	}

	return document["claims_parameter_supported"] == true, nil
}

// claimsParameter is the claims the config's parameters ask for, with
// auth_time in the ID token as an essential claim, written as PHP's
// json_encode() with JSON_UNESCAPED_SLASHES.
func (p *oidc) claimsParameter() string {
	var claims Meta
	for _, parameter := range p.config.Parameters {
		if parameter.Name != "claims" {
			continue
		}
		claims = nil
		if decoded, err := decodePHPJSON(parameter.Value); err == nil {
			if object, ok := decoded.(Meta); ok {
				claims = object
			}
		}
	}

	var idToken Meta
	for _, field := range claims {
		if field.Key == "id_token" {
			idToken, _ = field.Value.(Meta)
		}
	}
	idToken = append(slices.Clone(idToken), MetaField{Key: "auth_time", Value: Meta{{Key: "essential", Value: true}}})
	claims = append(slices.Clone(claims), MetaField{Key: "id_token", Value: idToken})

	encoded, err := phpJSON(claims)
	if err != nil {
		return `{"id_token":{"auth_time":{"essential":true}}}`
	}

	return strings.ReplaceAll(encoded, `\/`, "/")
}

// reauthenticationParameters ask for a sign in no older than maxAge
// seconds: max_age, and for 0, prompt=login as well. Google takes max_age
// alone, and Microsoft prompt=login for 0 and max_age otherwise.
func (p *oidc) reauthenticationParameters(maxAge int64) []SSOParameter {
	age := SSOParameter{"max_age", strconv.FormatInt(maxAge, 10)}
	switch {
	case p.kind == "google":
		return []SSOParameter{age}
	case p.kind == "microsoft" && maxAge == 0:
		return []SSOParameter{{"prompt", "login"}}
	case p.kind == "microsoft" || maxAge != 0:
		return []SSOParameter{age}
	}

	return []SSOParameter{age, {"prompt", "login"}}
}

// authMethod is the config's, or client_secret_basic, the default OpenID
// Connect assumes, unless discovery lists only client_secret_post.
func (p *oidc) authMethod(ctx context.Context) (string, error) {
	// Apple takes the secret in the form alone, as its discovery says.
	if p.kind == "apple" {
		return "client_secret_post", nil
	}
	if p.config.TokenEndpointAuthMethod != "" {
		return p.config.TokenEndpointAuthMethod, nil
	}
	document, err := p.discovery(ctx)
	if err != nil {
		return "", err
	}
	supported, ok := document["token_endpoint_auth_methods_supported"].([]any)
	if ok && !slices.Contains(supported, any("client_secret_basic")) && slices.Contains(supported, any("client_secret_post")) {
		return "client_secret_post", nil
	}

	return "client_secret_basic", nil
}

// Identify checks the callback came from this provider (RFC 9207's iss),
// exchanges its code and believes the ID token once it passes every check.
func (p *oidc) Identify(ctx context.Context, request AuthorizationRequest, query CallbackQuery) (*Identity, error) {
	if err := p.checkIssuerParameter(ctx, query); err != nil {
		return nil, err
	}
	if err := p.checkCallback(query); err != nil {
		return nil, err
	}
	code, err := p.code(query)
	if err != nil {
		return nil, err
	}
	endpoint, err := p.endpoint(ctx, "token_endpoint")
	if err != nil {
		return nil, err
	}
	method, err := p.authMethod(ctx)
	if err != nil {
		return nil, err
	}
	secret, err := p.clientSecret(ctx)
	if err != nil {
		return nil, err
	}
	tokens, err := p.exchange(p.fetching(ctx, endpoint), request, code, endpoint, method, secret)
	if err != nil {
		return nil, err
	}

	return p.identityFrom(ctx, request, tokens, query)
}

// checkIssuerParameter refuses a callback that says it's from another
// issuer: it was sent there, and its code belongs to that issuer. A
// provider whose discovery says it always sends iss mustn't leave it out.
func (p *oidc) checkIssuerParameter(ctx context.Context, query CallbackQuery) error {
	given, present := query["iss"]
	if !present {
		document, err := p.discovery(ctx)
		if err != nil {
			return err
		}
		if document["authorization_response_iss_parameter_supported"] == true {
			return ssoFailed(SSOInvalidResponse, "The callback from ["+p.name+"] has no iss, which its discovery says it sends.")
		}

		return nil
	}

	issuer, ok := given.(string)
	if ok {
		var err error
		if ok, err = p.acceptsIssuerParameter(ctx, issuer); err != nil {
			return err
		}
	}
	if !ok {
		return ssoFailed(SSOInvalidResponse, "The callback for ["+p.name+"] came from another issuer.")
	}

	return nil
}

// acceptsIssuerParameter: with Microsoft's template, which tenant the
// callback is from is only known from the token, so here it only has to
// be one of Microsoft's; it's held to the token's issuer once that's
// checked.
func (p *oidc) acceptsIssuerParameter(ctx context.Context, issuer string) (bool, error) {
	discovered, err := p.discoveredIssuer(ctx)
	if err != nil {
		return false, err
	}
	if p.kind == "microsoft" && discovered == microsoftTemplate {
		return microsoftTenantIssuer.MatchString(issuer), nil
	}

	return issuer == discovered, nil
}

func (p *oidc) identityFrom(ctx context.Context, request AuthorizationRequest, tokens map[string]any, query CallbackQuery) (*Identity, error) {
	idToken, ok := tokens["id_token"].(string)
	if !ok {
		return nil, ssoFailed(SSOInvalidToken, "["+p.name+"]'s token endpoint sent no ID token.")
	}

	claims, issuer, err := p.verify(ctx, idToken, request)
	if err != nil {
		return nil, err
	}

	// Where the issuer is only known from the token (Microsoft's
	// multi-tenant endpoints), the callback's has to match it too.
	if given, present := query["iss"]; present && given != issuer {
		return nil, ssoFailed(SSOInvalidResponse, "The callback for ["+p.name+"] came from another issuer.")
	}

	identity := &Identity{
		Request: request, Provider: p.name, Issuer: issuer, Claims: claims,
	}
	identity.Subject, _ = claims["sub"].(string)
	if email, ok := claims["email"].(string); ok {
		identity.Email = &email
		if p.kind == "microsoft" {
			// Microsoft's email is whatever a tenant's administrator
			// typed, unless the token says the tenant owns its domain.
			identity.EmailVerified = claims["xms_edov"] == true
		} else {
			identity.EmailVerified = claims["email_verified"] == true
		}
	}
	identity.Name, _ = claims["name"].(string)
	if at, ok := jose.NumericDate(claims["auth_time"]); ok {
		identity.AuthTime = &at
	}
	identity.AMR = stringsIn(claims["amr"])
	identity.ACR, _ = claims["acr"].(string)
	if refresh, ok := tokens["refresh_token"].(string); ok {
		identity.RefreshToken = refresh
	}
	if p.kind == "apple" {
		appleIdentity(identity, query)
	}

	// A request for a recent sign in needs auth_time, which Microsoft only
	// sends once the app registration asks for it, so the failure says how.
	if p.kind == "microsoft" && request.MaxAge != nil && claims["auth_time"] == nil {
		return nil, ssoFailed(SSOStaleAuthentication, "["+p.name+"] didn't say when the user signed in, which a request with max_age needs. Microsoft only sends auth_time as an optional claim: in the Microsoft Entra admin center, open the app registration, then Token configuration, Add optional claim, choose the ID token type and tick auth_time (or add {\"name\": \"auth_time\"} to optionalClaims.idToken in its manifest). See https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims. Or set the provider's \"freshness\" to \"never\".")
	}

	return identity, nil
}

// stringsIn is the strings among an array's values, as PHP's
// array_filter(is_string) keeps them. An object's are taken by key.
func stringsIn(value any) []string {
	var values []any
	switch value := value.(type) {
	case []any:
		values = value
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			values = append(values, value[key])
		}
	}

	var texts []string
	for _, value := range values {
		if text, ok := value.(string); ok {
			texts = append(texts, text)
		}
	}

	return texts
}

// verify is the ID token's claims once it has passed every check, with
// the issuer as it should be named.
func (p *oidc) verify(ctx context.Context, idToken string, request AuthorizationRequest) (map[string]any, string, error) {
	refuse := func(why string) (map[string]any, string, error) {
		return nil, "", ssoFailed(SSOInvalidToken, "["+p.name+"]: "+why)
	}

	token, err := jose.Parse(idToken)
	if err != nil {
		return refuse("The ID token is unreadable: " + err.Error())
	}
	algorithm, _ := token.Algorithm()
	if !slices.Contains(jose.Algorithms, algorithm) {
		return refuse("The ID token is signed with [" + printable(token.Header["alg"]) + "], which isn't allowed.")
	}
	signed, err := p.signedByProvider(ctx, token)
	if err != nil {
		return nil, "", err
	}
	if !signed {
		return refuse("The ID token is not signed by any of the provider's keys.")
	}

	claims := token.Claims
	now := unixNow(ctx)
	issuer, err := p.acceptedIssuer(ctx, claims)
	if err != nil {
		return nil, "", err
	}
	if issuer == "" {
		return refuse("The ID token is from another issuer.")
	}

	var audience []any
	switch aud := claims["aud"].(type) {
	case string:
		audience = []any{aud}
	case []any:
		audience = aud
	case map[string]any:
		for _, value := range aud {
			audience = append(audience, value)
		}
	default:
		return refuse("The ID token is for another app.")
	}
	if !slices.Contains(audience, any(p.config.ClientID)) {
		return refuse("The ID token is for another app.")
	}
	// The party it was issued to, which has to be this app when it's
	// named, and has to be named when the token is for others too.
	if azp, named := claims["azp"]; named && azp != p.config.ClientID || !named && len(audience) > 1 {
		return refuse("The ID token was issued to another app.")
	}

	expires, ok := jose.NumericDate(claims["exp"])
	if !ok || expires+ssoLeeway <= now {
		return refuse("The ID token has expired.")
	}
	issued, ok := jose.NumericDate(claims["iat"])
	if !ok || issued-ssoLeeway > now {
		return refuse("The ID token has no time of issue, or one in the future.")
	}
	if _, named := claims["nbf"]; named {
		if notBefore, ok := jose.NumericDate(claims["nbf"]); !ok || notBefore-ssoLeeway > now {
			return refuse("The ID token is not valid yet.")
		}
	}
	nonce, ok := claims["nonce"].(string)
	if !ok || subtle.ConstantTimeCompare([]byte(request.Nonce), []byte(nonce)) != 1 {
		return refuse("The ID token was issued for another sign in.")
	}
	if subject, ok := claims["sub"].(string); !ok || subject == "" || len(subject) > 255 {
		return refuse("The ID token names no subject.")
	}

	kept := make(map[string]any, len(claims))
	for key, value := range claims {
		kept[key] = value
	}
	kept["iss"] = issuer

	return kept, issuer, nil
}

// acceptedIssuer is the issuer named the way Keyring keeps it, when the
// token's iss is one this provider issues as, or "". Google names its
// issuer with or without the scheme; Microsoft's template takes the
// tenant the token says it's from, never the personal accounts' for
// organizations.
func (p *oidc) acceptedIssuer(ctx context.Context, claims map[string]any) (string, error) {
	discovered, err := p.discoveredIssuer(ctx)
	if err != nil {
		return "", err
	}
	given, _ := claims["iss"].(string)

	switch {
	case p.kind == "google":
		if given == googleIssuer || given == "accounts.google.com" {
			return googleIssuer, nil
		}

		return "", nil
	case p.kind == "microsoft" && discovered == microsoftTemplate:
		tenant, ok := claims["tid"].(string)
		if !ok || !guidOnly.MatchString(tenant) || p.config.Tenant == "organizations" && tenant == microsoftConsumers {
			return "", nil
		}
		if issuer := strings.ReplaceAll(microsoftTemplate, "{tenantid}", tenant); given == issuer {
			return issuer, nil
		}

		return "", nil
	}

	if _, ok := claims["iss"].(string); ok && given == discovered {
		return discovered, nil
	}

	return "", nil
}

// signedByProvider reports whether one of the provider's keys signed the
// token. A key ID that isn't among them may be a key the provider has only
// just started signing with, so the keys are read again, as often as
// refetchKeysEvery allows. When they were read again too recently, the
// token can't be checked yet, which fails as SSOUnavailable rather than as
// a token that's no good, as the PHP package's
// OidcProvider::signedByProvider(): a notification is sent again, and a
// sign in can be tried again, once the keys can be read.
func (p *oidc) signedByProvider(ctx context.Context, token *jose.Token) (bool, error) {
	endpoint, err := p.endpoint(ctx, "jwks_uri")
	if err != nil {
		return false, err
	}
	keys, err := p.sso.keys(p.fetching(ctx, endpoint), endpoint)
	if err != nil {
		return false, err
	}
	signed, err := p.signedByOneOf(ctx, token, keys)
	if err != nil || signed {
		return signed, err
	}

	kid, named := token.KeyID()
	if !named || slices.ContainsFunc(keys, func(key map[string]any) bool { return key["kid"] == kid }) {
		return false, nil
	}

	keys, err = p.sso.refreshKeys(p.fetching(ctx, endpoint), endpoint)
	if err != nil {
		return false, err
	}
	if keys == nil {
		return false, ssoFailed(SSOUnavailable, "["+p.name+"]: The token names a key that isn't among the provider's, which were read again too recently to look once more.")
	}

	return p.signedByOneOf(ctx, token, keys)
}

// signedByOneOf reports whether one of the keys signed the token, of those
// with its key ID when it names one. With Microsoft's template, a key that
// names an issuer only vouches for a token whose iss it is, with the
// token's own tid in place of {tenantid}, as Microsoft asks of
// multi-tenant apps.
func (p *oidc) signedByOneOf(ctx context.Context, token *jose.Token, keys []map[string]any) (bool, error) {
	if p.kind == "microsoft" {
		discovered, err := p.discoveredIssuer(ctx)
		if err != nil {
			return false, err
		}
		if discovered == microsoftTemplate {
			tenant, tenantOK := token.Claims["tid"].(string)
			issuer, issuerOK := token.Claims["iss"].(string)
			keys = slices.DeleteFunc(slices.Clone(keys), func(key map[string]any) bool {
				named, present := key["issuer"]
				if !present {
					return false
				}
				template, ok := named.(string)

				return !(ok && tenantOK && issuerOK && strings.ReplaceAll(template, "{tenantid}", tenant) == issuer)
			})
		}
	}

	kid, named := token.KeyID()

	return slices.ContainsFunc(keys, func(key map[string]any) bool {
		return (!named || key["kid"] == kid) && token.SignedBy(key)
	}), nil
}

// github is Sign in with GitHub, as the PHP package's GitHubProvider.
// GitHub doesn't speak OpenID Connect, so there's no ID token: who signed
// in is whoever the access token reads back from its API. The subject is
// the account's numeric ID, which a rename doesn't change. An address is
// only verified when it's the primary one and GitHub says it's verified,
// which takes the user:email scope.
type github struct {
	oauth2
}

// SupportsReauthentication: plain OAuth 2.0 has no way to ask for a new
// sign in, nor to say when there was one.
func (p *github) SupportsReauthentication() bool {
	return false
}

func (p *github) Freshness() SSOFreshness {
	return p.configuredFreshness(Never)
}

func (p *github) AuthorizationURL(_ context.Context, request AuthorizationRequest) (string, error) {
	return p.authorizationURL("https://github.com/login/oauth/authorize", p.authorizationParameters(request, p.scopes([]string{"read:user", "user:email"}))), nil
}

func (p *github) Identify(ctx context.Context, request AuthorizationRequest, query CallbackQuery) (*Identity, error) {
	if err := p.checkCallback(query); err != nil {
		return nil, err
	}
	code, err := p.code(query)
	if err != nil {
		return nil, err
	}
	// GitHub takes the client's credentials in the form, as its own
	// documentation sends them.
	tokens, err := p.exchange(ctx, request, code, "https://github.com/login/oauth/access_token", "client_secret_post", p.config.ClientSecret)
	if err != nil {
		return nil, err
	}
	token, _ := tokens["access_token"].(string)

	body, err := p.api(ctx, token, "/user")
	if err != nil {
		return nil, err
	}
	user, _ := body.(map[string]any)
	id, ok := phpInt(user["id"])
	if !ok || id < 1 {
		return nil, ssoFailed(SSOUnavailable, "["+p.name+"]'s user API named no account.")
	}

	identity := &Identity{Request: request, Provider: p.name, Issuer: githubIssuer, Subject: strconv.FormatInt(id, 10), Claims: user}
	if email, ok := user["email"].(string); ok {
		identity.Email = &email
	}

	// GitHub lists the scopes it granted with commas, which may be fewer
	// than were asked for.
	scope, _ := tokens["scope"].(string)
	granted := strings.Split(scope, ",")
	for i := range granted {
		granted[i] = strings.TrimSpace(granted[i])
	}
	if slices.Contains(granted, "user:email") || slices.Contains(granted, "user") {
		addresses, err := p.api(ctx, token, "/user/emails")
		if err != nil {
			return nil, err
		}
		for _, address := range arrayValues(addresses) {
			address, ok := address.(map[string]any)
			if !ok || address["primary"] != true {
				continue
			}
			if email, ok := address["email"].(string); ok {
				identity.Email = &email
				identity.EmailVerified = address["verified"] == true
			}
		}
	}

	if name, ok := user["name"].(string); ok {
		identity.Name = name
	} else if login, ok := user["login"].(string); ok {
		identity.Name = login
	}

	return identity, nil
}

// api reads GitHub's API with the access token.
func (p *github) api(ctx context.Context, token, path string) (any, error) {
	req := ssoGet(githubAPI + path)
	req.header.Set("Accept", "application/vnd.github+json")
	req.header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.header.Set("Authorization", "Bearer "+token)
	res, err := req.send(ctx)
	if err != nil || !res.Successful() {
		return nil, ssoFailed(SSOUnavailable, "["+p.name+"]'s API could not be read at ["+path+"].")
	}
	body, ok := jsonArray(res.Body)
	if !ok {
		return nil, ssoFailed(SSOUnavailable, "["+p.name+"]'s API did not answer with JSON at ["+path+"].")
	}

	return body, nil
}

// arrayValues is a PHP array's values: a list's in order, an object's by
// key.
func arrayValues(value any) []any {
	switch value := value.(type) {
	case []any:
		return value
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		values := make([]any, 0, len(keys))
		for _, key := range keys {
			values = append(values, value[key])
		}

		return values
	}

	return nil
}

// phpInt is a JSON number PHP's json_decode() reads as an int: an integer
// literal that fits.
func phpInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok || strings.ContainsAny(string(number), ".eE") {
		return 0, false
	}
	parsed, err := strconv.ParseInt(string(number), 10, 64)

	return parsed, err == nil
}
