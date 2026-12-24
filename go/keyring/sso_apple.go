package keyring

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"keyringauth.com/go/jose"
)

// Sign in with Apple, as the PHP package's AppleProvider: OpenID Connect
// at appleid.apple.com, with what Apple does its own way.
//
//   - Asked for the user's name or address, Apple only sends them back with
//     a POST from its own site (response_mode=form_post), which Keyring
//     takes through sso_bindings.go.
//   - The client secret is a JWT signed with the team's Sign in with Apple
//     key (ES256), signed afresh for each request, so there's nothing to
//     renew.
//   - The name only comes once, on the user's first sign in with the
//     application, in the POST's "user" field and not the ID token. It's the
//     identity's Name then, and empty on every sign in after. Apple doesn't
//     sign it.
//   - email_verified and is_private_email are true or false, or "true" or
//     "false": both are read, and kept in the claims as booleans. A private
//     relay address (@privaterelay.appleid.com) is verified.
//   - Apple documents no PKCE, so none is sent, and the nonce is what ties
//     the code to this sign in. Its ID tokens carry auth_time, though Apple
//     doesn't document it, but it takes neither prompt=login nor max_age,
//     so its freshness is never by default, and can't be reauthenticate.
//   - It revokes a refresh token ([TokenRevoker]) and sends server-to-server
//     notifications ([NotificationReceiver]), for the primary App ID the
//     endpoint is registered on, so their aud may be its bundle ID:
//     [SSOProvider.NotificationAudiences] lists those taken besides the
//     client ID.
//   - [SSOProvider.Issuer] is Apple's unless set, which is only for a
//     stand-in for Apple, such as the contract suite's: another is refused
//     outside the local and testing environments.

const (
	// AppleRelayDomain is the domain of Apple's private relay addresses.
	AppleRelayDomain = "privaterelay.appleid.com"
	// appleSecretFor is how many seconds each client secret is valid for,
	// the PHP package's AppleProvider::SECRET_FOR: long enough for the one
	// request it's made for. Apple takes up to six months.
	appleSecretFor = 300
	// appleNotificationFor is how many seconds a server-to-server
	// notification is taken for after Apple issued it, the PHP package's
	// AppleProvider::NOTIFICATION_FOR.
	appleNotificationFor = 86400
	// appleCancelled is Apple's error for a user who cancelled.
	appleCancelled = "user_cancelled_authorize"
)

// AppleKey is what Apple's driver signs its client secrets with, besides
// the Services ID: the team's ID, the ID of its Sign in with Apple key,
// and the key itself, the .p8 file's contents (its line breaks may be
// written \n, as in an environment variable) or its path.
type AppleKey struct {
	TeamID     string
	KeyID      string
	PrivateKey string
}

// AppleProvider is Sign in with Apple, for the Services ID given as the
// client ID, with the team's key it signs its client secrets with.
func AppleProvider(name, servicesID string, key AppleKey) SSOProvider {
	return SSOProvider{Name: name, Driver: "apple", ClientID: servicesID, TeamID: key.TeamID, KeyID: key.KeyID, PrivateKey: key.PrivateKey}
}

// apple is Apple's driver: an oidc of kind apple, which also revokes
// refresh tokens and takes Apple's notifications.
type apple struct {
	*oidc
}

// newApple builds Apple's driver, checking its key, as the PHP package's
// AppleProvider's constructor does.
func newApple(base oauth2) (*apple, error) {
	for field, value := range map[string]string{"team_id": base.config.TeamID, "key_id": base.config.KeyID, "private_key": base.config.PrivateKey} {
		if value == "" {
			return nil, fmt.Errorf("keyring: identity provider [%s] needs a %s", base.name, field)
		}
	}
	key, err := applePrivateKey(base.config.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("keyring: identity provider [%s] has a \"private_key\" that isn't a Sign in with Apple key (a .p8 file, or its contents)", base.name)
	}
	// A stand-in's issuer would trust whoever answers there to say who
	// signed in, so it's only for an application running locally or in
	// tests.
	issuer := cmp.Or(base.config.Issuer, appleIssuer)
	if issuer != appleIssuer && !base.sso.standIns {
		return nil, fmt.Errorf("keyring: identity provider [%s] names an issuer other than Apple's, which is only for a stand-in for Apple in the local or testing environment", base.name)
	}
	provider, err := newOIDC(base, issuer)
	if err != nil {
		return nil, err
	}
	provider.appleKey = key

	return &apple{oidc: provider}, nil
}

// applePrivateKey reads the key: the .p8 file's PEM, with its line breaks
// written \n or not, or the path to it. It has to be a P-256 key.
func applePrivateKey(configured string) (*ecdsa.PrivateKey, error) {
	var contents []byte
	if strings.Contains(configured, "-----BEGIN") {
		contents = []byte(strings.ReplaceAll(configured, `\n`, "\n"))
	} else {
		read, err := os.ReadFile(configured)
		if err != nil {
			return nil, err
		}
		contents = read
	}

	block, _ := pem.Decode(contents)
	if block == nil {
		return nil, errors.New("keyring: no PEM block")
	}
	var parsed any
	var err error
	if block.Type == "EC PRIVATE KEY" {
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	} else {
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("keyring: not a P-256 key")
	}

	return key, nil
}

// clientSecret is the secret the client proves itself with at the token
// endpoint: the config's, or Apple's, a JWT from the team (iss) for the
// Services ID (sub), for Apple (aud), valid for appleSecretFor seconds and
// signed with the key, made for each request.
func (p *oidc) clientSecret(ctx context.Context) (string, error) {
	if p.kind != "apple" {
		return p.config.ClientSecret, nil
	}

	now := unixNow(ctx)
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{"ES256", p.config.KeyID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Aud string `json:"aud"`
		Sub string `json:"sub"`
	}{p.config.TeamID, now, now + appleSecretFor, p.issuer, p.config.ClientID})
	if err != nil {
		return "", err
	}

	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, p.appleKey, sum[:])
	if err != nil {
		return "", ssoFailed(SSOExchangeFailed, "["+p.name+"]'s client secret could not be signed.")
	}

	return signed + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)), nil
}

// appleIdentity is what Apple says differently: email_verified and
// is_private_email as booleans or strings of them, kept as booleans, a
// relay address as private, and the name only from the "user" Apple posts
// on the first sign in, kept in the claims as it was posted.
func appleIdentity(identity *Identity, query CallbackQuery) {
	verified := appleTrue(identity.Claims["email_verified"])
	private := appleTrue(identity.Claims["is_private_email"]) ||
		identity.Email != nil && strings.HasSuffix(strings.ToLower(*identity.Email), "@"+AppleRelayDomain)
	identity.EmailVerified = identity.Email != nil && verified
	identity.Claims["email_verified"] = verified
	identity.Claims["is_private_email"] = private

	identity.Name = ""
	user := appleUser(query)
	if user == nil {
		return
	}
	identity.Claims["user"] = user
	identity.Name = appleFullName(user)
}

// appleTrue reports whether Apple said true, as a boolean or a string.
func appleTrue(value any) bool {
	return value == true || value == "true"
}

// appleUser is the "user" Apple posts on the user's first sign in with the
// application, as a JSON object of at most four levels, as the PHP
// package's json_decode($user, true, 4) reads it. An empty object, or
// anything else, is none.
func appleUser(query CallbackQuery) map[string]any {
	raw, ok := query.String("user")
	if !ok || jsonDepth(raw) > 4 {
		return nil
	}
	var user map[string]any
	if json.Unmarshal([]byte(raw), &user) != nil || len(user) == 0 {
		return nil
	}

	return user
}

// jsonDepth is how deeply the JSON's arrays and objects nest, counting the
// outermost as one, as PHP's json_decode() counts it. Brackets in strings
// don't count.
func jsonDepth(raw string) int {
	depth, deepest, quoted, escaped := 0, 0, false, false
	for _, c := range []byte(raw) {
		switch {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[':
			depth++
			deepest = max(deepest, depth)
		case c == '}' || c == ']':
			depth--
		}
	}

	return deepest
}

// appleFullName is the user's first and last name, each trimmed, joined
// with a space, cut to 255 characters, or "" when neither is there.
func appleFullName(user map[string]any) string {
	name, _ := user["name"].(map[string]any)
	var parts []string
	for _, field := range []string{"firstName", "lastName"} {
		if part, ok := name[field].(string); ok && strings.TrimSpace(part) != "" {
			parts = append(parts, strings.TrimSpace(part))
		}
	}
	full := strings.Join(parts, " ")
	if utf8.RuneCountInString(full) > 255 {
		full = string([]rune(full)[:255])
	}

	return full
}

// RevokeToken revokes a refresh token at Apple's revocation endpoint, with
// a client secret signed for it, which ends what the user authorized:
// Apple asks for this when a user deletes their account.
func (p *apple) RevokeToken(ctx context.Context, refreshToken string) error {
	endpoint, err := p.endpoint(ctx, "revocation_endpoint")
	if err != nil {
		return err
	}
	secret, err := p.clientSecret(ctx)
	if err != nil {
		return err
	}

	req := ssoGet(endpoint)
	req.method = http.MethodPost
	req.form = url.Values{
		"client_id":       {p.config.ClientID},
		"client_secret":   {secret},
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
	}
	res, err := req.send(p.fetching(ctx, endpoint))
	if err != nil {
		return ssoFailed(SSOUnavailable, "["+p.name+"]'s revocation endpoint could not be reached.")
	}
	if !res.Successful() {
		return ssoFailed(SSOProviderError, "["+p.name+"] refused to revoke the token ("+strconv.Itoa(res.Status)+").")
	}

	return nil
}

// Notification is a server-to-server notification: Apple posts
// {"payload": "<JWT>"}, signed with one of the keys it signs ID tokens
// with, from Apple, for this application (the client ID, or one of
// [SSOProvider.NotificationAudiences]), issued within appleNotificationFor
// seconds, with the event in its "events" claim, a JSON string. Its jti is
// its ID, or failing one, the payload's hash. When it happened is the
// event's event_time, which Apple sends in milliseconds or seconds, or
// failing that, when it was issued. Apple documents account deletion as
// account-deleted and has sent account-delete: both are
// [NotificationAccountDeleted]. When Apple's keys can't be read, the
// failure is [SSOUnavailable], so the route answers 503 and Apple tries
// again.
func (p *apple) Notification(ctx context.Context, body map[string]any) (*ProviderNotification, error) {
	refuse := func(why string) (*ProviderNotification, error) {
		return nil, ssoFailed(SSOInvalidToken, "["+p.name+"]: "+why)
	}

	payload, ok := body["payload"].(string)
	if !ok {
		return refuse("The notification has no payload.")
	}
	token, err := jose.Parse(payload)
	if err != nil {
		return refuse("The notification is unreadable: " + err.Error())
	}
	algorithm, _ := token.Algorithm()
	if !slices.Contains(jose.Algorithms, algorithm) {
		return refuse("The notification is not signed by any of the provider's keys.")
	}
	signed, err := p.signedByProvider(ctx, token)
	if err != nil {
		return nil, err
	}
	if !signed {
		return refuse("The notification is not signed by any of the provider's keys.")
	}

	claims := token.Claims
	if claims["iss"] != p.issuer {
		return refuse("The notification is from another issuer.")
	}
	var audience []any
	switch aud := claims["aud"].(type) {
	case string:
		audience = []any{aud}
	case []any:
		audience = aud
	}
	if !slices.ContainsFunc(audience, func(aud any) bool {
		named, ok := aud.(string)

		return ok && named != "" && (named == p.config.ClientID || slices.Contains(p.config.NotificationAudiences, named))
	}) {
		return refuse("The notification is for another app.")
	}
	now := unixNow(ctx)
	issued, ok := jose.NumericDate(claims["iat"])
	if !ok || issued > now+ssoLeeway || issued < now-appleNotificationFor {
		return refuse("The notification is too old, or from the future.")
	}

	var event map[string]any
	switch events := claims["events"].(type) {
	case string:
		if jsonDepth(events) > 8 || json.Unmarshal([]byte(events), &event) != nil {
			event = nil
		}
	case map[string]any:
		event = events
	}
	kind, named := event["type"].(string)
	subject, _ := event["sub"].(string)
	if !named || subject == "" || len(subject) > 255 {
		return refuse("The notification names no event, or no user.")
	}

	id, _ := claims["jti"].(string)
	if id == "" {
		id = sha256Hex(payload)
	}
	if kind == "account-deleted" {
		kind = NotificationAccountDeleted
	}
	when := issued
	if happened, ok := jose.NumericDate(event["event_time"]); ok {
		when = appleEventTime(happened)
	}
	notification := &ProviderNotification{Provider: p.name, Issuer: p.issuer, Subject: subject, Type: kind, ID: id, Event: event, Time: &when}
	if email, ok := event["email"].(string); ok {
		notification.Email = &email
	}

	return notification, nil
}

// appleEventTime is an event's time in seconds: Apple sends milliseconds,
// and its documentation shows seconds. A number past the year 5000 in
// seconds is taken as milliseconds.
func appleEventTime(value int64) int64 {
	if value >= 100_000_000_000 || value <= -100_000_000_000 {
		return value / 1000
	}

	return value
}
