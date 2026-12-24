package keyring

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Signing in with an identity provider, the PHP package's SingleSignOn
// factor. Each account at a provider the user links is one of their
// authenticators, matched on the provider's issuer and subject and never
// on the email address, which some providers let an account carry
// unproven. Its proof is who the provider vouched for, so it starts a sign
// in and is never asked for as a second step, though a step-up can send
// the user back to the provider of a link. It goes through the same
// pipeline as the login form (rate limits, the policy, risk), so a user
// with a second factor is still asked for it. It stands in for the
// password, so it counts as the same kind of proof.
//
// How a sign in or a confirm counts toward a fresh verification is the
// provider's freshness (SSOFreshness): reauthenticate counts a sign in
// from the auth_time the provider sends, and has a confirm sign in again
// there; round_trip counts both as proved when they come back; never
// counts neither, so a confirm through it counts toward the level alone.

var (
	// ssoAMRValue and ssoACRValue are how much of a provider's amr and acr
	// a verification keeps, as the PHP package's AMR_VALUE and ACR_VALUE:
	// the first ssoAMRValues distinct amr values that match, and an acr
	// that's printable ASCII up to 255 characters, so a provider can't
	// fill the session with what it sends.
	ssoAMRValue = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)
	ssoACRValue = regexp.MustCompile(`^[\x21-\x7E]{1,255}$`)
)

const ssoAMRValues = 10

// The messages single sign-on answers with, as the PHP package's.
const (
	ssoFailedMessage     = "We couldn't sign you in with :provider. Please try again."
	ssoLinkFailedMessage = "That :provider account couldn't be linked. Please try again, or use another account."
)

func init() {
	statusMessages["sso-cancelled"] = "Signing in was cancelled."
}

// ssoCredentialID is what names the account at the provider among every
// authenticator's credential ID, as the PHP package's
// SingleSignOn::credentialId(): its issuer and subject, hashed to a fixed
// length that no WebAuthn credential ID takes.
func ssoCredentialID(issuer, subject string) string {
	return "sso:" + sha256Hex(issuer+"\x00"+subject)
}

// ssoRoutes reports whether single sign-on's routes are there: the factor
// is on and a provider is configured, as the PHP package registers them.
func (c Config) ssoRoutes() bool {
	return c.Factors.SingleSignOn && len(c.SSO.Providers) > 0
}

// sso returns the SSO settings for ctx, reading ProvidersFor when configured.
func (k *Keyring[U]) sso(ctx context.Context) SSO {
	return k.config.SSO.forContext(ctx)
}

// ssoFailure is the message for a sign in or a link with a provider that
// didn't work, with its label.
func (k *Keyring[U]) ssoFailure(ctx context.Context, provider, message string) string {
	label := provider
	if built, err := k.sso(ctx).provider(provider); err == nil {
		label = built.Label()
	}

	return strings.ReplaceAll(message, ":provider", label)
}

// ssoRedirectURI is where a provider sends the user back to, for signing
// in, linking and confirming alike, so each provider has the one URL to
// register, as the PHP package's SingleSignOn::redirectUri(). It starts
// where emailed links do (Config.LinkRoot, else APP_URL), never at the
// request's Host header.
func (k *Keyring[U]) ssoRedirectURI(ctx context.Context, provider string) string {
	path := k.config.Prefix + "/auth/" + url.PathEscape(provider) + "/callback"
	if routed, err := urls.Route(ctx, "keyring.sso.callback", "provider", provider); err == nil {
		if parsed, err := url.Parse(routed); err == nil {
			path = parsed.EscapedPath()
		}
	}

	return k.linkRoot(ctx) + path
}

// ConfiguredProvider is an identity provider from [SSO.Providers], built
// and checked, as the Rust crate's sso::ConfiguredProvider: what a
// settings page needs to offer a link button.
type ConfiguredProvider struct {
	Name                     string       `json:"name"`
	Label                    string       `json:"label"`
	SupportsReauthentication bool         `json:"supportsReauthentication"`
	Freshness                SSOFreshness `json:"freshness"`
}

// SSOProviders are every configured identity provider, in config order, as
// the Rust crate's sso::providers(): one that can't be built is reported
// and left out, so it doesn't take a page down with it.
func (k *Keyring[U]) SSOProviders(ctx context.Context) []ConfiguredProvider {
	sso := k.sso(ctx)
	providers := []ConfiguredProvider{}
	for _, name := range sso.names() {
		built, err := sso.provider(name)
		if err != nil {
			reportSSO(ctx, err)

			continue
		}
		providers = append(providers, ConfiguredProvider{
			Name:                     built.Name(),
			Label:                    built.Label(),
			SupportsReauthentication: built.SupportsReauthentication(),
			Freshness:                built.freshness,
		})
	}

	return providers
}

// ssoProviders are the providers the login page offers, in order: each
// one's name, what its button says, and where it sends a user to sign in,
// as the PHP package's SingleSignOn::providers(). One that can't be built
// is reported and left out, so it doesn't take the login page down with
// it.
func (k *Keyring[U]) ssoProviders(r *web.Request) []ordered {
	providers := []ordered{}
	if !k.config.ssoRoutes() {
		return providers
	}

	sso := k.sso(r)
	for _, name := range sso.names() {
		built, err := sso.provider(name)
		if err != nil {
			reportSSO(r, err)

			continue
		}
		link, err := urls.Route(r, "keyring.sso.redirect", "provider", name)
		if err != nil {
			continue
		}
		providers = append(providers, ordered{{"name", built.Name()}, {"label", built.Label()}, {"url", link}})
	}

	return providers
}

// ssoChallenge is what the confirm page shows for a link: its provider,
// and the URL that sends the user there to sign in again, as the PHP
// package's SingleSignOn::challenge(). Showing the page starts nothing.
func (k *Keyring[U]) ssoChallenge(r *web.Request, link authenticator) (ordered, error) {
	provider := link.ssoProvider
	built, err := k.sso(r).provider(provider)
	if err != nil {
		return nil, err
	}
	to, err := urls.Route(r, "keyring.sso.confirm")
	if err != nil {
		return nil, err
	}

	return ordered{{"provider", provider}, {"label", built.Label()}, {"url", to + "?authenticator=" + url.QueryEscape(link.ID)}}, nil
}

// ssoFreshness is what a sign in or a confirm with the link counts for:
// the strictest of the freshness of the provider the identity came
// through and of the one the link was made with, if that's still what has
// its name, as the PHP package's SingleSignOn::freshness(). A provider
// that was renamed or removed loosens nothing.
func (k *Keyring[U]) ssoFreshness(ctx context.Context, link authenticator, identity *Identity) SSOFreshness {
	sso := k.sso(ctx)
	name, _ := metaValue(link.Meta, "provider").(string)
	var stored SSOFreshness
	if name != "" && link.ssoProvider == name {
		stored = sso.freshnessOf(name)
	}

	return strictestFreshness(sso.freshnessOf(identity.Provider), stored)
}

// ssoProvedBy is the verification a sign in or a new link brings, as its
// freshness says, as the PHP package's SingleSignOn::provedBy(): with
// reauthenticate, proved when the provider says the user signed in there
// (unknown without an auth_time), with round_trip now, and with never, or
// anything else, at an unknown time, so it never counts as recent.
func (k *Keyring[U]) ssoProvedBy(ctx context.Context, link authenticator, identity *Identity) verification {
	switch k.ssoFreshness(ctx, link, identity) {
	case Reauthenticate:
		at := unknownProvedAt
		if identity.AuthTime != nil {
			at = *identity.AuthTime
		}

		return ssoProved(ctx, link, identity, &at)
	case RoundTrip:
		return ssoProved(ctx, link, identity, nil)
	}
	unknown := unknownProvedAt

	return ssoProved(ctx, link, identity, &unknown)
}

// ssoProved is a verification of the link now, proved at authenticatedAt
// if that's earlier, with what the provider said of how the user signed
// in there, as far as it's kept. It's the provider's say, and counts
// toward nothing.
func ssoProved(ctx context.Context, link authenticator, identity *Identity, authenticatedAt *int64) verification {
	id := link.ID
	v := verification{
		Factor:          "sso",
		Authenticator:   &id,
		Categories:      []string{knowledge},
		At:              unixNow(ctx),
		AuthenticatedAt: authenticatedAt,
	}

	var amr []string
	for _, value := range identity.AMR {
		if ssoAMRValue.MatchString(value) && !slices.Contains(amr, value) {
			amr = append(amr, value)
		}
	}
	if len(amr) > ssoAMRValues {
		amr = amr[:ssoAMRValues]
	}
	v.ProviderAMR = amr
	if identity.ACR != "" && ssoACRValue.MatchString(identity.ACR) {
		acr := identity.ACR
		v.ProviderACR = &acr
	}

	return v
}

// linkedRow is a link's row with whose it is.
type linkedRow struct {
	storedAuthenticator
	AuthenticatableID int64 `db:"authenticatable_id"`
}

// ssoLinked is the confirmed link an account at a provider is, whoever it
// belongs to, or nil when nobody has linked it, as the PHP package's
// SingleSignOn::linked().
func (k *Keyring[U]) ssoLinked(ctx context.Context, identity *Identity) (*linkedRow, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "authenticatable_id", "factor", "name", "meta", "created_at", "last_used_at", "is_default", "confirmed_at", "secret", "credential_id", "transports").
		Where("factor", "=", "sso").
		Where("credential_id", "=", ssoCredentialID(identity.Issuer, identity.Subject)).
		WhereNotNull("confirmed_at").
		Limit(1).
		Get[linkedRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	row := rows[0]
	row.authenticator = row.storedAuthenticator.read(ctx, k.config)

	return &row, nil
}

// ssoTaken reports whether the account at the provider is any row's
// already, anyone's, confirmed or not, as the Rust crate's taken(): what
// the unique credential ID turns a second link of it away for, the same
// user's racing link included.
func ssoTaken(ctx context.Context, identity *Identity) (bool, error) {
	return db.Table("keyring_authenticators").
		Where("credential_id", "=", ssoCredentialID(identity.Issuer, identity.Subject)).
		Exists(ctx)
}

// ssoBroughtUpToDate is the link's meta with what the provider just said
// about it, as the PHP package's SingleSignOn::bringUpToDate(): the
// address it has now, and the provider the identity came through when the
// one the link was made with is no longer configured, so a link whose key
// was renamed is offered on the confirm page again. A link keeps its own
// provider otherwise, so a stricter one goes on counting however many
// sign ins come through another on the same issuer.
func (k *Keyring[U]) ssoBroughtUpToDate(link authenticator, identity *Identity) (string, error) {
	var email any
	if identity.Email != nil {
		email = *identity.Email
	}
	meta, err := withMeta(link.Meta, "email", email)
	if err != nil {
		return "", err
	}
	if provider, _ := metaValue(link.Meta, "provider").(string); link.ssoProvider != provider {
		return withMeta(&meta, "provider", identity.Provider)
	}

	return meta, nil
}

// Save the new grant and its sign-in time in one write so a notification
// can never see a fresh token with the previous grant's timestamp.
func saveLink(ctx context.Context, link authenticator, meta string, used bool, token *string) error {
	now := storedNow(ctx)
	values := db.Values{}
	if token != nil {
		secret, err := crypt.EncryptString(ctx, *token)
		if err != nil {
			return err
		}
		values["secret"] = secret
	}
	if !sameMeta(link.Meta, meta) {
		values["meta"] = meta
	}
	if used {
		values["last_used_at"] = now
	}
	if len(values) == 0 {
		return nil
	}
	values["updated_at"] = now
	_, err := db.Table("keyring_authenticators").Where("id", "=", link.ID).Update(ctx, values)

	return err
}

// sameMeta reports whether stored holds the same JSON value as next.
// MySQL's JSON column reorders object keys and formats values with spaces
// when read back, so comparing the decoded values avoids rewriting
// unchanged rows.
func sameMeta(stored *string, next string) bool {
	if stored == nil {
		return false
	}
	left, err := decodePHPJSON(*stored)
	if err != nil {
		return false
	}
	right, err := decodePHPJSON(next)
	if err != nil {
		return false
	}

	return sameJSONValue(left, right)
}

func sameJSONValue(left, right any) bool {
	if left == nil || right == nil {
		return left == right
	}

	switch l := left.(type) {
	case Meta:
		r, ok := right.(Meta)
		if !ok {
			return false
		}
		lm, rm := metaToMap(l), metaToMap(r)
		if len(lm) != len(rm) {
			return false
		}
		for key, lval := range lm {
			rval, exists := rm[key]
			if !exists || !sameJSONValue(lval, rval) {
				return false
			}
		}

		return true
	case []any:
		r, ok := right.([]any)
		if !ok || len(l) != len(r) {
			return false
		}
		for i := range l {
			if !sameJSONValue(l[i], r[i]) {
				return false
			}
		}

		return true
	case int64:
		r, ok := right.(int64)

		return ok && l == r
	case float64:
		r, ok := right.(float64)

		return ok && l == r
	case string:
		r, ok := right.(string)

		return ok && l == r
	case bool:
		r, ok := right.(bool)

		return ok && l == r
	}

	return false
}

func metaToMap(fields Meta) map[string]any {
	mapped := make(map[string]any, len(fields))
	for _, field := range fields {
		mapped[field.Key] = field.Value
	}

	return mapped
}

// ssoIdentityKey is where the callback puts the provider's identity in
// the request's context, for the confirm's verifier to read, as the PHP
// package's SingleSignOn::IDENTITY request attribute.
type ssoIdentityKey struct{}

// verifySSO checks a callback's identity for a confirm, as the PHP
// package's SingleSignOn::verify(): the provider has to have vouched for
// the link's account, and the confirm has to be the one started for this
// user and this link. Its confirm proves now, but a link whose sign ins
// are never fresh proves a time nobody knows, which counts toward the
// level alone. Accepted, the link's address is brought up to date, it's
// marked used, and ProviderIdentityAccepted says so.
func verifySSO[U auth.Authenticatable](k *Keyring[U], r *web.Request, user *U, current *attempt, shown authenticator, _ []authenticator, _ map[string]any) (*verification, error) {
	identity, _ := r.Context().Value(ssoIdentityKey{}).(*Identity)
	if identity == nil || shown.CredentialID == nil || *shown.CredentialID != ssoCredentialID(identity.Issuer, identity.Subject) {
		return nil, nil
	}
	if current.Purpose != purposeConfirm || !k.ssoConfirmedBy(r, identity, user, shown) {
		return nil, nil
	}

	proved := ssoProved(r, shown, identity, nil)
	if freshness := k.ssoFreshness(r, shown, identity); freshness != Reauthenticate && freshness != RoundTrip {
		unknown := unknownProvedAt
		proved.AuthenticatedAt = &unknown
	}

	meta, err := k.ssoBroughtUpToDate(shown, identity)
	if err != nil {
		return nil, err
	}
	if err := saveLink(r, shown, meta, true, k.refreshTokenFor(identity)); err != nil {
		return nil, err
	}

	return &proved, event.Dispatch(r, ProviderIdentityAccepted[U]{User: user, AuthenticatorID: shown.ID, Identity: identity.withoutSecrets(), Purpose: ssoConfirm})
}

// ssoConfirmedBy reports whether the identity confirms the step-up: it came
// back from a confirm started for this user, with this link, and when its
// freshness is reauthenticate, from a request for a new sign in, which
// completeSSO has already held to its auth_time.
func (k *Keyring[U]) ssoConfirmedBy(ctx context.Context, identity *Identity, user *U, link authenticator) bool {
	request := identity.Request
	asked := request.MaxAge != nil && *request.MaxAge == 0

	return request.Purpose == ssoConfirm &&
		request.Data["user"] == strconv.FormatInt(idOf(user), 10) &&
		request.Data["authenticator"] == link.ID &&
		(k.ssoFreshness(ctx, link, identity) != Reauthenticate || asked)
}

// ssoStartedBy reports whether the request was started by this user, who
// is still the one signed in.
func ssoStartedBy[U any](request AuthorizationRequest, user *U) bool {
	return user != nil && request.Data["user"] == strconv.FormatInt(idOf(user), 10)
}

// withoutSecrets is the identity without its request's state, nonce and
// code verifier, nor the ID token's nonce, at_hash and c_hash, nor the
// refresh token, as the PHP package's Identity::withoutSecrets().
func (i *Identity) withoutSecrets() Identity {
	kept := *i
	kept.Request = i.Request.withoutSecrets()
	kept.RefreshToken = ""
	kept.Claims = make(map[string]any, len(i.Claims))
	for key, value := range i.Claims {
		if key != "nonce" && key != "at_hash" && key != "c_hash" {
			kept.Claims[key] = value
		}
	}

	return kept
}

// beginSSO begins linking an account at the provider the user chose, as
// the PHP package's SingleSignOn::beginEnrollment(): the enrollment's
// props hold the URL to send them to, and the callback confirms it. The
// page they started from is where the callback sends them back to.
func (k *Keyring[U]) beginSSO(r *web.Request, user *U, input map[string]any) (begun, error) {
	provider, err := ssoProviderField(input, k.sso(r).names(), k.config.ssoRoutes())
	if err != nil {
		return begun{}, err
	}

	id := newEnrollmentID()
	link, err := k.startSSO(r, provider, ssoLink, k.ssoRedirectURI(r, provider), SSOStart{Data: map[string]any{
		"user":       strconv.FormatInt(idOf(user), 10),
		"enrollment": id,
		"return":     k.intendedURL(r),
	}})
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		reportSSO(r, failed)

		return begun{}, invalidOn("provider", k.ssoFailure(r, provider, ssoFailedMessage))
	}
	if err != nil {
		return begun{}, err
	}

	return begun{
		id:    id,
		props: ordered{{"provider", provider}, {"url", link}},
		state: map[string]any{"provider": provider},
	}, nil
}

// ssoProviderField is the provider the form names, as Laravel's
// required|string|in: rules read it: one configured, while the callback's
// route is there for it to send the user back to.
func ssoProviderField(input map[string]any, names []string, routed bool) (string, error) {
	refuse := func(message string) (string, error) {
		return "", &web.InputError{Fields: validation.Errors{{Field: "provider", Messages: []string{message}}}}
	}

	switch value := input["provider"].(type) {
	case nil:
		return refuse("The provider field is required.")
	case string:
		value = laravelTrimmed(value)
		if value == "" {
			return refuse("The provider field is required.")
		}
		if !routed || !slices.Contains(names, value) {
			return refuse("The selected provider is invalid.")
		}

		return value, nil
	case []any:
		if len(value) == 0 {
			return refuse("The provider field is required.")
		}
	case map[string]any:
		if len(value) == 0 {
			return refuse("The provider field is required.")
		}
	}

	return refuse("The provider field must be a string.")
}

// ssoAdding is the account the callback vouched for, as a new link, as the
// PHP package's SingleSignOn::confirmEnrollment(): named after the
// provider's label and the address it has, cut to 64 characters, with
// the provider, issuer, subject and address in its meta. Nil for an
// identity from another provider than the enrollment's.
func (k *Keyring[U]) ssoAdding(ctx context.Context, identity *Identity, kept enrollment) (*adding, error) {
	if identity.Provider != kept.text("provider") {
		return nil, nil
	}

	return k.ssoNewLink(ctx, identity)
}

// ssoNewLink is the account the identity names, as a new link: named after
// the provider's label and the address it has, cut to 64 characters, with
// the provider, issuer, subject and address in its meta.
func (k *Keyring[U]) ssoNewLink(ctx context.Context, identity *Identity) (*adding, error) {
	built, err := k.sso(ctx).provider(identity.Provider)
	if err != nil {
		return nil, err
	}

	name := built.Label()
	var email any
	if identity.Email != nil {
		name += " (" + *identity.Email + ")"
		email = *identity.Email
	}
	credential := ssoCredentialID(identity.Issuer, identity.Subject)

	return &adding{
		Factor:       "sso",
		Name:         limited(name, 64),
		Secret:       k.refreshTokenFor(identity),
		CredentialID: &credential,
		Meta: Meta{
			{Key: "provider", Value: identity.Provider},
			{Key: "issuer", Value: identity.Issuer},
			{Key: "subject", Value: identity.Subject},
			{Key: "email", Value: email},
		},
	}, nil
}
