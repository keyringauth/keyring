package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
)

// The categories of proof, as the PHP package's Category enum keeps them.
const (
	// knowledge is something the user knows, like a password.
	knowledge = "knowledge"
	// possession is something the user has, like a phone or a security
	// key.
	possession = "possession"
	// inherence is something the user is, checked by their authenticator.
	inherence = "inherence"
	// address is something sent to an address of theirs. It isn't an
	// authenticator (NIST SP 800-63B-4 Sec. 3.1.3.1), so it never counts
	// toward a level.
	address = "address"
)

// authenticates reports whether a category is an authentication factor,
// which counts toward an assurance level, rather than a step.
func authenticates(category string) bool {
	return category != address
}

// verification is one factor a session or a sign in proved, as the PHP
// package's Verification::toArray() keeps it in the session.
type verification struct {
	Factor string `json:"factor"`
	// Authenticator is the authenticator's ID, or nil for a factor with no
	// row of its own, like the password.
	Authenticator     *string  `json:"authenticator"`
	Categories        []string `json:"categories"`
	PhishingResistant bool     `json:"phishing_resistant"`
	// At is when it was checked, in Unix seconds, which assurance levels
	// and their lapses go by.
	At          int64 `json:"at"`
	DeviceBound bool  `json:"device_bound"`
	Attested    bool  `json:"attested"`
	// AuthenticatedAt is when the user really proved it, for a factor that
	// hears of one earlier than At: a link to an identity provider whose ID
	// token says, with auth_time, that the user signed in there an hour ago
	// and was let straight through this time. Freshness goes by it, so a
	// sign in nobody typed anything for isn't a recent verification. A
	// pointer to unknownProvedAt when the factor should have heard when and
	// didn't, so it never counts as recent; nil when it's At. As the PHP
	// package's Verification::$authenticatedAt.
	AuthenticatedAt *int64 `json:"authenticated_at,omitempty"`
	// ProviderAMR and ProviderACR are what an identity provider said, with
	// "amr" and "acr" in its ID token, about how the user signed in there:
	// its claim, kept for an application that reports it on, never
	// Keyring's own. They count toward nothing.
	ProviderAMR []string `json:"provider_amr,omitempty"`
	ProviderACR *string  `json:"provider_acr,omitempty"`
	// SignsIn marks a proof that signs in without being a factor: an
	// emailed code while emailed codes sign in (EmailCodesAsSignIn). Its
	// category is address, so it counts toward no factor, and a
	// requirement for one factor of any kind takes it as that one
	// (isMetBy): it stands in for the password the inbox could reset, and
	// for nothing more. As the PHP package's Verification::$signsIn.
	SignsIn bool `json:"signs_in,omitempty"`
	// OfReplacedCodes marks a recovery code of an established set that was
	// used in this session before it made other codes, as the PHP package's
	// Verification::$ofReplacedCodes: it goes on counting for replacedCodesFor
	// seconds while the replacement set is still on the account.
	OfReplacedCodes bool `json:"of_replaced_codes,omitempty"`
}

// unknownProvedAt is the AuthenticatedAt of a verification whose factor
// should have heard when the user proved it and didn't, as the PHP
// package's Verification::UNKNOWN: it still counts toward the session's
// level from At, and never toward a fresh verification.
const unknownProvedAt int64 = 0

// replacedCodesFor is how many seconds a recovery code of a replaced set
// goes on counting, as the PHP package's Verification::REPLACED_FOR.
const replacedCodesFor int64 = 900

// isOf reports whether v is a verification of a: by ID for stored
// authenticators, or by factor for virtual ones like the password, as the
// PHP package's Verification::isOf().
func (v verification) isOf(a authenticator) bool {
	if v.Authenticator == nil {
		return v.Factor == a.Factor
	}

	return !a.virtual && *v.Authenticator == a.ID
}

// provedAtIfKnown returns when the user really proved v, or nil when that
// time is unknown (unknownProvedAt), as the PHP package's
// Verification::provedAtIfKnown().
func (v verification) provedAtIfKnown() *int64 {
	at := v.provedAt()
	if at == unknownProvedAt {
		return nil
	}

	return &at
}

// passwordProof is the password, proved now.
func passwordProof(ctx context.Context) verification {
	return verification{Factor: "password", Categories: []string{knowledge}, At: unixNow(ctx)}
}

// requirement is what a sign in or a session has to prove, as the PHP
// package's Requirement, kept as its toArray() keeps it.
type requirement struct {
	Factors                      int      `json:"factors"`
	Steps                        int      `json:"steps,omitempty"`
	Categories                   []string `json:"categories"`
	PhishingResistant            bool     `json:"phishing_resistant"`
	DeviceBound                  bool     `json:"device_bound,omitempty"`
	AttestedKey                  bool     `json:"attested_key,omitempty"`
	IfEnrolled                   bool     `json:"if_enrolled"`
	NoDowngrade                  bool     `json:"no_downgrade,omitempty"`
	DowngradeExceptions          []string `json:"downgrade_exceptions,omitempty"`
	PhishingResistanceExceptions []string `json:"phishing_resistance_exceptions,omitempty"`
	AcceptsRecoveryCodes         bool     `json:"accepts_recovery_codes"`
	Fresh                        bool     `json:"fresh,omitempty"`
}

// aal1 asks for one factor of any kind.
func aal1() requirement {
	return requirement{Factors: 1, Categories: []string{}, DowngradeExceptions: []string{}, PhishingResistanceExceptions: []string{}, AcceptsRecoveryCodes: true}
}

// aal2 asks for two kinds of factor, one of them something the user has.
func aal2() requirement {
	r := aal1()
	r.Factors, r.Categories = 2, []string{possession}

	return r
}

// aal3 asks for AAL2 with an attested, device-bound key that resists
// phishing.
func aal3() requirement {
	r := aal2()
	r.PhishingResistant, r.DeviceBound, r.AttestedKey = true, true, true

	return r
}

// ifEnrolled asks for it only as far as the user's authenticators can meet
// it.
func (r requirement) ifEnrolled() requirement {
	r.IfEnrolled = true

	return r
}

// isMetBy reports whether the verifications meet the requirement.
func (r requirement) isMetBy(verifications []verification) bool {
	verifications = r.counted(verifications)
	verified := categoriesIn(verifications)

	return r.factorsIn(verifications, verified) >= r.Factors &&
		len(verified) >= r.Steps &&
		!slices.ContainsFunc(r.Categories, func(category string) bool { return !slices.Contains(verified, category) }) &&
		(!r.PhishingResistant || r.hasPhishingResistant(verifications)) &&
		(!r.DeviceBound || r.hasDeviceBoundKey(verifications))
}

// limitedTo is the requirement brought down to what the provable
// verifications could meet, as the PHP package's limitedTo(): no more
// factors or steps than they cover, and only the categories they have. An
// emailed code that signs in stands in for a password, never for a factor
// of another kind the user has.
func (r requirement) limitedTo(provable []verification) requirement {
	// What signs in without being a factor is never planned for: it stands
	// in for the one factor the user signs in with, and asks nothing more
	// of anyone.
	signsIn := slices.ContainsFunc(r.recent(provable), func(v verification) bool { return v.SignsIn })
	provable = slices.DeleteFunc(slices.Clone(r.recent(provable)), func(v verification) bool { return v.SignsIn })
	limited := r
	limited.PhishingResistant = r.PhishingResistant && slices.ContainsFunc(provable, func(v verification) bool { return v.PhishingResistant })
	limited.DeviceBound = r.DeviceBound && slices.ContainsFunc(provable, func(v verification) bool { return v.PhishingResistant && v.DeviceBound })
	attested := aal2()
	attested.PhishingResistant, attested.DeviceBound, attested.AttestedKey = true, true, true
	limited.AttestedKey = r.AttestedKey && attested.isMetBy(provable)

	categories := categoriesIn(limited.counted(provable))
	factors := max(1, min(max(r.Factors, 2), len(authenticating(categories))))
	steps := min(max(r.Steps, r.Factors, 2), len(categories))

	limited.Factors = factors
	limited.Steps = 0
	if steps > factors {
		limited.Steps = steps
	}
	limited.Categories = []string{}
	for _, category := range r.Categories {
		if slices.Contains(categories, category) {
			limited.Categories = append(limited.Categories, category)
		}
	}

	// It stands in only for a password, which the inbox could reset. A user
	// whose one factor is something else (an authenticator app) gives that
	// factor beside it.
	if signsIn && factors == 1 && !slices.Contains(categories, knowledge) {
		for _, category := range authenticating(categories) {
			if !slices.Contains(limited.Categories, category) {
				limited.Categories = append(limited.Categories, category)
			}
		}
	}

	return limited
}

func (r requirement) counted(verifications []verification) []verification {
	verifications = r.recent(verifications)
	if !r.AttestedKey {
		return verifications
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool {
		return !(v.PhishingResistant && v.DeviceBound && v.Attested) && !r.standsIn(v) && slices.Contains(v.Categories, possession)
	})
}

// recent is the verifications whose time is known, when the requirement
// asks for a fresh proof, as the PHP package's Requirement::freshlyProved()
// reads provedAtIfKnown(): not a link to an identity provider whose sign
// ins are never fresh.
func (r requirement) recent(verifications []verification) []verification {
	if !r.Fresh {
		return verifications
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool { return v.provedAt() == unknownProvedAt })
}

func (r requirement) standsIn(v verification) bool {
	return len(v.Categories) > 0 && slices.Contains(r.PhishingResistanceExceptions, v.Factor)
}

func (r requirement) hasPhishingResistant(verifications []verification) bool {
	return slices.ContainsFunc(verifications, func(v verification) bool { return v.PhishingResistant || r.standsIn(v) })
}

func (r requirement) hasDeviceBoundKey(verifications []verification) bool {
	return slices.ContainsFunc(verifications, func(v verification) bool { return v.PhishingResistant && v.DeviceBound || r.standsIn(v) })
}

// factorsIn is how many factors the verifications prove, as the PHP
// package's Requirement::factorsIn(): their authenticating categories, or,
// when they prove none and one factor is all that's asked, one for a proof
// that signs in without being a factor (verification.SignsIn). NIST doesn't
// take an emailed code as an authenticator, so beside a factor it adds
// nothing, and alone it's AAL1.
func (r requirement) factorsIn(verifications []verification, verified []string) int {
	factors := len(authenticating(verified))
	if factors == 0 && r.Factors == 1 && slices.ContainsFunc(verifications, func(v verification) bool { return v.SignsIn }) {
		return 1
	}

	return factors
}

// categoriesIn is the kinds of proof the verifications cover, each once.
func categoriesIn(verifications []verification) []string {
	var categories []string
	for _, v := range verifications {
		for _, category := range v.Categories {
			if !slices.Contains(categories, category) {
				categories = append(categories, category)
			}
		}
	}

	return categories
}

func authenticating(categories []string) []string {
	return slices.DeleteFunc(slices.Clone(categories), func(category string) bool { return !authenticates(category) })
}

// assuranceOf is the assurance level the verifications reach, as the PHP
// package's Assurance::of(): AAL3 for an attested key that resists phishing
// with a second factor, AAL2 for two kinds of factor one of them something
// the user has, AAL1 for anything less that proved something, else 0.
func assuranceOf(verifications []verification) int {
	switch {
	case aal3().isMetBy(verifications):
		return 3
	case aal2().isMetBy(verifications):
		return 2
	case aal1().isMetBy(verifications):
		return 1
	}

	return 0
}

// authenticator is one of the user's confirmed sign-in methods, as
// keyring_authenticators keeps it, or the password, which has no row.
type authenticator struct {
	ID        string     `db:"id"`
	Factor    string     `db:"factor"`
	Name      string     `db:"name"`
	Meta      *string    `db:"meta"`
	CreatedAt *time.Time `db:"created_at"`
	// LastUsedAt is when it last proved something, for a page that lists
	// the user's sign-in methods.
	LastUsedAt *time.Time `db:"last_used_at"`
	// IsDefault is whether the user chose it as the one offered first.
	IsDefault bool `db:"is_default"`
	// virtual is whether it has no row of its own, as the password.
	virtual bool
	// CredentialID is a WebAuthn key's credential ID, base64url without
	// padding, Transports the JSON list of the ways the browser said it can
	// reach it, and Attestation the verified attestation type (such as
	// "basic") kept when enrolled under a factor requiring attestation. Nil
	// for any other factor.
	CredentialID *string `db:"credential_id"`
	Transports   *string `db:"transports"`
	Attestation  *string `db:"attestation"`
	// remaining is how many codes a set of recovery codes has left, and
	// codeUsed whether one of them has been used, read from its secret and
	// meta as it's loaded. Nothing for any other factor.
	remaining int
	codeUsed  bool
	// isKey is whether this authenticator belongs to an enabled WebAuthn key
	// factor (passkey, security-key, or custom WebAuthn.Keys).
	isKey bool
	// verifiesUser is whether a WebAuthn key counts as something the user is
	// as well as something they have, as the PHP package's WebAuthn
	// categories(): when the factor asks the key to verify the user, or
	// the key did when it was added. Read as it's loaded.
	verifiesUser bool
	// attested is whether this key counts as attested right now: its factor
	// requires attestation and its stored attestation column is non-empty.
	attested bool
	// unknown is whether it's of a factor this application doesn't have:
	// one Keyring for Go can't check yet, passkeys or emailed codes turned
	// off, or a code factor the application doesn't have.
	unknown bool
	// proves is what its factor proves, as the application has the factor,
	// read as it's loaded: nil reads it from factorCategories.
	proves []string
	// sendsCodes is whether its factor sends codes (codes.go), read as
	// it's loaded.
	sendsCodes bool
	// hint is how an emailed code's sign-in method shows the address it
	// goes to (Keyring.hinted), or "".
	hint string
	// signsIn is whether its proof signs in without being a factor: the
	// emailed code every user has while emailed codes sign in.
	signsIn bool
	// freshness is how much a link to an identity provider counts toward a
	// fresh verification: its provider's, read as it's loaded, or "" when
	// that provider isn't configured or can't be built, as the PHP
	// package's SingleSignOn::freshnessOf() reads it.
	freshness SSOFreshness
	// ssoProvider is the configured provider name resolved for a link by
	// SSO.nameOf(meta.provider, meta.issuer, false), and ssoMayHaveProvider
	// whether SSO.nameOf(..., true) != "" (for what an account counts on).
	ssoProvider        string
	ssoMayHaveProvider bool
}

// isWebAuthnKey reports whether a belongs to an enabled WebAuthn key factor.
func (a authenticator) isWebAuthnKey() bool {
	return !a.unknown && (a.isKey || a.Factor == "passkey" || a.Factor == "security-key")
}

// categories is what verifying it proves, as the PHP package's factors'
// categories(): a set of recovery codes that's used up proves nothing,
// so it isn't offered, nor counted as a factor. An authenticator of a
// factor this application doesn't have proves nothing either.
func (a authenticator) categories() []string {
	if a.unknown {
		return []string{}
	}
	if a.Factor == "recovery" && a.remaining == 0 {
		return []string{}
	}
	if a.isWebAuthnKey() && !a.verifiesUser {
		return []string{possession}
	}

	return slices.Clone(a.baseCategories())
}

// baseCategories is what its factor proves, before what's particular to
// it (a used-up set of recovery codes, a passkey that doesn't verify the
// user). An authenticator of a factor this application doesn't have proves
// nothing.
func (a authenticator) baseCategories() []string {
	if a.unknown {
		return nil
	}
	if a.proves != nil {
		return a.proves
	}

	return factorCategories[a.Factor]
}

// bringsItsOwnAddress reports whether it's a step to an address of its
// own, as the PHP package's AddressStep::bringsItsOwnAddress(), rather than
// to the account's own address as an emailed code is: a code by text
// message to a number given as it was added, say. Whoever adds one chooses
// where its proof goes, so it's guarded as a factor is, though it never
// counts as one: adding it takes the password where adding a factor would,
// and it isn't asked for until it's established. Any step to an address
// but Keyring's own emailed code is taken to be one: Keyring can't tell
// where a factor sends its codes.
func (a authenticator) bringsItsOwnAddress() bool {
	return a.Factor != "email-code" && slices.Contains(a.baseCategories(), address)
}

// factorCategories are what each of Keyring for Go's own factors proves,
// besides the code factors (Config.categoriesOf). A factor it doesn't know
// can't be checked, so an account with one is refused rather than let in on
// less (the PHP package's DetermineRequirement).
var factorCategories = map[string][]string{
	"password": {knowledge},
	"totp":     {possession},
	"recovery": {possession},
	// A passkey that verified the user; one that didn't is possession
	// alone (authenticator.categories).
	"passkey": {possession, inherence},
	// A link to an identity provider stands in for the password, so it's
	// the same kind of proof, while Factors.SingleSignOn is on.
	"sso": {knowledge},
}

// errAuthenticatableType is returned when keyring_authenticators has rows
// for the user under another type than [Config.AuthenticatableType].
var errAuthenticatableType = errors.New("keyring: keyring_authenticators has rows for the user under another authenticatable_type than Config.AuthenticatableType")

// storedAuthenticator is a keyring_authenticators row as
// loadAuthenticators reads it.
type storedAuthenticator struct {
	authenticator
	Type        string     `db:"authenticatable_type"`
	ConfirmedAt *time.Time `db:"confirmed_at"`
	Secret      *string    `db:"secret"`
}

// loadAuthenticators returns the user's confirmed authenticators, with the
// password first when the user has one, read as cfg has the factors.
//
// It fails closed, as the Rust crate's: rows for this user's ID under any
// type but [Config.AuthenticatableType] mean the setting doesn't match what
// the PHP side writes, and reading none would sign a user with a second
// factor in on the password alone.
func loadAuthenticators(ctx context.Context, cfg Config, owner account, hasPassword bool) ([]authenticator, error) {
	return loadStored(ctx, cfg, owner, hasPassword, true)
}

// loadUnconfirmed is the user's unconfirmed authenticators, which nothing
// signs in with or counts, read as loadAuthenticators reads the confirmed
// ones, for a forced removal to take away too.
func loadUnconfirmed(ctx context.Context, cfg Config, owner account) ([]authenticator, error) {
	return loadStored(ctx, cfg, owner, false, false)
}

// loadAllStored returns every row the user has in keyring_authenticators,
// confirmed or unconfirmed and including dormant email-code rows when
// emailed codes sign in, for forced removal to take away too.
func loadAllStored(ctx context.Context, cfg Config, owner account) ([]authenticator, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "factor", "name", "meta", "created_at", "last_used_at", "is_default", "confirmed_at", "secret", "credential_id", "transports", "attestation").
		Where("authenticatable_id", "=", owner.id).
		OrderBy("id").
		Get[storedAuthenticator](ctx)
	if err != nil {
		return nil, err
	}

	var stored []authenticator
	for _, row := range rows {
		if row.Type != owner.kind {
			return nil, fmt.Errorf("%w: user %d has them under %q, but it's set to %q. Set it to the morph class the PHP package writes for this user model, or the user's second factor would be skipped", errAuthenticatableType, owner.id, row.Type, owner.kind)
		}
		stored = append(stored, row.read(ctx, cfg))
	}

	return stored, nil
}

func loadStored(ctx context.Context, cfg Config, owner account, hasPassword, confirmed bool) ([]authenticator, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "factor", "name", "meta", "created_at", "last_used_at", "is_default", "confirmed_at", "secret", "credential_id", "transports", "attestation").
		Where("authenticatable_id", "=", owner.id).
		OrderBy("id").
		Get[storedAuthenticator](ctx)
	if err != nil {
		return nil, err
	}

	var stored []authenticator
	if hasPassword {
		// Dated only when it's a first one set from a session, which
		// isn't established until it's had a while, as the PHP package's
		// UserKeyring::datePassword() reads it.
		setAt, err := passwordSetAt(ctx, owner)
		if err != nil {
			return nil, err
		}
		stored = append(stored, authenticator{ID: "password", Factor: "password", Name: "Password", CreatedAt: setAt, virtual: true})
	}
	// Every user's while emailed codes sign in, with no row of its own, as
	// the PHP package's EmailCode::asSignIn() gives each user a virtual
	// one: it goes to the address the account has.
	signsIn := cfg.emailSignsIn()
	if signsIn && confirmed {
		stored = append(stored, emailSignInAuthenticator())
	}
	for _, row := range rows {
		if row.Type != owner.kind {
			return nil, fmt.Errorf("%w: user %d has them under %q, but it's set to %q. Set it to the morph class the PHP package writes for this user model, or the user's second factor would be skipped", errAuthenticatableType, owner.id, row.Type, owner.kind)
		}
		// Rows added while emailed codes were a step count for nothing
		// while they sign in: every user has the one above.
		if signsIn && row.Factor == "email-code" {
			continue
		}
		if (row.ConfirmedAt != nil) == confirmed {
			stored = append(stored, row.read(ctx, cfg))
		}
	}

	return stored, nil
}

// emailSignInAuthenticator is the emailed code every user signs in with
// while emailed codes sign in ([EmailCodesAsSignIn]): proof of the
// address, never a factor, which a requirement for one factor of any kind
// takes as that one (verification.SignsIn).
func emailSignInAuthenticator() authenticator {
	return authenticator{ID: "email-code", Factor: "email-code", Name: "Email", virtual: true, proves: []string{address}, sendsCodes: true, signsIn: true}
}

// read is the row as an authenticator, with what's read from its secret
// and meta as it's loaded. Only a set of recovery codes' secret is read:
// what's left of it is what the challenge shows, and whether it proves
// anything. The other secrets aren't decrypted until they're checked.
func (row storedAuthenticator) read(ctx context.Context, cfg Config) authenticator {
	if row.Factor == "recovery" {
		row.remaining = len(recoveryHashes(ctx, row.Secret))
		row.codeUsed = metaValue(row.Meta, recoveryUsedAt) != nil
	}
	if profile, _, ok := cfg.webAuthnProfile(row.Factor); ok {
		row.isKey = true
		row.verifiesUser = profile.RequireUserVerification || metaValue(row.Meta, "user_verified") == true
		row.attested = profile.RequireAttestation && row.Attestation != nil && strings.TrimSpace(*row.Attestation) != ""
	}
	proves, known := cfg.categoriesOf(row.Factor)
	row.unknown = !known
	if known {
		row.proves = slices.Clone(proves)
	}
	_, row.sendsCodes = cfg.codeSettingsOf(row.Factor)
	if row.Factor == "sso" && known {
		sso := cfg.SSO.forContext(ctx)
		provider, _ := metaValue(row.Meta, "provider").(string)
		var issuer *string
		if raw, ok := metaValue(row.Meta, "issuer").(string); ok {
			issuer = &raw
		}
		row.ssoProvider = sso.nameOf(provider, issuer, false)
		row.ssoMayHaveProvider = sso.nameOf(provider, issuer, true) != ""
		row.freshness = sso.freshnessOf(row.ssoProvider)
	}

	return row.authenticator
}

// unregistered is the factors of the authenticators that Keyring for Go
// can't check yet, or that the application has turned off.
func unregistered(authenticators []authenticator) []string {
	var factors []string
	for _, a := range authenticators {
		if a.unknown && !slices.Contains(factors, a.Factor) {
			factors = append(factors, a.Factor)
		}
	}

	return factors
}

// wouldProve is what verifying the authenticator would prove, now.
func (a authenticator) wouldProve(now int64) verification {
	v := verification{Factor: a.Factor, Categories: a.categories(), At: now, SignsIn: a.signsIn}
	if a.isWebAuthnKey() {
		// Bound to the origin by the browser, so phishing resistant, and
		// unable to leave its device when it said it may not sync.
		// Unknown counts as synced. Attested only when the factor requires
		// attestation and the key was enrolled with a verified attestation.
		v.PhishingResistant = true
		v.DeviceBound = metaValue(a.Meta, "backup_eligible") == false
		v.Attested = a.attested
	}
	if !a.virtual {
		id := a.ID
		v.Authenticator = &id
	}
	// A link whose sign ins are never fresh proves a time nobody knows, as
	// the PHP package's SingleSignOn::wouldProve(); one whose provider the
	// app no longer has (or can't build) proves nothing at all, as
	// UserKeyring::wouldProve().
	if a.Factor == "sso" {
		switch {
		case !a.hasProvider():
			unknown := unknownProvedAt
			v.Categories = []string{}
			v.AuthenticatedAt = &unknown
		case a.freshness == SSONever:
			unknown := unknownProvedAt
			v.AuthenticatedAt = &unknown
		}
	}

	return v
}

// hasProvider reports whether a link's identity provider is configured and
// can be built, as the PHP package's SingleSignOn::hasProvider().
func (a authenticator) hasProvider() bool {
	return a.Factor == "sso" && !a.unknown && a.freshness != ""
}

// startsSignIn reports whether this authenticator can start a sign in on
// its own, as the PHP package's UserKeyring::startsSignIn(): not an
// account at an identity provider the app no longer has or can't build.
func (a authenticator) startsSignIn() bool {
	if a.unknown {
		return false
	}
	if a.Factor == "sso" {
		return a.hasProvider()
	}

	return startsSignIn(a.Factor) || (a.virtual && a.Factor == "email-code")
}

// isWayIn reports whether the account has this as a way in, also when its
// identity provider can't be built just now or might still be configured
// (ssoMayHaveProvider), as the PHP package's UserKeyring::isWayIn().
func (a authenticator) isWayIn() bool {
	return a.startsSignIn() || (a.Factor == "sso" && !a.unknown && a.ssoMayHaveProvider)
}

// presentedProvider is the configured provider name for a link, falling
// back to what its meta keeps, as the PHP package's SingleSignOn::present().
func (a authenticator) presentedProvider() any {
	if a.ssoProvider != "" {
		return a.ssoProvider
	}

	return metaValue(a.Meta, "provider")
}

// confirms reports whether the confirm page can offer a link to an
// identity provider, as the PHP package's SingleSignOn::confirms(): its
// provider is configured and can be built.
func (a authenticator) confirms() bool {
	return a.hasProvider()
}

// answers reports whether a challenge (purposeLogin) or a step-up
// (purposeConfirm) could ask for the authenticator, as the PHP package's
// UserKeyring::answers(): anything but a link to an identity provider or a
// primary factor of the application's own, whose proof is who it
// identified, except that a step-up can send the user back to the
// provider of a link it confirms with.
func (a authenticator) answers(purpose string) bool {
	return answersChallenges(a.Factor) || purpose == purposeConfirm && a.confirms()
}

// answering is the authenticators a page for the purpose could ask for.
func answering(authenticators []authenticator, purpose string) []authenticator {
	return slices.DeleteFunc(slices.Clone(authenticators), func(a authenticator) bool { return !a.answers(purpose) })
}

// freshlyProvable is the authenticators without what can never count
// toward a fresh verification, as the PHP package's
// UserKeyring::freshlyProvable(): a link whose sign ins are never fresh.
func freshlyProvable(ctx context.Context, authenticators []authenticator) []authenticator {
	now := unixNow(ctx)

	return slices.DeleteFunc(slices.Clone(authenticators), func(a authenticator) bool {
		return a.wouldProve(now).provedAt() == unknownProvedAt
	})
}

// isFactor reports whether it's a stored factor, rather than the password,
// recovery codes or a step like an emailed code.
func (a authenticator) isFactor() bool {
	return !a.virtual && a.Factor != "recovery" && len(authenticating(a.baseCategories())) > 0
}

// isEstablished reports whether the account has had the authenticator long
// enough to count on it, as the PHP package's UserKeyring::isEstablished():
// a factor or recovery codes must be older than EstablishedAfter, unless
// its time isn't known. The password is looked at the same way, dated
// only when it's an account's first password set from a session, by
// keyring_sign_in_changes' password_set_at (datePassword), and undated,
// so established, otherwise. So is a step to an address of its own
// (bringsItsOwnAddress), which a copy of a session could have added.
func (a authenticator) isEstablished(ctx context.Context, after time.Duration) bool {
	if !a.isFactor() && a.Factor != "recovery" && a.Factor != "password" && !a.bringsItsOwnAddress() {
		return true
	}

	return a.CreatedAt == nil || !a.CreatedAt.After(date.Now(ctx).Add(-after))
}

// addedWithoutPassword reports whether its meta says it was added without
// the password being typed for it.
func (a authenticator) addedWithoutPassword() bool {
	return metaValue(a.Meta, "added_without_password") == true
}

// metaValue is a key of an authenticator's meta, or nil when it has none,
// or the meta isn't a JSON object.
func metaValue(meta *string, key string) any {
	if meta == nil {
		return nil
	}

	var decoded map[string]any
	if json.Unmarshal([]byte(*meta), &decoded) != nil {
		return nil
	}

	return decoded[key]
}

// provableNow is what verifying the authenticator would prove, as far as
// the account can count on it yet, as the PHP package's
// UserKeyring::provableNow() and the Rust crate's provable_now: one that
// isn't established is a factor and nothing more, never phishing
// resistant, device bound or attested.
func (a authenticator) provableNow(ctx context.Context, cfg Config, now int64) verification {
	v := a.wouldProve(now)
	if !a.isEstablished(ctx, cfg.EstablishedAfter) {
		v.PhishingResistant, v.DeviceBound, v.Attested = false, false, false
	}

	return v
}

// reachable is the requirement brought down to what the user's
// authenticators can meet, as the PHP package's UserKeyring::reachable():
// recovery codes don't count, as they stand in for a factor that's lost,
// nor does a factor the account hasn't had long enough to count on, unless
// it was added with the password typed for it while the account had no
// other second factor it counts on, and then only as a factor
// (provableNow): a new key doesn't raise what's asked to phishing
// resistance it alone could meet.
func reachable(ctx context.Context, cfg Config, required requirement, authenticators []authenticator) requirement {
	var keyring []authenticator
	for _, a := range authenticators {
		if a.Factor != "recovery" {
			keyring = append(keyring, a)
		}
	}

	// Adding a factor takes the password, typed for it, while the account
	// has a password it counts on and no second factor it counts on, so
	// one added then is vouched for.
	now := unixNow(ctx)
	hasPassword := false
	var established []verification
	for _, a := range keyring {
		if a.isEstablished(ctx, cfg.EstablishedAfter) {
			hasPassword = hasPassword || a.Factor == "password"
			established = append(established, a.wouldProve(now))
		}
	}
	vouched := hasPassword && !aal2().isMetBy(established)

	var provable []verification
	for _, a := range keyring {
		if a.isEstablished(ctx, cfg.EstablishedAfter) || vouched && !a.addedWithoutPassword() {
			provable = append(provable, a.provableNow(ctx, cfg, now))
		}
	}

	// Whether the user can meet it in full goes by their factors alone: an
	// emailed code that signs in would count as a step there, and asking
	// for it beside them. It's still left to limitedTo, which takes it in
	// place of the one factor it stands in for.
	withoutSignIn := slices.DeleteFunc(slices.Clone(provable), func(v verification) bool { return v.SignsIn })
	if required.isMetBy(withoutSignIn) {
		return required
	}

	return required.limitedTo(provable)
}

// forLevel is the requirement an assurance level is defined by, as the PHP
// package's Requirement::for(): AAL1 for none or 1.
func forLevel(level int) requirement {
	switch level {
	case 2:
		return aal2()
	case 3:
		return aal3()
	}

	return aal1()
}

// including asks for these categories too.
func (r requirement) including(categories ...string) requirement {
	r.Categories = union(r.Categories, categories)

	return r
}

// phishingResistant asks for a phishing-resistant verification, a passkey
// or a security key, among what was proved.
func (r requirement) phishingResistant() requirement {
	r.PhishingResistant = true

	return r
}

// deviceBound asks for a phishing-resistant key that can't leave its
// device, attested or not.
func (r requirement) deviceBound() requirement {
	r.PhishingResistant, r.DeviceBound = true, true

	return r
}

// acceptingInstead takes these factors in place of the key it asks for:
// recovery codes, for someone whose key is lost.
func (r requirement) acceptingInstead(factors []string) requirement {
	r.PhishingResistanceExceptions = slices.Clone(factors)

	return r
}

// withoutRecoveryCodes refuses recovery codes, for a confirm that doesn't
// know what the user was doing: a code spent on it might not get them
// there.
func (r requirement) withoutRecoveryCodes() requirement {
	r.AcceptsRecoveryCodes = false

	return r
}

// freshlyProved counts only verifications that say when they were proved,
// for a fresh verification.
func (r requirement) freshlyProved() requirement {
	r.Fresh = true

	return r
}

// atLeast is the stricter of two requirements, as the PHP package's
// atLeast().
func (r requirement) atLeast(other requirement) requirement {
	stricter := r
	stricter.Factors = max(r.Factors, other.Factors)
	stricter.Steps = max(r.Steps, other.Steps)
	stricter.Categories = union(r.Categories, other.Categories)
	stricter.PhishingResistant = r.PhishingResistant || other.PhishingResistant
	stricter.DeviceBound = r.DeviceBound || other.DeviceBound
	stricter.AttestedKey = r.AttestedKey || other.AttestedKey
	stricter.NoDowngrade = r.NoDowngrade || other.NoDowngrade

	switch {
	case r.NoDowngrade && other.NoDowngrade:
		stricter.DowngradeExceptions = intersection(r.DowngradeExceptions, other.DowngradeExceptions)
	case r.NoDowngrade:
		stricter.DowngradeExceptions = slices.Clone(r.DowngradeExceptions)
	default:
		stricter.DowngradeExceptions = slices.Clone(other.DowngradeExceptions)
	}

	switch {
	case r.PhishingResistant && other.PhishingResistant:
		stricter.PhishingResistanceExceptions = intersection(r.PhishingResistanceExceptions, other.PhishingResistanceExceptions)
	case r.PhishingResistant:
		stricter.PhishingResistanceExceptions = slices.Clone(r.PhishingResistanceExceptions)
	default:
		stricter.PhishingResistanceExceptions = slices.Clone(other.PhishingResistanceExceptions)
	}

	stricter.AcceptsRecoveryCodes = r.AcceptsRecoveryCodes && other.AcceptsRecoveryCodes
	stricter.Fresh = r.Fresh || other.Fresh

	return stricter
}

// wouldProgress reports whether a further verification like next would
// bring the verifications closer to meeting the requirement, as the PHP
// package's wouldProgress(): what a challenge or a confirm offers.
func (r requirement) wouldProgress(verifications []verification, next verification) bool {
	if len(r.counted([]verification{next})) == 0 {
		return false
	}

	// A sign in that isn't a factor helps only where it would be the one
	// factor asked for.
	if next.SignsIn && !r.isMetBy(verifications) && r.isMetBy(append(slices.Clone(verifications), next)) {
		return true
	}

	verifications = r.counted(verifications)
	verified := categoriesIn(verifications)
	var added []string
	for _, category := range next.Categories {
		if !slices.Contains(verified, category) {
			added = append(added, category)
		}
	}

	if r.DeviceBound && !r.hasDeviceBoundKey(verifications) {
		return r.hasDeviceBoundKey([]verification{next})
	}
	if r.PhishingResistant && !r.hasPhishingResistant(verifications) {
		return r.hasPhishingResistant([]verification{next})
	}
	if len(added) == 0 {
		return false
	}

	for _, required := range r.Categories {
		if !slices.Contains(verified, required) && slices.Contains(added, required) {
			return true
		}
	}

	// Only offered if the requirement can still be met afterwards: the
	// categories still missing must fit in the slots that remain.
	factors := authenticating(verified)
	after := append(slices.Clone(factors), authenticating(added)...)
	missing := 0
	for _, category := range r.Categories {
		if authenticates(category) && !slices.Contains(after, category) {
			missing++
		}
	}
	if len(after) > len(factors) && len(factors) < r.Factors && missing <= max(0, r.Factors-len(after)) {
		return true
	}

	// A step of any kind helps once the factors still to come won't cover
	// the steps asked for.
	return len(verified)+max(0, r.Factors-len(factors)) < r.Steps
}

// same reports whether two requirements ask the same, as the PHP package
// compares their toArray().
func (r requirement) same(other requirement) bool {
	a, errA := json.Marshal(r)
	b, errB := json.Marshal(other)

	return errA == nil && errB == nil && string(a) == string(b)
}

// union is a's items, then b's that a hasn't, each once.
func union(a, b []string) []string {
	joined := []string{}
	for _, item := range append(slices.Clone(a), b...) {
		if !slices.Contains(joined, item) {
			joined = append(joined, item)
		}
	}

	return joined
}

// intersection is a's items that b has too, in a's order, as PHP's
// array_intersect() keeps them.
func intersection(a, b []string) []string {
	kept := []string{}
	for _, item := range a {
		if slices.Contains(b, item) {
			kept = append(kept, item)
		}
	}

	return kept
}

// passwordSetAt is when the owner's first password was set from a session,
// or nil when it wasn't, or a reset has proved it since (datePassword).
func passwordSetAt(ctx context.Context, owner account) (*time.Time, error) {
	at, err := signInChangesOf(owner).Value[*time.Time](ctx, "password_set_at")
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return nil, nil
	}

	return at, err
}
