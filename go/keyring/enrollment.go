package keyring

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"keyringauth.com/go/totp"
	"keyringauth.com/go/webauthn"
)

// Setting up a new sign-in method, as the PHP package's Enrollable factors
// and EnrollmentStore do it, always in two steps. Beginning shows the user
// what they need (an authenticator app's secret and QR code, new recovery
// codes, the options a browser makes a passkey with) and keeps what checks
// it, encrypted, with the account that began it: in the session, under
// keyring.enrollment.{factor}, and in the cache, under the session's ID, for
// when a slower request saves an older copy of the session. Confirming
// proves it works, and only then is anything stored
// (authenticator_changes.go). An enrollment is confirmed once: its ID is
// claimed on the server, in the cache, whichever copy of the session it
// comes back in.

// enrollmentKey is where enrollments are kept in the session, by factor,
// as the PHP package's EnrollmentStore::KEY.
const enrollmentKey = "keyring.enrollment"

// Messages an enrollment is refused with, as the PHP package's
// lang/en/keyring.php has them.
const (
	enrollmentExpiredMessage = "Setting this up took too long. Please start again."
	verifyEmailFirstMessage  = "Please verify your email address before adding a sign-in method."
	invalidNameMessage       = "The name has characters that aren't valid text."
	recoveryNeedsFactor      = "Recovery codes back up another second factor. Add one first, like an authenticator app or a passkey."
	keyNotAcceptedMessage    = "This key couldn't be added. Only certain security keys are accepted here, and this doesn't appear to be one of them."
)

// enrollment is a sign-in method being set up, as the PHP package's
// Enrollment::toArray() keeps it, with the account it was begun by.
type enrollment struct {
	// ID is 40 random characters, which the server remembers it by once
	// it's confirmed, so it can't be again.
	ID     string `json:"id"`
	Factor string `json:"factor"`
	// State is what checks it, kept until it's confirmed.
	State     map[string]any `json:"state"`
	ExpiresAt int64          `json:"expires_at"`
	// User is the account that began it, type:ID: what it remembers (the
	// password typed, a proof that let it past the freeze) was given by
	// them, and holds for no other.
	User string `json:"user"`
}

// text is a string the state keeps, or "".
func (e enrollment) text(key string) string {
	value, _ := e.State[key].(string)

	return value
}

// flag is whether the state keeps true under key.
func (e enrollment) flag(key string) bool {
	value, _ := e.State[key].(bool)

	return value
}

// enrollmentOwner is the account an enrollment is kept for, as the PHP
// package's EnrollmentStore::owner(): the user's type and ID.
func (k *Keyring[U]) enrollmentOwner(user *U) string {
	return k.config.AuthenticatableType + ":" + strconv.FormatInt(idOf(user), 10)
}

// enrollmentCacheKey is where the cache keeps the session's enrollment of
// the factor.
func enrollmentCacheKey(r *web.Request, factor string) string {
	sum := sha1.Sum([]byte(r.Session().ID() + "|" + factor))

	return "keyring:enrollment:" + hex.EncodeToString(sum[:])
}

// enrollmentLasts is how long the cache keeps what's about the enrollment:
// a second longer than it lasts, so its own expiry ends it.
func enrollmentLasts(ctx context.Context, kept enrollment) time.Duration {
	return time.Duration(max(kept.ExpiresAt-unixNow(ctx), 1)+1) * time.Second
}

// putEnrollment keeps the enrollment, encrypted, in place of any of its
// factor's: in the session and in the cache, as the PHP package's
// EnrollmentStore. The whole session is saved as each request ends, so a
// slower request that started before this one saves it without the
// enrollment, or with an older one. The newest of the two counts. The
// session's is for a session given a new ID meanwhile, and for a cache that
// lost it or has an older one (one per process, say, or one that failed for
// a while).
//
// The one it replaces is claimed, so it can't be confirmed when an older
// copy of the session brings it back: that would save recovery codes other
// than the ones shown last.
func putEnrollment(r *web.Request, kept enrollment) error {
	replaced, err := newestEnrollment(r, kept.Factor)
	if err != nil {
		return err
	}
	if replaced != nil {
		if _, err := claimEnrollment(r, *replaced); err != nil {
			return err
		}
	}

	encoded, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(encoded))
	if err != nil {
		return err
	}
	r.Session().Put(enrollmentKey+"."+kept.Factor, encrypted)

	return cache.Put(r, enrollmentCacheKey(r, kept.Factor), encrypted, enrollmentLasts(r, kept))
}

// newestEnrollment is what's kept of the factor's enrollment, in the cache
// or the session, whichever has the one begun last. One that can't be read
// back is nil.
func newestEnrollment(r *web.Request, factor string) (*enrollment, error) {
	payload, _, err := cache.Get[string](r, enrollmentCacheKey(r, factor))
	if err != nil {
		return nil, err
	}
	stored := openEnrollment(r, payload, factor)
	payload, _ = r.Session().Value[string](enrollmentKey + "." + factor)
	held := openEnrollment(r, payload, factor)

	if stored == nil || held != nil && held.ExpiresAt > stored.ExpiresAt {
		return held, nil
	}

	return stored, nil
}

// openEnrollment decrypts what putEnrollment kept, or is nil when it isn't
// an enrollment of the factor.
func openEnrollment(ctx context.Context, payload, factor string) *enrollment {
	if payload == "" {
		return nil
	}

	var kept enrollment
	decrypted, err := crypt.DecryptString(ctx, payload)
	if err != nil || json.Unmarshal([]byte(decrypted), &kept) != nil || kept.ID == "" || kept.Factor != factor {
		return nil
	}
	if kept.State == nil {
		kept.State = map[string]any{}
	}

	return &kept
}

// currentEnrollment is the owner's enrollment of the factor, if one is in
// progress, as the PHP package's EnrollmentStore::get(): one begun by
// another account, or that has run out, reads as gone and is forgotten, as
// does one that can't be read back.
func currentEnrollment(r *web.Request, factor, owner string) (*enrollment, error) {
	kept, err := newestEnrollment(r, factor)
	if err != nil {
		return nil, err
	}
	if kept == nil || kept.ExpiresAt < unixNow(r) || kept.User != owner {
		forgetEnrollment(r, factor)

		return nil, nil
	}

	return kept, nil
}

// forgetEnrollment forgets the factor's enrollment. The cache failing here
// is only reported: a confirmed enrollment is claimed, so what's left of it
// adds nothing, and the answer may hold recovery codes shown only once.
func forgetEnrollment(r *web.Request, factor string) {
	r.Session().Forget(enrollmentKey + "." + factor)
	if err := cache.Forget(r, enrollmentCacheKey(r, factor)); err != nil {
		laravel.Report(r, err)
	}
}

// forgetEnrollments forgets every enrollment in progress, as a new sign in
// does (the Rust crate's audit fix): whoever was signed in before began
// them. The cache's are under the session's old ID, so they're out of reach.
func forgetEnrollments(r *web.Request) {
	r.Session().Forget(enrollmentKey)
}

// claimEnrollment takes the enrollment's one confirm: true the first time,
// false after, as the PHP package's EnrollmentStore::claim(). Forgetting it
// clears the session, but a copy of the session from before (the cookie
// driver's, or one a slower request saves again) still has it, and
// confirming that would bring back a set of recovery codes that had since
// been replaced or used. So it's remembered in the cache until it would have
// run out.
func claimEnrollment(ctx context.Context, kept enrollment) (bool, error) {
	sum := sha1.Sum([]byte(kept.ID))

	return cache.Add(ctx, "keyring:enrolled:"+hex.EncodeToString(sum[:]), true, enrollmentLasts(ctx, kept))
}

// enrollable reports whether users can add the factor here: an
// authenticator app, recovery codes, passkeys while Factors.Passkeys is on,
// emailed codes while Factors.EmailCodes is, and the application's own code
// factors, and links to identity providers while Factors.SingleSignOn is
// on, which their callback confirms.
func (k *Keyring[U]) enrollable(factor string) bool {
	if k.config.isWebAuthnFactor(factor) {
		return true
	}
	switch factor {
	case "totp", "recovery":
		return true
	case "sso":
		return k.config.Factors.SingleSignOn
	case "email-code":
		// Every user has one while emailed codes sign in.
		if k.config.emailSignsIn() {
			return false
		}
	}
	_, sends := k.config.codeSettingsOf(factor)

	return sends
}

// AllowEnrollmentWhen decides who may add a sign-in method, as the PHP
// package's allowEnrollmentWhen(), in place of Keyring's own rule (see
// [Keyring.AllowsEnrollment]).
func (k *Keyring[U]) AllowEnrollmentWhen(allowed func(ctx context.Context, user *U) bool) *Keyring[U] {
	k.enrollmentGate = allowed

	return k
}

// AllowsEnrollment reports whether the user may add a sign-in method, as
// the PHP package's allowsEnrollment(): what [Keyring.AllowEnrollmentWhen]
// says, or else, with Features.EmailVerification on, whether their address
// is verified. Until it is, the account may belong to someone who
// registered the address first, and a sign-in method they added would
// outlast the real owner's password reset.
func (k *Keyring[U]) AllowsEnrollment(ctx context.Context, user *U) bool {
	if k.enrollmentGate != nil {
		return k.enrollmentGate(ctx, user)
	}

	return k.addressVerified(user)
}

// begun is what beginning an enrollment gives: what the user sees, in the
// order the PHP package's factors give it, and what's kept to check it.
type begun struct {
	props ordered
	state map[string]any
	// id is the enrollment's ID when beginning it had to know it, as
	// linking an identity provider does, to send it there; "" for a new one.
	id string
}

// beginEnrollment begins adding the factor, as each of the PHP package's
// factors' beginEnrollment() does.
func (k *Keyring[U]) beginEnrollment(r *web.Request, user *U, factor string, input map[string]any, authenticators []authenticator) (begun, error) {
	if profile, primary, ok := k.config.webAuthnProfile(factor); ok {
		return k.beginWebAuthn(r, user, profile, primary, authenticators)
	}
	switch factor {
	case "totp":
		return k.beginTotp(r, user, input)
	case "recovery":
		set, err := k.GenerateRecoveryCodes(r)
		if err != nil {
			return begun{}, err
		}

		return begun{props: ordered{{"codes", set.Codes}}, state: map[string]any{"secret": set.Secret}}, nil
	}
	if settings, ok := k.config.codeSettingsOf(factor); ok {
		return k.beginCode(r, user, settings, input)
	}
	if factor == "sso" {
		return k.beginSSO(r, user, input)
	}

	return begun{}, fmt.Errorf("keyring: there's no enrolling the %s factor", factor)
}

// beginTotp begins adding an authenticator app, as the PHP package's
// Totp::beginEnrollment(): a new secret of 32 base32 characters, the
// otpauth:// URL Google2FA writes for it (the issuer, the user's username,
// six digits every 30 seconds, the digest Factors.TotpAlgorithm names) and
// its QR code. The secret, the digest and the name the user gave now are
// kept for the confirm.
func (k *Keyring[U]) beginTotp(r *web.Request, user *U, input map[string]any) (begun, error) {
	secret := totp.NewSecret()
	algorithm := string(k.config.Factors.TotpAlgorithm)
	issuer := k.config.Factors.TotpIssuer
	if issuer == "" {
		issuer = config.From(r).App.Name
	}
	account, _ := columnText(user, k.config.Username)

	url := "otpauth://totp/" + rawURLEncode(issuer) + ":" + rawURLEncode(account) +
		"?secret=" + secret + "&issuer=" + rawURLEncode(issuer) +
		"&algorithm=" + rawURLEncode(strings.ToUpper(algorithm)) + "&digits=6&period=30"
	qr, err := qrCode(url)
	if err != nil {
		return begun{}, err
	}

	return begun{
		props: ordered{{"secret", secret}, {"algorithm", strings.ToUpper(algorithm)}, {"url", url}, {"qr", qr}},
		state: map[string]any{"secret": secret, "algorithm": algorithm, "name": nameFrom(input, "Authenticator app")},
	}, nil
}

// creationOptions are the options navigator.credentials.create() makes a
// passkey with, as webauthn-lib normalizes the PHP package's: a 32-byte
// challenge, the relying party by its ID alone (its name the ID again, as
// webauthn-lib writes it), who it's for, the algorithms the application
// takes, a discoverable key that verifies the user, no attestation, and
// every key the user has already, so the browser doesn't make a second on
// the same authenticator.
type creationOptions struct {
	Challenge              string                `json:"challenge"`
	Timeout                int64                 `json:"timeout"`
	RP                     relyingPartyEntity    `json:"rp"`
	User                   userEntity            `json:"user"`
	PubKeyCredParams       []credentialParameter `json:"pubKeyCredParams"`
	AuthenticatorSelection authenticatorCriteria `json:"authenticatorSelection"`
	Attestation            string                `json:"attestation"`
	ExcludeCredentials     []webauthn.Descriptor `json:"excludeCredentials"`
}

type relyingPartyEntity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type userEntity struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type credentialParameter struct {
	Type string `json:"type"`
	Alg  int64  `json:"alg"`
}

type authenticatorCriteria struct {
	AuthenticatorAttachment string `json:"authenticatorAttachment,omitempty"`
	RequireResidentKey      bool   `json:"requireResidentKey,omitempty"`
	UserVerification        string `json:"userVerification"`
	ResidentKey             string `json:"residentKey"`
}

// beginWebAuthn begins adding a passkey or security key, as the PHP package's
// WebAuthn::beginEnrollment(): creation options for the user, by the handle
// their keys know them by (Keyring.UserHandle), named by their username and,
// for people, their name. The options are kept as they were sent, to check
// the answer against.
func (k *Keyring[U]) beginWebAuthn(r *web.Request, user *U, profile KeyProfile, primary bool, authenticators []authenticator) (begun, error) {
	handle, err := k.UserHandle(r, user)
	if err != nil {
		return begun{}, err
	}
	name, _ := columnText(user, k.config.Username)
	display := name
	if own, ok := optionalText(user, "Name"); ok && own != "" {
		display = own
	}

	challenge := make([]byte, 32)
	// crypto/rand.Read never fails, and panics where it can't read.
	_, _ = rand.Read(challenge)

	verification := "preferred"
	if profile.RequireUserVerification {
		verification = "required"
	}
	selection := authenticatorCriteria{
		AuthenticatorAttachment: "cross-platform",
		UserVerification:        verification,
		ResidentKey:             "discouraged",
	}
	if primary {
		selection = authenticatorCriteria{
			RequireResidentKey: true,
			UserVerification:   verification,
			ResidentKey:        "required",
		}
	}
	attestation := "none"
	if profile.RequireAttestation {
		attestation = "direct"
	}
	options := creationOptions{
		Challenge:              webauthn.Encode(challenge),
		Timeout:                max(1, k.config.WebAuthn.Timeout.Milliseconds()),
		RP:                     relyingPartyEntity{ID: k.relying.ID, Name: k.relying.ID},
		User:                   userEntity{ID: webauthn.Encode(handle), Name: name, DisplayName: display},
		PubKeyCredParams:       []credentialParameter{},
		AuthenticatorSelection: selection,
		Attestation:            attestation,
		ExcludeCredentials:     []webauthn.Descriptor{},
	}
	for _, algorithm := range passkeyAlgorithms(k.config.WebAuthn) {
		if profile.RequireAttestation && webauthn.IsMLDSA(algorithm) {
			continue
		}
		options.PubKeyCredParams = append(options.PubKeyCredParams, credentialParameter{Type: "public-key", Alg: algorithm})
	}

	// Every key the user has, confirmed or not, so the browser doesn't make
	// a second one on the same authenticator.
	excluded, err := keysOf(r, accountOf(k.config, user))
	if err != nil {
		return begun{}, err
	}
	options.ExcludeCredentials = append(options.ExcludeCredentials, excluded...)

	kept, err := json.Marshal(options)
	if err != nil {
		return begun{}, err
	}

	return begun{props: ordered{{"options", options}}, state: map[string]any{"options": string(kept)}}, nil
}

// keyRow is a key of the user's.
type keyRow struct {
	CredentialID string  `db:"credential_id"`
	Transports   *string `db:"transports"`
}

// keysOf is every WebAuthn key the owner has, as descriptors for a
// browser: the rows with a public key, which only a key has. That takes in
// a key of a factor Keyring for Go doesn't have, such as a security key a
// PHP application added, and leaves out a single sign-on link, though it
// has a credential ID.
func keysOf(ctx context.Context, owner account) ([]webauthn.Descriptor, error) {
	rows, err := db.Table("keyring_authenticators").Select("credential_id", "transports").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNotNull("public_key").
		WhereNotNull("credential_id").
		OrderBy("id").
		Get[keyRow](ctx)
	if err != nil {
		return nil, err
	}

	descriptors := []webauthn.Descriptor{}
	for _, row := range rows {
		var transports []string
		if row.Transports != nil {
			_ = json.Unmarshal([]byte(*row.Transports), &transports)
		}
		descriptors = append(descriptors, webauthn.Descriptor{Type: "public-key", ID: row.CredentialID, Transports: transports})
	}

	return descriptors, nil
}

// adding is a new authenticator an enrollment confirmed, to be saved, as
// the PHP package's factors make the unsaved model.
type adding struct {
	Factor string
	Name   string
	// Secret is in plain text: it's encrypted as it's stored.
	Secret       *string
	Meta         Meta
	CredentialID *string
	PublicKey    *string
	SignCount    int64
	AAGUID       *string
	Attestation  *string
	// Transports are the ways the browser said it can reach a key, kept
	// as JSON.
	Transports *string
}

// confirmEnrollment checks that the enrollment works, as each of the PHP
// package's factors' confirmEnrollment() does: the authenticator to save,
// or nil when the proof is wrong. An error is a refusal of its own, such
// as recovery codes with nothing to back up.
func (k *Keyring[U]) confirmEnrollment(r *web.Request, factor string, kept enrollment, input map[string]any, authenticators []authenticator) (*adding, error) {
	if profile, primary, ok := k.config.webAuthnProfile(factor); ok {
		return k.confirmWebAuthn(r, factor, profile, primary, kept, input)
	}
	switch factor {
	case "totp":
		return k.confirmTotp(r, kept, input)
	case "recovery":
		// Codes are a fallback, so the first set needs a real second
		// factor to back up, or every sign in would spend one. A live set
		// can be replaced.
		managed := managedOf(authenticators)
		if !hasFactorToRecover(managed) && !hasRecoveryCodes(managed) {
			return nil, invalidOn("authenticator", recoveryNeedsFactor)
		}
		secret := kept.text("secret")

		return &adding{Factor: "recovery", Name: "Recovery codes", Secret: &secret}, nil
	}
	if settings, ok := k.config.codeSettingsOf(factor); ok {
		return k.confirmCode(r, settings, kept, input)
	}

	return nil, nil
}

// confirmTotp checks a code from the new app, as the PHP package's
// Totp::confirmEnrollment(): one for the secret, with the digest the app
// was shown even if the setting changed since, from within the window.
// The step it's from is the first the app has spent.
func (k *Keyring[U]) confirmTotp(r *web.Request, kept enrollment, input map[string]any) (*adding, error) {
	secret := kept.text("secret")
	algorithm, ok := totp.ParseAlgorithm(kept.text("algorithm"))
	key, keyed := totp.Key(secret)
	if !ok || !keyed {
		return nil, nil
	}
	code := normalizeCode(stringField(input, "code"))
	step, ok := totp.Match(key, algorithm, code, totp.Timestep(date.Now(r)), k.config.Factors.TotpWindow, 0)
	if !ok {
		return nil, nil
	}

	return &adding{
		Factor: "totp",
		Name:   nameFrom(input, kept.text("name")),
		Secret: &secret,
		Meta:   Meta{{lastTimestep, step}, {"algorithm", string(algorithm)}},
	}, nil
}

// confirmWebAuthn checks the key the browser made, as the PHP package's
// WebAuthn::confirmEnrollment(): the options are spent whether or not this
// works, in this session and on the server, so an answer that failed
// can't be tried again. The key is stored as webauthn-lib stores its
// CredentialRecord, so the PHP side signs in with it too. One already
// registered, to anyone, or with an ID longer than the column takes, is
// refused as a wrong answer.
func (k *Keyring[U]) confirmWebAuthn(r *web.Request, factor string, profile KeyProfile, primary bool, kept enrollment, input map[string]any) (*adding, error) {
	forgetEnrollment(r, factor)

	options := kept.text("options")
	spent := ""
	if options != "" {
		var err error
		if spent, err = spendChallenge(r, options, kept.ExpiresAt); err != nil {
			return nil, err
		}
	}
	// Answered before, in another copy of the session. With the session
	// kept on the server the enrollment would be gone, so say the same.
	if spent == "" {
		return nil, refusedBecause(ReasonExpired, "credential", enrollmentExpiredMessage)
	}

	var issued creationOptions
	if json.Unmarshal([]byte(spent), &issued) != nil {
		return nil, nil
	}
	creation := webauthn.Creation{
		Challenge:        issued.Challenge,
		RPID:             issued.RP.ID,
		UserVerification: issued.AuthenticatorSelection.UserVerification,
		Attestation:      profile.RequireAttestation,
		AAGUIDs:          profile.AAGUIDs,
		Now:              date.Now(r),
	}
	if profile.RequireAttestation {
		creation.Roots = k.rootsFunc(r)
	}
	for _, parameter := range issued.PubKeyCredParams {
		creation.Algorithms = append(creation.Algorithms, parameter.Alg)
	}
	handle, ok := webauthn.DecodeNoPadding(issued.User.ID)
	if !ok {
		return nil, nil
	}

	registered, err := k.relying.VerifyRegistration(credentialOf(input), creation)
	if err != nil {
		if !errors.Is(err, webauthn.ErrInvalid) {
			laravel.Report(r, err)
		}
		if profile.RequireAttestation {
			return nil, invalidOn("credential", keyNotAcceptedMessage)
		}

		return nil, nil
	}

	id := webauthn.Encode(registered.ID)
	if len(id) > 512 {
		return nil, nil
	}
	taken, err := db.Table("keyring_authenticators").Where("credential_id", "=", id).Exists(r)
	if err != nil || taken {
		return nil, err
	}

	transports := []any{}
	for _, transport := range registered.Transports {
		transports = append(transports, transport)
	}
	aaguid := formatUUID(registered.AAGUID)
	attestationType := "none"
	var trustPath any = []any{}
	var attestation *string
	if profile.RequireAttestation {
		attestationType = registered.AttestationType
		x5c := make([]any, 0, len(registered.TrustPath))
		for _, cert := range registered.TrustPath {
			x5c = append(x5c, cert)
		}
		trustPath = Meta{{Key: "x5c", Value: x5c}}
		att := registered.AttestationType
		attestation = &att
	}
	record, err := passkeyRecord{
		credentialID: registered.ID, kind: "public-key", transports: transports, attestationType: attestationType,
		trustPath: trustPath, aaguid: aaguid, publicKey: registered.PublicKey, userHandle: handle,
		counter: int64(registered.SignCount), backupEligible: &registered.BackupEligible,
		backupStatus: &registered.BackedUp, uvInitialized: &registered.UserVerified,
	}.json()
	if err != nil {
		return nil, err
	}
	listed, err := phpJSON(transports)
	if err != nil {
		return nil, err
	}

	defaultName := "Security key"
	if primary {
		defaultName = "Passkey"
	}

	return &adding{
		Factor:       factor,
		Name:         nameFrom(input, defaultName),
		CredentialID: &id,
		PublicKey:    &record,
		SignCount:    int64(registered.SignCount),
		AAGUID:       &aaguid,
		Attestation:  attestation,
		Transports:   &listed,
		Meta:         Meta{{"user_verified", registered.UserVerified}, {"backup_eligible", registered.BackupEligible}, {"backed_up", registered.BackedUp}},
	}, nil
}

// credentialOf is the posted credential, as an object or the JSON of one
// in a string, as the PHP package hands either to webauthn-lib.
func credentialOf(input map[string]any) any {
	return input["credential"]
}

// formatUUID is 16 bytes as an RFC 4122 UUID in lowercase, as Symfony's
// toRfc4122() writes an AAGUID.
func formatUUID(raw []byte) string {
	if len(raw) != 16 {
		return "00000000-0000-0000-0000-000000000000"
	}
	encoded := hex.EncodeToString(raw)

	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

// nameFrom is the name the user gave a new authenticator, or the default,
// as the PHP package's Factor::nameFrom(): text trimmed and cut to 64
// columns as Str::limit() cuts it. Anything that isn't text is no name.
func nameFrom(input map[string]any, fallback string) string {
	name, _ := input["name"].(string)
	name = strings.TrimRight(limited(laravelTrimmed(name), 64), " ")
	if name == "" {
		return fallback
	}

	return name
}

// nameError is what's wrong with a name, as the PHP package's nameRules()
// see it, read as Laravel's TrimStrings and ConvertEmptyStringsToNull hand
// it on: text of up to 64 characters that's valid UTF-8 with no NUL in it.
// nullable takes a missing name, or one left empty. present is whether
// the field was sent at all.
func nameError(input map[string]any, nullable bool) (message string, present bool) {
	value, present := input["name"]
	if !present {
		return "", false
	}
	if text, ok := value.(string); ok && laravelTrimmed(text) == "" {
		value = nil
	}

	switch value := value.(type) {
	case nil:
		if nullable {
			return "", true
		}

		return "The name field must be a string.", true
	case string:
		if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return invalidNameMessage, true
		}
		if utf8.RuneCountInString(laravelTrimmed(value)) > 64 {
			return "The name field must not be greater than 64 characters.", true
		}

		return "", true
	}

	return "The name field must be a string.", true
}

// validateConfirm refuses what confirming the factor doesn't take, as the
// PHP package's enrollmentRules() and the controller's: the factor's own
// answer (a code of up to 16 characters for an app, 32 for a code factor,
// a credential for a passkey, nothing for recovery codes), an optional
// name (none for recovery codes), and sign_out_others as Laravel's
// boolean.
func validateConfirm(cfg Config, factor string, input map[string]any) error {
	var errs validation.Errors
	add := func(field, message string) {
		errs = append(errs, validation.FieldError{Field: field, Messages: []string{message}})
	}

	var answered error
	switch {
	case cfg.isWebAuthnFactor(factor):
		answered = requiredCredential(input)
	case factor == "totp":
		answered = validAnswer(cfg, factor, input)
	}
	if _, sends := cfg.codeSettingsOf(factor); sends {
		answered = validAnswer(cfg, factor, input)
	}
	if invalid, ok := answered.(*web.InputError); ok {
		errs = append(errs, invalid.Fields...)
	}
	if factor != "recovery" {
		if message, _ := nameError(input, true); message != "" {
			add("name", message)
		}
	}
	if value, present := input["sign_out_others"]; present {
		if _, ok := booleanRule(value); !ok {
			add("sign_out_others", "The sign out others field must be true or false.")
		}
	}
	if errs != nil {
		return &web.InputError{Fields: errs}
	}

	return nil
}

// newEnrollmentID is a new enrollment's ID, 40 random characters.
func newEnrollmentID() string {
	return str.Random(40)
}

// newEnrollment is an enrollment of the factor for the owner, with the
// state given, good for EnrollmentsFor.
func (k *Keyring[U]) newEnrollment(ctx context.Context, factor, owner string, state map[string]any) enrollment {
	return enrollment{
		ID:        newEnrollmentID(),
		Factor:    factor,
		State:     state,
		ExpiresAt: unixNow(ctx) + seconds(k.config.EnrollmentsFor),
		User:      owner,
	}
}
