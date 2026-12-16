package keyring

import (
	"context"
	"slices"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/web"
)

// Policies: what a user must prove to sign in, as the PHP package's
// Keyring::require() takes a closure of the user and the Attempt. Without
// one, every sign in is asked AAL2.Requirement().IfEnrolled(), the PHP package's
// default: a second factor once the user has one.
//
//	keyring.New[models.User]().Require(func(ctx context.Context, user *models.User, attempt keyring.Attempt) keyring.Requirement {
//		switch {
//		case user.IsAdmin:
//			return keyring.AAL2.Requirement().PhishingResistant()
//		case attempt.Device() != nil && attempt.Device().IsTrusted(ctx):
//			return keyring.AAL1.Requirement()
//		}
//
//		// An unknown device lands here, so keep this the strictest
//		// answer you want for an attempt Keyring knows nothing about.
//		return keyring.AAL2.Requirement().IfEnrolled()
//	})
//
// A sign in asks it once per factor proved, after the proof, as the PHP
// package's DetermineRequirement step does, so the challenge page offers
// what the last answer decided. It also has to cope with an attempt
// Keyring knows nothing about: removing a sign-in method asks it about
// one, to check what's left, and a fresh verification
// ([RequireFreshVerification]) asks it twice, about this browser and about
// one nothing is known of, the stricter answer standing, so a trusted
// device gets no discount there. Risk is nil in both.
//
// It's asked inside requests, so answer from the user and the attempt
// rather than with a slow query.

// The purposes an attempt can have, as [Attempt.Purpose] and the events
// name them.
const (
	// PurposeLogin is a sign in.
	PurposeLogin = purposeLogin
	// PurposeConfirm is a confirm (a step-up) of a signed-in user.
	PurposeConfirm = purposeConfirm
)

// The kinds of proof a [Requirement] can ask for, as the PHP package's
// Category enum names them.
const (
	// Knowledge is something the user knows, like a password.
	Knowledge = knowledge
	// Possession is something the user has, like a phone or a key.
	Possession = possession
	// Inherence is something the user is, checked by their authenticator.
	Inherence = inherence
	// Address is a code sent to an address of theirs: a step, never a
	// factor, so it never counts toward a level.
	Address = address
)

// Requirement is what a sign in must prove, as the PHP package's
// Requirement: start from a level's ([Level.Requirement]), [RequireFactors]
// or [RequireSteps], and ask more with its methods, each of which returns
// a changed copy. The zero Requirement is the default policy,
// AAL2.Requirement().IfEnrolled().
type Requirement struct {
	r requirement
}

// Requirement is the level's requirement, as the PHP package's
// Requirement::aal1(), aal2() and aal3(): AAL1 one factor of any kind;
// AAL2 two kinds of factor, one of them something the user has (NIST SP
// 800-63B-4 takes a password or a biometric only beside a physical
// authenticator; a passkey that verified the user is both at once); AAL3
// that with a phishing-resistant key that can't leave its device and that
// its maker vouched for when it was added, which no key Keyring for Go
// adds can be yet, as it doesn't check attestation. A level under AAL1 is
// AAL1's, one over AAL3 AAL3's.
func (l Level) Requirement() Requirement {
	return Requirement{forLevel(min(int(l), 3))}
}

// RequireFactors asks for that many kinds of factor (at least one), of any
// kind, as the PHP package's Requirement::factors().
func RequireFactors(count int) Requirement {
	r := aal1()
	r.Factors = max(1, count)

	return Requirement{r}
}

// RequireSteps asks for that many kinds of proof (at least one), one of
// them a factor, as the PHP package's Requirement::steps(): a step that
// isn't a factor, like an emailed code, counts here and nowhere else, so
// the session it starts can still be AAL1.
func RequireSteps(count int) Requirement {
	r := aal1()
	r.Steps = max(1, count)

	return Requirement{r}
}

// Including asks for these kinds of proof among what's proved: Knowledge,
// Possession, Inherence or Address.
func (q Requirement) Including(categories ...string) Requirement {
	return Requirement{q.internal().including(categories...)}
}

// PhishingResistant asks for a phishing-resistant proof: a passkey.
func (q Requirement) PhishingResistant() Requirement {
	return Requirement{q.internal().phishingResistant()}
}

// DeviceBound asks for a phishing-resistant key that can't leave its
// device: a passkey that doesn't sync, by its own report.
func (q Requirement) DeviceBound() Requirement {
	return Requirement{q.internal().deviceBound()}
}

// AttestedKey asks for a device-bound key that was added with a verified
// attestation, and counts only what can't be copied off a device, as the
// PHP package's attestedKey(). Keyring for Go doesn't check attestation
// yet, so no key it added meets it.
func (q Requirement) AttestedKey() Requirement {
	r := q.internal().deviceBound()
	r.AttestedKey = true

	return Requirement{r}
}

// NoDowngrade has users who have a phishing-resistant key use one: the
// challenge page won't offer weaker ways in, except recovery codes, the way
// back when the key is lost. Only a key the account has had for
// [Config.EstablishedAfter] counts, so one added from a stolen session
// doesn't shut the owner's other factors out. [Requirement.NoDowngradeExcept]
// takes other exceptions, or none.
func (q Requirement) NoDowngrade() Requirement {
	return q.NoDowngradeExcept("recovery")
}

// NoDowngradeExcept is [Requirement.NoDowngrade] with these factors taken
// in place of the key, none when none are given, as the PHP package's
// noDowngrade(except: [...]).
func (q Requirement) NoDowngradeExcept(factors ...string) Requirement {
	r := q.internal()
	r.NoDowngrade = true
	r.DowngradeExceptions = append([]string{}, factors...)

	return Requirement{r}
}

// IfEnrolled asks for it only as far as the user's sign-in methods can
// meet it: a user with nothing beyond a password signs in with that.
func (q Requirement) IfEnrolled() Requirement {
	return Requirement{q.internal().ifEnrolled()}
}

// internal is the requirement as Keyring keeps it: the default policy for
// the zero Requirement.
func (q Requirement) internal() requirement {
	if q.r.Factors == 0 && q.r.Steps == 0 {
		return aal2().ifEnrolled()
	}

	r := q.r
	r.Categories = slices.Clone(r.Categories)
	r.DowngradeExceptions = slices.Clone(r.DowngradeExceptions)
	r.PhishingResistanceExceptions = slices.Clone(r.PhishingResistanceExceptions)

	return r
}

// IsMetBy reports whether the verifications meet it as it stands, before
// it's brought down to what a user can prove.
func (q Requirement) IsMetBy(verifications []Verification) bool {
	proved := make([]verification, 0, len(verifications))
	for _, v := range verifications {
		proved = append(proved, v.internal())
	}

	return q.internal().isMetBy(proved)
}

// Verification is one factor an attempt proved, as the PHP package's
// Verification.
type Verification struct {
	// Factor is the factor's key, such as password, totp or passkey.
	Factor string
	// AuthenticatorID is the sign-in method's ID, or "" for a factor with
	// no row of its own, like the password.
	AuthenticatorID string
	// Categories are the kinds of proof it gave.
	Categories        []string
	PhishingResistant bool
	DeviceBound       bool
	Attested          bool
	// At is when it was proved, or the zero time when that isn't known.
	At time.Time
	// AuthenticatedAt is when the user really proved it, for a factor that
	// hears of one earlier than At: a link to an identity provider whose
	// ID token said, with auth_time, when the user signed in there. Nil
	// when it's At, and a pointer to the zero time when the factor should
	// have heard and didn't, so it never counts as recent.
	AuthenticatedAt *time.Time
	// ProviderAMR and ProviderACR are what an identity provider said of
	// how the user signed in there, its "amr" and "acr": its claim, which
	// Keyring counts toward nothing.
	ProviderAMR []string
	ProviderACR string
	// SignsIn is whether it signs in without being a factor: an emailed
	// code while emailed codes sign in. A requirement for one factor of any
	// kind takes it as that one, and it adds nothing beside a factor.
	SignsIn bool
}

// ProvedAt returns when the user really proved this factor, as the PHP
// package's Verification::provedAt(): AuthenticatedAt if earlier than At,
// else At. Returns the zero time when the factor should have heard when
// and didn't (AuthenticatedAt pointing to the zero time), or when At is
// zero.
func (v Verification) ProvedAt() time.Time {
	if v.At.IsZero() {
		return time.Time{}
	}
	if v.AuthenticatedAt != nil {
		if v.AuthenticatedAt.IsZero() {
			return time.Time{}
		}
		if v.AuthenticatedAt.Before(v.At) {
			return *v.AuthenticatedAt
		}
	}

	return v.At
}

func verificationOf(v verification) Verification {
	public := Verification{Factor: v.Factor, Categories: slices.Clone(v.Categories), PhishingResistant: v.PhishingResistant, DeviceBound: v.DeviceBound, Attested: v.Attested, SignsIn: v.SignsIn}
	if v.Authenticator != nil {
		public.AuthenticatorID = *v.Authenticator
	}
	if v.At != 0 {
		public.At = time.Unix(v.At, 0).UTC()
	}
	if v.AuthenticatedAt != nil {
		at := time.Time{}
		if *v.AuthenticatedAt != unknownProvedAt {
			at = time.Unix(*v.AuthenticatedAt, 0).UTC()
		}
		public.AuthenticatedAt = &at
	}
	public.ProviderAMR = slices.Clone(v.ProviderAMR)
	if v.ProviderACR != nil {
		public.ProviderACR = *v.ProviderACR
	}

	return public
}

func (v Verification) internal() verification {
	kept := verification{Factor: v.Factor, Categories: slices.Clone(v.Categories), PhishingResistant: v.PhishingResistant, DeviceBound: v.DeviceBound, Attested: v.Attested, SignsIn: v.SignsIn}
	if v.AuthenticatorID != "" {
		id := v.AuthenticatorID
		kept.Authenticator = &id
	}
	if !v.At.IsZero() {
		kept.At = v.At.Unix()
	}
	if v.AuthenticatedAt != nil {
		at := unknownProvedAt
		if !v.AuthenticatedAt.IsZero() {
			at = v.AuthenticatedAt.Unix()
		}
		kept.AuthenticatedAt = &at
	}
	kept.ProviderAMR = slices.Clone(v.ProviderAMR)
	if v.ProviderACR != "" {
		acr := v.ProviderACR
		kept.ProviderACR = &acr
	}

	return kept
}

// Attempt is a sign in or a confirm as a policy and a pipeline step see
// it, as the PHP package's Attempt: what it's for, what it has proved so
// far, whether "remember me" was ticked, what the risk signals found, and
// the browser's device.
type Attempt struct {
	// Purpose is PurposeLogin or PurposeConfirm.
	Purpose string
	// Verifications are what it has proved so far, in order.
	Verifications []Verification
	// Remember is whether "remember me" was ticked with the first factor.
	Remember bool
	// Risk is what the risk signals found at sign in, once they've run
	// (StepAssessRisk), or nil: always nil for a confirm, and when the
	// policy is asked outside a sign in.
	Risk *Risk
	// StepUp is whether risk asked for another factor: the requirement is
	// raised to a second factor whatever the policy answers.
	StepUp bool

	device         *Device
	deviceID       string
	deviceResolved bool
}

// unknownAttempt is an attempt Keyring knows nothing about yet: no device
// looked for, no risk, nothing proved, as the PHP package's
// Attempt::start(). What the policy is asked about outside a sign in.
func unknownAttempt() Attempt {
	return Attempt{Purpose: purposeLogin, Verifications: []Verification{}}
}

// Device is the user's device for this browser, as the PHP package's
// Attempt::device(): nil for a browser the account hasn't signed in from,
// before the device was looked for, or once it's been signed out.
// [Device.IsTrusted] says whether the user ticked "don't ask again on this
// device" and the trust hasn't run out.
func (a Attempt) Device() *Device {
	return a.device
}

// DeviceID is the ID of the device the browser was found to be, which
// stays when the device itself is signed out meanwhile, or "".
func (a Attempt) DeviceID() string {
	return a.deviceID
}

// DeviceResolved reports whether the browser's device has been looked for.
func (a Attempt) DeviceResolved() bool {
	return a.deviceResolved
}

// IsNewDevice reports whether the browser is one the account hasn't signed
// in from, as the PHP package's Attempt::isNewDevice(): only once the
// device was looked for and none was found.
func (a Attempt) IsNewDevice() bool {
	return a.deviceResolved && a.deviceID == ""
}

// ResolveDevice notes the browser's device once it's been looked for, nil
// for a new one, as the PHP package's Attempt::resolveDevice(): for a step
// that replaces [StepResolveDevice], with [Keyring.FindDevice] or a lookup
// of its own.
func (a *Attempt) ResolveDevice(device *Device) {
	a.device, a.deviceID, a.deviceResolved = device, "", true
	if device != nil {
		a.deviceID = device.ID
	}
}

// verifications is what it has proved, as Keyring keeps it.
func (a Attempt) verifications() []verification {
	proved := make([]verification, 0, len(a.Verifications))
	for _, v := range a.Verifications {
		proved = append(proved, v.internal())
	}

	return proved
}

// attemptFrom is a stored sign in or confirm as the policy sees it, with
// its device loaded again, so trust taken away meanwhile counts at once,
// as the PHP package's Attempt::device() loads it each time it's asked.
// Only the owner's device that hasn't been signed out is shown; the ID
// stays either way, so the browser isn't taken for a new one.
func attemptFrom(ctx context.Context, cfg Config, kept attempt, owner account) (Attempt, error) {
	seen := Attempt{Purpose: kept.Purpose, Remember: kept.Remember, StepUp: kept.StepUp, Verifications: []Verification{}}
	// At the levels as they are now, as the PHP package's Risk::fromArray().
	if kept.Risk != nil {
		seen.Risk = NewRisk(slices.Clone(*kept.Risk), cfg.Risk.Levels)
	}
	for _, v := range kept.Verifications {
		seen.Verifications = append(seen.Verifications, verificationOf(v))
	}
	if !kept.Device.Resolved {
		return seen, nil
	}

	seen.deviceResolved = true
	if kept.Device.ID == nil {
		return seen, nil
	}
	seen.deviceID = *kept.Device.ID
	device, err := ownedDevice(ctx, owner, *kept.Device.ID)
	if err != nil || device == nil {
		return seen, err
	}
	shown := device.event()
	seen.device = &shown

	return seen, nil
}

// noteOn keeps what the steps found about the attempt on the stored one:
// the device, what the risk signals found, and whether that asked for
// more.
func (a Attempt) noteOn(kept *attempt) {
	kept.StepUp = a.StepUp
	kept.Risk = nil
	if a.Risk != nil {
		findings := slices.Clone(a.Risk.Findings)
		if findings == nil {
			findings = []Finding{}
		}
		kept.Risk = &findings
	}
	kept.Device.Resolved = a.deviceResolved
	kept.Device.ID = nil
	if a.deviceID != "" {
		id := a.deviceID
		kept.Device.ID = &id
	}
}

// IsTrusted reports whether the user ticked "don't ask again on this
// device" and the trust hasn't run out, as the PHP package's
// Device::isTrusted().
func (d Device) IsTrusted(ctx context.Context) bool {
	return d.TrustedUntil != nil && d.TrustedUntil.After(date.Now(ctx))
}

// Require decides what users must prove to sign in, as the PHP package's
// Keyring::require(): see [Attempt] and [Requirement]. Without it, it's
// AAL2.Requirement().IfEnrolled() for everyone.
func (k *Keyring[U]) Require(policy func(ctx context.Context, user *U, attempt Attempt) Requirement) *Keyring[U] {
	k.policy = policy

	return k
}

// Policy is what the policy asks of this user and attempt, before what
// they've enrolled is considered, as the PHP package's Keyring::policy().
func (k *Keyring[U]) Policy(ctx context.Context, user *U, attempt Attempt) Requirement {
	return Requirement{k.ask(ctx, user, attempt)}
}

// RequirementFor is what this user must prove to complete the attempt, as
// the PHP package's Keyring::requirementFor(): what the policy says, with
// IfEnrolled and NoDowngrade applied to their sign-in methods as they are
// now. With reachable, a policy they can't fully meet is limited to what
// they can, as if it said IfEnrolled: for a check such as proving who they
// are before adding the very key a policy asks for. What risk asked for at
// sign in isn't added.
func (k *Keyring[U]) RequirementFor(ctx context.Context, user *U, attempt Attempt, reachable bool) (Requirement, error) {
	authenticators, err := loadAuthenticators(ctx, k.config, accountOf(k.config, user), k.hasPassword(ctx, user))
	if err != nil {
		return Requirement{}, err
	}

	return Requirement{k.requirementOf(ctx, user, attempt, authenticators, reachable)}, nil
}

// FindDevice is the user's device for the browser that sent r, as the PHP
// package's DeviceManager::find(): nil for one they haven't signed in from,
// or with Features.Devices off. What the StepResolveDevice step notes, for
// a step that replaces it.
func (k *Keyring[U]) FindDevice(r *web.Request, user *U) (*Device, error) {
	return k.deviceOf(r, accountOf(k.config, user))
}

func (k *Keyring[U]) deviceOf(r *web.Request, owner account) (*Device, error) {
	found, err := findDevice(r, k.deviceToken(r), owner, 0)
	if err != nil || found == nil {
		return nil, err
	}
	device, err := ownedDevice(r, owner, found.ID)
	if err != nil || device == nil {
		return nil, err
	}
	shown := device.event()

	return &shown, nil
}

// ask is what the policy asks of this user and attempt: the application's,
// or the PHP package's default.
func (k *Keyring[U]) ask(ctx context.Context, user *U, seen Attempt) requirement {
	if k.policy == nil {
		return aal2().ifEnrolled()
	}

	return k.policy(ctx, user, seen).internal()
}

// requirementOf is what this user must prove for the attempt, as the PHP
// package's Keyring::requirementFor(), with their authenticators as they
// are now.
func (k *Keyring[U]) requirementOf(ctx context.Context, user *U, seen Attempt, authenticators []authenticator, reach bool) requirement {
	return applyPolicy(ctx, k.config, k.ask(ctx, user, seen), authenticators, reach)
}

// applyPolicy is what the policy answered, with IfEnrolled and NoDowngrade
// applied to the authenticators as they are now.
func applyPolicy(ctx context.Context, cfg Config, required requirement, authenticators []authenticator, reach bool) requirement {
	if reach {
		required = required.ifEnrolled()
	}

	// Only a key the account has had a while raises the bar: one added
	// from a stolen session signs in, but doesn't shut out the owner's
	// other factors until it's established.
	if required.NoDowngrade && !required.PhishingResistant && aal1().phishingResistant().isMetBy(establishedProofs(ctx, cfg, authenticators)) {
		required = required.withoutDowngrades()
	}

	if required.IfEnrolled {
		return reachable(ctx, cfg, required, authenticators)
	}

	return required
}

// signInRequirement is what signing in asks of the user once a factor was
// just proved, as the PHP package's DetermineRequirement: the policy
// asked, with the account's authenticators as they are now, and a second
// factor (or the step in its place) where risk asked for more.
func (k *Keyring[U]) signInRequirement(ctx context.Context, user *U, seen Attempt, authenticators []authenticator) requirement {
	required := k.requirementOf(ctx, user, seen, authenticators, false)
	if seen.StepUp {
		required = required.atLeast(reachable(ctx, k.config, aal2(), authenticators))
	}

	return required
}

// establishedProofs is what the authenticators the account has had long
// enough to count on would prove, now.
func establishedProofs(ctx context.Context, cfg Config, authenticators []authenticator) []verification {
	now := unixNow(ctx)
	var proofs []verification
	for _, a := range authenticators {
		if a.isEstablished(ctx, cfg.EstablishedAfter) {
			proofs = append(proofs, a.wouldProve(now))
		}
	}

	return proofs
}

// withoutDowngrades applies NoDowngrade for a user who has a
// phishing-resistant factor: it's asked for, with the exceptions taken in
// its place.
func (r requirement) withoutDowngrades() requirement {
	r.PhishingResistant = true
	r.PhishingResistanceExceptions = slices.Clone(r.DowngradeExceptions)

	return r
}
