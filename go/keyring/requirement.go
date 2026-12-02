package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	// At is when it was proved, in Unix seconds.
	At          int64 `json:"at"`
	DeviceBound bool  `json:"device_bound"`
	Attested    bool  `json:"attested"`
}

// passwordProof is the password, proved now.
func passwordProof(ctx context.Context) verification {
	return verification{Factor: "password", Categories: []string{knowledge}, At: unixNow(ctx)}
}

// requirement is what a sign in or a session has to prove, as the PHP
// package's Requirement, kept as its toArray() keeps it.
type requirement struct {
	Factors                      int      `json:"factors"`
	Steps                        int      `json:"steps"`
	Categories                   []string `json:"categories"`
	PhishingResistant            bool     `json:"phishing_resistant"`
	DeviceBound                  bool     `json:"device_bound"`
	AttestedKey                  bool     `json:"attested_key"`
	IfEnrolled                   bool     `json:"if_enrolled"`
	NoDowngrade                  bool     `json:"no_downgrade"`
	DowngradeExceptions          []string `json:"downgrade_exceptions"`
	PhishingResistanceExceptions []string `json:"phishing_resistance_exceptions"`
	AcceptsRecoveryCodes         bool     `json:"accepts_recovery_codes"`
	Fresh                        bool     `json:"fresh"`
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

	return len(authenticating(verified)) >= r.Factors &&
		len(verified) >= r.Steps &&
		!slices.ContainsFunc(r.Categories, func(category string) bool { return !slices.Contains(verified, category) }) &&
		(!r.PhishingResistant || r.hasPhishingResistant(verifications)) &&
		(!r.DeviceBound || r.hasDeviceBoundKey(verifications))
}

// limitedTo is the requirement brought down to what the provable
// verifications could meet, as the PHP package's limitedTo(): no more
// factors or steps than they cover, and only the categories they have.
func (r requirement) limitedTo(provable []verification) requirement {
	provable = r.recent(provable)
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
// asks for a fresh proof.
func (r requirement) recent(verifications []verification) []verification {
	if !r.Fresh {
		return verifications
	}

	return slices.DeleteFunc(slices.Clone(verifications), func(v verification) bool { return v.At == 0 })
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
	// virtual is whether it has no row of its own, as the password.
	virtual bool
}

// factorCategories are what each factor Keyring for Go knows proves. A
// factor it doesn't know can't be checked, so an account with one is
// refused rather than let in on less (the PHP package's
// DetermineRequirement).
var factorCategories = map[string][]string{
	"password": {knowledge},
	"totp":     {possession},
	"recovery": {possession},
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
}

// loadAuthenticators returns the user's confirmed authenticators, with the
// password first when the user has one.
//
// It fails closed, as the Rust crate's: rows for this user's ID under any
// type but [Config.AuthenticatableType] mean the setting doesn't match what
// the PHP side writes, and reading none would sign a user with a second
// factor in on the password alone.
func loadAuthenticators(ctx context.Context, owner account, hasPassword bool) ([]authenticator, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "factor", "name", "meta", "created_at", "confirmed_at").
		Where("authenticatable_id", "=", owner.id).
		OrderBy("id").
		Get[storedAuthenticator](ctx)
	if err != nil {
		return nil, err
	}

	var stored []authenticator
	if hasPassword {
		stored = append(stored, authenticator{ID: "password", Factor: "password", Name: "Password", virtual: true})
	}
	for _, row := range rows {
		if row.Type != owner.kind {
			return nil, fmt.Errorf("%w: user %d has them under %q, but it's set to %q. Set it to the morph class the PHP package writes for this user model, or the user's second factor would be skipped", errAuthenticatableType, owner.id, row.Type, owner.kind)
		}
		if row.ConfirmedAt != nil {
			stored = append(stored, row.authenticator)
		}
	}

	return stored, nil
}

// unregistered is the factors of the authenticators that Keyring for Go
// can't check yet.
func unregistered(authenticators []authenticator) []string {
	var factors []string
	for _, a := range authenticators {
		if _, ok := factorCategories[a.Factor]; !ok && !slices.Contains(factors, a.Factor) {
			factors = append(factors, a.Factor)
		}
	}

	return factors
}

// wouldProve is what verifying the authenticator would prove, now.
func (a authenticator) wouldProve(now int64) verification {
	v := verification{Factor: a.Factor, Categories: slices.Clone(factorCategories[a.Factor]), At: now}
	if !a.virtual {
		id := a.ID
		v.Authenticator = &id
	}

	return v
}

// isFactor reports whether it's a stored factor, rather than the password,
// recovery codes or a step like an emailed code.
func (a authenticator) isFactor() bool {
	return !a.virtual && a.Factor != "recovery" && len(authenticating(factorCategories[a.Factor])) > 0
}

// isEstablished reports whether the account has had the authenticator long
// enough to count on it, as the PHP package's UserKeyring::isEstablished():
// a factor, recovery codes or the password must be older than
// EstablishedAfter, unless its time isn't known.
func (a authenticator) isEstablished(ctx context.Context, after time.Duration) bool {
	if !a.isFactor() && a.Factor != "recovery" && a.Factor != "password" {
		return true
	}

	return a.CreatedAt == nil || !a.CreatedAt.After(date.Now(ctx).Add(-after))
}

// addedWithoutPassword reports whether its meta says it was added without
// the password being typed for it.
func (a authenticator) addedWithoutPassword() bool {
	if a.Meta == nil {
		return false
	}

	var meta map[string]any
	if json.Unmarshal([]byte(*a.Meta), &meta) != nil {
		return false
	}

	return meta["added_without_password"] == true
}

// reachable is the requirement brought down to what the user's
// authenticators can meet, as the PHP package's UserKeyring::reachable():
// recovery codes don't count, as they stand in for a factor that's lost,
// nor does a factor the account hasn't had long enough to count on, unless
// it was added with the password typed for it while the account had no
// other second factor it counts on.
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
			provable = append(provable, a.wouldProve(now))
		}
	}

	if required.isMetBy(provable) {
		return required
	}

	return required.limitedTo(provable)
}

// requirementFor is what a sign in by the user has to meet: the default
// policy, a second factor once the user has one (Requirement::aal2()
// ->ifEnrolled()), brought down to what they can prove. A policy of the
// application's own comes with step 10 of the port.
func requirementFor(ctx context.Context, cfg Config, authenticators []authenticator) requirement {
	required := aal2().ifEnrolled()
	if required.IfEnrolled {
		return reachable(ctx, cfg, required, authenticators)
	}

	return required
}
