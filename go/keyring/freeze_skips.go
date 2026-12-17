package keyring

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"go.laravel.com/cache"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Making one change while the account is frozen, for an owner who proves a
// sign-in method the account has had for EstablishedAfter, and since before
// this session signed in, as the PHP package's FreezeSkips: a passkey, or
// an authenticator app where SkipFreezeWithTotp allows it. Never recovery
// codes or the password: whoever holds the session may have those.
//
// The proof comes in the request that makes the change, as proof, and only
// counts for that change. A key answers a challenge issued for that change
// alone ("remove" an authenticator, "rename" one to a given name, or
// "replace" a factor's), kept in this session with the account it's for
// (POST /user/authenticators/{factor}/proof-options), and claimed on the
// server by its first answer, whichever copy of the session it comes back
// in. Nothing about it is remembered for the session afterwards, so a copy
// of the session, however recently it was verified, can't make a change
// the owner didn't sign.

// freezeSkipKey is where a challenge waits, one per factor, as the PHP
// package's FreezeSkips::OPTIONS.
const freezeSkipKey = "keyring.freeze_skip"

// freezeActions are the changes a proof can be for.
var freezeActions = []string{"remove", "replace", "rename", "email"}

// The messages a proof is refused with, as the PHP package's.
const (
	proofNotEstablishedMessage = "Only a sign-in method you've had for a while, since before you signed in, can do this now."
	proofInvalidMessage        = "That didn't prove it's you. Try again."
)

// issuedProof is a challenge for a change, as the session keeps it.
type issuedProof struct {
	Nonce  string         `json:"nonce"`
	State  map[string]any `json:"state"`
	Change string         `json:"change"`
	User   string         `json:"user"`
	// ExpiresAt is when it can no longer be answered, in Unix seconds.
	ExpiresAt int64 `json:"expires_at"`
}

// freezeChange is the change a challenge is for, as the PHP package's
// FreezeSkips::change(). A rename is bound to the name it gives, so its
// proof can't give the key another. Another address is normalized as it
// would be saved.
func freezeChange(action, target string, name *string) string {
	if action == "email" {
		target = normalizeUsername(target)
	}
	if name == nil {
		return action + ":" + target
	}
	sum := sha256.Sum256([]byte(*name))

	return action + ":" + target + ":" + hex.EncodeToString(sum[:])
}

// forgetFreezeProofs forgets every challenge for a change, as a new sign in
// does (the Rust crate's audit fix): whoever was signed in before asked
// for them.
func forgetFreezeProofs(r *web.Request) {
	r.Session().Forget(freezeSkipKey)
}

// mayProve reports whether the authenticator can prove a change, as the PHP
// package's mayProve(): a passkey, whose answers are bound to this site,
// or an authenticator app where SkipFreezeWithTotp says so. A code from an
// app can be phished as it's typed. No other code ever can, nor can a link
// to an identity provider, whose proof only comes back with a callback.
func (k *Keyring[U]) mayProve(a authenticator) bool {
	return a.isKey || a.Factor == "totp" && k.config.SkipFreezeWithTotp
}

// provers are the authenticators that can prove a change in this session,
// as the PHP package's provers(): of a factor that may, added at least
// EstablishedAfter ago, and before this session signed in. None when
// there's no record of when it did. Never an authenticator app for another
// address ("email"), whatever SkipFreezeWithTotp says.
func (k *Keyring[U]) provers(r *web.Request, all []authenticator, action string) ([]authenticator, error) {
	id := recordOf(r)
	if id == "" {
		return nil, nil
	}
	record, err := findSession(r, id)
	if err != nil || record == nil {
		return nil, err
	}

	before := min(record.AuthenticatedAt, unixNow(r)-seconds(k.config.EstablishedAfter))

	var provers []authenticator
	for _, a := range all {
		if !a.virtual && a.CreatedAt != nil && a.CreatedAt.Unix() < before && k.mayProve(a) && (action != "email" || a.Factor != "totp") {
			provers = append(provers, a)
		}
	}

	return provers, nil
}

// skipFactors are the factors that could prove a change in this session,
// by key: what a refusal for the freeze tells the client it can try, empty
// when none can.
func (k *Keyring[U]) skipFactors(r *web.Request, user *U) ([]string, error) {
	all, err := k.managedAuthenticators(r, user)
	if err != nil {
		return nil, err
	}
	provers, err := k.provers(r, all, "")
	if err != nil {
		return nil, err
	}

	factors := []string{}
	for _, a := range provers {
		if !slices.Contains(factors, a.Factor) {
			factors = append(factors, a.Factor)
		}
	}

	return factors, nil
}

// proofLifetime is how many seconds a challenge can be answered for: as
// long as a sign in with a passkey alone's, and never shorter than the
// browser is told to wait.
func (k *Keyring[U]) proofLifetime() int64 {
	return max(seconds(k.config.WebAuthn.LoginOptionsFor), int64(math.Ceil(float64(max(1, k.config.WebAuthn.Timeout.Milliseconds()))/1000)))
}

// registersFactor reports whether the application has the factor, as the
// PHP package's hasFactor(): the password, an authenticator app, recovery
// codes, passkeys while Factors.Passkeys is on, and every code factor it
// has (emailed codes, and its own). A factor it has that can't prove
// anything gets the 422 on proof, not a 404.
func (k *Keyring[U]) registersFactor(factor string) bool {
	if k.config.isWebAuthnFactor(factor) {
		return true
	}
	switch factor {
	case "password":
		return k.config.Factors.Password
	case "totp", "recovery":
		return true
	case "sso":
		return k.config.ssoRoutes()
	}
	if k.primaryFactor(factor) != nil {
		return true
	}
	_, sends := k.config.codeSettingsOf(factor)

	return sends
}

// proofOptions is a challenge for one of the user's established
// authenticators of the factor to answer, good for one change, as the PHP
// package's FreezeSkips::options(): for a passkey, the options its browser
// signs, which any of those passkeys may answer and no newer one; for an
// app, nothing ([] as PHP writes it). It's kept in the session until it's
// answered, for as long as a sign in with a passkey alone's would be.
func (k *Keyring[U]) proofOptions(r *web.Request, user *U, factor, action, target string, name *string) (any, error) {
	if !k.registersFactor(factor) {
		return nil, &web.Error{Status: 404}
	}

	all, err := k.managedAuthenticators(r, user)
	if err != nil {
		return nil, err
	}
	provers, err := k.provers(r, all, action)
	if err != nil {
		return nil, err
	}
	keys := ofFactor(provers, factor)
	if len(keys) == 0 {
		return nil, invalidOn("proof", proofNotEstablishedMessage)
	}

	issued := issuedProof{
		Nonce:     str.Random(40),
		State:     map[string]any{},
		Change:    freezeChange(action, target, name),
		User:      k.enrollmentOwner(user),
		ExpiresAt: unixNow(r) + k.proofLifetime(),
	}
	var props any = []any{}
	if profile, _, ok := k.config.webAuthnProfile(factor); ok {
		options, kept, err := k.passkeyOptions(keys, profile.RequireUserVerification)
		if err != nil {
			return nil, err
		}
		issued.State["options"] = kept
		props = ordered{{"options", options}}
	}

	r.Session().Put(freezeSkipKey+"."+factor, issued)

	return props, nil
}

// pullProof takes the factor's challenge out of the session, and claims it
// in the cache, if it's still good, as the PHP package's pullOptions(): nil
// when there's none, it has run out, or it was claimed before, answered
// from another copy of the session or by another request at the same time.
func pullProof(r *web.Request, factor string) (*issuedProof, error) {
	issued, ok := r.Session().Pull[issuedProof](freezeSkipKey + "." + factor)
	if !ok || issued.Nonce == "" || issued.State == nil || issued.ExpiresAt < unixNow(r) {
		return nil, nil
	}

	sum := sha1.Sum([]byte(issued.Nonce))
	lasts := max(issued.ExpiresAt-unixNow(r), 1) + 1
	claimed, err := cache.Add(r, "keyring:freeze-proof:"+hex.EncodeToString(sum[:]), true, time.Duration(lasts)*time.Second)
	if err != nil || !claimed {
		return nil, err
	}

	return &issued, nil
}

// validProof refuses a proof that isn't one, as the PHP package's rules
// for it: an object, with a factor (text of up to 64 characters), and an
// authenticator (up to 255) and a code (up to 64) when it has them.
func validProof(proof any) (map[string]any, error) {
	fields, ok := proof.(map[string]any)
	if !ok {
		return nil, invalidOn("proof", "The proof field must be an array.")
	}

	var errs validation.Errors
	text := func(field string, limit int, required bool) {
		value, present := fields[field]
		name := "proof." + field
		switch value := value.(type) {
		case nil:
			if required || present {
				if required {
					errs = append(errs, validation.FieldError{Field: name, Messages: []string{"The " + name + " field is required."}})
				} else {
					errs = append(errs, validation.FieldError{Field: name, Messages: []string{"The " + name + " field must be a string."}})
				}
			}
		case string:
			if required && laravelTrimmed(value) == "" {
				errs = append(errs, validation.FieldError{Field: name, Messages: []string{"The " + name + " field is required."}})
			} else if utf8.RuneCountInString(laravelTrimmed(value)) > limit {
				errs = append(errs, validation.FieldError{Field: name, Messages: []string{"The " + name + " field must not be greater than " + strconv.Itoa(limit) + " characters."}})
			}
		default:
			errs = append(errs, validation.FieldError{Field: name, Messages: []string{"The " + name + " field must be a string."}})
		}
	}
	text("factor", 64, true)
	text("authenticator", 255, false)
	text("code", 64, false)
	if errs != nil {
		return nil, &web.InputError{Fields: errs}
	}

	return fields, nil
}

// proves reports whether the request proves an established sign-in method
// for the change, as the PHP package's FreezeSkips::proves(): false when it
// has no proof. One that doesn't hold is an error on proof: an answer to a
// challenge issued for anything else, or answered before, a wrong code, or
// a method that's too new. proof.authenticator picks which of the user's
// authenticators of the factor to check; without it a code is checked
// against the first, and a key's answer may come from any of them. A
// challenge is used up by the first answer, right or wrong, in any copy of
// the session, and each try counts against the factor's rate limits, as a
// step-up's would.
func (k *Keyring[U]) proves(r *web.Request, user *U, input map[string]any, action, target string, name *string) (bool, error) {
	if input["proof"] == nil {
		return false, nil
	}
	proof, err := validProof(input["proof"])
	if err != nil {
		return false, err
	}
	factor := stringField(proof, "factor")

	all, err := k.managedAuthenticators(r, user)
	if err != nil {
		return false, err
	}
	provers, err := k.provers(r, all, action)
	if err != nil {
		return false, err
	}
	keys := ofFactor(provers, factor)
	if aimed, ok := proof["authenticator"].(string); ok {
		keys = slices.DeleteFunc(keys, func(a authenticator) bool { return a.ID != laravelTrimmed(aimed) })
	}

	// A challenge is spent whatever happens next.
	issued, err := pullProof(r, factor)
	if err != nil {
		return false, err
	}
	if len(keys) == 0 {
		return false, invalidOn("proof", proofNotEstablishedMessage)
	}

	// A key answers the challenge issued for this change, to this
	// account. A code from an app needs none.
	change := freezeChange(action, target, name)
	checking := newAttempt(r, k.config, purposeConfirm, user, nil, aal1())
	if k.config.isWebAuthnFactor(factor) {
		if issued == nil || issued.Change != change || issued.User != k.enrollmentOwner(user) {
			return false, invalidOn("proof", proofInvalidMessage)
		}
		checking.ID, checking.ExpiresAt = issued.Nonce, issued.ExpiresAt
		checking.State[factor] = issued.State
	}

	answer := map[string]any{}
	for field, value := range proof {
		if field != "factor" && field != "authenticator" {
			answer[field] = value
		}
	}

	used, err := k.factorCheck(r, user, &checking, factor, keys, answer, "proof")
	if err != nil {
		return false, err
	}
	if used == nil {
		return false, invalidOn("proof", proofInvalidMessage)
	}

	return true, nil
}
