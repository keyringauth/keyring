package keyring

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"keyringauth.com/go/webauthn"
)

// Security keys, custom WebAuthn key factors, and attestation trust roots, as
// the PHP package's WebAuthn::securityKeys(), Profile, ConfiguredRoots and
// TrustsAuthenticators have them.

// KeyProfile is how a WebAuthn security-key factor asks for credentials, as
// the PHP package's WebAuthn::securityKeys() profile.
type KeyProfile struct {
	// RequireUserVerification is whether a key has to verify the user, with a
	// PIN or biometric. Off, as security keys start, the key is asked to if it
	// can, and only counts as inherence when it did.
	RequireUserVerification bool
	// RequireAttestation is whether a key is only added when its attestation
	// chains to a trusted root (WebAuthn.AttestationRoots or WebAuthn.Trusts).
	RequireAttestation bool
	// AAGUIDs limits enrollment to these models, by RFC 4122 UUID, as the PHP
	// package's allowOnly(). Nil allows any model; an empty non-nil slice
	// allows none. Needs RequireAttestation.
	AAGUIDs []string
}

// SecurityKeys returns the default security key profile: user verification
// preferred, no attestation required, any model, as the PHP package's
// WebAuthn::securityKeys().
//
//	cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
func SecurityKeys() *KeyProfile {
	return &KeyProfile{}
}

// WithUserVerification returns a copy of p with RequireUserVerification set.
// Returns nil on a nil receiver.
func (p *KeyProfile) WithUserVerification(required bool) *KeyProfile {
	if p == nil {
		return nil
	}
	copy := p.clone()
	copy.RequireUserVerification = required

	return &copy
}

// WithAttestation returns a copy of p with RequireAttestation turned on.
// Returns nil on a nil receiver.
func (p *KeyProfile) WithAttestation() *KeyProfile {
	if p == nil {
		return nil
	}
	copy := p.clone()
	copy.RequireAttestation = true

	return &copy
}

// AllowOnly returns a copy of p limited to these model AAGUIDs, as the PHP
// package's allowOnly(). Passing no arguments sets an empty allowlist that
// enrolls no model. Returns nil on a nil receiver.
func (p *KeyProfile) AllowOnly(aaguids ...string) *KeyProfile {
	if p == nil {
		return nil
	}
	copy := p.clone()
	if len(aaguids) == 0 {
		copy.AAGUIDs = []string{}
	} else {
		copy.AAGUIDs = slices.Clone(aaguids)
	}

	return &copy
}

func (p KeyProfile) clone() KeyProfile {
	out := p
	if p.AAGUIDs != nil {
		out.AAGUIDs = slices.Clone(p.AAGUIDs)
	}

	return out
}

// KeyFactor is another WebAuthn security-key factor under a key of its own,
// as the PHP package's WebAuthn::securityKeys()->as("staff-key"): a second
// factor that never starts a sign in, enrolled at /user/authenticators/{key}
// and answered on the challenge and confirm pages as security keys are.
type KeyFactor struct {
	// Key is the factor's name, as the routes take it and
	// keyring_authenticators keeps it: lowercase letters, digits and hyphens,
	// and none of Keyring's own or another factor's.
	Key string
	// Profile is how it asks for keys.
	Profile KeyProfile
}

// TrustsAuthenticators says whose attestation to believe, model by model, as
// the PHP package's TrustsAuthenticators: the root certificates each model's
// attestation may chain to, so trusting several makers doesn't let one
// certify another's AAGUID. Set it on [WebAuthn.Trusts].
type TrustsAuthenticators interface {
	// Roots returns the trusted root certificates for the model with this
	// AAGUID (lowercase RFC 4122 UUID, or all zeros for fido-u2f keys): each
	// entry is PEM certificate(s) or bare base64 DER, as FIDO metadata lists
	// in attestationRootCertificates. Returning none refuses the model.
	Roots(ctx context.Context, aaguid string) ([]string, error)
}

// TrustsAuthenticatorsFunc lets a function implement [TrustsAuthenticators].
type TrustsAuthenticatorsFunc func(ctx context.Context, aaguid string) ([]string, error)

// Roots calls f(ctx, aaguid).
func (f TrustsAuthenticatorsFunc) Roots(ctx context.Context, aaguid string) ([]string, error) {
	return f(ctx, aaguid)
}

// keyFactorRegistry records custom WebAuthn key factor keys registered in
// this process, as primaryRegistry and codeRegistry record theirs.
var keyFactorRegistry sync.Map

func isCustomKeyFactor(factor string) bool {
	_, ok := keyFactorRegistry.Load(factor)

	return ok
}

// hasWebAuthn reports whether any WebAuthn factor is enabled: passkeys,
// security keys, or any custom key factor.
func (c Config) hasWebAuthn() bool {
	return c.Factors.Passkeys || c.WebAuthn.SecurityKeys != nil || len(c.WebAuthn.Keys) > 0
}

// webAuthnProfile returns the profile for factor, whether it is the primary
// passkey factor, and whether the factor is enabled in c.
func (c Config) webAuthnProfile(factor string) (KeyProfile, bool, bool) {
	if factor == "passkey" {
		if !c.Factors.Passkeys {
			return KeyProfile{}, true, false
		}

		return KeyProfile{
			RequireUserVerification: c.WebAuthn.RequireUserVerification,
			RequireAttestation:      c.WebAuthn.RequireAttestation,
			AAGUIDs:                 c.WebAuthn.AAGUIDs,
		}, true, true
	}
	if factor == "security-key" {
		if c.WebAuthn.SecurityKeys == nil {
			return KeyProfile{}, false, false
		}

		return *c.WebAuthn.SecurityKeys, false, true
	}
	for _, kf := range c.WebAuthn.Keys {
		if kf.Key == factor {
			return kf.Profile, false, true
		}
	}

	return KeyProfile{}, false, false
}

// isWebAuthnFactor reports whether factor is an enabled WebAuthn key factor.
func (c Config) isWebAuthnFactor(factor string) bool {
	_, _, ok := c.webAuthnProfile(factor)

	return ok
}

// webAuthnFactorKeys returns the enabled WebAuthn factor keys in offer order:
// passkey first, then security-key, then any custom key factors.
func (c Config) webAuthnFactorKeys() []string {
	var keys []string
	if c.Factors.Passkeys {
		keys = append(keys, "passkey")
	}
	if c.WebAuthn.SecurityKeys != nil {
		keys = append(keys, "security-key")
	}
	for _, kf := range c.WebAuthn.Keys {
		keys = append(keys, kf.Key)
	}

	return keys
}

// loadAttestationRoots reads and validates each entry in
// WebAuthn.AttestationRoots: either inline PEM certificate(s) or a path to a
// PEM file, returning the PEM text of each entry.
func loadAttestationRoots(entries []string) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	loaded := make([]string, 0, len(entries))
	for _, entry := range entries {
		var pemText string
		if strings.Contains(entry, "-----BEGIN") {
			pemText = entry
		} else {
			info, err := os.Stat(entry)
			if err != nil || info.IsDir() {
				return nil, fmt.Errorf("keyring: WebAuthn.AttestationRoots entry %q is neither a PEM certificate nor a file", entry)
			}
			data, err := os.ReadFile(entry)
			if err != nil {
				return nil, fmt.Errorf("keyring: could not read WebAuthn.AttestationRoots file %q: %w", entry, err)
			}
			pemText = string(data)
			if !strings.Contains(pemText, "-----BEGIN") {
				return nil, fmt.Errorf("keyring: WebAuthn.AttestationRoots file %q holds no PEM certificate", entry)
			}
		}

		if _, err := webauthn.ParseRootCertificates(pemText); err != nil {
			return nil, fmt.Errorf("keyring: could not read a root certificate in WebAuthn.AttestationRoots: %w", err)
		}
		loaded = append(loaded, pemText)
	}

	return loaded, nil
}

// checkWebAuthnProfiles validates WebAuthn key factor keys, AAGUID allowlists,
// and configured attestation roots at startup.
func checkWebAuthnProfiles(c Config) []string {
	var problems []string
	refuse := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	seen := map[string]bool{}
	for _, kf := range c.WebAuthn.Keys {
		key := kf.Key
		valid := key != "" && strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
		_, isCode := c.codeSettingsOf(key)
		_, isPrimary := c.primarySettingsOf(key)
		switch {
		case !valid:
			refuse("a WebAuthn key factor's key is lowercase letters, digits and hyphens, as a route names it, which %q isn't", key)
		case slices.Contains(ownKeys, key) || isCode || isPrimary:
			refuse("the WebAuthn key factor %q has the key of one of Keyring's own factors or routes, or of another factor: give it a key of its own", key)
		case seen[key]:
			refuse("the WebAuthn key factor %q is in WebAuthn.Keys twice", key)
		}
		seen[key] = true
	}

	allKnown := len(c.WebAuthn.Algorithms) > 0
	for _, name := range c.WebAuthn.Algorithms {
		if _, ok := webauthn.AlgorithmNamed(name); !ok {
			allKnown = false
			break
		}
	}
	available := passkeyAlgorithms(c.WebAuthn)
	hasNonMLDSA := slices.ContainsFunc(available, func(alg int64) bool {
		return !webauthn.IsMLDSA(alg)
	})

	checkProfile := func(factor string, profile KeyProfile) {
		if profile.RequireAttestation && allKnown && len(available) > 0 && !hasNonMLDSA {
			refuse("can't add a key of the [%s] factor: it asks for attestation, and WebAuthn.Algorithms lists only ML-DSA, which Keyring checks with none attestation only. List ES256, EdDSA or RS256 in WebAuthn.Algorithms, or turn RequireAttestation off for it", factor)
		}
		if profile.AAGUIDs != nil {
			if !profile.RequireAttestation {
				refuse("can't limit the [%s] factor to certain AAGUIDs without checking attestation: nothing vouches for the AAGUID a key reports. Set RequireAttestation on it", factor)
			}
			for _, aaguid := range profile.AAGUIDs {
				if !uuidPattern.MatchString(aaguid) {
					refuse("%q isn't an AAGUID for the [%s] factor: an AAGUID is a UUID, such as 2fc0579f-8113-47ea-b116-bb5a8db9202a", aaguid, factor)
				}
			}
		}
	}

	if c.Factors.Passkeys {
		checkProfile("passkey", KeyProfile{
			RequireUserVerification: c.WebAuthn.RequireUserVerification,
			RequireAttestation:      c.WebAuthn.RequireAttestation,
			AAGUIDs:                 c.WebAuthn.AAGUIDs,
		})
	}
	if c.WebAuthn.SecurityKeys != nil {
		checkProfile("security-key", *c.WebAuthn.SecurityKeys)
	}
	for _, kf := range c.WebAuthn.Keys {
		checkProfile(kf.Key, kf.Profile)
	}

	if _, err := loadAttestationRoots(c.WebAuthn.AttestationRoots); err != nil {
		refuse("%s", strings.TrimPrefix(err.Error(), "keyring: "))
	}

	return problems
}

// errNoAttestationRoots is reported when a factor requires attestation and
// neither WebAuthn.Trusts nor WebAuthn.AttestationRoots provides any root.
var errNoAttestationRoots = errors.New("keyring: no root certificate to check attestation against. List PEM certificates, or paths to PEM files, in WebAuthn.AttestationRoots, or set WebAuthn.Trusts")

// rootsFunc returns the root-certificate lookup for webauthn.Creation.Roots.
func (k *Keyring[U]) rootsFunc(ctx context.Context) func(aaguid string) ([]string, error) {
	return func(aaguid string) ([]string, error) {
		if k.config.WebAuthn.Trusts != nil {
			return k.config.WebAuthn.Trusts.Roots(ctx, aaguid)
		}
		if len(k.attestationRoots) == 0 {
			return nil, fmt.Errorf("%w: %w", webauthn.ErrAttestationRoot, errNoAttestationRoots)
		}

		return k.attestationRoots, nil
	}
}
