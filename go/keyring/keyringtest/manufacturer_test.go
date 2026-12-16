package keyringtest_test

import (
	"testing"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

const yubikeyAAGUID = "2fc0579f-8113-47ea-b116-bb5a8db9202a"

func TestVirtualManufacturerRegistersPackedIntermediateAndU2FKeys(t *testing.T) {
	maker := keyringtest.NewVirtualManufacturer()
	interMaker := keyringtest.NewVirtualManufacturer(keyringtest.WithIntermediate())
	expiredMaker := keyringtest.NewVirtualManufacturer(keyringtest.ValidFor(-1))
	otherMaker := keyringtest.NewVirtualManufacturer()

	_, _, b, _ := enrolling(t, func(cfg *keyring.Config) {
		cfg.Limits.Forms = 0
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.AttestationRoots = []string{maker.Root, interMaker.Root, expiredMaker.Root}
	})

	enrollKey := func(key *keyringtest.VirtualAuthenticator, pw string) int {
		t.Helper()
		payload := map[string]any{}
		if pw != "" {
			payload["password"] = pw
		}
		options := b.PostJSON("/user/authenticators/security-key", payload).AssertOK().JSON[struct {
			Enrollment struct {
				Options map[string]any `json:"options"`
			} `json:"enrollment"`
		}]().Enrollment.Options

		return b.PostJSON("/user/authenticators/security-key/confirm", map[string]any{
			"credential": key.Register(t, options),
			"name":       "Hardware Key",
		}).Status
	}

	// Direct root packed attestation succeeds.
	if status := enrollKey(maker.Key(yubikeyAAGUID), password); status != 200 {
		t.Fatalf("direct packed key answered %d", status)
	}
	// Intermediate CA packed attestation succeeds.
	if status := enrollKey(interMaker.Key(yubikeyAAGUID), password); status != 200 {
		t.Fatalf("intermediate packed key answered %d", status)
	}
	// FIDO U2F attestation succeeds.
	if status := enrollKey(maker.U2FKey(), password); status != 200 {
		t.Fatalf("fido-u2f key answered %d", status)
	}
	// Expired certificate chain refused.
	if status := enrollKey(expiredMaker.Key(yubikeyAAGUID), password); status != 422 {
		t.Fatalf("expired key answered %d, want 422", status)
	}
	// Untrusted manufacturer refused.
	if status := enrollKey(otherMaker.Key(yubikeyAAGUID), password); status != 422 {
		t.Fatalf("untrusted key answered %d, want 422", status)
	}
	// Self-attested key refused.
	if status := enrollKey(keyringtest.NewVirtualAuthenticator().SelfAttested(), password); status != 422 {
		t.Fatalf("self-attested key answered %d, want 422", status)
	}
	// None-attested key refused.
	if status := enrollKey(keyringtest.NewVirtualAuthenticator(), password); status != 422 {
		t.Fatalf("none-attested key answered %d, want 422", status)
	}
}

func TestSecurityKeyFactoryAndAddToAsReachAAL3(t *testing.T) {
	maker := keyringtest.NewVirtualManufacturer()
	client := newApp(t, keyring.New[user](passkeysOn, func(cfg *keyring.Config) {
		cfg.WebAuthn.SecurityKeys = keyring.SecurityKeys().WithAttestation()
		cfg.WebAuthn.AttestationRoots = []string{maker.Root}
	}))
	kt := keyringtest.New[user](t, client)
	taylor := createUser(t, client, email)

	// Factory SecurityKey().Attested() proves AAL3 via VerifiedWith.
	attested := kt.Add(taylor, keyringtest.SecurityKey(true).Attested(yubikeyAAGUID).Established())
	kt.ActingAs(taylor, keyringtest.VerifiedWith(attested)).GetJSON("/aal3").AssertNoContent()

	// Unattested SecurityKey reaches AAL2 device-bound, not AAL3.
	plain := kt.Add(taylor, keyringtest.SecurityKey(true).Established())
	kt.ActingAs(taylor, keyringtest.VerifiedWith(plain)).GetJSON("/aal2-device-bound").AssertNoContent()
	kt.ActingAs(taylor, keyringtest.VerifiedWith(plain)).GetJSON("/aal3").AssertStatus(423)

	// VirtualAuthenticator.AddToAs stores an attested security key that reaches AAL3.
	virtual := maker.Key(yubikeyAAGUID)
	added := virtual.AddToAs(kt, taylor, "security-key")
	kt.ActingAs(taylor, keyringtest.VerifiedWith(added)).GetJSON("/aal3").AssertNoContent()
}
