package keyring

import "testing"

// What keyring:import says of passkeys that came across but will be
// refused at sign in, as the Rust crate's import/passkeys.rs tests have it.

func TestARefusalNamesTheUsersOnceEach(t *testing.T) {
	t.Parallel()

	cfg := Config{WebAuthn: WebAuthn{Algorithms: []string{"ES256", "EdDSA"}}}

	if got, want := passkeyRefusal(cfg, "RS256", []int64{1, 2, 1}), `3 imported passkeys signing with RS256 will be refused at sign in: RS256 isn't in WebAuthn.Algorithms. Add "RS256" to that list to keep them working, or their users will need to add a new passkey. Users 1, 2.`; got != want {
		t.Errorf("the refusal says %q, want %q", got, want)
	}
}

func TestAShortRSAKeyIsSentToTheMinimum(t *testing.T) {
	t.Parallel()

	cfg := Config{WebAuthn: WebAuthn{Algorithms: []string{"ES256", "EdDSA"}}}
	cfg.WebAuthn.Algorithms = []string{"ES256", "RS256"}

	if got, want := passkeyRefusal(cfg, "RS256", []int64{5}), "1 imported passkey signing with RS256 will be refused at sign in: the RSA key is shorter than WebAuthn.MinimumRSABits allows. Lower that (2048 is the least Keyring takes) to keep them working, or their users will need to add a new passkey. User 5."; got != want {
		t.Errorf("the refusal says %q, want %q", got, want)
	}
}

func TestAnMLDSALevelThatIsntListedIsSentToTheList(t *testing.T) {
	t.Parallel()

	cfg := Config{WebAuthn: WebAuthn{Algorithms: []string{"ES256", "EdDSA"}}}

	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		if got, want := passkeyRefusal(cfg, name, []int64{7}), "1 imported passkey signing with "+name+" will be refused at sign in: "+name+` isn't in WebAuthn.Algorithms. Add "`+name+`" to that list to keep them working, or their users will need to add a new passkey. User 7.`; got != want {
			t.Errorf("the refusal says %q, want %q", got, want)
		}
	}
}

func TestAnMLDSALevelIsntSentToTheListWhereThisBuildHasNoMLDSA(t *testing.T) {
	previous := mlDSAAvailable
	mlDSAAvailable = func() bool { return false }
	t.Cleanup(func() { mlDSAAvailable = previous })

	for _, listed := range [][]string{{"ES256", "EdDSA"}, {"ES256", "ML-DSA-65"}} {
		cfg := Config{WebAuthn: WebAuthn{Algorithms: listed}}

		if got, want := passkeyRefusal(cfg, "ML-DSA-65", []int64{7}), "1 imported passkey signing with ML-DSA-65 will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User 7."; got != want {
			t.Errorf("with %v listed, the refusal says %q, want %q", listed, got, want)
		}
	}
}

func TestAnUnreadableKeyCannotBeChecked(t *testing.T) {
	t.Parallel()

	cfg := Config{WebAuthn: WebAuthn{Algorithms: []string{"ES256", "EdDSA"}}}

	if got, want := passkeyRefusal(cfg, "a key that can't be read", []int64{3}), "1 imported passkey signing with a key that can't be read will be refused at sign in: this server can't check those signatures, so their users will need to add a new passkey. User 3."; got != want {
		t.Errorf("the refusal says %q, want %q", got, want)
	}
}

func TestAFIDOU2FKeyIsSaidToNeedTheAppIDExtension(t *testing.T) {
	t.Parallel()

	for _, listed := range [][]string{{"ES256", "EdDSA"}, {"EdDSA"}} {
		cfg := Config{WebAuthn: WebAuthn{Algorithms: listed}}

		if got, want := passkeyRefusal(cfg, refusedU2F, []int64{4, 9}), "2 imported passkeys stored as a FIDO U2F key will be refused at sign in: a FIDO U2F key only signs in through the appid extension, which Keyring doesn't send, so their users will need to add a new passkey. Users 4, 9."; got != want {
			t.Errorf("with %v listed, the refusal says %q, want %q", listed, got, want)
		}
	}
}

// As the Rust crate's sign_out.rs has it: only digits that fit in a user's
// integer ID could be one.
func TestOnlyDigitsThatFitCouldBeAnID(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"42": true, "123456789012345678": true,
		"taylor@example.test": false, "": false, "-1": false, "+1": false, "1234567890123456789": false, " 42": false,
	} {
		if got := couldBeID(name); got != want {
			t.Errorf("%q could be an ID: %t, want %t", name, got, want)
		}
	}
}

func TestTheProvidersTableIsAfterTheLastColon(t *testing.T) {
	t.Parallel()

	for userType, want := range map[string]string{
		"pgsql:users":           "users",
		"conn:with:colon:users": "users",
		"users":                 "users",
	} {
		if got := tableOf(userType); got != want {
			t.Errorf("%q names the table %q, want %q", userType, got, want)
		}
	}
}
