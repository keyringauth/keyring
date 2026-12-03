package keyring

import (
	"slices"
	"testing"
)

func TestAPasskeyWouldProveWhatThePHPPackageCountsItFor(t *testing.T) {
	meta := func(raw string) *string { return &raw }

	for name, c := range map[string]struct {
		passkey     authenticator
		categories  []string
		deviceBound bool
	}{
		"one that verifies the user and can't sync": {
			authenticator{ID: "a", Factor: "passkey", verifiesUser: true, Meta: meta(`{"backup_eligible":false}`)},
			[]string{possession, inherence}, true,
		},
		"one that may sync": {
			authenticator{ID: "a", Factor: "passkey", verifiesUser: true, Meta: meta(`{"backup_eligible":true}`)},
			[]string{possession, inherence}, false,
		},
		// Unknown counts as synced.
		"one that never said": {
			authenticator{ID: "a", Factor: "passkey", verifiesUser: true},
			[]string{possession, inherence}, false,
		},
		"one that doesn't verify the user": {
			authenticator{ID: "a", Factor: "passkey", Meta: meta(`{"backup_eligible":false}`)},
			[]string{possession}, true,
		},
	} {
		proved := c.passkey.wouldProve(1)
		if !slices.Equal(proved.Categories, c.categories) || !proved.PhishingResistant || proved.DeviceBound != c.deviceBound || proved.Attested || *proved.Authenticator != "a" {
			t.Errorf("%s would prove %+v", name, proved)
		}
	}

	// One that verified the user is AAL2 alone, and one that didn't isn't.
	if got := assuranceOf([]verification{{Factor: "passkey", Categories: []string{possession, inherence}}}); got != 2 {
		t.Errorf("a verified passkey is AAL%d", got)
	}
	if got := assuranceOf([]verification{{Factor: "passkey", Categories: []string{possession}}}); got != 1 {
		t.Errorf("an unverified passkey is AAL%d", got)
	}
}

func TestAPasskeyIsOnlyUnregisteredWithPasskeysOff(t *testing.T) {
	on := []authenticator{{Factor: "passkey"}, {Factor: "totp"}}
	off := []authenticator{{Factor: "passkey", unknown: true}, {Factor: "security-key", unknown: true}}

	if got := unregistered(on); len(got) != 0 {
		t.Errorf("with passkeys on, %v are unregistered", got)
	}
	if got := unregistered(off); !slices.Equal(got, []string{"passkey", "security-key"}) {
		t.Errorf("with passkeys off, %v are unregistered", got)
	}
}

func TestThePasskeyIsOfferedBeforeEveryOtherFactor(t *testing.T) {
	sorted := offerOrder([]authenticator{{Factor: "password"}, {Factor: "totp"}, {Factor: "passkey"}, {Factor: "recovery"}})
	if sorted[0].Factor != "passkey" || sorted[1].Factor != "totp" {
		t.Errorf("the order is %v", sorted)
	}
}
