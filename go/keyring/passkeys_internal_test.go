package keyring

import (
	"slices"
	"testing"
)

func TestAPasskeyWouldProveWhatThePHPPackageCountsItFor(t *testing.T) {
	t.Parallel()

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
	t.Parallel()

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
	t.Parallel()

	sorted := offerOrder([]authenticator{{Factor: "password"}, {Factor: "totp"}, {Factor: "passkey"}, {Factor: "recovery"}})
	if sorted[0].Factor != "passkey" || sorted[1].Factor != "totp" {
		t.Errorf("the order is %v", sorted)
	}
}

// A browser sends a domain's ASCII form in an answer's origin and hashes it
// as the relying party ID, so a Unicode APP_URL or origin is taken in that
// form, as the PHP package's getAsciiHost() takes it: kept as written,
// every answer would be refused while the application booted.
func TestUnicodeHostsAreTakenInTheirASCIIForm(t *testing.T) {
	cfg := WebAuthn{Algorithms: []string{"ES256"}}

	rp, err := relyingPartyOf(cfg, "https://BÜCHER.example:8443/app")
	if err != nil {
		t.Fatal(err)
	}
	if rp.ID != "xn--bcher-kva.example" || !slices.Equal(rp.Origins, []string{"https://xn--bcher-kva.example:8443"}) {
		t.Errorf("APP_URL's relying party is %q, %v", rp.ID, rp.Origins)
	}

	// Not transitional, as the URL Standard: ß stays itself.
	cfg.RelyingPartyID, cfg.Origins = "xn--fa-hia.de", []string{"https://faß.de", "https://login.faß.de"}
	if rp, err = relyingPartyOf(cfg, "http://localhost"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rp.Origins, []string{"https://xn--fa-hia.de", "https://login.xn--fa-hia.de"}) {
		t.Errorf("the origins are %v", rp.Origins)
	}

	// A host with no ASCII form isn't a URL, as Url::parse() refuses it.
	cfg.RelyingPartyID, cfg.Origins = "xn--zz.example", []string{"https://xn--zz.example"}
	if _, err := relyingPartyOf(cfg, "http://localhost"); err == nil {
		t.Error("a host with no ASCII form was taken")
	}
	for host, want := range map[string]string{"localhost": "localhost", "127.0.0.1": "127.0.0.1", "::1": "::1", "2001:DB8::1": "2001:db8::1", "例え.テスト": "xn--r8jz45g.xn--zckzah", "a_b.example": "a_b.example"} {
		if got, ok := asciiHost(host); !ok || got != want {
			t.Errorf("%s is %q, %v", host, got, ok)
		}
	}
}
