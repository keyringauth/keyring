package keyring

import (
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
)

var (
	passwordProved = verification{Factor: "password", Categories: []string{knowledge}, At: 1}
	totpProved     = verification{Factor: "totp", Categories: []string{possession}, At: 1}
	passkeyProved  = verification{Factor: "passkey", Categories: []string{possession, inherence}, PhishingResistant: true, DeviceBound: true, At: 1}
)

func TestAPasswordAloneIsAAL1AndASecondFactorMakesItAAL2(t *testing.T) {
	if got := assuranceOf([]verification{passwordProved}); got != 1 {
		t.Errorf("a password alone is AAL%d", got)
	}
	if got := assuranceOf([]verification{passwordProved, totpProved}); got != 2 {
		t.Errorf("a password and a code are AAL%d", got)
	}
	if got := assuranceOf([]verification{totpProved}); got != 1 {
		t.Errorf("a code alone is AAL%d", got)
	}
	if got := assuranceOf(nil); got != 0 {
		t.Errorf("nothing is AAL%d", got)
	}
	// A passkey that verified the user is two kinds at once.
	if got := assuranceOf([]verification{passkeyProved}); got != 2 {
		t.Errorf("a passkey is AAL%d", got)
	}
	// An emailed code is a step, never a factor.
	if aal2().isMetBy([]verification{passwordProved, {Factor: "email-code", Categories: []string{address}}}) {
		t.Error("a password and an emailed code meet AAL2")
	}
}

func TestAAL2LimitedToAPasswordAsksForThePasswordAlone(t *testing.T) {
	limited := aal2().limitedTo([]verification{passwordProved})

	if limited.Factors != 1 || len(limited.Categories) != 0 || !limited.isMetBy([]verification{passwordProved}) {
		t.Errorf("limited to a password, AAL2 is %+v", limited)
	}
}

func TestTheDefaultPolicyAsksForASecondFactorOnceTheUserHasOne(t *testing.T) {
	// The application's clock, which reachable reads.
	ctx := laraveltest.New(t, laravel.Options{}).Context()
	cfg := Config{}
	password := authenticator{ID: "password", Factor: "password", virtual: true}
	totp := authenticator{ID: "01j", Factor: "totp"}

	if got := reachable(ctx, cfg, aal2().ifEnrolled(), []authenticator{password}); got.Factors != 1 || !got.isMetBy([]verification{passwordProved}) {
		t.Errorf("for a password alone the policy asks %+v", got)
	}
	if got := reachable(ctx, cfg, aal2().ifEnrolled(), []authenticator{password, totp}); got.isMetBy([]verification{passwordProved}) {
		t.Errorf("for a password and a TOTP app the policy asks %+v, which a password alone meets", got)
	}
	// Recovery codes stand in for a factor that's lost, so they're no
	// second factor of their own.
	recovery := authenticator{ID: "01k", Factor: "recovery", remaining: 8}
	if got := reachable(ctx, cfg, aal2().ifEnrolled(), []authenticator{password, recovery}); !got.isMetBy([]verification{passwordProved}) {
		t.Errorf("for a password and recovery codes the policy asks %+v", got)
	}
}
