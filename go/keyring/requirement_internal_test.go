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
	t.Parallel()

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
	t.Parallel()

	limited := aal2().limitedTo([]verification{passwordProved})

	if limited.Factors != 1 || len(limited.Categories) != 0 || !limited.isMetBy([]verification{passwordProved}) {
		t.Errorf("limited to a password, AAL2 is %+v", limited)
	}
}

func TestTheDefaultPolicyAsksForASecondFactorOnceTheUserHasOne(t *testing.T) {
	t.Parallel()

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

// emailSignedIn is an emailed code that signed in (EmailCodesAsSignIn).
var emailSignedIn = verification{Factor: "email-code", Categories: []string{address}, At: 1, SignsIn: true}

func TestAnEmailSignInMeetsARequirementForOneFactorOfAnyKindAloneAndAddsNothingBesideAFactor(t *testing.T) {
	t.Parallel()

	if got := assuranceOf([]verification{emailSignedIn}); got != 1 {
		t.Errorf("an email sign in alone is AAL%d", got)
	}
	if got := assuranceOf([]verification{emailSignedIn, totpProved}); got != 1 {
		t.Errorf("an email sign in and an app are AAL%d", got)
	}
	if got := assuranceOf([]verification{emailSignedIn, passkeyProved}); got != 2 {
		t.Errorf("an email sign in and a passkey are AAL%d", got)
	}
	// A requirement for a kind of factor isn't met by it.
	if (requirement{Factors: 1, Categories: []string{knowledge}}).isMetBy([]verification{emailSignedIn}) {
		t.Error("an email sign in proves knowledge")
	}
	// Without SignsIn, a proof of the address is no factor at all.
	if aal1().isMetBy([]verification{{Factor: "email-code", Categories: []string{address}, At: 1}}) {
		t.Error("an emailed code that's a step meets AAL1")
	}
}

func TestAnEmailSignInProgressesARequirementOnlyWhereItWouldBeTheOneFactor(t *testing.T) {
	t.Parallel()

	if !aal1().wouldProgress(nil, emailSignedIn) {
		t.Error("an email sign in doesn't progress AAL1 from nothing")
	}
	if aal1().wouldProgress([]verification{passwordProved}, emailSignedIn) {
		t.Error("an email sign in progresses AAL1 the password met")
	}
	if aal2().wouldProgress([]verification{totpProved}, emailSignedIn) {
		t.Error("an email sign in progresses AAL2 beside an app")
	}
}

func TestAnEmailSignInIsNeverPlannedFor(t *testing.T) {
	t.Parallel()

	limited := aal2().limitedTo([]verification{emailSignedIn, totpProved})

	if limited.Factors != 1 || !limited.isMetBy([]verification{totpProved}) {
		t.Errorf("limited to an email sign in and an app, AAL2 is %+v", limited)
	}
}

func TestAnEmailSignInNeverStandsInForAFactorTheUserHasBesidesAPassword(t *testing.T) {
	t.Parallel()

	factors2, steps2 := aal1(), aal1()
	factors2.Factors = 2
	steps2.Steps = 2
	for name, policy := range map[string]requirement{"factors(2)": factors2.ifEnrolled(), "steps(2)": steps2.ifEnrolled(), "aal2": aal2().ifEnrolled()} {
		limited := policy.limitedTo([]verification{emailSignedIn, totpProved})
		if limited.isMetBy([]verification{emailSignedIn}) {
			t.Errorf("under %s, an email sign in alone meets %+v for a user with an app", name, limited)
		}
		if !limited.isMetBy([]verification{emailSignedIn, totpProved}) {
			t.Errorf("under %s, an email sign in and the app don't meet %+v", name, limited)
		}
	}

	// In place of a password, which the inbox could reset, it still signs in alone.
	if !factors2.ifEnrolled().limitedTo([]verification{emailSignedIn, passwordProved}).isMetBy([]verification{emailSignedIn}) {
		t.Error("an email sign in doesn't stand in for a password")
	}
	if !factors2.ifEnrolled().limitedTo([]verification{emailSignedIn}).isMetBy([]verification{emailSignedIn}) {
		t.Error("an email sign in alone doesn't sign in a user with nothing else")
	}
}

func TestStepsIfEnrolledTakeAnEmailSignInInPlaceOfThePasswordAndNeverAskForIt(t *testing.T) {
	t.Parallel()

	ctx := laraveltest.New(t, laravel.Options{}).Context()
	cfg := Config{}
	password := authenticator{ID: "password", Factor: "password", virtual: true}
	totp := authenticator{ID: "01j", Factor: "totp"}
	signsIn := emailSignInAuthenticator()
	steps := func(n int) requirement {
		r := aal1()
		r.Steps = n

		return r.ifEnrolled()
	}

	// With a password alone, as many steps as asked come down to the
	// password, or the emailed code in its place.
	for _, n := range []int{2, 3} {
		got := reachable(ctx, cfg, steps(n), []authenticator{password, signsIn})
		if !got.isMetBy([]verification{passwordProved}) || !got.isMetBy([]verification{emailSignedIn}) {
			t.Errorf("for a password, steps(%d) asks %+v, which the password or the emailed code alone doesn't meet", n, got)
		}
	}

	// With a password and an app, the emailed code is never a third step.
	got := reachable(ctx, cfg, steps(3), []authenticator{password, totp, signsIn})
	if !got.isMetBy([]verification{passwordProved, totpProved}) {
		t.Errorf("for a password and an app, steps(3) asks %+v, which they don't meet", got)
	}
	if got.isMetBy([]verification{emailSignedIn}) || got.isMetBy([]verification{passwordProved}) {
		t.Errorf("for a password and an app, steps(3) asks %+v, which one of them meets", got)
	}
}
