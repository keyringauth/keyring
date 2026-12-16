package keyring_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

// shown keeps each attempt a policy was asked about, in order.
type shown struct {
	mu       sync.Mutex
	attempts []keyring.Attempt
	trusted  []bool
}

func (s *shown) note(ctx context.Context, attempt keyring.Attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.attempts = append(s.attempts, attempt)
	s.trusted = append(s.trusted, attempt.Device() != nil && attempt.Device().IsTrusted(ctx))
}

func (s *shown) take() ([]keyring.Attempt, []bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	attempts, trusted := s.attempts, s.trusted
	s.attempts, s.trusted = nil, nil

	return attempts, trusted
}

// trustingPolicy lets a device the user trusts sign in with the password
// alone, as the contract app's "Trusting" users, noting what it's shown.
func trustingPolicy(seen *shown) func(ctx context.Context, _ *user, attempt keyring.Attempt) keyring.Requirement {
	return func(ctx context.Context, _ *user, attempt keyring.Attempt) keyring.Requirement {
		if seen != nil {
			seen.note(ctx, attempt)
		}
		if attempt.Device() != nil && attempt.Device().IsTrusted(ctx) {
			return keyring.AAL1.Requirement()
		}

		return keyring.AAL2.Requirement().IfEnrolled()
	}
}

// trustedBrowser is a browser that signed taylor@example.test in with the
// password and the app, trusting the device, then signed out.
func trustedBrowser(t testing.TB, client *laraveltest.Client) *laraveltest.Client {
	t.Helper()

	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answerTrusting(b, "totp", code(client, 0))
	b.PostJSON("/logout", nil).AssertNoContent()

	return b
}

func TestAPolicyCanLetADeviceTheUserTrustsSignInWithThePasswordAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices).Require(trustingPolicy(nil)))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := trustedBrowser(t, client)

	signIn(b, "taylor@example.test", password).AssertOK().AssertJSONPath("status", "authenticated")

	// It's asked about the device each time, so another browser still
	// needs the second factor.
	passwordStep(t, browser(client, "Browser 2"), "taylor@example.test")

	// And so does this one, once its trust has run out.
	b.PostJSON("/logout", nil).AssertNoContent()
	client.Travel(31 * 24 * time.Hour)
	passwordStep(t, b, "taylor@example.test")
}

func TestAPolicyWithoutAClosureGivesTrustedDevicesNoDiscount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := trustedBrowser(t, client)

	passwordStep(t, b, "taylor@example.test")
}

func TestThePolicyIsShownWhatTheAttemptHasProvedAndTheBrowsersDevice(t *testing.T) {
	parallel(t)

	seen := &shown{}
	client := newApp(t, quick(withDevices).Require(trustingPolicy(seen)))
	client.FreezeSecond()
	_, app := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "remember": true}).AssertStatus(202)
	attempts, _ := seen.take()
	if len(attempts) != 1 {
		t.Fatalf("the password asked the policy %d times, want once", len(attempts))
	}
	first := attempts[0]
	// The risk was assessed, and with no signals found nothing.
	if first.Purpose != keyring.PurposeLogin || !first.Remember || first.Risk == nil || len(first.Risk.Findings) != 0 || first.StepUp ||
		len(first.Verifications) != 1 || first.Verifications[0].Factor != "password" || first.Verifications[0].AuthenticatorID != "" ||
		!slices.Equal(first.Verifications[0].Categories, []string{keyring.Knowledge}) || first.Verifications[0].At.IsZero() {
		t.Errorf("the password showed the policy %+v", first)
	}
	if !first.DeviceResolved() || !first.IsNewDevice() || first.Device() != nil || first.DeviceID() != "" {
		t.Errorf("a browser the account hasn't used was shown as resolved %v, new %v, device %v", first.DeviceResolved(), first.IsNewDevice(), first.Device())
	}

	// Asked again with the answer, which it's shown too.
	answer(b, "totp", code(client, 0)).AssertOK()
	attempts, _ = seen.take()
	if len(attempts) != 1 || len(attempts[0].Verifications) != 2 || attempts[0].Verifications[1].Factor != "totp" ||
		attempts[0].Verifications[1].AuthenticatorID != app || !attempts[0].Remember || !attempts[0].IsNewDevice() {
		t.Fatalf("the answer showed the policy %+v", attempts)
	}

	// Back on the browser it now knows, the device is shown, untrusted.
	b.PostJSON("/logout", nil).AssertNoContent()
	passwordStep(t, b, "taylor@example.test")
	attempts, trusted := seen.take()
	if len(attempts) != 1 || attempts[0].IsNewDevice() || attempts[0].Device() == nil || attempts[0].DeviceID() != attempts[0].Device().ID || trusted[0] {
		t.Fatalf("a known browser showed the policy %+v, trusted %v", attempts, trusted)
	}
}

func TestADeviceSignedOutMidSignInIsNoLongerShownAndTheBrowserIsntNew(t *testing.T) {
	parallel(t)

	seen := &shown{}
	client := newApp(t, quick(withDevices).Require(trustingPolicy(seen)))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := trustedBrowser(t, client)
	client.Travel(time.Minute)

	// The browser it trusts signs in with the password alone; signed out
	// between the password and its answer, it's no longer trusted.
	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()
	if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"trusted_until": nil}); err != nil {
		t.Fatal(err)
	}
	passwordStep(t, b, "taylor@example.test")
	if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"revoked_at": client.Now().UTC().Truncate(time.Second)}); err != nil {
		t.Fatal(err)
	}
	seen.take()

	answer(b, "totp", code(client, 1)).AssertOK()
	attempts, _ := seen.take()
	if len(attempts) != 1 || attempts[0].Device() != nil || attempts[0].DeviceID() == "" || attempts[0].IsNewDevice() {
		t.Fatalf("the answer after the device was signed out showed the policy %+v", attempts)
	}
}

func TestAFreshVerificationAsksThePolicyAboutThisBrowserAndAnUnknownOne(t *testing.T) {
	parallel(t)

	seen := &shown{}
	client := steppingUp(t, quick(withDevices).Require(trustingPolicy(seen)))
	userWithApp(t, client, "taylor@example.test")
	b := trustedBrowser(t, client)
	signIn(b, "taylor@example.test", password).AssertOK()
	client.Travel(stale)
	seen.take()

	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	attempts, trusted := seen.take()
	if len(attempts) != 2 {
		t.Fatalf("a fresh verification asked the policy %d times, want twice", len(attempts))
	}
	if !attempts[0].DeviceResolved() || !trusted[0] || attempts[0].Risk != nil || len(attempts[0].Verifications) != 0 {
		t.Errorf("the first was %+v, trusted %v, want this browser, trusted", attempts[0], trusted[0])
	}
	if attempts[1].DeviceResolved() || attempts[1].Device() != nil || len(attempts[1].Verifications) != 0 {
		t.Errorf("the second was %+v, want one nothing is known of", attempts[1])
	}

	// The stricter stands: the password alone isn't enough, though the
	// policy lets this browser sign in with it.
	confirmWith(b, "password", password).AssertStatus(202)
}

func TestRemovingASignInMethodAsksThePolicyWhatsLeftHasToMeet(t *testing.T) {
	parallel(t)

	seen := &shown{}
	strict := func(ctx context.Context, _ *user, attempt keyring.Attempt) keyring.Requirement {
		seen.note(ctx, attempt)

		return keyring.AAL2.Requirement()
	}
	client := managingUnder(t, quick(managingAuthenticators, func(cfg *keyring.Config) { cfg.Limits.Forms = 0 }).Require(strict), nil)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	b := withApp(t, client, app)
	seen.take()

	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}), "authenticator",
		"You need to keep at least one way to sign in that meets your account's security requirements.")
	rowOf2(t, client, app)

	// Asked last by the removal itself, after the fresh verification the
	// route asks for.
	attempts, _ := seen.take()
	if len(attempts) == 0 {
		t.Fatal("removing a sign-in method didn't ask the policy")
	}
	if last := attempts[len(attempts)-1]; last.DeviceResolved() || len(last.Verifications) != 0 || last.Purpose != keyring.PurposeLogin {
		t.Errorf("removing showed the policy %+v, want a sign in nothing is known of", last)
	}
}

func TestRemovingUnderThePolicyItsOnlyForThoseWhoHaveWhatItAsks(t *testing.T) {
	parallel(t)

	client := managingUnder(t, quick(managingAuthenticators, func(cfg *keyring.Config) { cfg.Limits.Forms = 0 }).
		Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
			return keyring.AAL2.Requirement().IfEnrolled()
		}), nil)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	b := withApp(t, client, app)

	b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}).AssertOK()
}

func TestTheChallengePageOffersWhatTheLastAnswerDecided(t *testing.T) {
	parallel(t)

	lenient := false
	client := newApp(t, quick().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		if lenient {
			return keyring.AAL1.Requirement()
		}

		return keyring.AAL2.Requirement().IfEnrolled()
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// The page isn't the policy's to change: it offers what the password
	// decided until another answer is checked.
	lenient = true
	b.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.factor", "totp")
	answer(b, "totp", code(client, 0)).AssertOK()
}

func TestAStepUpRaisesAPolicyThatAsksLessToASecondFactor(t *testing.T) {
	parallel(t)

	riskStep := stepFunc{name: "StrictRisk", handle: func(c *keyring.StepContext[user]) {
		if c.Attempt.Purpose == keyring.PurposeLogin {
			c.Attempt.StepUp = true
		}
	}}
	k := quick().
		Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement { return keyring.AAL1.Requirement() }).
		Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
			return steps.Replace(keyring.StepAssessRisk, riskStep)
		})
	client := newApp(t, k)
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")

	// The policy is happy with the password, but the step asked for more.
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	// One with nothing more to give signs in with what they have.
	createUser(t, client, "abigail@example.test")
	signIn(browser(client, "Browser 2"), "abigail@example.test", password).AssertOK()
}

func TestNoDowngradeAsksForAnEstablishedKeyAndTakesRecoveryCodesInItsPlace(t *testing.T) {
	parallel(t)

	k := quick().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		return keyring.AAL2.Requirement().NoDowngrade().IfEnrolled()
	})
	client := newApp(t, k)
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)
	key := newPasskey(t)
	passkey := key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	// A key the account has had a while: the app isn't offered, the key
	// and recovery codes are.
	backdate(t, client, passkey, 30)
	passwordStep(t, b, "taylor@example.test")
	b.GetJSON("/login/challenge").AssertOK().
		AssertJSONPath("props.factor", "passkey").
		AssertJSONPath("props.alternatives.0.factor", "recovery")
	if alternatives := b.GetJSON("/login/challenge").JSON[struct {
		Props struct {
			Alternatives []any `json:"alternatives"`
		} `json:"props"`
	}]().Props.Alternatives; len(alternatives) != 1 {
		t.Errorf("the challenge offers %v besides the key", alternatives)
	}
	answer(b, "totp", code(client, 0)).AssertUnprocessable()
	b.PostJSON("/login/challenge/recovery", map[string]any{"code": codes[0]}).AssertOK()
}

func TestNoDowngradeWaitsForTheKeyToBeEstablished(t *testing.T) {
	parallel(t)

	k := quick().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		return keyring.AAL2.Requirement().NoDowngradeExcept().IfEnrolled()
	})
	client := newApp(t, k)
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	// A key added a moment ago, from a stolen session say, doesn't shut
	// the owner's app out.
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()
}

// requiring is Keyring with a policy that asks every sign in for required.
func requiring(required keyring.Requirement, configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(configure...).Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement { return required })
}

func TestANewKeyCountsAsAFactorAloneForWhatASignInCanReach(t *testing.T) {
	parallel(t)

	for name, required := range map[string]keyring.Requirement{
		"phishing resistant": keyring.AAL2.Requirement().PhishingResistant().IfEnrolled(),
		"device bound":       keyring.AAL2.Requirement().DeviceBound().IfEnrolled(),
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, requiring(required))
			client.FreezeSecond()
			// The app and a key that can't leave its device, both added a
			// moment ago with the password typed for them: either is asked
			// for, as a factor, and the key raises nothing until it's
			// established, as the PHP package's provableNow().
			id, _ := userWithApp(t, client, "taylor@example.test")
			newPasskey(t).add(t, client, id, nil)
			b := browser(client, "Browser 1")

			passwordStep(t, b, "taylor@example.test")
			answer(b, "totp", code(client, 0)).AssertOK()
		})
	}
}

func TestAnEstablishedKeyStillRaisesWhatASignInCanReach(t *testing.T) {
	parallel(t)

	client := newApp(t, requiring(keyring.AAL2.Requirement().PhishingResistant().IfEnrolled()))
	client.FreezeSecond()
	id, app := userWithApp(t, client, "taylor@example.test")
	backdate(t, client, app, 30)
	backdate(t, client, newPasskey(t).add(t, client, id, nil), 30)
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertUnprocessable()
}

func TestAFreshVerificationCountsANewKeyAsAFactorAlone(t *testing.T) {
	parallel(t)

	strict := false
	client := steppingUp(t, quick().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		if strict {
			return keyring.AAL2.Requirement().PhishingResistant()
		}

		return keyring.AAL2.Requirement().IfEnrolled()
	}))
	id, _ := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()
	newPasskey(t).add(t, client, id, nil)
	client.Travel(stale)
	strict = true

	// A fresh verification asks the policy as reachable, so the key added
	// a moment ago doesn't raise it to phishing resistance.
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	confirmWith(b, "password", password).AssertStatus(202)
	confirmWith(b, "totp", code(client, 0)).AssertOK()
	b.PostJSON("/change", map[string]any{}).AssertNoContent()
}

func TestAFreshVerificationGoesByAnUnknownBrowserWhenItsTheStricter(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(withDevices).Require(func(_ context.Context, _ *user, attempt keyring.Attempt) keyring.Requirement {
		// This browser's device is known; a browser nothing is known of is
		// asked for a key.
		if attempt.DeviceResolved() {
			return keyring.AAL2.Requirement().IfEnrolled()
		}

		return keyring.AAL2.Requirement().PhishingResistant().IfEnrolled()
	}))
	id, app := userWithApp(t, client, "taylor@example.test")
	backdate(t, client, app, 30)
	// A key that may sync, so the account's strongest is AAL2 alone.
	key := newPasskey(t)
	backdate(t, client, key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.BackupEligible = true }), 30)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()
	client.Travel(stale)

	// The password and the app would do for this browser, but not for the
	// unknown one, and the stricter stands.
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	confirmWith(b, "password", password)
	confirmWith(b, "totp", code(client, 0))
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
}
