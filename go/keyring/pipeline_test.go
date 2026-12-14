package keyring_test

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// stepFunc is a step of a test's own, under the name it's given.
type stepFunc struct {
	name   string
	handle func(c *keyring.StepContext[user])
}

func (s stepFunc) Name() string { return s.name }

func (s stepFunc) Handle(_ *web.Request, c *keyring.StepContext[user]) error {
	s.handle(c)

	return nil
}

// refuseBlocked refuses a sign in by anyone whose name starts with
// "Blocked", as the contract app's step does.
type refuseBlocked struct{}

func (refuseBlocked) Handle(_ *web.Request, c *keyring.StepContext[user]) error {
	if c.Attempt.Purpose == keyring.PurposeLogin && strings.HasPrefix(c.User.Name, "Blocked") {
		c.Fail()
	}

	return nil
}

// generic is a step whose type has a type argument.
type generic[T any] struct{}

func (*generic[T]) Handle(*web.Request, *keyring.StepContext[user]) error { return nil }

// refusing is a step that refuses every verification that passes.
func refusing(passes func(c *keyring.StepContext[user]) bool) stepFunc {
	return stepFunc{name: "Refusing", handle: func(c *keyring.StepContext[user]) {
		if passes(c) {
			c.Fail()
		}
	}}
}

// piped is Keyring with the change to its steps.
func piped(change func(steps keyring.Steps[user]) keyring.Steps[user], configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(configure...).Pipeline(change)
}

func rename(t testing.TB, client interface{ Context() context.Context }, email, name string) {
	t.Helper()

	if _, err := db.Table("users").Where("email", "=", email).Update(client.Context(), db.Values{"name": name}); err != nil {
		t.Fatal(err)
	}
}

func TestTheDefaultStepsAreThePHPPackagesInOrder(t *testing.T) {
	parallel(t)

	k := quick()
	newApp(t, k)

	want := []string{"EnsureNotThrottled", "VerifyFactor", "ResolveDevice", "EnsureNotRiskLocked", "AssessRisk", "DetermineRequirement", "CompleteAttempt"}
	if got := k.StepNames(); !slices.Equal(got, want) {
		t.Errorf("the steps are %v, want %v", got, want)
	}
	if got := k.DangerouslyChangedSteps(); len(got) != 0 {
		t.Errorf("nothing changed, but %v were dangerously", got)
	}
}

func TestStepsGoBeforeAfterAndInPlaceOfOthers(t *testing.T) {
	parallel(t)

	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.
			After(keyring.StepResolveDevice, refuseBlocked{}).
			Before(keyring.StepDetermineRequirement, stepFunc{name: "Before"}, stepFunc{name: "AlsoBefore"}).
			Replace(keyring.StepAssessRisk, stepFunc{name: "OwnRisk"}).
			Remove(keyring.StepResolveDevice)
	})
	newApp(t, k)

	want := []string{"EnsureNotThrottled", "VerifyFactor", "refuseBlocked", "EnsureNotRiskLocked", "OwnRisk", "Before", "AlsoBefore", "DetermineRequirement", "CompleteAttempt"}
	if got := k.StepNames(); !slices.Equal(got, want) {
		t.Errorf("the steps are %v, want %v", got, want)
	}
}

func TestChangesAddUpAndLeaveTheStepsTheyWereGivenAlone(t *testing.T) {
	parallel(t)

	var given keyring.Steps[user]
	k := quick().
		Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
			given = steps

			return steps.After(keyring.StepResolveDevice, stepFunc{name: "First"})
		}).
		Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
			return steps.After("First", stepFunc{name: "Second"})
		})
	newApp(t, k)

	if got := k.StepNames(); !slices.Equal(got[3:5], []string{"First", "Second"}) {
		t.Errorf("the steps are %v", got)
	}
	if slices.Contains(given.Names(), "First") {
		t.Errorf("a change reached the steps it was given: %v", given.Names())
	}
}

func TestAStepIsNamedByItsTypeUnlessItSaysOtherwise(t *testing.T) {
	parallel(t)

	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refuseBlocked{}, &generic[int]{}, stepFunc{name: "Named"})
	})
	newApp(t, k)

	if got := k.StepNames()[3:6]; !slices.Equal(got, []string{"refuseBlocked", "generic", "Named"}) {
		t.Errorf("the steps are named %v", got)
	}
}

func TestChangesKeyringRefusesStopTheApplicationBooting(t *testing.T) {
	parallel(t)

	for name, test := range map[string]struct {
		change func(steps keyring.Steps[user]) keyring.Steps[user]
		says   string
	}{
		"replacing a mandatory step": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] {
				return s.Replace(keyring.StepEnsureNotRiskLocked, stepFunc{name: "Mine"})
			},
			says: "Step [EnsureNotRiskLocked] is mandatory: without it a security check stops running. Use DangerouslyReplace() or DangerouslyRemove() if you really mean to give that check up.",
		},
		"removing a mandatory step": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] { return s.Remove(keyring.StepDetermineRequirement) },
			says:   "Step [DetermineRequirement] is mandatory",
		},
		"removing a check fixed in Keyring's code": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] { return s.Remove(keyring.StepVerifyFactor) },
			says:   "It can't be replaced or removed here, even dangerously: it identifies the user and checks the proof",
		},
		"dangerously removing the rate limits": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] {
				return s.DangerouslyRemove(keyring.StepEnsureNotThrottled)
			},
			says: "Step [EnsureNotThrottled] can't be dangerously replaced or removed here: its rate limits are asked before the proof",
		},
		"dangerously replacing completing the attempt": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] {
				return s.DangerouslyReplace(keyring.StepCompleteAttempt, stepFunc{name: "Mine"})
			},
			says: "Step [CompleteAttempt] can't be dangerously replaced or removed here",
		},
		"a step that isn't there": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] { return s.After("Missing", stepFunc{name: "Mine"}) },
			says:   "Step [Missing] is not in the pipeline.",
		},
		"dangerously changing a step that isn't there": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] { return s.DangerouslyRemove("Missing") },
			says:   "Step [Missing] is not in the pipeline.",
		},
		"a step before the proof": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] {
				return s.Before(keyring.StepVerifyFactor, stepFunc{name: "Early"})
			},
			says: "Step [Early] can't run before VerifyFactor or after CompleteAttempt: the application's own steps run between them.",
		},
		"steps of its own": {
			change: func(keyring.Steps[user]) keyring.Steps[user] { return keyring.Steps[user]{} },
			says:   "Step [EnsureNotThrottled] is missing: change the steps the pipeline gives you and return them, rather than steps of your own.",
		},
		"a step after completing": {
			change: func(s keyring.Steps[user]) keyring.Steps[user] {
				return s.After(keyring.StepCompleteAttempt, stepFunc{name: "Late"})
			},
			says: "Step [Late] can't run before VerifyFactor or after CompleteAttempt",
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := bootError(t, piped(test.change), nil)
			if err == nil || !strings.Contains(err.Error(), test.says) {
				t.Errorf("booting failed with %v, want it to say %q", err, test.says)
			}
		})
	}
}

func TestTheStepsAreKnownBeforeKeyringIsRegistered(t *testing.T) {
	parallel(t)

	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, stepFunc{name: "Mine"}).DangerouslyRemove(keyring.StepAssessRisk)
	})

	want := []string{"EnsureNotThrottled", "VerifyFactor", "ResolveDevice", "Mine", "EnsureNotRiskLocked", "DetermineRequirement", "CompleteAttempt"}
	if got := k.StepNames(); !slices.Equal(got, want) {
		t.Errorf("the steps are %v, want %v", got, want)
	}
	if got := k.DangerouslyChangedSteps(); !slices.Equal(got, []string{"AssessRisk"}) {
		t.Errorf("the steps dangerously changed are %v", got)
	}
}

func TestChangingThePipelineAfterRegisterPanics(t *testing.T) {
	parallel(t)

	k := quick()
	newApp(t, k)

	defer func() {
		if recover() == nil {
			t.Error("a change after Register was taken, and would never run")
		}
	}()
	k.Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] { return steps })
}

func TestDangerousChangesAreListedAndWarnedOfAsKeyringBoots(t *testing.T) {
	capture := captureLog(t)
	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.
			DangerouslyRemove(keyring.StepEnsureNotRiskLocked).
			DangerouslyReplace(keyring.StepDetermineRequirement, stepFunc{name: "OwnRequirement"}).
			DangerouslyRemove(keyring.StepAssessRisk)
	})
	newApp(t, k)

	if got := k.DangerouslyChangedSteps(); !slices.Equal(got, []string{"EnsureNotRiskLocked", "DetermineRequirement", "AssessRisk"}) {
		t.Errorf("the steps dangerously changed are %v", got)
	}
	for _, step := range []string{"EnsureNotRiskLocked", "DetermineRequirement", "AssessRisk"} {
		level, attrs, found := capture.line("Keyring's [" + step + "] pipeline step was dangerously removed or replaced, so the security check it performs is off.")
		if !found || level != slog.LevelWarn || attrs["keyring.step"] != step {
			t.Errorf("for %s logged %v %v %v", step, found, level, attrs)
		}
	}
}

func TestAStepOfTheApplicationsOwnRefusesARightPasswordAsAWrongOne(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refuseBlocked{})
	}))
	createUser(t, client, "taylor@example.test")
	rename(t, client, "taylor@example.test", "Blocked Taylor")
	b := browser(client, "Browser 1")

	refused := signIn(b, "taylor@example.test", password).AssertUnprocessable()
	wrongly := signIn(browser(client, "Browser 2"), "taylor@example.test", wrong).AssertUnprocessable()
	if got, want := refused.JSON[map[string]any](), wrongly.JSON[map[string]any](); !reflect.DeepEqual(got, want) {
		t.Errorf("refused with %v, a wrong password with %v", got, want)
	}
	if signedIn(t, b) {
		t.Error("a step's refusal signed in")
	}
	// The password was right, so it isn't said to have failed: only the
	// wrong one is logged.
	if failed := loggedOf(t, client, "factor_failed"); len(failed) != 1 {
		t.Errorf("logged %d factor failures, want the wrong password's alone", len(failed))
	}

	// Everyone else signs in.
	createUser(t, client, "abigail@example.test")
	signIn(browser(client, "Browser 3"), "abigail@example.test", password).AssertOK()
}

func TestAStepsRefusalCountsAgainstTheLimitsAsAWrongProofDoes(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refuseBlocked{})
	}, func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 2
		cfg.Limits.Consecutive = 0
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	rename(t, client, "taylor@example.test", "Blocked Taylor")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertUnprocessable()
	signIn(b, "taylor@example.test", password).AssertUnprocessable()
	signIn(b, "taylor@example.test", password).AssertTooManyRequests()
	if failed := loggedOf(t, client, "factor_failed"); len(failed) != 0 {
		t.Errorf("logged %d factor failures for right passwords", len(failed))
	}
}

func TestAStepRunsForAPasskeyAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refusing(func(c *keyring.StepContext[user]) bool {
			return c.Factor == "passkey" && c.Identifying
		}))
	}))
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertUnprocessable().
		AssertJSONPath("errors.credential.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Error("a step's refusal of a passkey signed in")
	}
	if failed := loggedOf(t, client, "factor_failed"); len(failed) != 0 {
		t.Errorf("logged %d factor failures for a right passkey", len(failed))
	}
	// Only the passkey alone: the password goes on to ask for the key.
	passwordStep(t, b, "taylor@example.test")
}

func TestAStepRunsForEachAnswerAtTheChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refusing(func(c *keyring.StepContext[user]) bool {
			return c.Factor == "totp" && !c.Identifying && len(c.Attempt.Verifications) == 2
		}))
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	if signedIn(t, b) {
		t.Error("a step's refusal of a right code signed in")
	}
	if failed := loggedOf(t, client, "second_factor_failed"); len(failed) != 0 {
		t.Errorf("logged %d second factor failures for a right code", len(failed))
	}
}

func TestAStepRunsForAConfirm(t *testing.T) {
	parallel(t)

	client := steppingUp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refusing(func(c *keyring.StepContext[user]) bool {
			return c.Attempt.Purpose == keyring.PurposeConfirm
		}))
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertUnprocessable()
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
}

func TestAStepsErrorFailsTheVerificationWithIt(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, failingStep{})
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertStatus(500)
	if signedIn(t, b) {
		t.Error("a step that failed signed in")
	}
}

type failingStep struct{}

func (failingStep) Handle(*web.Request, *keyring.StepContext[user]) error {
	return errors.New("the step failed")
}

func TestWithoutTheDeviceStepNoBrowserIsNew(t *testing.T) {
	parallel(t)

	seen := &shown{}
	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.Remove(keyring.StepResolveDevice)
	}, withDevices).Require(trustingPolicy(seen))
	client := newApp(t, k)
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	attempts, _ := seen.take()
	if len(attempts) != 1 || attempts[0].DeviceResolved() || attempts[0].IsNewDevice() {
		t.Fatalf("without the device step the policy was shown %+v", attempts)
	}
}

func TestAStepThatReplacesTheDeviceStepResolvesTheDevice(t *testing.T) {
	parallel(t)

	seen := &shown{}
	own := ownDeviceStep{}
	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.Replace(keyring.StepResolveDevice, own)
	}, withDevices).Require(trustingPolicy(seen))
	client := newApp(t, k)
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := trustedBrowser(t, client)
	seen.take()

	signIn(b, "taylor@example.test", password).AssertOK()
	attempts, trusted := seen.take()
	if len(attempts) != 1 || !attempts[0].DeviceResolved() || attempts[0].Device() == nil || !trusted[0] {
		t.Fatalf("with a device step of its own the policy was shown %+v", attempts)
	}
}

// ownDeviceStep looks the device up as Keyring's own step does.
type ownDeviceStep struct{}

func (ownDeviceStep) Handle(r *web.Request, c *keyring.StepContext[user]) error {
	if c.Attempt.DeviceResolved() {
		return nil
	}
	device, err := keyring.From[user](r).FindDevice(r, c.User)
	if err != nil {
		return err
	}
	c.Attempt.ResolveDevice(device)

	return nil
}

func TestADangerouslyRemovedRiskLockCheckIsGivenUpNotAskedFor(t *testing.T) {
	parallel(t)

	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.DangerouslyRemove(keyring.StepEnsureNotRiskLocked)
	})
	client := newApp(t, k)
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if refused := loggedOf(t, client, "verification_refused"); len(refused) != 0 {
		t.Errorf("logged %d refusals", len(refused))
	}
}

func TestADangerouslyReplacedCheckThatMarksItselfLetsASignInComplete(t *testing.T) {
	parallel(t)

	k := piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.DangerouslyReplace(keyring.StepEnsureNotRiskLocked, stepFunc{name: "OwnRiskLock", handle: func(c *keyring.StepContext[user]) {
			c.RiskLockChecked = true
		}})
	})
	client := newApp(t, k)
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
}

// forgettingTheRiskLock takes back the risk lock's mark, as a request that
// got past the check would leave it.
func forgettingTheRiskLock(steps keyring.Steps[user]) keyring.Steps[user] {
	return steps.After(keyring.StepEnsureNotRiskLocked, stepFunc{name: "Forgetting", handle: func(c *keyring.StepContext[user]) {
		c.RiskLockChecked = false
	}})
}

func TestAVerificationACheckDidntRunForIsRefusedAndLogged(t *testing.T) {
	capture := captureLog(t)
	var said []keyring.VerificationRefused[user]
	client := newApp(t, piped(forgettingTheRiskLock), listening(&said))
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Error("a verification the risk lock wasn't checked for signed in")
	}

	if len(said) != 1 || said[0].User == nil || said[0].User.ID != id || said[0].Factor != "password" ||
		said[0].Purpose != keyring.PurposeLogin || !slices.Equal(said[0].Skipped, []string{"EnsureNotRiskLocked"}) {
		t.Errorf("said %+v", said)
	}
	refused := loggedOf(t, client, "verification_refused")
	if len(refused) != 1 || refused[0].Severity != "critical" || *refused[0].Factor != "password" ||
		*refused[0].AuthenticatableID != id || *refused[0].Meta != `{"skipped":["EnsureNotRiskLocked"]}` {
		t.Errorf("logged %+v", refused)
	}
	if failed := loggedOf(t, client, "factor_failed"); len(failed) != 0 {
		t.Errorf("logged %d factor failures for a right password", len(failed))
	}
	if level, _, found := capture.line("Keyring refused to complete a verification because these steps did not run before it: EnsureNotRiskLocked"); !found || level != slog.LevelError {
		t.Errorf("logged the refusal %v at %v", found, level)
	}
}

func TestTheFinalGateWaitsForTheAnswerThatCompletesTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(forgettingTheRiskLock))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// Short of its requirement, the password goes on to the challenge.
	passwordStep(t, b, "taylor@example.test")
	if refused := loggedOf(t, client, "verification_refused"); len(refused) != 0 {
		t.Fatalf("the password was refused at the gate: %+v", refused)
	}

	answer(b, "totp", code(client, 0)).AssertUnprocessable()
	if refused := loggedOf(t, client, "verification_refused"); len(refused) != 1 || *refused[0].Factor != "totp" {
		t.Errorf("logged %+v", refused)
	}
	if signedIn(t, b) {
		t.Error("the answer that completed the sign in got past the gate")
	}
}

func TestTheFinalGateRefusesAConfirmToo(t *testing.T) {
	var said []keyring.VerificationRefused[user]
	client := steppingUpWith(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepEnsureNotRiskLocked, stepFunc{name: "ForgettingOnConfirm", handle: func(c *keyring.StepContext[user]) {
			if c.Attempt.Purpose == keyring.PurposeConfirm {
				c.RiskLockChecked = false
			}
		}})
	}), []laraveltest.Option{listening(&said)})
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	confirmWith(b, "password", password).AssertUnprocessable()
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	if len(said) != 1 || said[0].Purpose != keyring.PurposeConfirm || said[0].Factor != "password" {
		t.Errorf("said %+v", said)
	}
	if refused := loggedOf(t, client, "verification_refused"); len(refused) != 1 || *refused[0].Factor != "password" {
		t.Errorf("logged %+v", refused)
	}
}

func TestAStepCantLowerWhatAConfirmAsks(t *testing.T) {
	parallel(t)

	client := steppingUp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepDetermineRequirement, stepFunc{name: "Lenient", handle: func(c *keyring.StepContext[user]) {
			lenient := keyring.AAL1.Requirement()
			c.Requirement = &lenient
		}})
	}))
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	client.Travel(stale)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))

	// The confirm goes by what it was started with, the password and the
	// app, whatever a step sets.
	confirmWith(b, "password", password).AssertStatus(202)
	assertConfirmRequired(t, b.PostJSON("/change", map[string]any{}))
	confirmWith(b, "totp", code(client, 0)).AssertOK()
	b.PostJSON("/change", map[string]any{}).AssertNoContent()
}

func TestASignInWithoutTheRequirementStepIsAskedOfThePolicy(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.DangerouslyRemove(keyring.StepDetermineRequirement)
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	// And an account with a sign-in method Keyring can't check is still
	// refused.
	id := createUser(t, client, "abigail@example.test")
	addUnchecked(t, client, id, 30)
	signIn(browser(client, "Browser 2"), "abigail@example.test", password).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "Your account needs a sign-in method that isn't set up. Please contact support.")
}

func TestADangerouslyReplacedRequirementStepDecidesTheRequirement(t *testing.T) {
	parallel(t)

	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.DangerouslyReplace(keyring.StepDetermineRequirement, stepFunc{name: "Lenient", handle: func(c *keyring.StepContext[user]) {
			lenient := keyring.AAL1.Requirement()
			c.Requirement = &lenient
		}})
	}))
	userWithApp(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
}

func TestTheRequirementStepSaysWhatItDecided(t *testing.T) {
	parallel(t)

	var decided []bool
	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepDetermineRequirement, stepFunc{name: "Looking", handle: func(c *keyring.StepContext[user]) {
			decided = append(decided, c.Requirement != nil && c.Requirement.IsMetBy(c.Attempt.Verifications))
		}})
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()
	if !slices.Equal(decided, []bool{false, true}) {
		t.Errorf("the requirement was met %v, want only once the code was in", decided)
	}
}

func TestAStepsDeviceAndStepUpAreKeptForTheNextAnswer(t *testing.T) {
	parallel(t)

	var stepUps []bool
	client := newApp(t, piped(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.Replace(keyring.StepAssessRisk, stepFunc{name: "Once", handle: func(c *keyring.StepContext[user]) {
			stepUps = append(stepUps, c.Attempt.StepUp)
			c.Attempt.StepUp = true
		}})
	}, withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	client.Travel(time.Second)
	answer(b, "totp", code(client, 0)).AssertOK()
	if !slices.Equal(stepUps, []bool{false, true}) {
		t.Errorf("the step was shown step-ups %v, want the first answer's kept for the second", stepUps)
	}
}
