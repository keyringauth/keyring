package keyringtest

import (
	"slices"
	"sync"
	"testing"

	"github.com/keyringphp/keyring/go/keyring/internal/faked"
)

// Fake decides factor checks in tests without real codes or signatures,
// so an application's tests exercise its own rules rather than WebAuthn's,
// as the PHP package's KeyringFake. Make it with [Keyring.Fake]:
//
//	fake := kt.Fake().Pass("totp", "passkey").Fail("email-code")
//
//	// ... sign in ...
//
//	fake.AssertVerified("totp").AssertNotChecked("recovery")
//
// What it decides:
//
//   - A factor it passes verifies with whatever is posted, even nothing:
//     its rules are skipped.
//   - A factor it fails always fails.
//   - Any factor it isn't told about is checked for real.
//   - Passing sso skips the provider's part, so no ProviderIdentityAccepted
//     is dispatched at sign in. Use a [FakeIdentityProvider] to test that.
//
// Identifying the user still happens for real: posting an unknown address
// to /login fails even when password passes, a passkey sign in still needs
// an answer naming one of the user's passkeys, and an identity provider's
// sign in still needs the account it vouches for linked. Rate limiting,
// devices, risk and the policy all run as normal.
//
// It also notes every factor check made once the account is known, faked
// or real, for its assertions. A factor checked inside a request that does
// something else, such as the password that adds a first second factor, is
// checked for real and not noted, as in the PHP package.
//
// It's safe for concurrent use.
type Fake struct {
	t testing.TB

	mu        sync.Mutex
	decisions map[string]bool
	checks    []Check
}

// Check is a factor check a [Fake] noted: the factor's key, and whether it
// verified.
type Check struct {
	Factor   string
	Verified bool
}

// Fake has the application decide factor checks with a new [Fake] from now
// on, until the test ends, as the PHP package's Keyring::fake(). Keep it for
// its assertions, which report to the test New was given. Calling it again
// starts a new fake in its place, with nothing decided and nothing noted.
// Fakes stack: when a subtest's ends, the one before it decides again.
func (k *Keyring[U]) Fake() *Fake {
	f := &Fake{t: k.t, decisions: map[string]bool{}}
	k.t.Cleanup(faked.Install(k.k, f))

	return f
}

// Pass passes these factors, by key, such as totp or passkey, without
// their proof.
func (f *Fake) Pass(factors ...string) *Fake {
	return f.decide(factors, true)
}

// Fail fails these factors, by key, whatever is posted.
func (f *Fake) Fail(factors ...string) *Fake {
	return f.decide(factors, false)
}

func (f *Fake) decide(factors []string, passes bool) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, factor := range factors {
		f.decisions[factor] = passes
	}

	return f
}

// Decision is whether the factor passes, and whether the test decided it
// at all: undecided, it's checked for real.
func (f *Fake) Decision(factor string) (passes, decided bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	passes, decided = f.decisions[factor]

	return passes, decided
}

// Record notes a factor check and how it went, faked or real. Keyring calls
// it.
func (f *Fake) Record(factor string, verified bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, Check{Factor: factor, Verified: verified})
}

// Checks is every check noted so far, in order.
func (f *Fake) Checks() []Check {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.checks)
}

// AssertVerified fails the test unless the factor was checked and verified
// at least once.
func (f *Fake) AssertVerified(factor string) *Fake {
	f.t.Helper()

	return f.assertChecked(factor, true, -1)
}

// AssertVerifiedTimes fails the test unless the factor was checked and
// verified this many times.
func (f *Fake) AssertVerifiedTimes(factor string, times int) *Fake {
	f.t.Helper()

	return f.assertChecked(factor, true, times)
}

// AssertFailed fails the test unless the factor was checked and failed at
// least once.
func (f *Fake) AssertFailed(factor string) *Fake {
	f.t.Helper()

	return f.assertChecked(factor, false, -1)
}

// AssertFailedTimes fails the test unless the factor was checked and
// failed this many times.
func (f *Fake) AssertFailedTimes(factor string, times int) *Fake {
	f.t.Helper()

	return f.assertChecked(factor, false, times)
}

// AssertNotChecked fails the test if the factor was checked.
func (f *Fake) AssertNotChecked(factor string) *Fake {
	f.t.Helper()

	if f.count(factor, nil) > 0 {
		f.t.Errorf("The [%s] factor was checked.", factor)
	}

	return f
}

// AssertNothingChecked fails the test if any factor was checked, naming
// each.
func (f *Fake) AssertNothingChecked() *Fake {
	f.t.Helper()

	var checked []string
	for _, check := range f.Checks() {
		if !slices.Contains(checked, check.Factor) {
			checked = append(checked, check.Factor)
		}
	}
	if len(checked) > 0 {
		f.t.Errorf("Factors were checked: %q.", checked)
	}

	return f
}

func (f *Fake) assertChecked(factor string, verified bool, times int) *Fake {
	f.t.Helper()

	count := f.count(factor, &verified)
	outcome := "failed"
	if verified {
		outcome = "verified"
	}
	switch {
	case times < 0 && count == 0:
		f.t.Errorf("The [%s] factor never %s.", factor, outcome)
	case times >= 0 && count != times:
		f.t.Errorf("The [%s] factor %s %d times instead of %d.", factor, outcome, count, times)
	}

	return f
}

func (f *Fake) count(factor string, verified *bool) int {
	count := 0
	for _, check := range f.Checks() {
		if check.Factor == factor && (verified == nil || check.Verified == *verified) {
			count++
		}
	}

	return count
}
