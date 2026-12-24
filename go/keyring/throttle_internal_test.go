package keyring

import (
	"testing"
	"time"

	"go.laravel.com/config"
)

func TestLockoutsDoubleUpToTheLongest(t *testing.T) {
	t.Parallel()

	for lockouts, want := range map[int64]time.Duration{1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 20: time.Hour, 1 << 40: time.Hour} {
		if got := lockLength(time.Minute, lockouts, time.Hour); got != want {
			t.Errorf("after %d lockouts the lock is %s, want %s", lockouts, got, want)
		}
	}
}

func TestTheLimitsNameTheAccountByItsType(t *testing.T) {
	t.Parallel()

	owner := account{id: 7, kind: `App\Models\User`, sessionKind: "pgsql:users"}

	if owner.key() != `user:App\Models\User:7` || owner.sessionUserID() != "7" {
		t.Errorf("the account is %q and %q", owner.key(), owner.sessionUserID())
	}
}

func TestAPasswordSignInCountsAgainstTheAddressTheNameAndTheAccount(t *testing.T) {
	t.Parallel()

	settings := configFromEnv(config.NewEnv(nil)).Limits
	owner := account{id: 7, kind: `App\Models\User`}

	var keys []string
	for _, l := range factorLimits(settings, true, "password", "taylor@example.test", "203.0.113.7", &owner, false, "mark") {
		keys = append(keys, l.key+map[bool]string{true: " (quiet)"}[l.quiet])
	}
	want := []string{
		"password|ip|203.0.113.7",
		"password|account|typed:taylor@example.test",
		"password|consecutive|typed:taylor@example.test",
		`password|account|user:App\Models\User:7|cleared|mark (quiet)`,
		"password|consecutive (quiet)",
	}
	if len(keys) != len(want) {
		t.Fatalf("the limits are %q, want %q", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Errorf("limit %d is %q, want %q", i, keys[i], want[i])
		}
	}

	// A known browser counts for the account alone at the address.
	known := factorLimits(settings, true, "password", "taylor@example.test", "203.0.113.7", &owner, true, "mark")
	if known[0].key != `password|ip|203.0.113.7|account|user:App\Models\User:7` {
		t.Errorf("a known browser's address limit is %q", known[0].key)
	}

	// Its buckets are told apart before the name, so a name typed with
	// "|known" on the end can't share them.
	for i, want := range map[int]string{
		1: "password|account-known|typed:taylor@example.test",
		2: "password|consecutive-known|typed:taylor@example.test",
		3: `password|account-known|user:App\Models\User:7|cleared|mark`,
		4: "password|consecutive|known",
	} {
		if known[i].key != want {
			t.Errorf("a known browser's limit %d is %q, want %q", i, known[i].key, want)
		}
	}
	typed := factorLimits(settings, true, "password", "taylor@example.test|known", "203.0.113.7", nil, false, "")
	if typed[1].key != "password|account|typed:taylor@example.test|known" || typed[2].key != "password|consecutive|typed:taylor@example.test|known" {
		t.Errorf("a name ending in |known counts under %q and %q", typed[1].key, typed[2].key)
	}
}

func TestAChallengeFromAKnownBrowserCountsTheAccountsMinuteApart(t *testing.T) {
	t.Parallel()

	settings := configFromEnv(config.NewEnv(nil)).Limits
	owner := account{id: 7, kind: `App\Models\User`}

	for known, want := range map[bool]string{
		false: `totp|account|user:App\Models\User:7`,
		true:  `totp|account-known|user:App\Models\User:7`,
	} {
		limits := challengeLimits(settings, true, false, "totp", "203.0.113.7", owner, nil, known, "mark")
		if limits[1].key != want {
			t.Errorf("known %t, the account's minute is %q, want %q", known, limits[1].key, want)
		}
	}
}

func TestEmailCodeChallengeLimitsFollowEmailCodesAsSignIn(t *testing.T) {
	t.Parallel()

	settings := configFromEnv(config.NewEnv(nil)).Limits
	owner := account{id: 7, kind: `App\Models\User`}

	extra := challengeLimits(settings, true, false, "email-code", "203.0.113.7", owner, nil, false, "mark")
	if extra[1].key != `email-code|account|user:App\Models\User:7` || extra[1].holdAfter != 0 {
		t.Fatalf("extra step: key=%q holdAfter=%d", extra[1].key, extra[1].holdAfter)
	}

	signIn := challengeLimits(settings, true, true, "email-code", "203.0.113.7", owner, nil, false, "mark")
	if signIn[1].key != `email-code|account|user:App\Models\User:7|cleared|mark` || signIn[1].holdAfter != int64(settings.LockAfter) {
		t.Fatalf("email sign-in: key=%q holdAfter=%d", signIn[1].key, signIn[1].holdAfter)
	}
}
