package keyring

import (
	"testing"
	"time"

	"go.laravel.com/config"
)

func TestLockoutsDoubleUpToTheLongest(t *testing.T) {
	for lockouts, want := range map[int64]time.Duration{1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 20: time.Hour, 1 << 40: time.Hour} {
		if got := lockLength(time.Minute, lockouts, time.Hour); got != want {
			t.Errorf("after %d lockouts the lock is %s, want %s", lockouts, got, want)
		}
	}
}

func TestTheLimitsNameTheAccountByItsType(t *testing.T) {
	owner := account{id: 7, kind: `App\Models\User`, sessionKind: "pgsql:users"}

	if owner.key() != `user:App\Models\User:7` || owner.sessionUserID() != "7" {
		t.Errorf("the account is %q and %q", owner.key(), owner.sessionUserID())
	}
}

func TestAPasswordSignInCountsAgainstTheAddressTheNameAndTheAccount(t *testing.T) {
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
	known := factorLimits(settings, true, "password", "taylor@example.test", "203.0.113.7", &owner, true, "")
	if known[0].key != `password|ip|203.0.113.7|account|user:App\Models\User:7` || known[1].key != "password|account|typed:taylor@example.test|known" {
		t.Errorf("a known browser's limits are %q and %q", known[0].key, known[1].key)
	}

	// Its failures under the name are told apart before the name, so a name
	// typed with "|known" on the end can't share them.
	if known[2].key != "password|consecutive-known|typed:taylor@example.test" {
		t.Errorf("a known browser's failures under the name count under %q", known[2].key)
	}
	typed := factorLimits(settings, true, "password", "taylor@example.test|known", "203.0.113.7", nil, false, "")
	if typed[2].key != "password|consecutive|typed:taylor@example.test|known" {
		t.Errorf("a name ending in |known counts its failures under %q", typed[2].key)
	}
}
