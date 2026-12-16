package keyring_test

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

func TestUnlockFactorSecondFactorAndPrimary(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
		cfg.Limits.PerAccount = 2
		cfg.Limits.Consecutive = 3
		cfg.Limits.ConsecutiveElsewhere = 2
	})
	client := newApp(t, k)
	client.FreezeSecond()
	kt := keyringtest.New[user](t, client)

	id := createUser(t, client, "taylor@example.com")
	u, err := model.Find[user](client.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	totpAuth := kt.Add(&u, keyringtest.TOTP())

	// Seed consecutive failure counts for totp, recovery, and password.
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	for _, row := range []struct {
		id, factor, authenticator string
	}{
		{"a", "totp", totpAuth.ID},
		{"b", "recovery", "recovery-set"},
		{"c", "password", "password"},
	} {
		if err := db.Table("keyring_failure_counts").Insert(client.Context(), db.Values{
			"id": row.id, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
			"factor": row.factor, "authenticator": row.authenticator,
			"failures": 2, "known_failures": 0, "locked_at": now,
			"created_at": now, "updated_at": now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// UnlockFactor("totp") clears only totp's failure counts, leaving password and recovery alone.
	if err := k.UnlockFactor(client.Context(), &u, "totp"); err != nil {
		t.Fatal(err)
	}
	left, err := db.Table("keyring_failure_counts").OrderBy("factor").Pluck[string](client.Context(), "factor")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(left, []string{"password", "recovery"}) {
		t.Fatalf("expected [password recovery] left after UnlockFactor(totp), got %v", left)
	}

	// UnlockFactor("password") clears primary factors via ClearAccount, leaving recovery alone.
	if err := k.UnlockFactor(client.Context(), &u, "password"); err != nil {
		t.Fatal(err)
	}
	left, err = db.Table("keyring_failure_counts").OrderBy("factor").Pluck[string](client.Context(), "factor")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(left, []string{"recovery"}) {
		t.Fatalf("expected [recovery] left after UnlockFactor(password), got %v", left)
	}

	// Unregistered factor returns an error and touches nothing.
	if err := k.UnlockFactor(client.Context(), &u, "security-key"); err == nil {
		t.Fatal("expected error for unregistered factor security-key")
	}
	if err := k.UnlockFactor(client.Context(), &u, "email-code"); err == nil {
		t.Fatal("expected error for disabled email-code factor")
	}
	if err := k.UnlockFactor(client.Context(), nil, "totp"); err == nil {
		t.Fatal("expected error for nil user")
	}
}

func TestUnlockFactorClearsSecondFactorRateLimitsInFlow(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 2
		cfg.Limits.Consecutive = 2
		cfg.Limits.PerIP = 100
	})
	client := newApp(t, k)
	client.FreezeSecond()
	kt := keyringtest.New[user](t, client)

	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)
	totpAuth := kt.Add(&u, keyringtest.TOTP())

	// Lock out TOTP with two wrong codes (hits both per-minute and consecutive cap).
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.com", password).AssertStatus(http.StatusAccepted)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": "000000"}).AssertStatus(http.StatusUnprocessableEntity)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": "000000"}).AssertStatus(http.StatusUnprocessableEntity)

	// Next try, even with the right code, is locked out (429).
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 0)}).AssertStatus(http.StatusTooManyRequests)

	// Plain Unlock(&u) does NOT clear second factors; TOTP stays locked out.
	if err := k.Unlock(client.Context(), &u); err != nil {
		t.Fatal(err)
	}
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 0)}).AssertStatus(http.StatusTooManyRequests)

	// UnlockFactor(&u, "totp") clears TOTP's per-minute lock and consecutive failure cap!
	if err := k.UnlockFactor(client.Context(), &u, "totp"); err != nil {
		t.Fatal(err)
	}
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(totpAuth, 0)}).AssertOK()
}

func TestUnlockFactorLeavesRiskLockIntact(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 2
	}).RespondToRisk(func(_ context.Context, _ *keyring.Risk, _ keyring.Checkpoint) keyring.Action {
		return keyring.Action{LockFor: time.Hour}
	})
	client := newApp(t, k)
	client.FreezeSecond()

	id := createUser(t, client, "taylor@example.com")
	u, _ := model.Find[user](client.Context(), id)

	// Place a risk lock via Enforce.
	risk := keyring.NewRisk([]keyring.Finding{{Signal: "test", Score: 90, Reason: "high risk"}}, k.Config().Risk.Levels)
	if _, err := k.Enforce(client.Context(), &u, risk, keyring.CheckpointLogin); err != nil {
		t.Fatal(err)
	}
	locked, err := k.IsRiskLocked(client.Context(), &u)
	if err != nil || !locked {
		t.Fatalf("expected user to be risk locked, got %v (err=%v)", locked, err)
	}

	// UnlockFactor("password") clears password limits but leaves the risk lock in place.
	if err := k.UnlockFactor(client.Context(), &u, "password"); err != nil {
		t.Fatal(err)
	}
	locked, err = k.IsRiskLocked(client.Context(), &u)
	if err != nil || !locked {
		t.Fatalf("expected UnlockFactor to keep risk lock, got %v (err=%v)", locked, err)
	}

	// Unlock(&u) lifts the risk lock.
	if err := k.Unlock(client.Context(), &u); err != nil {
		t.Fatal(err)
	}
	locked, err = k.IsRiskLocked(client.Context(), &u)
	if err != nil || locked {
		t.Fatalf("expected Unlock to lift risk lock, got %v (err=%v)", locked, err)
	}
}
