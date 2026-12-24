package keyring

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go.laravel.com/db"

	"keyringauth.com/go/internal/faked"
)

// Where Keyring asks whether a test decided a factor check
// (keyringtest.Fake), as the PHP package's FakeVerifyFactor, and whether
// its refusals answer at once (keyringtest.New), as the PHP
// package's InstantTimebox. Only keyringtest can install either, and in
// production neither is ever asked: every check is real there.

// decision is what a test decided for the factor: whether it passes, and
// whether it was decided at all. Undecided, it's checked for real.
func (k *Keyring[U]) decision(ctx context.Context, factor string) (passes, decided bool) {
	return faked.Decision(ctx, k, factor)
}

// decided reports whether a test decided the factor, passed or failed.
func (k *Keyring[U]) decided(ctx context.Context, factor string) bool {
	_, decided := k.decision(ctx, factor)

	return decided
}

// passesFaked reports whether a test passes the factor without its proof,
// so its rules are skipped, as the PHP package's fake skips them.
func (k *Keyring[U]) passesFaked(ctx context.Context, factor string) bool {
	passes, decided := k.decision(ctx, factor)

	return decided && passes
}

// noteCheck notes a check of a known account's factor, faked or real, for
// a test's fake.
func (k *Keyring[U]) noteCheck(ctx context.Context, factor string, verified bool) {
	faked.Record(ctx, k, factor, verified)
}

// prover is a Keyring, of whatever user type, that says what verifying an
// authenticator proves.
type prover interface {
	proofOf(ctx context.Context, id string, at int64) (map[string]any, error)
}

func init() {
	faked.Proof = func(ctx context.Context, owner any, id string, at int64) (map[string]any, error) {
		k, ok := owner.(prover)
		if !ok {
			return nil, fmt.Errorf("keyring: %T isn't a Keyring", owner)
		}

		return k.proofOf(ctx, id, at)
	}
}

// proofOf is what verifying the confirmed authenticator with this ID
// proves at at, as the session keeps it, or nil when there's none.
func (k *Keyring[U]) proofOf(ctx context.Context, id string, at int64) (map[string]any, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "factor", "name", "meta", "created_at", "last_used_at", "is_default", "confirmed_at", "secret", "credential_id", "transports", "attestation").
		Where("id", "=", id).
		Get[storedAuthenticator](ctx)
	if err != nil || len(rows) == 0 || rows[0].ConfirmedAt == nil {
		return nil, err
	}

	encoded, err := json.Marshal(rows[0].read(ctx, k.config).wouldProve(at))
	if err != nil {
		return nil, err
	}
	var proof map[string]any

	return proof, json.Unmarshal(encoded, &proof)
}

// startingTimebox runs as a timebox starts, for a test to see what a
// request does before it.
var startingTimebox = func(context.Context) {}

// startTimebox starts the timebox for a request that checks a sign in:
// Timebox long, or one that never waits where a test asked for refusals to
// answer at once. Timebox itself stays as it is, for a check of it.
func (k *Keyring[U]) startTimebox(ctx context.Context) timebox {
	startingTimebox(ctx)
	if faked.Instant(ctx, k) {
		return timebox{started: time.Now()}
	}

	return startTimebox(k.config.Timebox)
}
