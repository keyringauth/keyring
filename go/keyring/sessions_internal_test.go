package keyring

import (
	"context"
	"slices"
	"sync"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
)

// heldBy is the owner's lock ctx marks as held, or nil.
func heldBy(ctx context.Context, owner account) *heldLock {
	held, _ := ctx.Value(heldOwnerLock{ownerLockName(owner)}).(*heldLock)

	return held
}

// A change nested in another from a goroutine the outer one started, with
// its context, runs while the outer one carries on: what each ends goes on
// lists of their own, so the two don't race (go test -race), and the outer
// change has both to announce once it lets go.
func TestAChangeNestedFromAnotherGoroutineDoesntRaceTheOneHoldingTheLock(t *testing.T) {
	ctx := laraveltest.New(t, laravel.Options{}).Context()
	owner := account{id: 1, kind: "users", sessionKind: "users"}

	var ids []string
	err := holding(ctx, owner, func(ctx context.Context, ended *[]endedRecord) error {
		var wg sync.WaitGroup
		for _, id := range []string{"b", "c"} {
			wg.Go(func() {
				nested := holding(ctx, owner, func(_ context.Context, ended *[]endedRecord) error {
					*ended = append(*ended, endedRecord{id: id})

					return nil
				})
				if nested != nil {
					t.Errorf("the nested change failed: %v", nested)
				}
			})
		}
		*ended = append(*ended, endedRecord{id: "a"})
		wg.Wait()

		// What release adds to the outer list, taken off both so there's
		// nothing for this test's app, which has no database, to announce.
		held := heldBy(ctx, owner)
		for _, one := range append(*ended, held.nested...) {
			ids = append(ids, one.id)
		}
		*ended, held.nested = nil, nil

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	slices.Sort(ids)
	if !slices.Equal(ids, []string{"a", "b", "c"}) {
		t.Errorf("the outer change has %v to announce, want a, b and c", ids)
	}
}

// A change that panics still lets go of the lock it marked as held, so a
// goroutine it left running with its context takes the lock again rather
// than running as though it were held.
func TestAChangeThatPanicsLetsGoOfTheLockItMarkedAsHeld(t *testing.T) {
	ctx := laraveltest.New(t, laravel.Options{}).Context()
	owner := account{id: 1, kind: "users", sessionKind: "users"}

	var inner context.Context
	func() {
		defer func() { _ = recover() }()
		_ = holding(ctx, owner, func(ctx context.Context, _ *[]endedRecord) error {
			inner = ctx

			panic("the change failed")
		})
	}()

	held := heldBy(inner, owner)
	if held == nil {
		t.Fatal("the change's context doesn't mark the lock as held")
	}
	if !held.isReleased() {
		t.Error("the lock is still marked as held after the change panicked")
	}
}

// What a nested change ended rolls back with the transaction of the change
// holding the lock, and isn't announced.
func TestWhatANestedChangeEndedRollsBackWithTheHoldersTransaction(t *testing.T) {
	held := &heldLock{own: &[]endedRecord{}}
	held.add([]endedRecord{{id: "a"}})
	mark := held.mark()
	held.add([]endedRecord{{id: "b"}})
	held.rollBack(mark)
	held.release()

	if len(*held.own) != 1 || (*held.own)[0].id != "a" {
		t.Errorf("the holder announces %v, want only a", *held.own)
	}
	if held.add([]endedRecord{{id: "c"}}) {
		t.Error("a nested change that finished after the holder let go was taken to be announced with it")
	}
}
