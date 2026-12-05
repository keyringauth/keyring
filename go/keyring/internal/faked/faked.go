// Package faked is where Keyring asks whether a test decided a factor
// check, and whether a refusal waits out the timebox, as the Rust crate's
// faked.rs: keyringtest installs a fake here for one application's Keyring,
// and Keyring asks about its own. Nothing outside Keyring's module can
// import it, so an application installs one only through keyringtest, and
// in production nothing installed is ever asked, as the PHP package's
// FakeVerifyFactor is the real step there.
package faked

import (
	"context"
	"slices"
	"sync"

	"go.laravel.com/config"
)

// Checks decides factor checks and notes each one, as the PHP package's
// KeyringFake.
type Checks interface {
	// Decision is whether the factor passes, and whether the test decided
	// it at all: undecided, it's checked for real.
	Decision(factor string) (passes, decided bool)
	// Record notes a check of a known account's factor, faked or real.
	Record(factor string, verified bool)
}

var (
	mu sync.Mutex
	// checks is the fakes each Keyring was given, by the Keyring, the
	// latest last: the latest decides.
	checks = map[any][]*installed{}
	// instant counts, by the Keyring, what has its refusals answer at once.
	instant = map[any]int{}
)

// installed is one Install's fake, told apart from another of the same
// value.
type installed struct{ c Checks }

// Install has owner, an application's Keyring, decide its factor checks
// with c, in place of any fake it had, until the returned function is
// called. Installs stack: undone, the fake installed before it decides
// again, whichever order they're undone in, as a subtest's fake gives way
// to its parent's.
func Install(owner any, c Checks) (uninstall func()) {
	mu.Lock()
	defer mu.Unlock()
	entry := &installed{c: c}
	checks[owner] = append(checks[owner], entry)

	var once sync.Once

	return func() {
		once.Do(func() {
			mu.Lock()
			defer mu.Unlock()
			stack := slices.DeleteFunc(checks[owner], func(e *installed) bool { return e == entry })
			if len(stack) == 0 {
				delete(checks, owner)
			} else {
				checks[owner] = stack
			}
		})
	}
}

// InstallInstantTimebox has owner's refusals answer at once, until the
// returned function is called. Installs stack: owner's refusals wait again
// only once every install is undone.
func InstallInstantTimebox(owner any) (uninstall func()) {
	mu.Lock()
	defer mu.Unlock()
	instant[owner]++

	var once sync.Once

	return func() {
		once.Do(func() {
			mu.Lock()
			defer mu.Unlock()
			if instant[owner]--; instant[owner] <= 0 {
				delete(instant, owner)
			}
		})
	}
}

// active is the fake owner was given, outside production.
func active(ctx context.Context, owner any) Checks {
	if Production(ctx) {
		return nil
	}
	mu.Lock()
	defer mu.Unlock()
	stack := checks[owner]
	if len(stack) == 0 {
		return nil
	}

	return stack[len(stack)-1].c
}

// Decision is what the test decided for the factor: whether it passes, and
// whether it was decided at all.
func Decision(ctx context.Context, owner any, factor string) (passes, decided bool) {
	if c := active(ctx, owner); c != nil {
		return c.Decision(factor)
	}

	return false, false
}

// Record notes a check for the fake's assertions, if a test faked checks.
func Record(ctx context.Context, owner any, factor string, verified bool) {
	if c := active(ctx, owner); c != nil {
		c.Record(factor, verified)
	}
}

// Instant reports whether owner's refusals answer at once, which they
// never do in production.
func Instant(ctx context.Context, owner any) bool {
	if Production(ctx) {
		return false
	}
	mu.Lock()
	defer mu.Unlock()

	return instant[owner] > 0
}

// Proof is set by Keyring as it's built: the verification, as the session
// keeps it (its JSON fields), that verifying the confirmed authenticator
// with this ID proves at at (Unix seconds) for owner's Keyring, so
// keyringtest can act as a session verified with it. Nil when no such
// authenticator is confirmed.
var Proof func(ctx context.Context, owner any, id string, at int64) (map[string]any, error)

// Production reports whether ctx's application runs in production. ctx
// has to carry the application, as [config.From] panics without one; an
// application that has no config at all counts as production.
func Production(ctx context.Context) bool {
	cfg := config.From(ctx)

	return cfg == nil || cfg.App.Env == config.Production
}
