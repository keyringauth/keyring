// Package keyringtest helps an application test its own use of Keyring, as
// the PHP package's Keyring\Testing namespace and the Rust crate's testing
// module: the tests exercise the application's rules, such as who needs
// which factors and which routes need a step-up, without real codes,
// signatures or waiting. It's shaped for laraveltest: each helper works on
// the [laraveltest.Client] of the application under test.
//
//	func TestDeletingTheAccountNeedsARecentVerification(t *testing.T) {
//		client := laraveltest.New(t, bootstrap.Options(), laraveltest.RefreshDatabase)
//		kt := keyringtest.New[models.User](t, client)
//		user := client.Create(factories.User)
//		anHourAgo := client.Now().Add(-time.Hour)
//
//		kt.ActingAs(&user, keyringtest.Assurance(keyring.AAL2).FreshAt(anHourAgo)).
//			WithHeader("Accept", "application/json").
//			DeleteJSON("/account").
//			AssertStatus(423)
//	}
//
// What it has:
//
//   - [New] has refusals answer at once, as the PHP package's
//     InteractsWithKeyring swaps in its InstantTimebox, and gives the
//     helpers below.
//   - [Keyring.Fake] decides factor checks, and its [Fake] asserts which
//     were made.
//   - [Keyring.ActingAs] and [Keyring.WithProofs] act as a session that
//     proved something, with [Proofs] for a level, real authenticators and
//     a time.
//   - [Keyring.Add] adds authenticator rows for a user, and
//     [Keyring.TOTPCode] gives an authenticator app's code.
//   - [ErrorsOf] reads the validation errors a response gave.
//   - [VirtualAuthenticator] answers Keyring's WebAuthn options with real
//     signed responses.
//   - [FakeIdentityProvider] stands in for an identity provider, with
//     really signed ID tokens.
//   - [Conformance] checks the application's own setup still keeps
//     Keyring's guarantees.
//
// None of it works in production: [Keyring.Fake] and [New] fail the test
// there, and Keyring never asks a fake installed in an application that
// runs in production.
package keyringtest

import (
	"fmt"
	"reflect"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/internal/faked"
)

// Keyring is the helpers for one test's application, whose users are of
// type U, as the PHP package's InteractsWithKeyring trait is for a test
// class. Make it with [New].
type Keyring[U auth.Authenticatable] struct {
	t      testing.TB
	client *laraveltest.Client
	k      *keyring.Keyring[U]
}

// New returns the helpers for the application client tests, and has its
// refusals answer at once from now on, rather than waiting out
// [keyring.Config.Timebox] to hide how long the check took, as the PHP
// package's InteractsWithKeyring swaps in its InstantTimebox for every
// test. Timebox itself stays as it is, so a check of it, such as
// [Conformance]'s, still reads it. A subtest's New leaves its parent's in
// place when it ends. It fails the test where the application runs in
// production, or has no Keyring for U.
func New[U auth.Authenticatable](t testing.TB, client *laraveltest.Client) *Keyring[U] {
	t.Helper()

	k := keyringOf[U](t, client)
	t.Cleanup(faked.InstallInstantTimebox(k))

	return &Keyring[U]{t: t, client: client, k: k}
}

// keyringOf is the application's Keyring for U, outside production.
func keyringOf[U auth.Authenticatable](t testing.TB, client *laraveltest.Client) *keyring.Keyring[U] {
	t.Helper()

	ctx := client.Context()
	if faked.Production(ctx) {
		t.Fatalf("keyringtest can't be used in production (APP_ENV is %q), where it would let wrong passwords and codes sign in, and refusals show how long they took. Only use it from your tests.", config.From(ctx).App.Env)
	}
	k := keyring.From[U](ctx)
	if k == nil {
		t.Fatalf("keyringtest: the application has no Keyring for %s: add keyring.New[%[1]s]() to laravel.Options.Packages", reflect.TypeFor[U]())
	}

	return k
}

// Client is the client the helpers were made for.
func (k *Keyring[U]) Client() *laraveltest.Client {
	return k.client
}

// Keyring is the application's Keyring.
func (k *Keyring[U]) Keyring() *keyring.Keyring[U] {
	return k.k
}

// idOf is the user's ID, which Keyring requires to be an integer field.
func idOf[U any](user *U) int64 {
	field := reflect.ValueOf(user).Elem().FieldByName("ID")
	switch {
	case field.CanInt():
		return field.Int()
	case field.CanUint():
		return int64(field.Uint())
	}

	panic(fmt.Sprintf("keyringtest: %T has no integer ID", user))
}
