# Testing

- [Introduction](#introduction)
- [Setting Up](#setting-up)
- [Acting at an Assurance Level](#acting-at-an-assurance-level)
- [Acting With Real Authenticators](#acting-with-real-authenticators)
- [Impersonating](#impersonating)
- [Faking Factors](#faking-factors)
- [Factories](#factories)
- [Virtual Authenticators](#virtual-authenticators)
    - [Keys That Attest](#keys-that-attest)
- [Identity Providers](#identity-providers)
- [The Conformance Suite](#the-conformance-suite)
- [The Contract Suite](#the-contract-suite)
- [Keyring's Own Tests](#keyrings-own-tests)

## Introduction

Keyring for Go's test helpers will be the PHP package's `Keyring\Testing`, shaped for Laravel Go's own test tooling: `laraveltest`'s client, its `RefreshDatabase`, and its fakes for mail, notifications, queues and the HTTP client. They let your tests exercise your application's rules, such as who needs which factors and which routes need step-up, without real codes, signatures or waiting.

<!-- TODO(go): fill in once the testing package lands -->

Until then, your tests drive Keyring through its routes with `laraveltest`, as the Go port's own tests do.

## Setting Up

Test with `laraveltest`, on your application's options, with `RefreshDatabase` so Keyring's tables are migrated:

```go
import (
    "testing"

    "go.laravel.com/laraveltest"

    "app/bootstrap"
)

func TestBillingNeedsASecondFactor(t *testing.T) {
    client := laraveltest.New(t, bootstrap.Options(), laraveltest.RefreshDatabase)

    // ...
}
```

Refused checks take at least `Config.Timebox` (500 ms). Zero turns the timebox off, so a test that makes many refused attempts doesn't wait it out. Build Keyring with it at zero for your tests, from the same settings your application uses:

```go
keyring.New[models.User](bootstrap.Keyring, func(cfg *keyring.Config) {
    cfg.Timebox = 0
})
```

`bootstrap.Keyring` is your own function that sets Keyring up, as in the [contract app](../../go/contract-app/bootstrap/app.go).

`laraveltest`'s client keeps cookies between a test's requests once it's a browser (`client.NewBrowser()`), so a test can sign in through Keyring's routes and carry on as that user. `client.ActingAs(&user)` signs a request in without Keyring, so its session has proved nothing: routes behind `RequireFreshVerification`, including Keyring's own routes for managing sign-in methods, and behind `RequireAssurance` ask for step-up.

```go
client.ActingAs(&user).
    WithHeader("Accept", "application/json").
    Get("/billing").
    AssertStatus(423)
```

## Acting at an Assurance Level

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's `withAssurance()` acts as a user whose session reached a level, and `freshAt()` sets when it was proved. See the [PHP page](../testing.md#acting-at-an-assurance-level).

## Acting With Real Authenticators

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's `verifiedWith()` pretends the session verified the password and the authenticators given, just now, with what each really proves. See the [PHP page](../testing.md#acting-with-real-authenticators).

## Impersonating

<!-- TODO(go): fill in once impersonation lands -->

## Faking Factors

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's `Keyring::fake()` decides factor checks, passing or failing the factors named, and asserts which were made. See the [PHP page](../testing.md#faking-factors).

## Factories

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's factory states add authenticator rows for a user: authenticator apps, recovery codes, emailed codes, passkeys, security keys and identity provider links, established or not. See the [PHP page](../testing.md#factories).

## Virtual Authenticators

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's `VirtualAuthenticator` answers Keyring's WebAuthn options with real signed responses. See the [PHP page](../testing.md#virtual-authenticators).

### Keys That Attest

Not available: Keyring for Go only checks `none` attestation so far. See [Differences From PHP](differences.md#passkeys-and-attestation).

## Identity Providers

`SSO.ResolveHosts` stands in for the PHP package's `HostResolver::fake()`: give it a function that answers each host's addresses, so a test can point a provider at a server of its own without DNS. Nil asks DNS.

```go
cfg.SSO.ResolveHosts = func(ctx context.Context, host string) []string {
    return []string{"127.0.0.1"}
}
```

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's `FakeIdentityProvider` stands in for a provider, with really signed ID tokens. See [Single Sign-On](sso.md#testing).

## The Conformance Suite

<!-- TODO(go): fill in once the testing package lands -->

The PHP package's `KeyringConformance` checks that your setup keeps Keyring's guarantees. See the [PHP page](../testing.md#the-conformance-suite).

## The Contract Suite

The [contract suite](../../contract/README.md) holds Keyring for Go to the same routes, JSON, status codes and cookies as the PHP package. `contract/bin/run-go` builds the [contract app](../../go/contract-app/) in `go/contract-app`, migrates a new SQLite file in a temporary directory, serves the app on a free port of `127.0.0.1` reached as `localhost`, and runs `bun test` against it:

```bash
(cd contract && bun install)
contract/bin/run-go
```

Unless the arguments name files, it runs the files the Go port passes, listed in the script, and skips the tests in them that wait for something not ported yet, printing each as skipped. Naming a file runs every test in it:

```bash
contract/bin/run-go tests/email-changes.test.ts
contract/bin/run-go --randomize
```

It needs Go, `python3` (to find a free port) and `curl` (to wait for the app). Off CI it builds at the lowest priority on four cores. The server's log is printed when a test fails.

## Keyring's Own Tests

The package's own tests run on SQLite in memory:

```bash
cd go/keyring
go test ./...
```

Set `KEYRING_TEST_DATABASE_URL` to run them on PostgreSQL instead, on a database of their own:

```bash
KEYRING_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:5432/keyring_go_test go test ./...
```

`bin/ci go go-databases` runs both, as CI does.
