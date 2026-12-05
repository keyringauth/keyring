# Keyring for Go Documentation

Keyring has a Go implementation for [Laravel for Go](https://laravel.com/go): the `keyringauth.com/go` package. It handles the authentication side of a Laravel for Go application: signing in, registration, password resets, email verification, second factors, passkeys, single sign-on, step-up, devices, sessions and account changes. It ships no UI. Your app owns the pages and the account actions.

The package is early. It shares no code with the PHP package, but it shares a database and the [HTTP contract suite](../../contract/README.md), so the routes, JSON, status codes and tables are the same, and a frontend built against one works with the other. These pages mirror the [PHP docs](../README.md) page by page, and say where the Go port differs. [Differences From PHP](differences.md) collects every difference in one place.

## Getting Started

- [Quick Start](quick-start.md): the starter kit, the pages to build, and your settings page.
- [Installation](installation.md): requirements, the module, and registering the package.
- [Configuration](configuration.md): every field of `keyring.Config`, and the hooks on `Keyring`.
- [Upgrading From Fortify](upgrading-from-fortify.md): importing two-factor data, and mapping Fortify's concepts.

## Signing In

- [Factors](factors.md): the built-in factors, and writing your own.
- [Policies](policies.md): what each user must prove.
- [The Sign In Flow](sign-in-flow.md): the login form, the challenge page, the pipeline, responses and pages.
- [Step-Up](step-up.md): asking a signed-in user to prove who they are again.
- [Passkeys & Security Keys](passkeys.md): WebAuthn settings, and what Keyring checks.
- [Single Sign-On](sso.md): signing in with Google, Microsoft, GitHub or OpenID Connect.
- [More Identity Providers](sso-providers.md): other OpenID Connect providers, and drivers of your own.

## Account Security

- [Managing Authenticators](authenticators.md): adding, renaming and removing sign-in methods, recovery codes, and accounts without a password.
- [Devices & Sessions](devices-and-sessions.md): device recognition, the session registry, timeouts and pruning.
- [Protected Changes](protected-changes.md): changing the email address and the password.
- [Impersonation](impersonation.md): signing in as another user, with a time limit and an audit trail.
- [Last Login Method](last-login-method.md): a cookie naming how the browser last signed in, for a "Last used" hint on the login page.
- [Risk](risk.md): risk signals and what to do about them.
- [Security Log & Emails](security-log-and-emails.md): the security log, "was this you?" alerts and security emails.
- [Events](events.md): every event Keyring dispatches.

## Security

- [Security](security.md): what Keyring guarantees, and where the Go port differs.
- [OWASP ASVS and NIST SP 800-63B](owasp-asvs.md): where the Go port stands on each requirement.

## Building Your Application

- [Frontend](frontend.md): the Inertia pages, and the `@keyringjs/keyring` package.
- [Headless Frontends](headless.md): a frontend Laravel for Go doesn't serve.
- [Starter Kit](../../go/starter-kit/README.md): every page but the sign-in-link page (which only matters with `WithLink()` on), written in React.
- [Extending Keyring](extending.md): every option and hook in one place.
- [Recipes](recipes.md): worked examples.
- [Testing](testing.md): test helpers, fakes, factories and the conformance checks.

## The Package

- [Differences From PHP](differences.md): what isn't there yet, what behaves differently, and what Laravel for Go would need.
- [Source](../../go/keyring/): the package, a file per concern, and the [contract app](../../go/contract-app/) that wires it up. Its own tests run with `go test ./...` in `go/keyring`; see [Keyring's Own Tests](testing.md#keyrings-own-tests).
