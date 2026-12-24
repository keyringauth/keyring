# Keyring for Rust Documentation

Keyring has a Rust implementation for [Laravel for Rust](https://crates.io/crates/laravel-rust): the `laravel-keyring` crate. It handles the authentication side of a Laravel for Rust application: signing in, registration, password resets, email verification, second factors, passkeys, single sign-on, step-up, devices, sessions and account changes. It ships no UI. Your app owns the pages and the account actions.

The crate is early. It shares no code with the PHP package, but it shares a database and the [HTTP contract suite](../../contract/README.md), so the routes, JSON, status codes and tables are the same, and a frontend built against one works with the other. These pages mirror the [PHP docs](../README.md) page by page, and say where the crate differs. [Differences From PHP](differences.md) collects every difference in one place.

## Getting Started

- [Quick Start](quick-start.md): the starter kit, the pages to build, and your settings page.
- [Installation](installation.md): requirements, the dependency, and registering the provider.
- [Configuration](configuration.md): every setting in `KeyringConfig`, and the provider's hooks.
- [Upgrading From Fortify](upgrading-from-fortify.md): importing two-factor data, and mapping Fortify's concepts.

## Signing In

- [Factors](factors.md): the built-in factors, and writing your own.
- [Policies](policies.md): what each user must prove.
- [The Sign In Flow](sign-in-flow.md): the login form, the challenge page, the pipeline, responses and pages.
- [Step-Up](step-up.md): asking a signed-in user to prove who they are again.
- [Passkeys & Security Keys](passkeys.md): WebAuthn settings, and what Keyring checks.
- [Single Sign-On](sso.md): signing in with Google, Microsoft, GitHub, Apple or OpenID Connect.
- [More Identity Providers](sso-providers.md): other OpenID Connect providers, and drivers of your own.

## Account Security

- [Managing Authenticators](authenticators.md): adding, renaming and removing sign-in methods, recovery codes, and accounts without a password.
- [Devices & Sessions](devices-and-sessions.md): device recognition, the session registry, timeouts and pruning.
- [Protected Changes](protected-changes.md): changing the email address and the password.
- [Impersonation](impersonation.md): signing in as another user, with a time limit and an audit trail.
- [Last Login Method](last-login-method.md): a cookie naming how the browser last signed in, for a "Last used" hint on the login page.
- [Risk](risk.md): risk signals and what to do about them.
- [Security Log & Emails](security-log-and-emails.md): the activity log, "was this you?" alerts and security emails.
- [Events](events.md): every event Keyring dispatches.

## Security

- [Security](security.md): what Keyring guarantees, and where the crate differs.
- [OWASP ASVS and NIST SP 800-63B](owasp-asvs.md): where the crate stands on each requirement.

## Building Your Application

- [Frontend](frontend.md): the Inertia pages, and the `@keyringjs/keyring` package.
- [Headless Frontends](headless.md): a frontend Laravel for Rust doesn't serve.
- [Starter Kit](../../rust/starter-kit/README.md): every page, written in React.
- [Extending Keyring](extending.md): every option and hook in one place.
- [Recipes](recipes.md): worked examples.
- [Testing](testing.md): test helpers, fakes, factories and the conformance checks.

## The Crate

- [Differences From PHP](differences.md): what isn't there yet, what behaves differently, and what Laravel for Rust would need.
- [Crate README](../../rust/laravel-keyring/README.md): what's ported, part by part, and how to run the crate's own tests.
