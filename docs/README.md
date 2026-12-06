# Keyring Documentation

Keyring handles the authentication side of a Laravel application: signing in, registration, password resets, email verification, second factors, passkeys, single sign-on, step-up, devices, sessions and account changes. It ships no UI. Your app owns the pages and the account actions.

## Getting Started

- [Quick Start](quick-start.md): install, the pages to build, and your settings page.
- [Installation](installation.md): requirements, the install command, and the files it publishes.
- [Configuration](configuration.md): every option in `config/keyring.php`, and the `Keyring` facade.
- [Upgrading From Fortify](upgrading-from-fortify.md): importing two-factor data, and mapping Fortify's concepts.

## Signing In

- [Factors](factors.md): the built-in factors, and writing your own.
- [Policies](policies.md): what each user must prove.
- [The Sign In Flow](sign-in-flow.md): the login form, the challenge page, the pipeline, responses and pages.
- [Step-Up](step-up.md): asking a signed-in user to prove who they are again.
- [Last Login Method](last-login-method.md): showing "Last used" next to how a browser last signed in.
- [Passkeys & Security Keys](passkeys.md): WebAuthn settings, and what Keyring checks.
- [Single Sign-On](sso.md): signing in with Google, Microsoft, GitHub or OpenID Connect.
- [More Identity Providers](sso-providers.md): config for GitLab, Slack, Twitch, Okta, Auth0, Keycloak, Cognito and Salesforce, drivers for Discord, Bitbucket, Facebook and LinkedIn, and why Apple isn't supported.

## Account Security

- [Managing Authenticators](authenticators.md): adding, renaming and removing sign-in methods, recovery codes, and accounts without a password.
- [Devices & Sessions](devices-and-sessions.md): device recognition, the session registry, timeouts and pruning.
- [Protected Changes](protected-changes.md): changing the email address and the password.
- [Impersonation](impersonation.md): signing in as another user, with a time limit and an audit trail.
- [Risk](risk.md): risk signals and what to do about them.
- [Security Log & Emails](security-log-and-emails.md): the activity log, "was this you?" alerts and security emails.
- [Events](events.md): every event Keyring dispatches.

## Security

- [Security](security.md): what Keyring guarantees, and its known limitations.
- [OWASP ASVS and NIST SP 800-63B](owasp-asvs.md): where Keyring stands on each requirement.

## Building Your Application

- [Frontend](frontend.md): the Inertia pages, and the `@keyringjs/keyring` package.
- [Headless Frontends](headless.md): a frontend Laravel doesn't serve, such as Nuxt on another subdomain, or a Nuxt or Next.js app that passes requests on to Laravel from its own origin.
- [Example Application](https://github.com/keyringauth/example): every page, written in React.
- [Extending Keyring](extending.md): every option and hook in one place.
- [Recipes](recipes.md): worked examples with real packages.
- [Testing](testing.md): test helpers, fakes, factories and the conformance suite.

## Other Platforms

- [Keyring for Rust](rust/README.md): the early Rust crate for Laravel for Rust, with a page for each of these, and [what it does differently](rust/differences.md).
- [Keyring for Go](go/README.md): the early Go package for Laravel for Go, with a page for each of these, and [what it does differently](go/differences.md).
