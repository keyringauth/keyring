# Laravel for Go

Keyring has an early implementation for [Laravel for Go](https://laravel.com/go): the `github.com/keyringphp/keyring/go/keyring` package in [`go/`](../go/keyring/). It shares no code with the PHP package, but it shares a database and the [HTTP contract suite](../contract/README.md), so the routes, JSON and status codes are the same.

Its documentation is its own set of pages, one for each of the PHP ones: start at [Keyring for Go](go/README.md). [Differences From PHP](go/differences.md) lists everything the Go port does differently, or doesn't do yet.

## Where to Look

- **Starting from a working app:** the [starter kit](../go/starter-kit/README.md) and the [Quick Start](go/quick-start.md).
- **Installing it:** [Installation](go/installation.md#installing-keyring) and [Preparing Your User Model](go/installation.md#preparing-your-user-model).
- **The two user types:** [The Two User Types](go/installation.md#the-two-user-types).
- **Settings:** [Configuration](go/configuration.md).
- **Registration, resets and password changes:** [Registration](go/sign-in-flow.md#registration), [Changing the Password](go/protected-changes.md#changing-the-password) and [Password Rules](go/protected-changes.md#password-rules).
- **Email changes:** [Changing the Email Address](go/protected-changes.md#changing-the-email-address).
- **Email codes and code factors of your own:** [Email Codes](go/factors.md#email-codes) and [Writing a Code Factor](go/factors.md#writing-a-code-factor).
- **Single sign-on:** [Single Sign-On](go/sso.md) and [More Identity Providers](go/sso-providers.md).
- **Policies and the pipeline:** [Deciding Per User and Attempt](go/policies.md#deciding-per-user-and-attempt) and [The Verification Pipeline](go/sign-in-flow.md#the-verification-pipeline).
- **Middleware:** [The Session Middleware](go/devices-and-sessions.md#the-session-middleware) and [Requiring a Second Factor](go/policies.md#requiring-a-second-factor).
- **Risk signals:** [Risk](go/risk.md).
- **Events:** [Events](go/events.md).
- **Routes, pages and responses:** [Routes](go/sign-in-flow.md#routes), [Pages](go/sign-in-flow.md#pages) and [Responses](go/sign-in-flow.md#responses).
- **Impersonation:** [Impersonation](go/impersonation.md).
- **Tests:** [Testing](go/testing.md), with the `keyringtest` package's helpers, fakes and conformance checks.
- **Running on more than one server:** [A Shared Lock Store](go/security.md#a-shared-lock-store) and [Trusted Proxies](go/security.md#trusted-proxies).
- **What isn't there yet:** [Differences From PHP](go/differences.md#not-available-yet).
