# Extending Keyring

- [Introduction](#introduction)
- [What You Can Change](#what-you-can-change)
- [Replacing a Controller or Service](#replacing-a-controller-or-service)
- [Changing the Routes](#changing-the-routes)
- [What Stays Fixed](#what-stays-fixed)

## Introduction

Once the package is in `laravel.Options.Packages` and the migrations have run, Keyring works. Most of what it does is yours to change, through `keyring.Config`, the hooks on `*keyring.Keyring[U]`, and the code your app owns: your user type, your `auth.Users` and your actions. Nothing is published, so the package keeps getting fixes.

Start with the table below. The [Recipes](recipes.md) page has worked examples of common changes.

## What You Can Change

| To Change | Use | See |
|---|---|---|
| Which features are on | `Config.Features` | [Adding Features](quick-start.md#adding-features) |
| Any number, lifetime or limit | `keyring.Config` | [Configuration](configuration.md) |
| How users sign in | `Config.Factors` (`EmailCodes`, `Passkeys`, `SingleSignOn` and the TOTP settings), `Config.WebAuthn`, and `Keyring.AddCodeFactor` | [Factors](factors.md) |
| Primary factors of your own | `Keyring.AddPrimaryFactor`, with your own `IdentifiesUsers` | [Primary Factors](factors.md#primary-factors) |
| What they must prove | `Keyring.Require` | [Policies](policies.md) |
| The steps a verification runs | `Keyring.Pipeline` | [The Verification Pipeline](sign-in-flow.md#the-verification-pipeline) |
| Signing in with Google, Microsoft, GitHub or OpenID Connect | `Config.Factors.SingleSignOn` and `Config.SSO.Providers` | [Single Sign-On](sso.md) |
| An identity provider Keyring has no driver for, or a change to one it has | `Config.SSO.Extend`, your own `IdentityProvider` | [Custom Drivers](sso.md#custom-drivers) |
| Signing in from a route of your own | `Keyring.Attempt`, `Keyring.AttemptSSO` and `Keyring.SignInAs` | [Starting a Sign In Yourself](sign-in-flow.md#starting-a-sign-in-yourself) |
| How a user is found | Your `auth.Users` given to `Keyring.FindUsersWith`, and its `FindForLogin` | [Finding the User](sign-in-flow.md#finding-the-user) |
| The field users sign in with, and the one holding their address | `Config.Username` and `Config.Email` | [Guard and Users](configuration.md#guard-and-users) |
| Creating users, resetting and changing passwords, changing the address | Your `CreatesNewUsers`, `ResetsUserPasswords`, `UpdatesUserPasswords` and `ValidatesEmailChanges`, given with `CreateUsersWith`, `ResetPasswordsWith`, `UpdatePasswordsWith` and `ValidateEmailChangesWith` | [Protected Changes](protected-changes.md) |
| Every email: wording, template, or whether it's sent | `Config.Notifications`: `On`, `Off`, `Mail` and `AccountMail`, and `Factors.EmailCodes.Mail` | [Security Emails](security-log-and-emails.md#security-emails) |
| What a page renders | `Config.Page` and `Config.RenderPage` | [Pages](sign-in-flow.md#pages) |
| What Keyring answers with | Not available | [Responses](sign-in-flow.md#responses) |
| Validation and status messages | Not available: English only | [Messages and Translations](configuration.md#messages-and-translations) |
| The route prefix | `Config.Prefix` | [Routes](configuration.md#routes) |
| What account changes ask for first | `Config.ChangesMiddleware` | [Account Changes and Enrollment](configuration.md#account-changes-and-enrollment) |
| Starting an impersonation: what it takes, how long it lasts, whether the user sees it | `Config.Impersonation` | [Impersonation](configuration.md#impersonation) |
| The form rate limits | `Config.Limits` | [Rate Limits](configuration.md#pending-logins-timebox-and-rate-limits) |
| Who may sign in at all | `Keyring.AllowSignInWhen` | [Who May Sign In](sign-in-flow.md#who-may-sign-in) |
| Who may add a sign-in method | `Keyring.AllowEnrollmentWhen` | [Who May Enroll](authenticators.md#who-may-enroll) |
| Who may impersonate whom | `Keyring.AllowImpersonationWhen` | [Who May Impersonate Whom](impersonation.md#who-may-impersonate-whom) |
| Whether to remember the last login method, such as only with consent | `Keyring.RememberLastLoginMethodWhen` | [Asking for Consent](last-login-method.md#asking-for-consent) |
| Whether registration says when an address is taken | `Config.Registration.RevealTaken` | [Registration](sign-in-flow.md#registration) |
| Risk signals and what they do | `Keyring.RiskSignals`, `Keyring.RespondToRisk`, your own `Signal` | [Risk](risk.md) |
| Where a request is located | `Config.Devices.Locator`, your own `LocatesIPs` | [Locations](devices-and-sessions.md#locations) |
| How a browser is described | `Config.Devices.Describe` | [Device Names](devices-and-sessions.md#device-names) |
| Whether Keyring checks sessions on the `web` group | `Config.Sessions.Middleware` | [The Session Middleware](devices-and-sessions.md#the-session-middleware) |
| Routes of your own that take the session lock | `keyring.BlockSession` on the route | [Requests That Overlap a Sign In](devices-and-sessions.md#requests-that-overlap-a-sign-in) |
| Where emailed links start | `Config.LinkRoot` | [Emailed Links](security.md#emailed-links) |
| Which attributes are protected | `Config.Protected`, `Keyring.GuardChanges` and `Keyring.WithoutProtection` | [Protected Changes](protected-changes.md) |

A few rows of the PHP table have no Go counterpart yet: whose key attestation is trusted (only `none` attestation is checked), where sessions are registered (always the database), and what's stored as an IP address (always `r.IP()`). See [Differences From PHP](differences.md).

The account features start off, and `Keyring.RiskSignals` starts with none. `Features.SecurityLog` and `Factors.Passkeys` start on. The [security emails](security-log-and-emails.md#security-emails) are Keyring's own, and are sent from the start.

## Replacing a Controller or Service

Not available: Keyring's handlers and services aren't values you can swap. Use the settings and hooks above, and the methods on `*keyring.Keyring[U]` for your own routes, such as `SignInMethods`, `RequirePasswordChange`, `PendingEmailChange`, `Record`, `PullAlerts`, `Unlock`, `Impersonate` and `WithoutProtection`. Reach it from a request with `keyring.From[models.User](r)`. For a route that should work differently, register your own at another path and call those, or turn `Config.Routes` off and register Keyring's with `Keyring.Routes`.

There's no `Detours` to override: the page a user was going to is saved for a page the browser navigated to, as in the PHP package. See [Differences From PHP](differences.md#requiring-a-second-factor).

## Changing the Routes

`Config.Prefix` covers most changes. To register the routes inside a group of your own, for middleware, set `Config.Routes` to `false` and call `k.Routes(route)` inside that group. Keep it in the web group, since several routes take the session lock, which needs it. Keyring adds the prefix itself, so set it in the config, not on the group. There's no domain setting and no routes file to copy. See [Routes](configuration.md#routes).

## What Stays Fixed

As in the [PHP docs](../extending.md#what-stays-fixed): emailed codes are only ever the extra step or a sign-in (`EmailCodesAsSignIn()`), and never a factor, a user can't remove their last way to sign in, an email change is confirmed from the new address and announced to the old one, trusting a device takes a real second factor, the pipeline's mandatory steps can only be changed dangerously, and emailed links are never built from the request's host. `EnsureNotThrottled`, `VerifyFactor` and `CompleteAttempt` can't be changed even dangerously, and your steps only go between the last two.

Keyring also needs a user type that implements `auth.Authenticatable`, with an integer `ID` and an `Email`, which `Register` checks, Laravel for Go's session guard, and one user type per application. The form field names, the paths, the route names and the status slugs are fixed, as the browser package relies on them.
