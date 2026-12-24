# Upgrade Guide

This guide lists anything you need to change when updating from one release to the next.

What counts as a change you'd need to act on is in the README's [What's Stable](README.md#whats-stable). A test (`tests/Feature/PublicApiTest.php`) fails when a config default changes, or a route, middleware alias, facade method, contract, event or email type is renamed or removed, so one can't change without an entry here.

## Unreleased

### Recovery Codes Kept as Password Hashes (All Ports)

There's nothing to change for the codes your users have in Keyring. If you left recovery codes behind because another package kept them as bcrypt hashes, you can now [import them](docs/factors.md#importing-codes-kept-as-password-hashes). Do it before those users make new codes in Keyring, and update every app that shares the `keyring_authenticators` table first. An older release refuses these codes.

### Drivers Built on `OAuth2Provider`

`OAuth2Provider` has three new methods a driver can override: `postsBack(): bool` (public), and `usesPkce(): bool` and `clientSecret(): ?string` (protected). A driver of your own that already has a method by one of those names, such as an Apple driver that signs its own `clientSecret()`, has to match the new signature and visibility, or PHP refuses to load it. Keyring now ships an [Apple driver](docs/sso-providers.md#sign-in-with-apple), so a driver of your own for Apple can go. Its links stay valid, as long as its issuer was `https://appleid.apple.com`.

The default `exchange()` now asks `clientSecret()` for the secret rather than reading the config's `client_secret` itself. An override of `exchange()` that reads the config still works.

### New Routes Under `/auth/{provider}/`

With a provider configured, Keyring now registers `POST /auth/{provider}/callback` (`keyring.sso.hold`) and `POST /auth/{provider}/notifications` (`keyring.sso.notifications`). They only match the names in `sso.providers`, so a `POST` route of your own there, for a provider Keyring doesn't configure, keeps answering. One for a name you do configure in Keyring is caught by Keyring's first: move it. A CORS list or firewall that names Keyring's paths needs `auth/*/notifications` open to Apple's servers.

### A New Reason a Session Ended

`Keyring\Enums\SessionEndReason` has a new case, `ProviderSignedOut` (`provider_signed_out`), for the sessions Keyring ends when an identity provider says the user stopped using it with your app, or deleted their account there. A `match` over the reasons in a `RegisteredSessionEnded` listener of yours without a `default` arm throws for it: add the case.

### Links Keep a Refresh Token

There's no migration. A link at a provider that revokes, Apple's, keeps the provider's refresh token in the `secret` column `keyring_authenticators` already has, encrypted with `APP_KEY` as an authenticator app's secret is. Links made before you upgrade have none until their next sign-in, and nothing is revoked for them. If you delete links in bulk with a query, fetch them first and revoke each with `app(Keyring\Sso\TokenRevocations::class)->revoke($link)` once they're deleted, since a bulk delete skips the model's events. A revocation that runs while its link is still there is skipped, since the account counts as linked again.

### Minimum dependency versions (PHP)

Keyring requires `spomky-labs/pki-framework` 1.6.5 or later in the 1.x series. It also excludes `laravel/serializable-closure` below 2.0.16 and `league/commonmark` below 2.11.1. If your lock file pins an older version, run `composer update keyring/keyring -W`.

### Logged-In Listeners in Rust and Go

A browser with "remember me" now keeps it when it signs out the others or another device, or when an email change signs out the others. In Rust and Go, Keyring signs the user in again to renew the cookie. Your own listeners on the framework's `LoggedIn` and `UserAuthenticated` then run too. If one emails the user or counts sign-ins, listen for Keyring's `Authenticated` instead, which isn't dispatched for this. The framework also changes the session ID, even when signing out one other device. Wait for the response before sending further requests on that session.

## From 0.8.1 to 0.8.2

### Account-Change Trust Hardening (All Ports)

These changes apply across the PHP package, Go module, Rust crate, and browser package:

- **Cancel pre-upgrade pending email changes with no current-address token.** Before this release, a session that proved an established authenticator app could start an email change without confirming the current address (`current_token` left `null`). After upgrading, cancel any open pending email changes that have `current_token IS NULL` (for example, `DELETE FROM keyring_pending_changes WHERE attribute = 'email' AND current_token IS NULL AND confirmed_at IS NULL AND cancelled_at IS NULL`). Do it once, right after deploying: a change signed with a passkey has no `current_token` either.
- **Handle `403 cannot-confirm` and `keyring.owner`.** A `keyring.fresh` route no longer sends users to `enrollment_url` when nothing their account counts on can confirm recently (such as an account whose only method is a `never`-freshness identity provider like Google or GitHub); it now answers `403` with `{"status": "cannot-confirm", "message": "..."}`. Routes that only end something use the new `keyring.owner` (`RequireOwner`) middleware in place of `keyring.fresh`, and any assurance level listed in `changes_middleware` (such as `keyring:aal2`) also holds for taking something away.
- **Add `,counted` to an impersonation route of your own (`PHP`).** Keyring's own route asks for two factors the account counts on, also where `impersonation.middleware` says `keyring:aal2`. A route of your own that calls `Keyring::impersonate()` has to ask for that itself: change its `keyring:aal2` to `keyring:aal2,counted`. In Go and Rust, `Impersonate()` and `impersonation::impersonate()` ask for it wherever you call them.
- **Tell your administrators.** One who signs in through an identity provider and added their second factor this week can't impersonate anyone until it's a week old. They get a `403` `cannot-confirm`.
- **Handle `423` / `403` on `DELETE /user/email`.** Cancelling a pending email change now requires a recent confirmation (`keyring.owner`), so frontend cancel buttons should handle `423` (redirect to `/confirm`) and `403` (`cannot-confirm` or `impersonating`).
- **Email changes always need the current address unless signed by an established key.** An established authenticator app no longer skips current-address confirmation. To skip it, send a `proof` signed in the same request by an established passkey or security key for `{ "action": "email", "target": "<new address>" }`.
- **Some users will need your support to change their address.** That's anyone who can't read their old mailbox and has no passkey or security key they've had for a week. Where passkeys are on, they can add one, wait a week, sign in again and sign the change with it.
- **A password reset removes more.** It takes off a passkey, or anything else that signs in by itself, that was added within the week. Where there's no older second factor, the new ones go too, with their recovery codes.
- **Longer passwords beside a new second factor.** A password between `min_with_mfa` and `min_without_mfa` (8 to 14 characters by default) is only accepted beside a second factor the account counts on. One added this week beside an identity provider, or beside a password set this week, doesn't count until it's a week old.
- **Removing a lost method for a user.** Go through the account's sign-in methods with its owner first and remove what they don't recognize, and only then the one they lost. Removing a second factor the account counts on keeps the user from removing the others for up to a week.
- **Pass `current` to programmatic password changes.** Callers using `PasswordChanges::change()` (or the Go/Rust equivalents) from a custom password form must pass the verified current password (`current:`); omitting it treats the new password as unestablished for 7 days and records a loss of the previous password.
- **Use `forceRemove()` before disabling passwords or dropping a provider.** Removing a provider from config or disabling passwords via `allowPasswordsWhen()` no longer keeps those methods counted for the account; remove them cleanly when migrating users off them.
- **Renaming SSO providers.** Renaming a provider key in config now keeps existing links working by matching `issuer`. For custom drivers, include `issuer` in the provider config; for Microsoft, prefer the tenant GUID over a domain name.
- **`email_changes.established_after` is deprecated.** Undoing an email change now uses `authenticator_changes.established_after`, and `email_changes.established_after` only still applies where it's longer than that.
- **A link whose provider you no longer have keeps nobody out (`Rust`).** With `features.sso` on and no provider left, an account with an `sso` row was refused at sign-in. It now signs in with what else it has, as with another provider still configured, and as in PHP and Go. Turning `features.sso` off refuses it as before.
- **`Requirement::is_met_by()` takes a recovery code after `without_recovery_codes()` (`Rust`).** As in PHP and Go, `without_recovery_codes()` now only says that a code isn't offered. If your own code relies on `is_met_by()` to refuse one, leave out verifications whose factor is `recovery` first. `RequireAssurance` still refuses a recovery code alone.
- **Tests using `withAssurance(AAL2)`.** `withAssurance(AAL2)` stands for a password and an authenticator app, and no longer starts an impersonation (or satisfies `keyring.fresh` where counted factors are checked) unless the user has those counted on their account. For a user with a passkey, use `verifiedWith($passkey)`.

## From 0.8.0 to 0.8.1

The Rust crate and the Go module in 0.8.1 need Laravel for Rust 0.4.0 and Laravel for Go v0.4.0. A `0.8` range takes 0.8.1, so move to the new framework release with it, as below, or pin `=0.8.0` (`go get keyringauth.com/go@v0.8.0` in Go) until you're ready. Nothing changes for the PHP and browser packages.

### Laravel for Rust 0.4 in the Rust Crate

The Rust crate now needs Laravel for Rust 0.4.0, pinned exactly as before. Change your application's pin to `laravel-rust = "=0.4.0"`, then work through the v0.4.0 section of Laravel for Rust's [upgrade guide](https://docs.rs/crate/laravel-rust/0.4.0/source/docs/upgrade.md). For Keyring:

- **Keyring's tables don't change.** `laravel::str::Ulid` is now lowercase, and Keyring already stored its IDs that way. Your own tables keyed by ULIDs may need the guide's lowercasing migration.
- **Remembered browsers sign in again once.** Laravel for Rust now checks the expiry inside each "remember me" cookie, and cookies made by 0.3 have none. A browser remembered before the upgrade is asked to sign in again when its session ends.
- **A user provider of your own implements `find_by_email`, if your users sign in by a username.** Registration, password resets, emailed sign in and email changes now look users up with `UserProvider::find_by_email`. Laravel for Rust's default calls `find_for_login` when `LOGIN_FIELD` is `"email"` and fails otherwise, so a provider for `#[auth(username)]` users needs its own, or those routes answer `500`.
- **Set the remember cookie's lifetime.** If you copied `.with_auth()` from the docs, set `auth.session::<Users>().remember_for(keyring.sessions.absolute)`, as [Installation](docs/rust/installation.md) now shows, so a remembered browser lasts as long as Keyring's session record.
- **Your own sign outs are seen at once.** `auth.logout()` and `auth.logout_current_device()` in your own handlers now end Keyring's session record as Laravel for Rust dispatches `LoggedOut` or `CurrentDeviceLoggedOut`, not once the handler returns. If you worked around the old timing, such as signing out last in a handler that also signs someone in, you can drop it.
- **Laravel for Rust's auth events now fire for Keyring's flows.** A listener of yours for `laravel::auth::events` hears Keyring's sign ins, sign outs, failures, lockouts, registrations, verifications and resets now. If it did something Keyring's own events also trigger, such as sending a welcome email on `Registered`, check it doesn't do it twice.

### Laravel for Go v0.4.0 in the Go Module

The Go module needs `go.laravel.com` v0.4.0. Run `go get go.laravel.com@v0.4.0`, and work through the v0.4.0 section of Laravel for Go's upgrade guide, `docs/upgrade.md` in the module. For Keyring:

- **A user provider of your own implements `FindByEmail`.** Keyring's password resets look users up with `auth.Users.FindByEmail`. Laravel for Go's own providers have it.
- **Remembered browsers sign in again once.** Laravel for Go now checks the expiry inside each "remember me" cookie, and cookies made by v0.3.0 have none, so a browser remembered before the upgrade is asked to sign in again when its session ends. Laravel for Go's own upgrade guide doesn't mention this.
- **Your own sign outs are seen at once.** `auth.Logout` and `auth.LogoutCurrentDevice` in your own handlers now end Keyring's session record as Laravel for Go dispatches `auth.LoggedOut` or `auth.CurrentDeviceLoggedOut`, not once the handler returns.
- **Laravel for Go's auth events now fire for Keyring's flows.** A listener of yours for `go.laravel.com/auth`'s events hears Keyring's sign ins, sign outs, failures, lockouts, registrations, verifications and resets now. If it did something Keyring's own `Registered`, `Verified` or `PasswordReset` also trigger, check it doesn't do it twice.
- **`r.OnFinish` is `r.AfterResponse`.** Laravel for Go renamed it. Keyring doesn't call it, but your own code might.

## From 0.7.1 to 0.8.0

### Change the Version You Depend On

As with any minor release before 1.0, a 0.7 range doesn't take 0.8.0. Change it in each package you use:

- PHP: `"keyring/keyring": "^0.8"` in `composer.json`.
- Rust: `laravel-keyring = { version = "0.8", features = [...] }` in `Cargo.toml`.
- JavaScript: `"@keyringjs/keyring": "^0.8.0"` in `package.json`.
- Go: `go get keyringauth.com/go@v0.8.0`.

### Laravel for Rust 0.3 in the Rust Crate

The Rust crate now needs Laravel for Rust 0.3.0, pinned exactly as before. Change your application's pin to `laravel-rust = "=0.3.0"`, then work through Laravel for Rust's [upgrade guide](https://docs.rs/crate/laravel-rust/0.3.0/source/docs/upgrade.md). Laravel for Rust 0.3 replaced `sqlx` with its own database layer, so:

- Each of your migrations takes `&mut laravel::db::Transaction<'_>` (or `&laravel::db::Connection`) where it took `&mut AnyTransaction<'_>`.
- `laravel::db::AnyRow` is `Row`, `AnyConnection` is `Connection`, and `laravel::db::sqlx::AssertSqlSafe` is `laravel::db::AssertSqlSafe`, in your own queries and `FromRow` implementations.

Keyring's own migrations and tables don't change.

A missing or mismatched CSRF token is now a `403` with `X-CSRF-Error: token-mismatch` rather than a `419`, on Keyring's routes as on your own. A test of yours that expects a `419` gets the `403` now. For a frontend, see [A Refused CSRF Token Can Be a `403`](#a-refused-csrf-token-can-be-a-403).

### Laravel for Go v0.3.0 in the Go Module

The Go module needs `go.laravel.com` v0.3.0. Run `go get go.laravel.com@v0.3.0`, and work through the v0.2.0 and v0.3.0 sections of Laravel for Go's upgrade guide, `docs/upgrade.md` in the module. For Keyring:

- **Your user type implements `auth.Authenticatable`.** Add `AuthIdentifier`, `AuthPassword` and `AuthRememberToken` with value receivers, as [Preparing Your User Model](docs/go/installation.md#preparing-your-user-model) shows. `AuthIdentifier` must return the `ID` as `strconv.FormatInt` writes it, since Keyring keeps users by their `ID`: Keyring refuses to sign in a user whose `AuthIdentifier` says otherwise, with an error. Keyring reads the password hash and the remember token through `AuthPassword` and `AuthRememberToken` now, so return `""` for a user with none.
- **With `Features.EmailVerification` on, it implements `auth.MustVerifyEmail` too.** Add `HasVerifiedEmail` and `EmailForVerification`. Keep the `EmailVerifiedAt` field (or `EmailVerified bool`): Keyring still sets it as it verifies an address, and `Register` refuses a type without both.
- **A CSRF token mismatch is a `403`.** Laravel for Go answers it with `403` and `X-CSRF-Error: token-mismatch` rather than `419`, on Keyring's routes as on your own. A test of yours that expects a `419` gets the `403` now. For a frontend, see [A Refused CSRF Token Can Be a `403`](#a-refused-csrf-token-can-be-a-403).
- **A trusted proxy of `"*"` trusts only the proxy that calls the app.** Since Laravel for Go v0.2.0, `Middleware.Proxies = []string{"*"}` (Laravel Cloud's default) trusts the request's direct peer alone, where it trusted every hop in `X-Forwarded-For`. Behind more than one proxy, such as a CDN in front of a load balancer, every visitor now comes from the CDN's address, and shares its per-address limits, sessions list entries, devices, security log addresses and risk signals. List every proxy's networks instead. See [Trusted Proxies](docs/go/security.md#trusted-proxies).

### A Refused CSRF Token Can Be a `403`

Laravel for Go v0.3.0 and Laravel for Rust 0.3.0 answer a missing or mismatched CSRF token with a `403` and `X-CSRF-Error: token-mismatch`, where Laravel answers `419`. `@keyringjs/keyring` now counts either as the same failure, and its own handling needs nothing from you. Code of your own that checks `status === 419`, on a `KeyringRequestError`, a `Response` or the response Inertia's `onHttpException` gets, misses the `403` form: call `isCsrfMismatch(response)` instead, which is true for either form and false for any other `403`, such as an action the user isn't allowed.

A frontend on another origin can only read `X-CSRF-Error` if the server's CORS exposes it, which neither framework does by default, so add it to the exposed headers: `ExposedHeaders` in Go's `middleware.HandleCORS` (see [CORS](docs/go/headless.md#cors)), `cors.exposed_headers` in Rust (see [CORS](docs/rust/headless.md#cors)). Without it, `isCsrfMismatch()` never counts the `403` form there. See [Cookies and CSRF](docs/frontend.md#cookies-and-csrf).

## From 0.6.1 to 0.7.0

### Change the Version You Depend On

As with any minor release before 1.0, a 0.6 range doesn't take 0.7.0. Change it in each package you use:

- PHP: `"keyring/keyring": "^0.7"` in `composer.json`.
- Rust: `laravel-keyring = { version = "0.7", features = [...] }` in `Cargo.toml`.
- JavaScript: `"@keyringjs/keyring": "^0.7.0"` in `package.json`.
- Go: `go get keyringauth.com/go@v0.7.0`.

### Other Bearer Tokens Keep the Cookie Session

With `Features::bearerTokens()` on (`features.bearer_tokens` in Rust, `Features.BearerTokens` in Go), an `Authorization: Bearer` header that isn't one of Keyring's tokens no longer makes the request a bearer one. It keeps its session cookie and is CSRF-checked as a cookie request, and its answer carries no `Keyring-Session-Token`. If a client of yours sent such a header without `Keyring-Session: bearer` and counted on getting a guest session and a token back, have it send `Keyring-Session: bearer` too, as the browser package already does.

That includes a token of Keyring's that stops being read as one, such as one made under a key you've since dropped from `APP_PREVIOUS_KEYS`. A native client that sends only `Authorization` after its first request then becomes a cookie request with no cookie. It gets `401`s with no new token, and a `419` when it tries to sign in again. Have every native client send both headers, `Keyring-Session: bearer` and `Authorization: Bearer <token>`, on every request, so such a token gets a new guest session and token instead.

Bearer requests now pass origin-only CSRF checks, so if you left `originOnly` off only for bearer tokens, you can turn it on. To pass them, Keyring sets a bearer request's `X-CSRF-TOKEN` to the session's token and its `Sec-Fetch-Site` to `same-origin`, in every port. Code of yours that runs after the session middleware and reads `Sec-Fetch-Site` sees `same-origin` on a bearer request.

### removeCookies() Takes the Request

`SkipsReplacedSessions::removeCookies()` now takes the request being handled as a second, optional parameter: `removeCookies(Response $response, ?Request $request = null)`. If a subclass of Keyring's `StartSession` overrides it, add the parameter and pass it on to `parent::removeCookies($response, $request)`, or PHP refuses the class. An override in a class that uses the trait directly isn't refused, but it should take the parameter too, so it reads the request being handled.

### Emailed Sign-In Counts Start Over

The counts for emailed sign-in codes asked for and guessed from the account's own browsers are kept under new names (`email-code|sign-in-known|<address>` rather than the address followed by `|known`), in every port. Counts in progress for those browsers start over once when you upgrade. Run the PHP app and any Rust or Go app sharing the cache on the same release, or the two will count the same browser in different places until they match.

### Replaced Session Records Stay Findable

Revoking or reporting a device now follows a session's earlier records, from its `origin` along `replacedBy`, to find a session a "remember me" return moved to another device. The database and cache registries already keep those records until the session expires. If you wrote your own session registry (`SessionRegistry` in PHP, a custom registry in Rust), its `find()` needs to return a replaced record until then too. The record needs its `replacedBy` and `deviceId` (`replaced_by` and `device_id` in Rust), or a moved session isn't ended with its device. In PHP, [`KeyringConformance`](docs/testing.md#the-conformance-suite) checks this.

### Linking a New Account in Rust and Go

`sso::link_new_account()` and `LinkNewAccount` now also refuse a user who isn't new. That's a user with:

- a session record or a device;
- a password stored on their row, even if the user you pass has none, or the app turns it off now.

If you only pass a user you just created, nothing changes. If you pass one you looked up, such as one found by email, stop: link it from the user's settings instead.

In Rust, `link_new_account()` now reads the user again through your provider. It fails unless `KeyringServiceProvider` was added for the user type.

### Stricter `json()` Responses and `followSignInLink()` in `@keyringjs/keyring`

`json()` (and headless forms built on it) now throws a `KeyringRequestError` when a `2xx` response other than `204` or `205` has a non-JSON body, instead of silently resolving to `{}`. Keyring's own routes already answer JSON or `204`, so this only affects custom app routes or followed redirects that return HTML with `200 OK`.

`followSignInLink()` now also rejects when a `<base href>` element on the page points to another origin (unless `baseUrl` is configured), since a relative path would post the sign-in code to that origin.

### Custom WebAuthn Profile Keys in PHP

`WebAuthn::passkeys()->as(...)` and `WebAuthn::securityKeys()->as(...)` now throw an `InvalidArgumentException` for keys that don't match `[a-z0-9-]+` or that equal `challenge`. If you registered a custom key with uppercase letters or underscores (such as `WorkKey`), rename it to lowercase kebab-case before upgrading.

### Stored SSO Rows While `features.sso` Is Off in Rust

In the Rust crate, `KeyringConfig::registers()` now treats `sso` as unregistered when `features.sso` is off or no provider is configured, matching PHP and Go. In a shared-database setup where an account already has a confirmed `sso` row in `keyring_authenticators`, sign-in and step-up will refuse (`unavailable` / confirm) on the Rust app until `features.sso` is enabled or the SSO link is removed.

### Level Step-Up Carries Existing Proofs in Rust

`RequireAssurance` and `StepUp::unless_met()` with a level now build on verifications that still count toward the level (matching PHP and Go) instead of asking for the whole level afresh. Fresh-verification gates (`RequireFreshVerification` and `StepUp::unless_met()` with `since`) still ask afresh. If tests in your Rust app assert that stepping up to AAL2 asks for the password again after a recent password sign-in, update them to expect only the missing factor.

### Minimum PHP Dependency Versions

To keep `composer audit` free of known security advisories, the PHP package now requires `laravel/framework` `^13.46.0`, `spomky-labs/cbor-php` `^3.4.3`, and `spomky-labs/pki-framework` `^1.6.4`, and conflicts with vulnerable releases of `guzzlehttp/guzzle`, `league/commonmark`, and `nesbot/carbon`. Run `composer update` when upgrading.

## From 0.6.0 to 0.6.1

### Passwordless Sign-In

Nothing changes unless you use it, but a few things are new to code that matches on Keyring's values:

- The login page has two more props, `canSignInWithPassword` and `emailSignIn`. A test that matches its props exactly, such as one with `assertExactJson()`, needs them.
- `SessionEndReason` has a new case, `PasswordRemoved`. A `match` on it without a `default` arm needs one for it.
- `EmailCode` now implements `PrimaryFactor`, for `asSignIn()`. A factor of your own that extends it gets its `startsLogin()`, which is `false` for `asExtraStep()`, so nothing changes for it.
- The security log has two more types, `password_removed` and `password_removal_refused`, and the emails one more, `password_removed`.

### Passwordless Sign-In in the Rust Crate

Some public structs have new fields, so a struct literal of yours needs them: `signs_in: false` on `events::Verification` and `Proof`, `password_removed` on `Notifications`, `sign_in: false` on `EmailCodes` (or build it from `..EmailCodes::as_extra_step()`), and `signing_in: false, without_password: false` on `VerificationCode`. `NoticeKind` has a new variant, `PasswordRemoved`, so a `match` on it without a `_` arm needs one for it. A removed password is saved as an empty hash through your provider's `update_password`, and an empty `auth_password()` now counts as no password, so make sure your provider stores and returns it as it's given.

### Passwordless Sign-In in the Go Module

`Factors.Password` turns password sign-in on, and the default config sets it. If you assign the whole `Factors` struct, set it too, or nobody can sign in with a password.

### A New Impersonation Refusal

`Keyring\Enums\ImpersonationRefusal` has a new case, `Bearer` (`bearer`), for an impersonation started over a [bearer token](docs/headless.md#bearer-tokens). A `match` of yours over every case needs it. The Rust crate's `ImpersonationRefusal` gains `Bearer` too, but it's `#[non_exhaustive]`, so a `match` over it already has a wildcard arm and needs nothing. `Features::all()` now includes `Features::bearerTokens()`.

### Your Own StartSession With Overlapping Requests Off

A `StartSession` that runs `SkipsReplacedSessions`, whether it extends Keyring's or uses the trait, now saves every session as Laravel's does whenever `sessions.overlapping_requests` is off, whoever bound it. It used to keep requests that overlap a sign in from undoing it even then. If you bound one of your own and turned `overlapping_requests` off but still want that, turn it back on. Otherwise nothing changes unless you turn on `Features::bearerTokens()`. See [Requests That Overlap a Sign In](docs/devices-and-sessions.md#requests-that-overlap-a-sign-in).

### A New Field in the Rust Crate's Features

The Rust crate's `Features` has a new field, `bearer_tokens`. Code of yours that builds `Features` as a struct literal needs it, or `..Default::default()` at the end. Setting fields one at a time, as in `keyring.features.registration = true`, needs nothing.

### Sign-Out Routes on GET

The routes in `impersonation.sign_out_routes` (`Impersonation.SignOutRoutes` in Go) no longer sign out on `GET`, `HEAD` or `OPTIONS`. If a sign-out route of yours answers `GET`, a `GET` to it that finds the impersonation over now goes back to the impersonator rather than signing out: make the route answer `POST`, as Keyring's `POST /logout` does. The same goes for a route of your own named `logout`, with Keyring's routes off (`Routes` in Go). See [Signing Out While Impersonating](docs/impersonation.md#signing-out-while-impersonating).

## From 0.5 to 0.6

### One Version for Every Package

From 0.6.0, the PHP package, `@keyringjs/keyring`, the `laravel-keyring` crate and the `keyringauth.com/go` module share one version number and are released together. The ports jump to it, so change the version you depend on:

- Rust: `laravel-keyring = { version = "0.6", features = [...] }` in `Cargo.toml`. `"0.2"` doesn't take 0.6.0.
- JavaScript: `"@keyringjs/keyring": "^0.6.0"` in `package.json`, or `0.6.0` if you pin it exactly. `^0.2.0` doesn't take 0.6.0.
- Go: `go get keyringauth.com/go@v0.6.0`.

Composer's `^0.5` doesn't take 0.6.0 either, as with any minor release before 1.0, so require `keyring/keyring:^0.6`. See [Versions and Releases](README.md#versions-and-releases).

### A Reason in Refusals

Keyring's `422` and `429` JSON for a refused sign in, step, code or enrollment, or a wrong current password to change the password, and its rate limiters' `429`, now carry `reason`, such as `throttled` or `account_locked`. See [Why a Request Was Refused](docs/headless.md#why-a-request-was-refused).

- A client or test that matches the whole body, such as Pest's `assertExactJson()`, needs the new key.
- `@keyringjs/keyring`'s headless `Answer` has a new `reason` field. Code of yours that builds an `Answer` itself, such as a mock, needs it, `null` where there's none.

These refusals are thrown as `Keyring\Exceptions\Refused`, a `ValidationException`, and the route limiters' as `Keyring\Exceptions\Throttled`, a `ThrottleRequestsException`. Each answers a request your exception handler would answer with JSON itself, through its own `render()` method, which Laravel calls before the `render()` callbacks in `bootstrap/app.php`. So a callback of yours for `ValidationException`, `ThrottleRequestsException`, `HttpException` or every `Throwable` no longer sees them for those requests. Callbacks given to `$exceptions->respond()` still see their responses, and a page visit is answered as before. To change what a sign in's refusal answers, swap [`FailedResponse` or `LockoutResponse`](docs/sign-in-flow.md#responses). For the rest, change the response in `$exceptions->respond()`, or define Keyring's limiters again with a response of your own.

A `FailedResponse` of your own now also answers a sign in refused as it completed: a right proof for an account your app keeps out, or one a change to the account ended meanwhile, such as a password reset. Keyring threw its own refusal there before, so the two answers could differ. `$context->keptOut` is `true` for those; answer them as you answer a wrong proof. See [Responses](docs/sign-in-flow.md#responses).

### A Greeting on the Rust Crate's Emails

The values the Rust crate's emails are built from have a new `greeting` field, the line `notifications.greet_using()` gives (see [Greeting the Reader by Name](docs/rust/security-log-and-emails.md#greeting-the-reader-by-name)). Code of yours that builds a `SecurityNotice`, `VerificationCode`, `AlreadyRegistered`, `ConfirmEmailChange`, `EmailChangeNotice` or `EmailAddressInUse` itself, such as a code sender that sends Keyring's `VerificationCode` email, needs it, `None` for no greeting. The Go module's `SecurityNotice`, `AccountEmail` and `VerificationCode` have a `Greeting` field too, which a keyed literal leaves empty.

### Clear-Site-Data on Impersonation

Starting and stopping an impersonation, and the `409` of one that ended by itself, now send `Clear-Site-Data: "storage"`, without `"cache"`, which held the response and its new session cookie back for seconds in Chromium. Signing out is unchanged.

- A test that asserts `"cache", "storage"` on those responses needs `"storage"`.
- A route of your own that calls `Keyring::impersonate()` or `Keyring::stopImpersonating()` and sends `"cache", "storage"` should send `"storage"` too, keeping `"cache", "storage"` for a stop that signed the browser out. See [How It Works](docs/impersonation.md#how-it-works).
- Keyring's `POST /logout` now always signs out, even when the impersonation is over by the time it arrives, where it went back to the impersonator before. A sign-out route of your own gets the same once it's listed in the new `impersonation.sign_out_routes` (route names). If you published `config/keyring.php`, you may add it; leaving it out is the same as an empty list.
- What the browser cached of your app's own answers is no longer cleared when an impersonation starts or stops. Send `Cache-Control: no-store` on pages and API answers that differ for each account, such as `/api/user`, so the browser never shows one account's copy to the other. Laravel's default `no-cache, private` still lets the browser show a copy again on back and forward; only `no-store` stops it.

### `HeaderLocator` Needs a Trusted Proxy

`HeaderLocator` now only reads location headers from a request that came through one of your trusted proxies, and places any other request nowhere. If you use it, trust your proxy's addresses (for Cloudflare, its published ranges) with `$middleware->trustProxies(at: [...])` in `bootstrap/app.php`, or locations, the location risk signals and the `Location` line in emails go quiet. See [Trusted Proxies](docs/security.md#trusted-proxies). In the Rust crate, list them with `trust_proxies`, and in the Go module with `Middleware.Proxies`: there, a request only counts when it still has the `X-Forwarded-For` header the kernel only leaves on a trusted proxy's, which Cloudflare always sends. On Cloudflare, also turn on the "Add visitor location headers" managed transform, and only accept traffic from Cloudflare's addresses at your origin.

### Times and Locations in Security Emails

If you've set `devices.locator`, Keyring's security emails gain a line saying where the request came from, such as `Location: near Leeds, United Kingdom`, after the device. Without a locator, they're unchanged. A test of yours that compares a whole email will see the new line. See [Where a Sign In Came From](docs/security-log-and-emails.md#where-a-sign-in-came-from).

Your own templates and notification classes are left alone. A class of yours that Keyring builds receives `location` only if its constructor takes it. To show the line in a template written with `SecurityNotice::toMailUsing()`, use `$notice->place()`. A class that extends `SecurityNotice` and declares its own `$location` property or `place()` method needs to rename it, or match the new one: `public ?array $location`, and `place(): ?string`.

Keyring now asks the locator on more requests: each one that sends a security notice, such as a password change, a failed second factor or a new sign-in method, where it only asked on sign ins before. It's still asked at most once per request, and a sign in asks no more than it did. A notice you've turned off asks nothing. If your locator calls a paid or rate-limited API, expect a lookup for each notice sent, or use a local database such as MaxMind's (see [Locations With stevebauman/location](docs/recipes.md#locations-with-stevebaumanlocation)).

The Rust crate and the Go module add the same line, and ask the locator on the same requests. In the Rust crate, `SecurityNotice` has a new public field, `location`, so a `SecurityNotice { ... }` you build yourself, in a test say, needs `location: None`.

Keyring ships its translations in English only. If your app sends email in another language, translate both new lines, or the emails mix English in, such as `Location: near Leeds, Verenigd Koninkrijk`:

- `Location`, a new string for your `lang/{locale}.json`, as `When`, `Device` and `IP address` are.
- `near_in` (`near :place, :country`), in your copy of `keyring.php` for that language, published with `php artisan vendor:publish --tag=keyring-lang` to `lang/vendor/keyring/{locale}/keyring.php`.

An English app needs neither: a line a published copy leaves out comes from Keyring's.

The "When" line of Keyring's security emails now follows the reader's language. It's built from `at` when the email is, in your app's locale (or the user's, with `HasLocalePreference`) and in the timezone `at` was made in. An app in `en` or `en_US` sees the same line as before, such as `Thu, Dec 3, 2026 7:41 PM`. Other English locales get their region's own, such as `Thu, 3 Dec 2026 19:41` in `en_GB` and `Dec 3, 2026 19:41`, with no weekday, in `en_IN`. An app in another language sees it translated, such as `do. 3 dec. 2026 20:41` in Dutch. See [Times in Emails](docs/security-log-and-emails.md#times-in-emails).

The timezone hasn't changed: it was, and still is, PHP's timezone in the request that made the notice, which Laravel sets from `app.timezone` and which a queued notice keeps. That's UTC unless you set another, or change it per request with `date_default_timezone_set()`. To keep the emails in UTC while `app.timezone` is something else, add `SecurityNotice::timezoneUsing(fn () => 'UTC')` to your `KeyringServiceProvider`.

Your own templates and notification classes are left alone. `$notice->when` still holds the English text, in the same timezone, so a template that shows it shows what it did. To show the translated line there too, use `$notice->whenFor($notifiable)`. To keep the English line in Keyring's own emails whatever the locale, write them with [`SecurityNotice::toMailUsing()`](docs/security-log-and-emails.md#your-own-templates) and show `$notice->when`.

If you published Keyring's translations, you don't need to add `notice_time`: a language whose copy leaves it out gets your fallback language's line, or Keyring's `llll` when that has none either.

### Forced Removal in the Rust Crate

`laravel_keyring::force_remove_authenticators()` no longer takes an `Option`: a `None` passed by mistake removed every sign-in method. It takes the factor itself, and refuses an empty one with an error. To remove every one, call `force_remove_all_authenticators()`:

```rust
// Before (0.2.1)
force_remove_authenticators(&user, Some("sso")).await?;
force_remove_authenticators(&user, None).await?;

// After
force_remove_authenticators(&user, "sso").await?;
force_remove_all_authenticators(&user).await?;
```

The Go module's `ForceRemoveAuthenticators` and `ForceRemoveAllAuthenticators` already work this way. Both now also take an authenticator whose `confirmed_at` is empty, as the PHP package does, where they skipped it before. So do their `PATCH` and `DELETE /user/authenticators/{authenticator}`, which answered `404` for one before. The PHP package's calls, not released yet, are split the same way: `forceRemoveFactor($user, $factor)` and `forceRemoveAll($user)`. See [Removing From Your Own Code](docs/rust/authenticators.md#removing-from-your-own-code).

### `PasswordReset` in the Rust Crate

`laravel_keyring::events::PasswordReset` now carries whether the reset proves the account's address, in a field of its own, so it can't be built as a struct literal. If your code dispatches one, make it with `PasswordReset::new(user)`:

```rust
// Before (0.2.1)
laravel::event::dispatch(PasswordReset { user }).await?;

// After
laravel::event::dispatch(PasswordReset::new(user)).await?;
```

Listeners read `event.user` as before.

### Published Config

If you published `config/keyring.php`, you may add the `last_login_method` section. Leaving it out is the same.

```php
'last_login_method' => [
    'cookie' => null,
    'cookie_lifetime' => '30d',
    'http_only' => false,
],
```

## From 0.5.0 to 0.5.1

### Laravel 13.44.1

Keyring now requires Laravel 13.44.1 or later, for the fix to CVE-2026-142610 in numeric validation. Run `composer update -W keyring/keyring` if Composer refuses to install.

## From 0.4 to 0.5

### Sign-In Steps Sent to an Address of Their Own

A code factor of your own whose `categories()` return `[Category::Address]`, such as one that texts a number given at enrollment, is now guarded as a factor is, because whoever adds one chooses where its codes go. This reverses what 0.4 said of steps like an emailed code for these factors. `EmailCode` itself is unchanged. A subclass of `EmailCode` is treated like your own factor, since it may send its codes somewhere else.

- On an account with an established password and no established second factor, beginning one at `POST /user/authenticators/{factor}` now needs `password`, as a first second factor does. A frontend that offers such a factor should send it. Without it the answer is a `422` on `password`, and `EnrollmentRefused` is dispatched with the reason `password`.
- Your own code that calls `AuthenticatorChanges::add()` for one on such an account gets `PasswordRequired`, and nothing is saved, unless you pass `passwordConfirmed: true`. `needsPassword()` now answers `true` for it there.
- One added in the 7 days before you upgrade (`authenticator_changes.established_after`) is no longer established, so the account is frozen until then. One added without the password being checked isn't asked for at sign-in until it's 7 days old.
- While the account is frozen, an established one can't be removed, renamed or replaced, and removing or replacing one starts the freeze again.

See [Writing a Code Factor](docs/factors.md#writing-a-code-factor).

### How `limits.codes` Is Counted

`limits.codes` (three every 10 minutes) used to be one count per factor and account, shared by sign-ins, step-ups and enrollments. Someone who knew the password but couldn't read the inbox could use it up, and the owner couldn't be sent a code to finish signing in. Each factor and account now has three counts of `limits.codes`, so an account can be sent up to three times as many codes as before:

- Sign-ins from browsers that can't show they signed in to the account before, which is the count that was there, under the same key.
- Sign-ins from browsers that can: one of the account's devices, or with devices off, the new `known_browser` cookie a finished sign-in gives the browser, encrypted with the app's key. Either counts only if it signed in after the account's browsers were last forgotten, as a password reset, a password change or a sign-out everywhere does, and now adding any sign-in method other than recovery codes too. Adding one doesn't end device trust, as before. The mark of when the browsers were forgotten is kept in `cache.limiter`, so keep that store persistent: clearing it makes forgotten browsers count as known again.
- Step-ups and enrollments, from any browser.

If a firewall or proxy of yours lists the cookies it lets through, add `known_browser` (`__Host-known_browser` over HTTPS). See [Rate Limiting](docs/security.md#rate-limiting).

`Throttle::sending()` takes two new optional arguments, the request and whether the user is signed in, and now counts a send before checking it. A subclass that overrides `sending()` with the old signature no longer loads: add the arguments. With devices on, `Throttle::knownBrowser()` now also decides which count a sign-in's code goes in, so an override of it applies to sends too.

### Sign-In Link Routes

Two new routes, `keyring.login.link` (`GET /login/challenge/email-code/link`) and `keyring.login.link.store` (`POST /login/challenge/email-code/link`), serve the [sign-in link](docs/factors.md#signing-in-from-the-email) that `EmailCode::asExtraStep()->withLink()` adds to the email code's email. Both answer `404` until you turn it on, so nothing changes for you until then. When you do, add a `sign-in-link` page, as [The Pages Emailed Links Open](docs/frontend.md#the-pages-emailed-links-open) shows. A frontend Laravel doesn't serve needs one at that path, and a CORS list that names Keyring's paths one by one already covers it with `login/*`.

If you copied `routes/keyring.php` into your app, copy both routes into it too, with their names and the `RequireSignInLinks` middleware, before you turn the link on. Without `keyring.login.link`, sending the code fails while building the link, and the user gets an error at the email code step.

If you extend `EmailCode` and override `deliver()`, that still sends every code until you turn the link on. With it on, a sign-in email goes out through `deliverFor()`, which has the sign in the link is for, so override `deliverFor()` too. See [Writing a Code Factor](docs/factors.md#writing-a-code-factor).

### The Email Code Email

The `verification_code` email's first line changed, so a mail app can find the code: it's `Your verification code is :code`, with the code as one run of digits, where it was `Your verification code is:` followed by the code in groups of four. If you translated `Your verification code is:` in a `lang/*.json` file, translate `Your verification code is :code` instead, keeping `:code` as it is. The subject is unchanged. A notification of your own is left alone.

### Known-Browser Counts

What Keyring counts in the cache for an account's known browsers is kept under new keys, so a name typed to look like one of them can't share their counts: the failures in a row under a typed username, and the per-minute counts, locks and lockouts. Those start over once when you upgrade, and the old ones are left to run out. Nothing needs changing. The counts from other browsers and from IP addresses, and each authenticator's failures in a row in the database, are kept.

## From 0.3 to 0.4

### Published Config

If you published `config/keyring.php`, you may add these, the `sso` section, and the `impersonation` section. Leaving them out is the same.

```php
'pages' => true,
'password_change_except' => [],
'authenticator_changes' => ['established_after' => '7d', 'skip_with_totp' => false],
'authenticators_url' => null,

'sessions' => [
    // ...
    'overlapping_requests' => true,
],
```

### Single Sign-On Routes

Two new routes, `keyring.sso.redirect` (`GET /auth/{provider}/redirect`) and `keyring.sso.callback` (`GET /auth/{provider}/callback`), sign users in with the identity providers in `sso.providers`. Keyring only registers them when `sso.providers` lists at least one provider as the app boots, so an app that doesn't configure one keeps any `/auth/...` routes of its own, and nothing changes for it. Once you add a provider, they answer `404` until you register the new `Keyring\Factors\SingleSignOn` factor. If your app also has routes of its own at those paths, such as the Socialite recipe's `/auth/github/callback`, move them before adding a provider, or replace the recipe with the factor as [Migrating From the Socialite Recipe](docs/sso.md#migrating-from-the-socialite-recipe) describes. The `login` page has a new `providers` prop, an empty list until the factor is registered.

The `sso` factor key is now Keyring's. A completed password reset removes every authenticator stored with it, whether or not the `SingleSignOn` factor is registered, so if a factor of your own uses the key `sso`, give it another one, and move its rows to the new key, before you upgrade.

A third route, `keyring.sso.confirm` (`GET /confirm/sso/redirect`), is registered with them for signed-in users. It sends a user back to the provider of a link the confirm page offers, to confirm a step-up by signing in there. How much that proves is the provider's [`freshness`](docs/sso.md#freshness). By default Google and GitHub are `never`: their sign ins don't count toward `keyring.fresh`, and nor do their confirms, so the confirm page only offers their links toward a level such as AAL2, and `keyring.fresh` leaves them out of what it asks. A user with a `never` link and a second factor, and no password, confirms `keyring.fresh` with the second factor alone. The `freshness` in the config wins over any driver's own `freshness()`, so `Keyring::sso()->freshness($name)` is what counts. Microsoft is `reauthenticate`, which needs the `auth_time` optional claim in its app registration. See [Step-Up](docs/sso.md#step-up).

The new `sso_failed` and `sso_link_failed` messages are in `lang/en/keyring.php`, and the `sso-cancelled` status in `lang/en/status.php`. If you published Keyring's translations, Keyring's English lines are used until you add them to yours.

A factor of your own that can only start a sign in (`answersChallenges()` returns `false`) and stores its authenticators no longer gets recovery codes with the first one added, isn't made the default, and no longer counts as a second factor that recovery codes are kept for. `PATCH /user/authenticators/{authenticator}` now refuses `default` for one of its authenticators, as it does for recovery codes. A completed password reset now unlinks every identity provider linked to the account.

`FactorFailed::afterPassword()` is now only `true` when the login's first step was the password. After another first step of the knowledge kind, such as an identity provider, use the new `afterFirstFactor()`, or `firstFactor()` for the verification itself. Keyring still logs `second_factor_failed` and sends its email after either, but after an identity provider the `second_factor_failed` notification is passed the `name` of the link that was used, and Keyring's own email names it rather than saying the password was entered. A notification class of your own for `second_factor_failed` gets `name` too, and should word itself the same way when it's set.

A new event, `ProviderIdentityAccepted`, fires when an identity provider's account is accepted for a sign in, a confirm, or a link, with the provider's `Identity`. Nothing listens to it unless you do. See [Hearing About Accepted Identities](docs/sso.md#hearing-about-accepted-identities).

`keyring.fresh` and `StepUp`'s freshness checks now go by when each verification was really proved (`Verification::provedAt()`), which is earlier than when it was checked only for a sign in, or a new link, with an identity provider that says, with `auth_time`, that the user signed in there earlier. Nothing else changes for other factors. `Verification` has a new `authenticatedAt` argument and property, which is `Verification::UNKNOWN` when the provider should have said when and didn't, and `SessionAssurance::provedSince()` returns what freshness counts. If you report `auth_time` from the session's verifications, as in [Reading What Was Proved](docs/step-up.md#reading-what-was-proved), take it from the new `provedAtIfKnown()` rather than `at`, and leave it out when that's `null`. `provedAt()` gives `Verification::UNKNOWN`, which is `0`, for an unknown time, so a `min()` over it, or a date made from it, reports a sign in from 1970.

`UserKeyring::usefulFor()` takes the attempt's purpose, so a step-up can offer a single sign-on link, and the new `answers()` says whether a challenge or a step-up can ask for an authenticator. `StepUp` now checks a confirm can be finished with what the confirm page can offer (the new `UserKeyring::canConfirm()`), building on what the session already proved, before it starts one. A user who'd otherwise prove what they could and then be told to enroll, such as one whose only other way in is a factor of your own that can only start a sign in, now gets the `enroll-first` answer straight away. `keyring.fresh`'s requirement only counts what can be proved recently (`UserKeyring::freshlyProvable()`). A page saved for after enrolling, with what the account couldn't meet, is handed back once a confirm could meet it (`canConfirm()`), not once the account's authenticators could, so a factor of your own that can only start a sign in no longer counts toward it. A recovery code is only offered on the confirm page when what the page can still ask for could finish the confirm beside it.

Confirming through Keyring now sets Laravel's `auth.password_confirmed_at` to the latest moment the user proved one of the factors the confirm added (`Verification::provedAt()`), rather than to when it finished, and never moves it back. For the built-in factors that's when the last one was proved, so `password.confirm` routes behave as before. A confirm that added only a round trip to a `never` identity provider leaves it alone, and a visit to `/confirm` of the user's own, where `password.confirm` sends them, no longer offers such a link. See [Laravel's Password Confirmation](docs/step-up.md#laravels-password-confirmation).

`StepUp::unlessMet()` and `meets()` with both a level and a moment ask for the two in turn, the level first, when the account can't freshly prove the level, rather than sending the user to enroll.

Laravel's `Failed` event now only takes the username from the request for a factor whose `identificationRules()` ask for it, such as the password. For another, such as a passkey nobody has, its credentials hold `null` for the username unless the user was found.

### Frozen Sign-In Methods

Keyring now freezes an account's sign-in methods for a while after one is added, so a stolen copy of a session that has just signed in can't add a passkey and then remove the owner's. See [Frozen Sign-In Methods](docs/authenticators.md#frozen-sign-in-methods).

Run `keyring:install` again to publish the new `keyring_sign_in_changes` migration, then run it. If you copy migrations instead, copy `database/migrations/*_create_keyring_sign_in_changes_table.php` from the package:

```bash
php artisan keyring:install
php artisan migrate
```

It holds, per user, when the account last removed or replaced an established sign-in method, and when a first password was set from a session. Loading the keyring of an account with a password reads it, so until the migration runs, password sign in breaks: `POST /login` with a correct password, `GET /confirm`, and adding an authenticator app all fail with a database error. So do adding, removing, renaming and replacing sign-in methods, a password change or reset, deleting a user and `keyring:prune`. Run the migration as part of the deploy, before the new code serves traffic.

Adding a second factor (an authenticator app, a passkey, a security key, or a factor of your own) to an account with no established second factor, such as a password-only account, now takes the current password as `password` when the enrollment begins, and `linkProvider()` takes it on the same terms. Without it, or with a wrong one, beginning is a `422` on `password`. A frontend that calls `enroll()` must send it. Accounts without a password, and apps that don't register the `Password` factor, are unchanged. See [The Password for a First Second Factor](docs/authenticators.md#the-password-for-a-first-second-factor).

While an account is frozen, removing, renaming or replacing an established authenticator, and replacing established recovery codes, are refused with a `422` on `authenticator`. JSON clients get `frozen` in the body, with the `reason`, `until` and `skip`, the factors that could make the change now. A frontend that removes or renames authenticators, or begins new recovery codes, should show the message, and can offer to repeat the request with a `proof` from `proveWithKey()`, see [Making a Change With an Established Key](docs/authenticators.md#making-a-change-with-an-established-key). The proof's challenge comes from a new route, `POST /user/authenticators/{factor}/proof-options`, named `keyring.authenticators.proof-options`.

Your own code that calls `AuthenticatorChanges::remove()`, `add()` or `update()` can now get a `SignInChangesFrozen` exception, and can pass `ignoreFreeze: true` for a support tool. `add()` throws `PasswordRequired` unless you pass `passwordConfirmed: true`, when the authenticator is a real factor (not recovery codes or a step like an emailed code) and the account has an established password and no established second factor. `AuthenticatorRemovalRefused` and `EnrollmentRefused` have a `reason`, which can be `frozen`, and for `EnrollmentRefused` also `password`.

An authenticator is established once the account has had it for `authenticator_changes.established_after`, 7 days by default, counted from its `created_at`. So an account that added one in the 7 days before you upgrade is frozen until then. Setting it to `0` turns the freeze off, and the password is then only asked for while the account has no second factor at all. `authenticator_changes.skip_with_totp` lets an established authenticator app make the one change a frozen account allows, as a passkey or security key already can. It's `false` by default, since a code can be phished as it's typed. Only established authenticators now decide what `noDowngrade()` and an `ifEnrolled()` policy ask for, so a passkey added in the last 7 days signs in like any other but isn't asked for by `noDowngrade()`, or as a phishing-resistant, device-bound or attested factor, until it's established. An account with an established password and no established second factor is the exception under `ifEnrolled()`: a factor added there with the password is asked for straight away, see [Frozen Sign-In Methods](docs/authenticators.md#frozen-sign-in-methods).

The `authenticator_added` and `recovery_codes_generated` emails now say what to do if it wasn't the user. Set `authenticators_url` to your page for sign-in methods, a path after `APP_URL` or a full URL, and they link there. Left `null`, they have no link.

The new `frozen_new_authenticator`, `frozen_recent_change`, `freeze_proof_invalid`, `freeze_proof_not_established` and `password_to_add_factor` messages are in `lang/en/keyring.php`. If you published Keyring's translations, Keyring's English lines are used until you add them to yours.

### Keyring's Session Middleware

Keyring now binds `Keyring\Http\Middleware\StartSession` in place of Laravel's `StartSession`, so every route that starts the session uses it, Sanctum's stateful API included. A request sent with a session ID that a sign in, step-up, sign-out (an identity provider's callback included) or your own `regenerate()` replaced just before, or while it ran, no longer saves the session or sends its cookies, and a request sent with that ID more than 10 seconds later, while Keyring still remembers it (five minutes), gets a fresh, empty session. On the `cookie` session driver, that empties the browser's copy of the old session too, where Laravel carried it on. Keyring warns in the log when `cache.limiter` is an `array` store outside your tests: once a day where the default cache store is shared, otherwise once per process. Keyring keeps a record open while the request that replaced the ID runs, for a minute at most, so the requests sent meanwhile are covered, and the 10 seconds start as its answer leaves. A replacing request still running after that minute lapses like one that died: its record counts from when it was opened. Each request with a session cookie reads the rate limiter's cache store twice, and a request whose session ID changed writes to it once or twice. See [Requests That Overlap a Sign In](docs/devices-and-sessions.md#requests-that-overlap-a-sign-in).

If you bind a subclass of Laravel's `StartSession` yourself, Keyring leaves it alone and logs a warning: once a day where the default cache store is shared, otherwise once per process. Extend `Keyring\Http\Middleware\StartSession` instead, and call the parent from any of `handle()`, `startSession()` or `saveSession()` you override, or use the `Keyring\Concerns\SkipsReplacedSessions` trait in a class that has to extend another package's `StartSession`. An instance you put in the container with `app()->instance()` is left alone, and warned about once Keyring replaces a session it started. To keep Laravel's own middleware, and log neither warning, set `sessions.overlapping_requests` to `false`.

`PUT /user/password`, `DELETE /user/sessions`, `DELETE /user/devices` and `POST /email-changes/{change}/confirm` now take Laravel's session lock, as the sign in routes already did, so requests in one session to them wait for each other, for up to 10 seconds. Your `session.block_store`, or the default cache store, already has to give locks for those, and has to be [one every server and process shares](docs/security.md#a-shared-lock-store): an `array` store under PHP-FPM, the `null` store, or a `file` store on each server's own disk gives no exclusion, and nothing says so. `PUT /user/password`, `DELETE /user/sessions` and `DELETE /user/devices` are now behind a new `keyring-session-changes` rate limiter, 6 requests a minute for each session and 30 a minute for the user's sessions together by default, instead of the shared `keyring` limiter for the password change, as the last two each leave a revoked registry record behind until the session would have expired. To change it, define your own `keyring-session-changes` limiter, as for [the others](docs/configuration.md#pending-logins-timebox-and-rate-limits). A step-up, password change, "sign out other sessions", applied email change or new sign-in method whose registry record another request holding the session moved on first now revokes the record wherever it has moved to, signing out the browser that made it as well as the other (below). That other request can be a change made with a stolen copy of the session cookie, the same form sent twice to a route of yours that rotates the session without the lock, a request that held the lock for longer than its 10 seconds, or a risk step-up Keyring made on a request sent alongside. Keyring's own routes for those take the lock, so two sent with one session ID run one after the other; give a route of yours that calls `Sessions::rotate()` `->block()` too. A risk step-up is never contested itself: one that finds another request from the same browser stepped up first joins the record it moved to, when a risk step-up made that record (noted in the rate limiter's store) and it was stepped up to the same address and browser, which differ from the ones the record had, and otherwise carries on as before. A record a rotation moved to is never joined.

### A New Registry Record on Every Rotation

`Sessions::rotate()` now moves the session to a new registry record, and revokes the old one, on every session driver. It used to do that only on the `cookie` driver, and kept the record on `database`, `file`, `redis` and the rest. Keyring calls it on a step-up, a password change, "sign out other sessions", an applied email change, and now on adding a sign-in method too. Only the request that rotated knows the new record, so a stolen copy of the session can't stay on the record a change keeps as "this session". See [Requests That Overlap a Sign In](docs/devices-and-sessions.md#a-contested-session).

> [!WARNING]
> Run the 0.3 `origin` migration before you deploy this, if you haven't (see [Run the New Sessions Migration](#run-the-new-sessions-migration)). On the `database` registry driver a new record can't be saved without the `origin` column. Until now only "remember me", a risk response and, on the `cookie` session driver, a rotation moved a session, so an app on the `file`, `redis` or `database` session driver could run without the column. Now every step-up, password change, "sign out other sessions", applied email change and new sign-in method moves it, on every session driver. Without the column each of those throws `Keyring\Exceptions\MissingMigration`, which names the migration, and the browser that made it is signed out: a password change is saved, and signs out every session, that one included. `php artisan migrate:status` lists `add_origin_to_keyring_sessions_table` as run once it has. The `cache` registry driver needs no migration.

The session keeps its [handle](docs/devices-and-sessions.md#listing-and-ending-sessions), so the sessions list, `Sessions::find()`, `Sessions::stillSignedIn()` and any handle you stored carry on as before. What changes:

- The session's registry ID, `session(Sessions::KEY)`, is a new one after each of those. A record you looked up by its ID before is revoked afterwards, and its `replacedBy` names the new one, which `Sessions::latest()` follows. Keep the handle rather than the ID.
- A remembered session's "remember me" cookie is set again on that response, for the new record, on every driver.
- Each rotation is one more registry write, and the old record is kept, revoked, until the session would have expired, like the ones "remember me" moves on from. `keyring:prune` removes them then.
- No `RegisteredSessionEnded` goes out for the old record, as for any move to a new record.
- A copy of the session from before that still has its data, such as one a request on the old ID saved again, is signed out with a `SessionEnded` for `revoked`, where it used to stay signed in on the server drivers. A copy of a `cookie` session already was.
- A rotation that finds another request already moved its record on revokes the record it moved to, signing out both browsers. That's announced as `contested` (below). One whose session handler fails to destroy the old session revokes the new record too, so that browser is signed out at once rather than after a few seconds.
- A route of yours that calls `Sessions::signOutEverywhere($user, except: ...)` with the current record keeps that record for whoever holds it. Call `Sessions::signOutOthers()` instead, or `rotate()` after it, so only this browser carries on.

### Contested Sessions

When a step-up, password change, "sign out other sessions", applied email change, new sign-in method or `Sessions::rotate()` of your own finds that another request holding the same session moved its registry record on first, the session is ended for both with the new `SessionEndReason::Contested` (`contested`), where it was `revoked`. A `match` of yours over `SessionEndReason` without a `default` arm needs a case for it. A `RegisteredSessionEnded` listener that treats `revoked` as "ended from the sessions list" no longer sees these. The new `SessionContested` event is dispatched for each, and logged as `session_contested`, a warning.

`session_contested` is now one of the default `security_log.alerts`. If you published `config/keyring.php`, add it to yours to show it:

```php
'security_log' => [
    // ...
    'alerts' => ['second_factor_failed', 'device_reported', 'email_change_reverted', 'clone_suspected', 'remember_me_reused', 'session_contested'],
],
```

It isn't always someone else: a form sent twice to a route of yours that rotates the session without `->block()`, a request that held the lock for longer than its 10 seconds, or a rotation sent alongside a risk step-up can cause it too, so word the alert as a question. See [A Contested Session](docs/devices-and-sessions.md#a-contested-session).

### Impersonation

Impersonation is a new feature, off until you add `Features::impersonation()` and register `Keyring::allowImpersonationWhen()`. See [Impersonation](docs/impersonation.md), which also covers moving from `lab404/laravel-impersonate`.

Before you turn it on with the `database` session driver, run `keyring:install` to publish the new `*_add_impersonation_to_keyring_sessions_table.php` migration, then `php artisan migrate`. It adds three nullable columns. Nothing else writes them, so upgrading needs no migration for them, and the `cache` driver never does. Without them, starting an impersonation throws `Keyring\Exceptions\MissingMigration`, which says so.

With the feature on, Keyring registers `POST /impersonate/{user}` and `POST|DELETE /impersonate`. A route of your own at either path, such as an impersonation package's, needs to move or go first.

With the feature on, a [`SignedOutResponse`](docs/sign-in-flow.md#responses) of your own can also be built with `impersonator_session_ended` or `lost` as its `reason`, for a browser signed out because an impersonation had nothing to go back to. One that matches on the reason needs to handle them, or a default.

A few things change whether or not you turn it on:

- Each session in `GET /user/sessions`, and in `Sessions::list()`, has two new keys, `impersonated` and `impersonator`. Code that compares whole entries, such as a test with `assertExactJson`, needs them.
- `SessionEndReason` has a new case, `ImpersonationEnded`. A `match` over it with no `default` needs an arm for it.
- `RegisteredSession` has three new constructor arguments and properties after `origin`, `impersonatorId`, `impersonatorType`, and `impersonatorSession`, and `toArray()` has `impersonator_id`, `impersonator_type`, and `impersonator_session`, which `fromArray()` reads as `null` when they're missing. A [driver of your own](docs/devices-and-sessions.md#writing-a-driver) that stores `toArray()` and reads it back with `fromArray()` needs no change. One that writes the array into a table of its own needs the three columns once anyone impersonates. `withoutIds()` blanks `impersonatorSession` too.
- `Features::all()` includes `Features::impersonation()` now, so config or a test that turns on `Features::all()` gets Keyring's `POST /impersonate/{user}` and `POST|DELETE /impersonate` routes, which can clash with routes of your own at those paths. List the features you want, or take it out with `array_diff(Features::all(), [Features::impersonation()])`.
- The browser package's `Session` type has two new required fields, `impersonated` and `impersonator`. A `Session` you build by hand, such as a mock in a frontend test, needs them: `impersonated: false, impersonator: null`.
- `Sessions::reregister()` returns whether the session moved to a new record, as a `bool`, where it returned nothing. A subclass that overrides it needs the new return type.

### Pages Asked For With JSON or an XHR

A request for one of Keyring's pages that expects JSON, and isn't an Inertia visit, now gets `{"page": "...", "props": {...}}`. It used to get the Inertia root view, or the Blade view, as HTML. Laravel counts a request as expecting JSON when it sends `Accept: application/json`, and also when it's an XHR (`X-Requested-With: XMLHttpRequest`) that accepts anything (`Accept: */*` first, or no `Accept` at all). So a Blade page that loads `/login` or another of Keyring's pages with jQuery's `$.get()` or `$.ajax()`, or another library that sends that header, now gets JSON instead of the view's HTML. Ask for HTML with `Accept: text/html`, or render the page with a closure through `Keyring::page`, which still answers as it did. Inertia visits still get the component.

### JSON Answers

These only matter to code that reads Keyring's JSON, such as tests that compare whole bodies with `assertExactJson`.

- The challenge response, the `423` for step-up, and a status response whose `redirect` is one of Keyring's pages have a new `page` key. The `401` for a session Keyring ended has new `page` and `redirect` keys. See [Responses](docs/sign-in-flow.md#responses).
- A JSON request to a sign in or step-up that ran out, or used up its code guesses, gets a `422` with the error, `page` and `redirect`, where it used to be redirected to the login or confirm page.
- The default `VerifiedResponse` answers JSON requests with `{"status": "email-verified", "message": "...", "justNow": ..., "redirect": "..."}`, where it always redirected. A response of your own bound with `Keyring::respondWith` is unchanged.
- The default `200` `authenticated` answer has a new `alerts` key when it completes a sign in, after a password, a challenge, a passkey, an identity provider's callback or registering: the sign in's ["was this you?" alerts](docs/security-log-and-emails.md#was-this-you-alerts), or `[]`. A step-up confirmation's answer doesn't have it. A response of your own bound with `Keyring::respondWith` is unchanged.
- Where registration hides who has an account, a JSON request to an email verification link while signed out gets `{"status": "sign-in-to-verify", "message": "...", "page": "login", "redirect": "..."}` with its `401`, where it got Laravel's `{"message": "Unauthenticated."}`. The status is no longer flashed for that request either. Both answers now come from the new `SignInToVerifyResponse`, which you may swap with `Keyring::respondWith`. Page visits are still redirected to the login page with the status flashed, though by that response rather than by throwing an `AuthenticationException`, so a render callback of yours for that exception no longer sees them. Apps that say when an address is taken are unchanged.

The new `email-verified` status has its message in `lang/en/status.php`. If you published Keyring's translations, Keyring's English line is used until you add `'email-verified'` to yours.

### Intended URLs Stay on Your Origin

After signing in, confirming or verifying an address, Keyring now only goes on to an intended URL on one of the app's own origins: the request's, `APP_URL`'s or that of the `keyring.domain` host. A path goes on as before. One anywhere else is dropped from the session, and the user goes to `home`. If your app calls `redirect()->setIntendedUrl()` with a URL on another host, such as a separate billing site, users now land on `home` instead. So do users who come back to a path without its leading slash that could start with a scheme, such as `setIntendedUrl('billing:annual')`, or that starts with `?` or `#`. See [Where They Go Next](docs/sign-in-flow.md#where-they-go-next).

A response of your own bound with `Keyring::respondWith` that calls `redirect()->intended($default)` still goes wherever `url.intended` says, which can be another site a guest's `Referer` named. Use `Keyring\Support\Url::redirectToIntended($request, $default)` instead, as in [Responses](docs/sign-in-flow.md#responses).

### Detours Keep the Requirement

Only apps that extend these classes need to change anything:

- `StepUp::enrollFirst()` takes an optional `?Requirement $requirement` as its third argument, and `Detours::remember()` one as its fourth. A subclass that overrides either needs that argument too.
- `Detours::put()` keeps its arguments. It saves the requirement from `$this->requiring` beside the page, so an override that calls the parent needs no change. One that writes to the session itself saves pages without a requirement, which come back with the next sign-in method added, as before. So does a subclass that overrides `remember()` and calls `put()` itself rather than the parent's `remember()`, since only the parent's `remember()` sets `$this->requiring`.
- `Detours::pull()` leaves a page saved, and returns `null`, while a confirm couldn't meet the requirement saved with it.

### Extending Sign In and Step-Up

Single sign-on changes some classes that apps don't usually touch, and that an integration built on Keyring, such as an identity provider of its own, may extend or call. Only code that does needs to change. What isn't listed here is in [Single Sign-On Routes](#single-sign-on-routes) and [Detours Keep the Requirement](#detours-keep-the-requirement).

- `SignIn::enrolled()` takes an optional `?Verification $verification` as its third argument, and records it in place of `Verification::of($authenticator)` when it's given. Keyring passes one for a new link at an identity provider. An override needs the argument too.
- `SignIn::confirm()` passes `SessionAssurance::confirm()` what the confirm proved itself, `$attempt->added()`, as well as every verification.
- `SessionAssurance::confirm()` takes an optional `?array $added` as its second argument. It sets `auth.password_confirmed_at` to the latest `provedAt()` among `$added` (all of `$verifications` when it's `null`), never moves it back, and leaves it alone when nothing was proved later. An override needs the argument too.
- `SessionAssurance::provedSince()` is new. Freshness goes by it, through `StepUp::verifiedSince()`, rather than by `since()`, so an override of `since()` no longer changes what counts as recent.
- `StepUp::require()` checks `UserKeyring::canConfirm($requirement, $proved)`, what the confirm page can offer on top of what was proved, rather than `canMeet($requirement)`, before it starts a confirm, and answers `enroll-first` otherwise.
- `StepUp::meets()` and `unlessFresh()` with a level ask for the level and the fresh verification in turn when a confirm can't give both at once, which the new protected `inTurn()` decides.
- `StepUp::freshRequirement()` works from `UserKeyring::freshlyProvable()` and returns a requirement marked with `Requirement::freshlyProved()`.
- `Detours::pull()` hands a page back once `canConfirm()` can meet its requirement, rather than `canMeet()`.
- `Requirement` has a new last constructor argument, `requiresFreshness`, set with the new `freshlyProved()`. With it, `isMetBy()`, `wouldProgress()` and `limitedTo()` leave out verifications whose `provedAtIfKnown()` is `null`, `atLeast()` keeps it from either side, and `toArray()` has a `fresh` key, which `fromArray()` reads as `false` when it's missing.
- `Verification` has new constructor arguments after `attested`: `authenticatedAt`, `providerAmr` and `providerAcr`, which `of()` takes too, and the new `provedAt()` and `provedAtIfKnown()`. `toArray()` adds `authenticated_at`, `provider_amr` and `provider_acr` only when they're set, and `fromArray()` loads arrays without them, so sessions from before the upgrade keep working. `providerAmr` and `providerAcr` are an identity provider's claim, and count toward nothing.
- `Attempt` has a new `carried` property, how many of its verifications a step-up started with, and `added()`, the ones proved during it. `toArray()` has a `carried` key, read as `0` when it's missing.
- `UserKeyring::usefulFor()` takes an optional `?Purpose $purpose`, and its protected `codeCouldFinish()` takes one as a new last argument. The new protected `askable()` and `wouldProve()` say what each authenticator would prove, `wouldProve()` asking the `SingleSignOn` factor for its links, and `canMeet()` and `reachable()` go by it. With no authenticator marked as the default, `default()` no longer falls back to one that can't answer a challenge.
- `VerifyFactor::check()` asks `UserKeyring::answers($authenticator, $purpose)` rather than the factor's `answersChallenges()`, so a single sign-on link can confirm a step-up.

### The XSRF Token Stays on Your Origins

The browser package's `json()` no longer sends `X-XSRF-TOKEN` to a full URL on another origin. It sends it to the page's own origin, and to the `baseUrl` set with [`configureRequests()`](docs/frontend.md#frontends-on-another-origin). If you called Laravel on another origin by passing `json()` full URLs, set `baseUrl` to that origin instead and pass paths.

### Laravel 13.43 and Newer Dependencies

Keyring now requires Laravel 13.43 or later and `web-auth/webauthn-lib` 5.3.13 or later. Symfony Serializer has to be 6.4.51, 7.4.24 or 8.1.12 or later: 7.0 to 7.3 and 8.0 are no longer allowed. Its `composer.json` also conflicts with older releases of Guzzle (below 7.15.2, or 8.0.0), PSR-7 (below 2.12.3), CommonMark (below 2.10.2), Flysystem (below 3.35.3), `paragonie/random_compat` (below 2.0), `symfony/polyfill-intl-idn` (below 1.38.1), and Symfony HttpFoundation, HttpKernel, Mailer, Mime and Routing below these 7.4 and 8.1 releases. None of them allow 8.0, so an app on Symfony 8.0 components has to move to 8.1. If Composer refuses to install, update those packages along with Keyring: `composer update -W keyring/keyring`.

### Form Rate Limits

Keyring's routes now apply the `keyring` and `keyring-session-changes` limiters with its own `keyring.throttle` middleware (`keyring.throttle:{limiter}` for another limiter) instead of `throttle:keyring`. It runs where the route lists it, after the session middleware and the route's other checks, and uses your app's `throttle` middleware underneath, so the 429 response and headers are unchanged and a limiter you defined is still used. If you list Keyring's limiter on routes of your own, use `keyring.throttle` there for the same ordering. Requests that are signed out, or refused for a recent verification, are no longer counted. The default limiters now key a signed-in user as `user:{morph class}:{id}` instead of the bare ID, so counts in the cache start over once when you deploy.

### Typed Username Counts Outlast a Sign In

The failures counted under a username as it was typed are no longer reset when the account's owner signs in under that name. They're counted over `limits.remember_names_for` (30 days by default) from the first one, whoever has the name. So after `limits.consecutive_elsewhere` failures (80 by default) from browsers the account hasn't signed in from, or `limits.consecutive` (100) from ones it has, or 100 from any browser without `Features::devices()`, which is what tells them apart, within that time, every later wrong password under that name is answered `429` with the `keyring::keyring.locked` message until the count runs out. The right password still signs in under the name. A completed password reset, a new password or `Keyring::unlock()` doesn't clear the name's count, as before: it clears the account's own limits, and a name keeps being answered from its own history, as a name with no account would be. If those numbers are too low for how your users sign in, raise `consecutive_elsewhere` or lower `remember_names_for`.

### Password Holds Remember the Password

Run `keyring:install` again to publish the new `keyring_password_holds` migration, then run it. If you copy migrations instead, copy `database/migrations/*_add_password_to_keyring_password_holds_table.php` from the package:

```bash
php artisan keyring:install
php artisan migrate
```

It adds `password` and `lifted_at` to `keyring_password_holds`. Run it as part of the deploy, before the new code serves traffic: until it has, every signed-in request, placing a hold, a password change or reset and `keyring:prune` throw `Keyring\Exceptions\MissingMigration`, which names the migration. `keyring:prune` prunes everything else first, ended sessions included, and throws once it reaches the holds.

A hold is now marked lifted when the password changes rather than deleted, and kept for a year, so the password it was placed over can't simply be chosen again. Code of your own that counts rows in `keyring_password_holds` should count those whose `lifted_at` is `null`, or use `Keyring::requiresPasswordChange()`. `Keyring::cancelPasswordChange()` still deletes the row. If you call `PasswordHolds::lift()` yourself, it now leaves a lifted row too: call `PasswordHolds::cancel()` to delete it. `PasswordChanges::change()` takes the new password as `new:`; pass it if you call the method yourself, or a change back to a held password isn't caught. A hold placed before the migration has no password kept until the change that lifts it, which keeps the password the account had until then.

Code from before this release reads a lifted row as a hold in force, so going back to it without the migration, or older servers still running during a rolling deploy, holds every user whose hold was lifted. Roll the migration back too when you roll the code back, which deletes the lifted rows, or delete rows whose `lifted_at` is set yourself.

The new `password_held` message is in `lang/en/keyring.php`: `PUT /user/password` answers a change back to the password a hold was placed over with it, on `password`. If you published Keyring's translations, Keyring's English line is used until you add it to yours.

### Sign In, Devices and Enrollments

- An app `Login` listener that runs in the request and throws now fails the sign in outright (a 500 with the user signed out) instead of leaving a half-registered session.
- On an account at `devices.limit`, a "remember me" resume from a browser the account hasn't used gets no device row, and its session is on no device. It dispatches the new `Keyring\Events\UnrecordedDeviceSignedIn` instead of `NewDeviceSignedIn`, so a listener of yours that sends its own new-device message should listen for both. Keyring's own `new_device` email goes out without a `url`, so a `new_device` notification of your own should cope with that.
- Enrollments started before the upgrade aren't tied to an account, so confirming one fails with `enrollment_expired` and the user starts again. That only affects enrollments in progress during the deploy, which expire after 15 minutes anyway. `EnrollmentStore::put()` and `get()` now take the user.

## From 0.2 to 0.3

### Run the New Sessions Migration

Session records have a new `origin` column. It names the record a session started on, which lets the session keep its handle when it moves to a new record. Run `keyring:install` again to publish the migration, then run it:

```bash
php artisan keyring:install
php artisan migrate
```

`keyring:install` only adds the migrations you don't have yet, and it leaves your config and provider alone. You may copy `database/migrations/*_add_origin_to_keyring_sessions_table.php` from the package instead. The migration uses `sessions.table` and `sessions.connection` from your config.

On the `database` driver, every session move fails until you do. Signing in still works, but a browser that "remember me" brings back, a risk response that asks a session to verify again, and a step-up on the `cookie` session driver all fail with a database error. From the release after 0.3, every step-up, password change, "sign out other sessions", applied email change and new sign-in method moves the session too, on every session driver, and fails with a `Keyring\Exceptions\MissingMigration` that names this migration (see [A New Registry Record on Every Rotation](#a-new-registry-record-on-every-rotation)). The `cache` driver needs no migration.

Existing rows need nothing. A record with no `origin` is the record its session started on, so sessions keep the handles they had.

During a rolling deploy, or after a rollback, a server still on the old code that moves a session gives the new record no `origin`. That session's handle changes once.

### Custom Session Registry Drivers

A [driver of your own](docs/devices-and-sessions.md#writing-a-driver) should store `origin` with the rest of a record and return it from `find` and `forUser`. If you store `$session->toArray()` and read it back with `RegisteredSession::fromArray()`, it already does. If yours writes that array into a table of its own, add a nullable `origin` column before you deploy: the array has a new key, and every sign in fails on a table without it. A driver that drops `origin` still works, but its sessions get a new handle every time they move. The [conformance suite](docs/testing.md#the-conformance-suite) has a check for this.

### Session Registry Drivers

A custom session registry driver, and anything that decorates `Keyring\Contracts\SessionRegistry`, must now return the records it revoked:

```php
// Before
public function revoke(string $id): void;
public function revokeAll(Authenticatable $user, ?string $except = null): int;
public function revokeDevice(Authenticatable $user, string $deviceId): int;

// After
public function revoke(string $id): ?RegisteredSession;
public function revokeAll(Authenticatable $user, ?string $except = null): Collection;  // Collection<int, RegisteredSession>
public function revokeDevice(Authenticatable $user, string $deviceId): Collection;  // Collection<int, RegisteredSession>
```

`revoke()` returns the record as it now stands, with `revokedAt` set, or `null` when it revoked nothing: no such record, or one revoked already. `revokeAll()` and `revokeDevice()` return every record they revoked, which on the database driver may include records that had expired but were never revoked. A driver may also return a record another call ended at the same moment, but never leave out one it revoked. Which records Keyring's drivers revoke is unchanged. Where your code used the count they returned, use `->count()`. `Sessions::signOutEverywhere()` and `Sessions::revokeDevice()` still return a count, as does the `SessionsRevoked` event; with a driver that reports a record twice, it may count a session another call ended at the same moment. The conformance suite checks the configured driver. See [Writing a Driver](docs/devices-and-sessions.md#writing-a-driver).

### The Session Registry Is Wrapped

Every session registry driver, Keyring's and yours, now comes wrapped in `Keyring\Sessions\AnnouncingSessionRegistry`, which dispatches a `RegisteredSessionEnded` for each session that ends. `app(SessionRegistry::class)` and `Sessions::registry()` return the wrapper, not the driver. Code that checked for a driver's class, such as `instanceof DatabaseSessionRegistry`, or that called a method of your own driver that isn't on the contract, should call `->inner()` to get the driver:

```php
// Before
$driver = app(SessionRegistry::class);

// After
$driver = app(SessionRegistry::class)->inner();
```

A custom driver registered with `SessionRegistryManager::extend()` needs no change. One you bind in the container as `SessionRegistry` yourself isn't wrapped, so nothing it ends is announced, and the new conformance check fails. Register it through the manager instead. See [Writing a Driver](docs/devices-and-sessions.md#writing-a-driver).

A session you revoke by writing `revokedAt` with `save()` or `update()` isn't announced. Revoke it with `revoke()`.

If a subclass of `Keyring\Http\Middleware\AuthenticateSession` overrides `signOut()` without calling the parent, the sessions it ends are announced as `revoked`. Call `parent::signOut()`, or end them inside `app(Sessions::class)->because($reason, fn () => ...)`. A reason of your own passed to `signOut()` still reaches `SessionEnded` as it is, and the new event gets `revoked`.

The contract's methods mark the parameters that hold a registry ID with `#[\SensitiveParameter]`. A driver without the attribute still works, but its stack traces show those IDs. Adding it is recommended.
### Published Config

If you published `config/keyring.php`, you may add `'continue_as_guest' => []` and `'sweep_limit' => 1000` to `sessions`, and `'unlisted' => []` to `security_log`. Leaving any of them out is the same as those values.

### Guests on Step-Up Routes

`keyring:{level}` now sends a guest to sign in even when their session still holds what the last user proved, as `keyring.fresh` already did. A session keeps that when the guard can no longer load its user, say because the account was deleted, and a guest used to get through on it wherever the middleware wasn't placed after `auth`. Routes that place it after `auth`, as [Step-Up](docs/step-up.md#introduction) asks, see no change.

### Extending Step-Up

These only matter if you extend or rebind `Keyring\Login\StepUp` or `Keyring\Sessions\SessionAssurance`, or extend Keyring's step-up middleware.

- `StepUp`'s constructor also takes a `Keyring\Devices\DeviceManager`, after the `KeyringManager`. A subclass that calls `parent::__construct()` must pass it.
- What `keyring.fresh` asks for moved from `RequireFreshVerification` to `StepUp::freshRequirement()`. The middleware's protected `requirement()` and `strongest()` methods are gone, so overriding them on a subclass of the middleware no longer has any effect. Override `freshRequirement()` or `strongest()` on `StepUp` instead.
- `RequireAssurance` and `RequireFreshVerification` now only have the `$stepUp` property. The `$assurance`, `$keyring`, and `$devices` properties are gone, and the decisions they made are `StepUp::unlessReached()` and `StepUp::unlessFresh()`. Each one asks a protected check first, `reached()` or `verifiedSince()`, and `StepUp::meets()` asks the same checks. To change what counts, override the checks, so `meets()` keeps giving the same answer as the middleware.
- Both middleware constructors now take only the `StepUp`. A subclass that calls `parent::__construct()` with the old arguments must pass just that.
- `SessionAssurance::level()` and `countingToward()` take an optional `int $since = 0`. A subclass that overrides either must add it, or PHP won't load the class.

### Detours

Only apps that extend or build these classes themselves need to change anything:

- `Keyring\Login\StepUp`, `Keyring\Login\SignIn` and `Keyring\Http\Middleware\RequirePasswordChange` take a `Keyring\Login\Detours` as a new last constructor argument. Built by the container, they get it on their own. If you call `new` on one, pass `app(Detours::class)`.
- `StepUp::enrollFirst()` takes an optional `?string $continue` as its second argument. A subclass that overrides it needs that argument too.
- `PasswordController::update()` has two new injected arguments at the end, `PasswordHolds $holds` and `Detours $detours`. A subclass that overrides it needs them too.

### Queued Listeners

This only matters if you queue listeners for Keyring's events. Some events are now serialised differently, so they don't put registry IDs, password hashes, or secrets on your queue. See [Events](docs/events.md).

Restart your queue workers with the deploy. A worker still running the old code can't restore the jobs the new one queues.

Jobs the old version queued still run under the new one. An event that carries an `attempt` (`Authenticated`, `Confirmed`, `FactorChallenged`, `FactorVerified`, `VerificationRefused`) restores, and its attempt looks its user up again. A `FactorChallenged` or `FactorVerified` for an unsaved authenticator, such as the password's, queued by the old version still fails, as it did before, since it went by an ID that was never stored. The new version queues an unsaved authenticator as it is, so those run (see [Events](docs/events.md)). A job for `SessionResumed` or `RememberMeReused` restores without a `handle`, and reading it throws, so drain those first only if a listener for them starts reading `$event->handle` in the same deploy.

Then prune `failed_jobs` of these events. Rows queued before the upgrade still hold session registry IDs and users' password hashes and remember tokens. If you run Horizon, it keeps its own copy of failed jobs in Redis, payload included, for `trim.failed` minutes (a week by default) and shows them on its dashboard. Pruning `failed_jobs` leaves those, so forget them in Horizon too. `php artisan horizon:forget <id>` forgets one, and `--all` forgets every failed job in both Horizon and `failed_jobs`, not only these events.

A queued listener for `SessionResumed` or `RememberMeReused` now gets the session without its registry IDs: a blank `id`, and a null `replacedBy` and `origin`. Code that used them does nothing now. For example, `Sessions::revoke($user, $event->session)` won't find the session, and `Sessions::handle($event->session)` throws a `LogicException`. Use the event's `handle` instead, which is always set:

```php
use Keyring\Events\SessionResumed;
use Keyring\Sessions\Sessions;

public function handle(SessionResumed $event): void
{
    $sessions = app(Sessions::class);

    if ($session = $sessions->find($event->user, $event->handle)) {
        $sessions->revoke($event->user, $session);
    }
}
```

Listeners that aren't queued see both events as before.

A queued listener for `AuthenticatorRemoved` now gets the user fetched again by ID, as with every other event, so the job fails with a `ModelNotFoundException` if the user was deleted before it ran. The authenticator comes without its `secret`.

### Sweeping Ended Sessions

A new migration adds `announced_at`, `end_reason`, `announce_attempts`, and `announce_after` to `keyring_sessions`, with three indexes for the sweep. Run `keyring:install` again to publish it, then migrate:

```bash
php artisan keyring:install
php artisan migrate
```

It marks every session revoked before it as announced, so the first sweep doesn't announce them again. Pruning keeps only the last day's revocations, so that's usually a small update. On a large table, plan for it: if pruning has never run, it touches every revoked row, and on PostgreSQL creating the indexes blocks writes to the table while they build.

Until it has run, everything works as before: sessions end and are announced, and Keyring logs a warning, once a day, that the columns are missing. `keyring:sweep` refuses to run, and `keyring:prune` deletes as it always has. The conformance suite has a check that fails until you migrate. Once it has run, Keyring starts noting announcements within five minutes, long-lived processes such as Octane and queue workers included. If you roll the migration back, it can take up to five minutes to be noticed under FPM, and Octane and queue workers that found the columns don't notice until they restart. Until then a sign-out that finds the columns gone is made again without them, so signing out keeps working. The `cache` driver needs no migration, and has nothing to sweep.

Once the migration has run, `keyring:prune` changes, whether or not you turn the sweep on: it no longer deletes a session that has expired but that nothing ended until a day after its expiry, or one that was revoked but not yet announced until the sweep gives up on it a day later. It also keeps a session the sweep ended for timing out as long as it would have kept it unended, until a day after its expiry, so a browser that comes back is still told it timed out. So an expired record that nobody ended lives up to a day longer, and so does one the sweep ended.

The sweep is off until you set `sessions.sweep_every`.

A custom driver keeps working, and `keyring:sweep` says it has nothing to sweep.

`RegisteredSessionEnded` may now repeat for the same handle. Make listeners idempotent by handle.

## From 0.1 to 0.2

There's nothing to change. The new `CredentialStuffing` risk signal is off until you add it to your provider.
