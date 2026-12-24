# Keyring's HTTP Contract

A black-box test suite for Keyring's HTTP interface: the routes, JSON bodies, status codes, cookies and session behaviour that a frontend, and the `@keyringjs/keyring` package in `js/`, rely on. It sends real requests to a running server and knows nothing about how that server is built, so any implementation of Keyring can be held to it. The PHP package, the Rust crate in `rust/`, and the Go module in `go/` all pass every file in it.

- [Running It](#running-it)
- [Environment Variables](#environment-variables)
- [How the Suite Talks to the Server](#how-the-suite-talks-to-the-server)
- [What a Contract App Must Be](#what-a-contract-app-must-be)
    - [Passwordless Mode](#passwordless-mode)
    - [Email Sign-In Mode](#email-sign-in-mode)
- [Test Hooks](#test-hooks)
- [The Fake Identity Provider](#the-fake-identity-provider)
- [The Clock Header](#the-clock-header)
- [The Signals Header](#the-signals-header)
- [The Provider Header](#the-provider-header)
- [Bearer Tokens](#bearer-tokens)
- [What's Covered](#whats-covered)
- [Details an Implementation Must Match](#details-an-implementation-must-match)

## Running It

Against the PHP package, from the repository root:

```bash
composer install
(cd contract && bun install)
contract/bin/run-php
```

`contract/bin/run-php` migrates a new SQLite file in a temporary directory, serves the contract app in `workbench/` with PHP's built-in server on a free port of `127.0.0.1` that the suite reaches as `localhost`, picks another free port for the [fake identity provider](#the-fake-identity-provider) the suite serves, waits for the app, runs `bun test` against it, and stops it. Then it does the same with a second app in [email sign-in mode](#email-sign-in-mode) for `tests/email-sign-in`, and a third in [passwordless mode](#passwordless-mode) for `tests/passwordless`. Its arguments go to `bun test`, run from `contract/`, so `contract/bin/run-php tests/logout.test.ts` runs one file (against the app its directory says) and `contract/bin/run-php --randomize` shuffles the order. With no files named, each app's run goes again over [bearer tokens](#bearer-tokens): the session tests listed in `bin/bearer-files` on the usual app, and each mode's directory on that mode's app, as `run-rust` and `run-go` do too. When a test fails, it prints the server's log. `composer contract` runs it too. With no files named, it skips the [sequences](#who-can-change-an-account-sequencestestts) the package doesn't pass yet, which the script can list, each with why. None are listed now.

All three runners need `openssl` to make a temporary key for the [stand-in for Apple](#the-stand-in-for-apple).

Against the Rust crate in `rust/`, the same way:

```bash
(cd contract && bun install)
contract/bin/run-rust
```

`contract/bin/run-rust` builds the contract app in `rust/contract-app` with cargo, migrates a new SQLite file in a temporary directory, starts the app on a free port of `127.0.0.1`, reached as `localhost`, with a new `APP_KEY`, and then runs `bun test` as `run-php` does, with the same arguments. It needs cargo, `python3` (to find a free port) and `curl` (to wait for the app). Unless the arguments name files, it runs the files the crate is expected to pass, listed in the script: every file in `tests/` so far. A new file goes on the list once the crate passes it, and until then `contract/bin/run-rust tests/that-file.test.ts` runs it. `contract/bin/run-rust --randomize` shuffles them. Its runs, the usual app's, each mode's and their bearer token runs, go side by side, each with an app, SQLite file, port and fake identity provider of its own, as most of a run is waiting on the timebox; each run's output is printed in turn, once it and the runs before it are done, with the server's log after it when a test failed. A run stopped before it finished, as when the script is stopped, has what it printed so far shown then, with the end of its server's log. `bun run test:rust` runs it too. Its contract app has every [hook](#test-hooks).

Against the Go module in `go/`, which passes every file, the same way:

```bash
(cd contract && bun install)
contract/bin/run-go
```

`contract/bin/run-go` builds the contract app in `go/contract-app` with Go, at the lowest priority on four cores, migrates a new SQLite file in a temporary directory, starts the app on a free port of `127.0.0.1`, reached as `localhost`, with a new `APP_KEY`, and then runs `bun test` as `run-rust` does, with the same arguments. It needs Go, `python3`, `curl` and `openssl`. Unless the arguments name files, it runs the files the module passes, listed in the script: every file in `tests/` so far. A new file goes on the list once the module passes it, and until then `contract/bin/run-go tests/that-file.test.ts` runs it. The script can also list single tests in those files that the module doesn't pass yet, by their full name: the default run leaves them out and prints each as skipped, so the rest of the file can be on the list. None are listed now. Naming files runs every test in them, as does a `-t` of your own. `bun run test:go` runs it too. Its contract app has every [hook](#test-hooks), registers users and resets and changes passwords with actions like the PHP package's `CreateNewUser`, `ResetUserPassword` and `UpdateUserPassword` stubs, and names devices its own way, as the other contract apps do. It has emailed codes (`Factors.EmailCodes`) and the `text` code factor (`go/contract-app/factors/texts.go`), its `GET /enrolled` and `GET /enrolled/keys` sit behind `RequireEnrollment`, and it has Inertia's middleware and the pages that also serve guests, `GET /welcome` and `GET /docs/{page}`. Its policy, its `RefuseBlocked` pipeline step and who may sign in are in `go/contract-app/policies/policies.go`, and `GET /contract/aal2` and `GET /contract/aal2-device-bound` sit behind `RequireAssurance` in `go/contract-app/routes/web.go`. It has Cloudflare's location headers as its locator (`keyring.CloudflareLocator()`), and every built-in risk signal but `BreachedPassword`, each run only for a request that names it in the [signals header](#the-signals-header) (`go/contract-app/risk/risk.go`). It signs in with the [fake identity provider](#the-fake-identity-provider) as `contract`, and as `contract-post`, which posts the user back (`Factors.SingleSignOn`, `keyring.OIDCProvider`, the second with `PostsBack`, in `go/contract-app/bootstrap/app.go`), changes addresses with an action like the PHP package's `ValidateEmailChange` stub, and lets admins impersonate (`Features.Impersonation`, `AllowImpersonationWhen` in the same file).

Against any other server, start it yourself and point the suite at it:

```bash
cd contract
KEYRING_CONTRACT_URL=http://localhost:8765 bun test --timeout=30000
```

Give every test 30 seconds with `--timeout=30000`, as `bin/run-php`, `bin/run-rust`, `bin/run-go` and `bun run test` do: a test that takes bun's default five seconds or more under load would otherwise time out and carry on into the next test, its requests still running, and with the [clock header](#the-clock-header) moving the Rust or Go app's one clock, a request of the next test can run at the earlier one's time. `setDefaultTimeout()` in the preload only reaches the first file bun runs.

`bun run typecheck` checks the suite's TypeScript.

Every test makes its own users through the [hooks](#test-hooks), so the suite needs no reset between runs and can run against a server that has been used before. It does need a database of its own: it creates accounts with addresses under `example.test`.

## Environment Variables

The suite reads:

| Variable | |
|---|---|
| `KEYRING_CONTRACT_URL` | Required. The server's base URL, such as `http://localhost:8765`, with Keyring's routes at its root (no prefix). |
| `KEYRING_CONTRACT_ORIGIN` | The origin WebAuthn answers claim to come from. Defaults to the origin of `KEYRING_CONTRACT_URL`. |
| `KEYRING_CONTRACT_SESSION_COOKIE` | The session cookie's name. Defaults to `laravel_session`. Only the test of the session cookie's attributes in `requests.test.ts` reads it. |
| `KEYRING_CONTRACT_TRANSPORT` | `bearer` to have every browser a test makes hold its session in a [bearer token](#bearer-tokens) rather than cookies. Defaults to `cookie`. The run scripts set it for their second pass. |
| `KEYRING_CONTRACT_IDP` | Where the suite serves its [fake identity provider](#the-fake-identity-provider), such as `http://127.0.0.1:43210`: the provider's issuer, on a free port of `127.0.0.1`. `bin/run-php`, `bin/run-rust` and `bin/run-go` pick one. Without it, the single sign-on tests fail and the rest run. |
| `KEYRING_CONTRACT_APPLE_KEY` | The path to a P-256 private key in PKCS #8 PEM, as Apple's `.p8` files are, that the app signs its client secrets for the [stand-in for Apple](#the-stand-in-for-apple) with, and the stand-in checks them against. `bin/run-php`, `bin/run-rust` and `bin/run-go` make one with `openssl`. Without it, the Apple tests fail. |
| `KEYRING_CONTRACT_PENDING` | The [sequences](#who-can-change-an-account-sequencestestts) to skip, a line each as `why\|name`. `bin/run-php` sets it to the ones the PHP package doesn't pass yet. |

The PHP contract app reads three, which `bin/run-php` sets:

| Variable | |
|---|---|
| `KEYRING_CONTRACT_DATABASE` | The SQLite file it keeps everything in. `php workbench/artisan migrate --force` creates its tables. |
| `KEYRING_CONTRACT_URL` | Its `APP_URL`: the base of the URLs in its answers, and the WebAuthn relying party (its host) and allowed origin. |
| `KEYRING_CONTRACT_IDP` | The fake identity provider's issuer, which it configures as the provider named `contract`. |
| `KEYRING_CONTRACT_APPLE_KEY` | The key it configures `contract-apple`, the [stand-in for Apple](#the-stand-in-for-apple), with. |

The Rust contract app reads the same three, which `bin/run-rust` sets with Laravel for Rust's own `APP_KEY`, `SERVER_PORT` and `APP_BASE_PATH`. `keyring-contract-app migrate --force` creates its tables. It always binds to `127.0.0.1`, whatever `SERVER_HOST` says.

The Go contract app reads the same three, which `bin/run-go` sets with Laravel for Go's own `APP_KEY`, `SERVER_PORT` and `APP_BASE_PATH`, and no `.env` file. It sets `DB_TIME_PRECISION=0` itself, so the times Laravel for Go writes for it (a verified address, with its `updated_at`) are whole seconds, as the PHP app's are. `keyring-contract-app migrate --force` creates its tables. It always binds to `127.0.0.1` too, and raises the limits for one address out of the way as the other apps do (`Limits.PerIP` and `Limits.GuestForms`, see [What a Contract App Must Be](#what-a-contract-app-must-be)). It also reads `KEYRING_CONTRACT_TIMEBOX`, a duration such as `50ms` that `bin/run-go` sets, as its `Timebox` in place of Keyring's half a second: the suite never times an answer, and refuses hundreds of sign ins, so the default's waits were most of a run.

## How the Suite Talks to the Server

`src/browser.ts` is one simulated browser, behaving as a headless frontend does with `fetch()` (see [Headless Frontends](../docs/headless.md)):

- Every request sends `Accept: application/json` and `X-Requested-With: XMLHttpRequest`, and a body as `Content-Type: application/json`.
- It keeps a cookie jar of its own and sends it back on every request. Cookies a response expires (`Max-Age=0`, an `Expires` in the past, or an empty value) are dropped.
- Before anything but a `GET`, it sends the `XSRF-TOKEN` cookie's value, URL-decoded, as the `X-XSRF-TOKEN` header. A browser with no `XSRF-TOKEN` cookie yet first loads `GET /login`, as a frontend's first page would.
- Redirects aren't followed, so a test sees them.
- `visit()` is a page visit instead, as a browser without JavaScript makes one: `Accept: text/html,application/xhtml+xml`, no `X-Requested-With`, a form's fields as `application/x-www-form-urlencoded`, and the XSRF token as the header. `inertia()` is an Inertia visit: `X-Inertia: true`, asking for HTML as an `XMLHttpRequest`, with a JSON body.
- Over the bearer transport (`KEYRING_CONTRACT_TRANSPORT=bearer`, or `new Browser(undefined, userAgent, 'bearer')`), a browser holds its session in a token instead, as a frontend on another site or a mobile app would. See [Bearer Tokens](#bearer-tokens).
- Each browser sends a `User-Agent` of its own (`KeyringContract/1.0 (Browser 7)`, numbered in the order they're made), so two browsers are two devices.

`src/idp.ts` is the [fake identity provider](#the-fake-identity-provider).

`src/totp.ts` makes RFC 6238 codes (SHA-1, six digits, 30 seconds) for the time on a browser's [clock](#the-clock-header). `src/passkey.ts` is a software passkey: a P-256 key pair, registered through the [passkeys hook](#post-_keyring-testpasskeys), that answers `navigator.credentials.get()` options with a real ES256 assertion, as `PublicKeyCredential.toJSON()` gives it: `id`, `rawId`, `type`, `authenticatorAttachment`, `clientExtensionResults`, and `response` with `clientDataJSON`, `authenticatorData` (user present and verified, a counter that goes up by one each time), a DER-encoded `signature` and the `userHandle`, all base64url. It also answers `navigator.credentials.create()` options (`attest()`, whose third argument can change the COSE public key and the attestation object it sends), as a platform authenticator does with `none` attestation: `response` has `clientDataJSON`, the CBOR `attestationObject` (`fmt` `none`, an empty `attStmt`, and authenticator data that's user present and verified, with an all-zero AAGUID, the credential ID and its COSE public key) and `transports` `["internal", "hybrid"]`, and the key then knows its user by the options' `user.id`. `VirtualPasskey.create('ML-DSA-65')` (or `ML-DSA-44`, `ML-DSA-87`) is an ML-DSA one instead, which WebCrypto in Bun 1.4 makes: its COSE public key is `kty` `7` (AKP) with the raw public key as `-1`, and its `signature` is pure ML-DSA with an empty context, not DER. The hook only takes P-256 keys, so it's added by an enrollment.

## What a Contract App Must Be

A contract app serves the implementation over HTTP, bound to `127.0.0.1`, configured as follows, with the [test hooks](#test-hooks), [clock header](#the-clock-header) and [provider header](#the-provider-header) added. The PHP one is `workbench/`: `workbench/bootstrap.php` creates it in testbench's Laravel skeleton, and `workbench/app/Providers/ContractServiceProvider.php` sets it up like `tests/TestCase.php` does.

- Served at a URL whose host is `localhost`, bound to `127.0.0.1`. The WebAuthn relying party ID is that URL's host and the allowed origin is its origin (`http://localhost:PORT`), since an IP address isn't a valid relying party ID.
- Keyring's routes at the root, with no prefix and pages on, so a JSON request for a page gets its name and props, and an Inertia visit its page object.
- Inertia's middleware in the `web` group, sharing nothing but the errors a form flashed (Laravel for Rust also shares the page's `head`, which the suite leaves out). The PHP app registers Inertia's service provider and a `HandleInertiaRequests` of its own; the Rust app turns on the crate's `inertia` feature; the Go app appends Laravel for Go's `inertia.Middleware` to the `web` group (which shares the page's `head` too). Neither has a root view, so a page visit that isn't Inertia's isn't covered.
- Every feature on, registration and email changes among them, answering the same for every address (`registration.reveal_taken` off), with account actions like the PHP package's published ones (the Rust app's email change action lowercases the address and checks its shape, as the PHP stub's `ValidateEmailChange` does). Each takes its password rules from Keyring: the PHP app's `PasswordRules::for()`, the Rust app's `PasswordRules` and the Go app's `Keyring.PasswordRules()`, with the name and address given as the words of a user registering, and none checks the breach list (the apps aren't in production). The Go app's registration action is `go/contract-app/actions/register.go`, and its password actions `go/contract-app/actions/passwords.go`.
- The factors `password`, `passkey` (WebAuthn passkeys, which can start a sign in and must verify the user), `totp`, `recovery`, `email-code` (emailed codes as a step at sign in, the PHP package's `EmailCode::asExtraStep()->withLink()`: eight digits, ten minutes, five wrong guesses, and a sign in's email carrying the [sign-in link](#an-emailed-codes-sign-in-link-sign-in-linktestts); the Rust app's `EmailCodes::as_extra_step().with_link()`), `sso` (single sign-on) and `text`, the app's own code factor: a step at sign in (`address`) sent to an address of its own, as a text message to a number given when it's added would be. `POST /user/authenticators/text` takes the "number" as `phone`, an email address, and each code goes to it as the verification code email (subject `Your verification code`, the code as a verification code email has it), so the [mail hook](#post-_keyring-testmail) reads it. Eight digits, ten minutes, five wrong guesses, any number per user. Only a user who adds one ever sees it. The PHP app's is `Workbench\App\Factors\TextMessage`, the Rust app's `CodeFactor::new("text", "Text message", ..).sent_to_an_address()`, the Go app's a `keyring.CodeFactor` with `SentToAnAddress` in `go/contract-app/factors/texts.go`. And `partner`, a primary factor of the app's own: it signs in whoever a one-time token from the [partner-token hook](#post-_keyring-testpartner-token) names, sent as `token` (required, a string of at most 255 characters, the field a refusal is reported on). It proves something the user knows (`knowledge`), and its proof is who it found, so it only ever starts a sign in, under the limit on one address alone, as a passkey does, and is never offered on the challenge or confirm pages. The PHP app's is `Workbench\App\Factors\Partner`, the Rust app's `PrimaryFactor::new("partner", "Partner", ..)` in `rust/contract-app/src/partner.rs`, the Go app's a `keyring.PrimaryFactor` in `go/contract-app/factors/partner.go`.
- The WebAuthn algorithms `ES256`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, in that order, so passkeys may sign with the post-quantum ML-DSA (FIPS 204), which is off unless it's listed. The PHP app sets `keyring.webauthn.algorithms`, which needs PHP built with OpenSSL 3.5 or newer to keep ML-DSA in, the Rust app `webauthn.algorithms` and the Go app `WebAuthn.Algorithms`. All three now include `EdDSA`.
- An identity provider named `contract` and labelled `Contract`: an OpenID Connect provider (the `oidc` driver) at the issuer in `KEYRING_CONTRACT_IDP`, with the client ID `keyring-contract` and the secret `contract-secret`, and its default freshness (`reauthenticate`). Its issuer is on `127.0.0.1`, which both implementations let use plain HTTP and fetch from. The same provider again as `contract-post`, posting the user back, and [the stand-in for Apple](#the-stand-in-for-apple) as `contract-apple`, with the implementation's `apple` driver at the issuer in `KEYRING_CONTRACT_IDP` and `/apple`, the Services ID `com.keyring.contract.web`, the team `CONTRACT01`, the key ID `CONTRACTK1`, the key in `KEYRING_CONTRACT_APPLE_KEY`, and `com.keyring.contract` as a notification audience.
- The default policy: a second factor once the user has one, where a passkey that verified the user counts as two.
- `home` is `/dashboard`.
- The [last login method](../docs/last-login-method.md) on, with its defaults (`last_login_method`, 30 days, readable by scripts), and the app's say in whose sign ins it remembers: nobody whose name starts with `Private` (`rememberLastLoginMethodWhen()`, the Rust provider's `remember_last_login_method_when()`, Go's `RememberLastLoginMethodWhen`). Its cookie is left unencrypted: the PHP package leaves it out of `EncryptCookies` itself, the Rust app lists `laravel_keyring::last_login_method::unencrypted_cookies()` in `EncryptCookies::except` and the Go app `Keyring.UnencryptedCookies()` in the `Except` of the `web` group's `EncryptCookies`.
- Impersonation on, with its defaults (an hour, and two factors proved in the last 15 minutes to start), and the app's say in who may: someone whose name starts with `Admin` may impersonate anyone whose name doesn't. The Rust app names a user by their mail address's name, so its users carry theirs there.
- Signing out other sessions needs a verification from the last 15 minutes (`keyring.owner:15m`).
- The default rate limits for an account: five sign-in attempts a minute, and six a minute on the form routes for a signed-in user (the `keyring` limiter). The Rust and Go apps also count beginning an enrollment (`POST /user/authenticators/{factor}`) there, which the PHP app doesn't, so a test keeps a user to six form requests a minute, moving its clock a minute on where it needs more. Every request comes from `127.0.0.1`, so the limits for one IP address are raised out of the way: sign-in attempts (the PHP app sets it to 10,000 a minute, as the Go app's `Limits.PerIP` does), and the form routes for a guest (registering, asking for a reset link, resetting, asking for an emailed sign-in code, and a device report's button), which the PHP app does with a `keyring` limiter of its own, the Rust app with `limits.guest_forms` and the Go app with `Limits.GuestForms` (10,000 a minute), and the `keyring-login-options` limiter on passkey options and every trip to the identity provider and back, which the PHP app raises to 10,000 a minute, as the Go app's `Limits.LoginOptions` does, and the Rust app turns off (`limits.login_options`): Laravel for Rust's limiter is a token bucket, which a request on a moved [clock](#the-clock-header) leaves empty for the requests after it. So is the `keyring-pages` limiter on the pages emailed links open: 10,000 a minute in the PHP app and with the Go app's `Limits.Pages`, and off in the Rust app (`limits.pages`).
- Sessions that stay idle for at least 120 minutes (Laravel's default): the suite moves a browser's clock 16 minutes on to make a verification stale, and a session mustn't expire from that. Garbage collection of sessions is off, so a request on a moved clock sweeps nobody else's.
- Database sessions, a database cache, and JSON session serialization. No mail leaves the app: each keeps every email it sends in a file next to its database (`$KEYRING_CONTRACT_DATABASE.mail`, a JSON object a line), for the [mail hook](#post-_keyring-testmail) to read. The PHP app sends with the `array` mailer and writes each `MessageSent`; the Rust and Go apps' own `capture` mailers write them. All run queued work, such as the security emails, at once on the `sync` queue connection.
- `password_change_url` is `/settings/password`, a frontend's own page, which the `403` `change-password` names as it's set.
- Pages that also serve guests, `GET /welcome` and `GET /docs/{page}` in the `web` group, each answering `200` `{ "user", "status" }`: the signed-in user's ID (or `null`) and the status flashed to it (or `null`). They're listed in `sessions.continue_as_guest`, the docs pages by a pattern: the PHP and Go apps name their routes, `contract.welcome` and `contract.docs.*`, and the Rust app lists paths, `/welcome` and `/docs/*`.
- `enrollment_url` is `/settings/security`, a frontend's own page too, which the `403` `enroll-first` names as it's set. Two pages of the app's own, in the `web` group, answer `200` `{ "page" }` past the enrollment middleware (the PHP package's `keyring.enrolled`, the Rust crate's and the Go module's `RequireEnrollment`): `GET /enrolled` behind it as it comes (AAL2), and `GET /enrolled/keys` at `aal2,phishing-resistant`. So do the two pages it and `password_change_url` name, behind it as it comes, as a frontend's settings pages would be: `GET /settings/password` answers `{ "page": "settings.password" }` and `GET /settings/security` `{ "page": "settings.security" }`.
- Laravel's `password_reset_tokens` table, which a new Laravel app has and password resets keep their links in.
- A locator that reads Cloudflare's location headers (`CF-IPCountry`, `CF-Region`, `CF-IPCity`, `CF-IPLatitude` and `CF-IPLongitude`), the PHP package's `HeaderLocator`, which only the risk tests send, with `X-Forwarded-For: 127.0.0.1`. The locator only reads them from a trusted proxy, so the app trusts the suite's address, `127.0.0.1` and `::1`, as a proxy.
- Every built-in risk signal but `BreachedPassword`, which calls the network, each with its defaults and run only for a request that names it in the [signals header](#the-signals-header), and Keyring's own response to them.
- A policy closure that only users with certain names notice: someone whose name starts with `Trusting` signs in with the password alone on a device they trust, and someone whose name starts with `Wary` with the password alone unless the `new_device` signal found something. Everyone else has the default, `Requirement::aal2()->ifEnrolled()`.
- A pipeline step of the app's own, just after `ResolveDevice`, that refuses to sign in anyone whose name starts with `Blocked`, as a wrong password is refused. The PHP app's is `Workbench\App\Pipeline\RefuseBlocked`, the Rust app's and the Go app's `RefuseBlocked` in `rust/contract-app/src/policies.rs` and `go/contract-app/policies/policies.go`, beside each one's policy and rule about who may sign in.
- A rule of the app's own about who may sign in at all (`Keyring::allowSignInWhen()`, `allow_sign_in_when()`): anyone whose name starts with `Banished` never may.
- A rule of the app's own about who may have a password (`Keyring::allowPasswordsWhen()`, `allow_passwords_when()`, Go's `AllowPasswordsWhen`): anyone whose name starts with `Keyless` may not, so a password stored for them counts for nothing. The [name hook](#post-_keyring-testname) renames a user, which turns it off and on again. The Go app's is `AllowPasswords` in `go/contract-app/policies/policies.go`.
- Two routes of the app's own in the web group, answering `{ "reached": true }`: `GET /contract/aal2` behind `keyring:aal2`, and `GET /contract/aal2-device-bound` behind `keyring:aal2,device-bound`. The PHP app's are in `ContractServiceProvider`, the Rust app's in `rust/contract-app/src/policies.rs`, the Go app's in `go/contract-app/routes/web.go` (`RequireAssurance` with `Level: AAL2`, and `DeviceBound` too).
- Two routes of the app's own in the web group that sign people up with the `contract` provider, as [Signing Up With a Provider](../docs/sso.md#signing-up-with-a-provider) does it. `GET /contract/sign-up` answers `200` `{ "url" }`, sending the browser to the provider with the purpose `sign-up`, the callback below as `redirect_uri`, and whether `?remember` was given (read as Laravel's `boolean()` reads it) kept with the request. `GET /contract/sign-up/callback` takes the identity back. One someone linked already signs in through Keyring's pipeline with that "remember me" (`Keyring::attempt()`, `sign_in::attempt()`), answering as Keyring's own callback would. Anyone else gets a new account with the provider's address, verified, no password and the provider's account linked, signed in with that "remember me" and the link proved now (`SignIn::as()`, `sign_in::as_user()`), and the route answers `200` `{ "status": "signed-up", "user" }`. The PHP app's are `Workbench\App\Http\Controllers\SignUpController`, with a migration in `workbench/database/migrations` that lets a user have no password, the Rust app's `rust/contract-app/src/sign_up.rs`, the Go app's in `go/contract-app/routes/sign_up.go` (`Keyring.AttemptSSO`, `Keyring.LinkNewAccount` and `Keyring.SignInAs`).
- A partner's callback of the app's own in the web group, `POST /contract/partner/callback`, for guests, taking the session lock: it signs in with the `partner` factor through Keyring's pipeline (`Keyring::attempt($request, 'partner')`, `sign_in::attempt()` with `SignInWith::Factor`), answering as `POST /login/partner` would. The PHP app's is in `ContractServiceProvider`, the Rust app's in `rust/contract-app/src/partner.rs`, the Go app's in `go/contract-app/routes/sign_up.go` (`Keyring.Attempt`).
- A route of the app's own in the web group that signs the browser out past Keyring: `POST /contract/logout` calls the framework's sign-out (`Auth::logout()`, then invalidates the session and its CSRF token as a Laravel app's sign-out does; Laravel for Rust's `auth.logout()` does both itself) and answers `204`. The PHP app's is in `ContractServiceProvider`, the Rust app's in `rust/contract-app/src/sign_out.rs`, the Go app's in `go/contract-app/routes/web.go` (Laravel for Go's `auth.Logout()` empties the session and gives it a new ID, and the route gives it a new CSRF token).

### Passwordless Mode

The files in `tests/passwordless` run against another contract app, started with `KEYRING_CONTRACT_PASSWORDLESS=1`, with a SQLite file, mail file and port of its own, and skip themselves unless the suite runs with `KEYRING_CONTRACT_MODE=passwordless`. Every file outside a mode's directory runs only against the usual app. `bin/run-php`, `bin/run-rust` and `bin/run-go` run the usual files, then the [email sign-in mode](#email-sign-in-mode)'s, then start this app and run `tests/passwordless` against it (`bin/run-rust` runs the three side by side). Named files run in the mode their directory says, so `contract/bin/run-php tests/passwordless/email-sign-in.test.ts` starts only this app. It's the usual one but for:

- No password factor: the PHP app leaves `Password` out of its factors, the Rust app sets `factors.password` to `false`, and the Go app `Factors.Password`.
- Emailed codes that sign in, in place of the step after the password: `EmailCode::asSignIn()->withLink()` (the Rust app's `EmailCodes::as_sign_in().with_link()`, the Go app's `EmailCodesAsSignIn()` with `Link`), eight digits, ten minutes and five wrong guesses.
- A registration action that takes `name` and `email` alone and saves no password. The PHP app's is `Workbench\App\Actions\CreateUserWithoutPassword`.
- The [users hook](#post-_keyring-testusers) makes users with no password, and answers `"password": null`.

### Email Sign-In Mode

The files in `tests/email-sign-in` run against another contract app, started with `KEYRING_CONTRACT_EMAIL_SIGN_IN=1`, with a SQLite file, mail file and port of its own, and skip themselves unless the suite runs with `KEYRING_CONTRACT_MODE=email-sign-in`. The runners start it after the usual app and before the passwordless one (`bin/run-rust` starts all three at once), and named files run in the mode their directory says, so `contract/bin/run-go tests/email-sign-in` starts only this app. It's an app with both a password and email sign-in, the usual one but for:

- Emailed codes that sign in, in place of the step after the password: `EmailCode::asSignIn()->withLink()` (the Rust app's `EmailCodes::as_sign_in().with_link()`, the Go app's `EmailCodesAsSignIn()` with `Link`), eight digits, ten minutes and five wrong guesses, beside the `password` factor.

## Test Hooks

Routes under `/_keyring-test` that set up what a test needs. Only the contract app has them, never the implementation itself. They're outside the web middleware: no session, cookies or CSRF token, so calling one changes nothing about the browser a test simulates.

Each takes a JSON body and answers `201` with a JSON body, but for the security log's, the session records' and the mail's, which read and answer `200`. A body that fails validation is a `422` (a `publicKey` coordinate that isn't base64url included), and an `email` that has no account is a `404` with a `message`, but for the mail hook's, which reads mail to any address. Users are named by their address everywhere, never by an ID.

### `POST /_keyring-test/users`

A new user with a verified address, who can sign in with a password.

| Field | |
|---|---|
| `email` | Optional. Lowercased. A random `user-...@example.test` when left out. |
| `password` | Optional. `correct horse battery staple` when left out. |
| `name` | Optional. `Contract User` when left out. All three apps let someone whose name starts with `Admin` impersonate anyone whose name doesn't, and their policy, pipeline step, sign-in rule and password rule pick out names starting with `Trusting`, `Wary`, `Blocked`, `Banished` and `Keyless` (see [What a Contract App Must Be](#what-a-contract-app-must-be)). |

```json
{ "id": 42, "email": "user-abc123@example.test", "password": "correct horse battery staple" }
```

An address that already has an account is a `409`. In [passwordless mode](#passwordless-mode) the user has no password, whatever `password` says, and the answer's `password` is `null`.

### `POST /_keyring-test/totp`

Gives the user an authenticator app, confirmed, as if they'd set it up. The user then needs a second factor to sign in.

| Field | |
|---|---|
| `email` | Required. |

```json
{ "secret": "JBSWY3DPEHPK3PXP...", "algorithm": "SHA1", "digits": 6, "period": 30 }
```

The `secret` is base32. Codes are RFC 6238: HMAC-SHA1 over the 30 second step, six digits. The server accepts the step before and after the current one, and each step once per authenticator. Each call adds another authenticator, so a test calls it once per user. With `addedDaysAgo` (a whole number, 0 to 3650) it's added that many days ago, so the account has had it long enough to be established; this and the next three hooks take it.

### `POST /_keyring-test/email-code`

Gives the user an emailed code as a sign-in method (`email-code`), confirmed, as if they'd added it. The user is then asked for a code after their password, unless they have a second factor.

| Field | |
|---|---|
| `email` | Required. |
| `unconfirmed` | Optional, `true` or `false`. With `true`, the row is left unconfirmed (`confirmed_at` empty), as an app's own code might leave one: nothing asks for it or counts it. |

```json
{ "id": "01jd..." }
```

`id` is the authenticator's ID, for a test that removes it. The codes it's sent arrive through the [mail hook](#post-_keyring-testmail). `addedDaysAgo` dates it, as for an authenticator app.

### `POST /_keyring-test/recovery-codes`

Gives the user a set of recovery codes.

| Field | |
|---|---|
| `email` | Required. |
| `hashes` | Optional. A list of bcrypt hashes of codes made elsewhere, imported into the same set (the PHP package's `RecoveryCodes::secretForHashes()`). |

```json
{ "codes": ["onsz-yrgi-oas5-vfo6-x4vm-i4ks-ea", "..."] }
```

Eight codes, each 26 lowercase base32 characters in groups of four with the last two on their own. Each works once. `addedDaysAgo` dates the set, as for an authenticator app. Each call adds another set, so a test calls it once per user.

### `POST /_keyring-test/passkeys`

Registers a passkey whose private key the test holds, without running an enrollment.

| Field | |
|---|---|
| `email` | Required. |
| `credentialId` | Required. The credential ID, base64url without padding, 16 to 512 characters. |
| `publicKey` | Required. The P-256 public key as a JWK: `{ "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }`. |

```json
{ "userHandle": "aBcD..." }
```

`userHandle` is the user handle the server keeps for the user, base64url. The passkey sends it back as `response.userHandle` when it signs. The passkey is registered as user-verified, not backed up, with a counter of zero and `none` attestation, now or `addedDaysAgo` days ago.

### `POST /_keyring-test/mail`

The email sent to an address, oldest first. The address needn't have an account. A read, so a `200`.

| Field | |
|---|---|
| `email` | Required. Lowercased. |

```json
{ "mail": [{ "subject": "Reset Password Notification", "text": "...", "html": "..." }] }
```

`text` and `html` are the bodies, either of which may be `null`. Tests read links from them, such as `/reset-password/...` and `/email/verify/...`, as full URLs on the app, and emailed codes, from an email with the subject `Your verification code` whose text or HTML has the code as one run of digits after "code is", as `Your verification code is 12345678`. Some email goes out after the answer that caused it, so `mailTo()` in `src/hooks.ts` waits up to two seconds for it.

### `POST /_keyring-test/support`

What an app's own support tool does to someone's account, with the calls the version has for that. Both in the one request, in this order.

| Field | |
|---|---|
| `email` | Required. |
| `removes` | Optional. `all` to take every sign-in method off the account, or a factor, such as `totp`, to take those off. The password isn't one of them. |
| `setsPassword` | Optional, `true` or `false`. With `true`, it sets another password, without the one there was. Nobody has typed it, so it's new, and the one that it replaces is lost. |

```json
{ "password": "support-3f9c1b7a42 orchard" }
```

`password` is `null` when it sets none. Setting one ends every session. All three contract apps have this hook.

### `POST /_keyring-test/password-hold`

Holds the user until they choose a new password, as `Keyring::requirePasswordChange()` does.

| Field | |
|---|---|
| `email` | Required. |
| `reason` | Optional. |

```json
{ "held": true }
```

`held` is `false` for a user without a password, and for one the app's [password rule](#what-a-contract-app-must-be) gives none (`Keyless`). A session that found no hold in the last minute finds this one when that minute is up, so a test places it before the user signs in.

### `POST /_keyring-test/name`

Gives the user a new name. The app's own rules go by it (see [What a Contract App Must Be](#what-a-contract-app-must-be)), so renaming someone `Keyless ...` takes their password away, and renaming them back gives it back.

| Field | |
|---|---|
| `email` | Required. |
| `name` | Required. At most 255 characters. |

```json
{ "name": "Keyless Kim" }
```

### `POST /_keyring-test/security-log`

The user's rows in the security log, `keyring_events`, oldest first (by ID), as the table holds them.

| Field | |
|---|---|
| `email` | Required. |

```json
{ "events": [{ "type": "signed_in", "severity": "info", "factor": null, "device_id": "01k...", "ip": "127.0.0.1", "user_agent": "KeyringContract/1.0 (Browser 7)", "request_id": "...", "meta": { "factors": ["password"] }, "seen_at": null, "created_at": "2026-11-30 12:00:00" }] }
```

`meta` is decoded JSON, or `null`. `seen_at` and `created_at` are the text the table holds, so a test sees the format the other implementation reads: on SQLite, `Y-m-d H:i:s` in UTC. Entries that name nobody, such as a lockout of an address, aren't anyone's to read.

### `POST /_keyring-test/partner-token`

A one-time token for the app's own `partner` factor, naming the user. It signs in once, within ten minutes, and is spent as it's read, whether or not the sign in then goes through.

| Field | |
|---|---|
| `email` | Required. |

```json
{ "token": "aBcD..." }
```

### `POST /_keyring-test/session-records`

The user's records in `keyring_sessions` that weren't replaced (a session that moved to a new record is the new one), oldest first, with the notes the sweep reads.

| Field | |
|---|---|
| `email` | Required. |

```json
{ "records": [{ "ended": true, "end_reason": "logged_out", "announced": true, "announce_attempts": 0 }] }
```

`ended` says whether the record was revoked, `end_reason` is why, as the PHP package's `SessionEndReason` stores it (`null` while it's open), `announced` whether its end was announced (`announced_at` is set), and `announce_attempts` how many announcements of it failed. Records ended at the same moment come in no particular order.

## The Fake Identity Provider

`src/idp.ts` is a small OpenID Connect provider that the suite serves itself (`src/setup.ts` starts it), on `127.0.0.1` at the port in `KEYRING_CONTRACT_IDP`. The contract app is the only thing that calls it:

- `GET /.well-known/openid-configuration`: discovery, with its issuer, `/authorize`, `/token`, `/jwks`, `claims_parameter_supported: true` and both `client_secret_basic` and `client_secret_post`.
- `GET /jwks`: one ES256 key, made for the run.
- `POST /token`: swaps a code for an ID token, once, when the client's ID and secret are right (either way), and the `redirect_uri` and PKCE verifier are the ones the code was given for. Anything else is a `400` `invalid_grant` (`401` `invalid_client` for the credentials).

Nobody visits `/authorize`. A test hands `signIn()` the URL the app sent the browser to, with the account to sign in as, and gets back the callback the provider would send the browser to, `?code`, `state` and `iss`, or `error=access_denied` for a user who says no. It checks the URL is a request Keyring would make: a code flow for this client, with `openid` among the scopes, a state, a nonce and an S256 PKCE challenge. The ID token it then gives has the nonce, `sub`, `aud`, `iat` and `exp` on the browser's clock, the address as verified, `amr: ["pwd"]`, and `auth_time`: now when the request asked for a new sign in (`max_age=0` or `prompt=login`), a minute ago otherwise, or whatever the test says.

Each contract app configures it twice: as `contract`, which sends the user back with a `GET`, and as `contract-post` (label `Contract (post)`), which asks for `response_mode=form_post` and takes the callback as a `POST`, as Apple's driver does. For `contract-post`, a test posts what `signIn()` gives to the callback itself, as the provider's site would. The PHP app's is `Workbench\App\Sso\FormPostProvider`, an `OidcProvider` whose `postsBack()` is `true`.

### The Stand-In for Apple

Under `/apple`, the same server stands in for Sign in with Apple, with Apple's paths: discovery at `/apple/.well-known/openid-configuration` (issuer `KEYRING_CONTRACT_IDP` and `/apple`, `client_secret_post` alone, a `revocation_endpoint`, no `code_challenge_methods_supported`), its key at `/apple/auth/keys`, and `POST /apple/auth/token` and `/apple/auth/revoke`, which take the client ID `com.keyring.contract.web` with a client secret only when it's an ES256 JWT with the key ID `CONTRACTK1`, from the team `CONTRACT01` (`iss`), for the Services ID (`sub`), for the stand-in's issuer (`aud`), signed with the key in `KEYRING_CONTRACT_APPLE_KEY`. The token endpoint refuses a code sent with a PKCE verifier, and answers with a refresh token beside the ID token.

Each contract app configures it with its own `apple` driver as `contract-apple` (label `Apple`), with that issuer, client ID, team, key ID and key, and `com.keyring.contract` as its notification audience (the PHP package's `notification_audiences`). Pointing the `apple` driver at another issuer is only for a stand-in like this one. `signInWithApple()` checks the URL is a request Keyring makes of Apple, Apple's scopes `name email`, `response_mode=form_post`, a state and a nonce and no PKCE challenge, and gives back the path and fields Apple would post: `code`, `state`, and a `user` when the test gives one. Its ID token has Apple's claims, `email_verified` as the string `"true"`, and no address when the test gives none. `appleNotification()` makes the body Apple posts to `/auth/contract-apple/notifications`, `{ "payload" }`, signed with the same key (or with one nobody published, or naming a key ID it doesn't publish), for the Services ID or another audience, with the event's time in milliseconds as Apple sends it. `apple.keysDown` has `/apple/auth/keys` answer `503`.

## The Clock Header

```
X-Keyring-Test-Clock: 960
```

The contract app runs a request with this header as if it were that many seconds later: a plain whole number of seconds from 0 to 999,999,999 (no sign, fraction or exponent). Anything else is a `400` with a `message`. Everything that request does sees that time, from loading the session to what runs after the response. A request without it runs at the real time. The suite's browsers send it once a test moves their clock with `browser.travel(seconds)`, so one browser's verification can go stale without moving time for any other test. TOTP codes for that browser are made for its time.

A test mustn't move a clock by two hours or more for a browser with a session it means to keep, however far the range reaches: that is the session idle lifetime, and past it a session counts as expired and may be swept. The suite's longer jumps (an expired link, the risk test of an account's first sign in for 91 days) are made by a browser with no session to lose: a new one, or one that signed out first and starts a new session after the jump.

## The Signals Header

```
X-Keyring-Test-Signals: new_device,new_country
```

The contract app runs a risk signal only for a request whose `X-Keyring-Test-Signals` header names it, so a test turns on just the signals it's about, and no other test sees one fire. The names, comma-separated: `new_device`, `new_country`, `impossible_travel`, `repeated_factor_failures`, `success_after_failures`, `credential_stuffing`, `inactive_account`, `recently_changed_recovery` and `session_fingerprint_changed`. The PHP app wraps each signal in `workbench/app/Risk/OnlyWhenAsked.php`, the Rust app in `rust/contract-app/src/risk.rs`, and the Go app in `go/contract-app/risk/risk.go`.

## The Provider Header

```
X-Keyring-Test-Provider: never
```

The contract app's identity provider is another one for a request with this header:

- `never`: one that never says when someone signed in there (its freshness is `never`), as Google doesn't.
- `gone`: the app has a provider named `another`, with another issuer, in place of `contract`, as one that stopped using it would. `GET /login` then lists that one, which is how the suite tells that an app has this header.
- `renamed`: it's the same provider, with the same issuer, and the app calls it `renamed`.

A request without it, or with anything else in it, has the usual provider. The PHP app's is `Workbench\App\Http\Middleware\OtherProvider`, the Go app's is `app/provider.Other`, and the Rust app's is `provider::OtherProvider`.

## Bearer Tokens

With `Features::bearerTokens()` on, as in every contract app, a client can hold its session in a token rather than the session cookie. A browser on the bearer transport:

- Sends `Keyring-Session: bearer` on every request, and `Authorization: Bearer <token>` once it has a token.
- Keeps each token a response gives it in the `Keyring-Session-Token` header, the newest replacing the one before.
- Sends no `X-XSRF-TOKEN` header, and never loads `GET /login` first for one.
- Still keeps the cookies it's given, as a mobile app's cookie jar would, so the device cookie works, and a test sees any session cookie that shouldn't be there.

`copy()` copies the token too, as a stolen one would be. `bin/bearer-files` lists the session tests that run a second time with every browser on the bearer transport, and every file in `tests/email-sign-in` and `tests/passwordless` runs a second time that way too, against its mode's app. A test there that only means something over cookies, such as one that impersonates, which a bearer client is refused, or one that signs back in with "remember me", whose cookie a bearer client never gets, is `test.if(cookiesOnly)`. `run-go` leaves its pending tests out of that run too.

## What's Covered

One file per flow in `tests/`. Bodies are shown as a client reads them: a string field's wording isn't part of the contract, its presence is.

### Requests (`requests.test.ts`)

- `GET /login` answers `200` `{ "page": "login", "props": { "canResetPassword", "canRegister", "canSignInWithPassword": true, "emailSignIn": null, "status": null, "providers": [...], "lastLoginMethod": null } }` with `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` and `X-Content-Type-Options: nosniff`.
- The first answer sets the session cookie (`HttpOnly`, `SameSite=Lax`) and `XSRF-TOKEN` (readable by scripts, `SameSite=Lax`).
- A `POST` without `X-XSRF-TOKEN`, or with one that isn't the cookie's, is refused as a CSRF failure with `{ "message" }`, and signs nobody in. A CSRF failure is a `419`, or a `403` with `X-CSRF-Error: token-mismatch` as Laravel for Go and Laravel for Rust answer it (`expectCsrfRefused()` in `src/flows.ts`); a `403` without that header isn't one. So is one with another browser's token, sent as both cookie and header.
- A signed-in route asked by a guest is a `401` `{ "message" }`, naming no page.

### Password login (`password-login.test.ts`)

- `POST /login` `{ "email", "password" }` for a user without a second factor: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`. The browser is signed in, on a new session, and cookies from before the sign in are signed out.
- The address is matched without regard to case.
- A wrong password, or an address nobody has: the same `422` `{ "message", "errors": { "email": [...] }, "reason": "invalid_credentials" }`.
- Missing fields: `422` with `errors.email` and `errors.password`, and no `reason`.
- The sixth attempt in a minute for one account, even with the right password: `429` `{ "message", "errors": { "email": [...] }, "reason": "throttled" }`.
- A password alone for a user with an authenticator app is never a sign in, whatever the answer (`challenge.test.ts` checks PHP's `202`): the browser isn't signed in after it.

### A password, then a second factor (`challenge.test.ts`)

- `POST /login` for a user with a TOTP authenticator: `202` `{ "status": "challenge", "page": "challenge", "redirect" }`, and not signed in yet.
- `GET /login/challenge`: `200` `{ "page": "challenge", "props": { "purpose": "login", "factor": "totp", "authenticator": { "factor", "id", "name" }, "challenge", "alternatives", "canTrustDevice", "expiresAt" } }`, where `alternatives` is `[{ "factor": "recovery", "id", "name", "remaining": 8, "replace": false }]`.
- `POST /login/challenge/totp` `{ "code" }` with a right code: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`. A wrong one: `422` `{ "message", "errors": { "code": [...] }, "reason": "invalid_proof" }`, and the sign in can go on. A code used once is refused after, from another browser too.
- `GET /login/challenge/recovery` shows the recovery factor, with `totp` among the alternatives. `POST /login/challenge/recovery` `{ "code" }` signs in. The code is refused after (`422` on `code`, `reason` `invalid_proof`), and `remaining` goes down by one. A code imported as a bcrypt hash (`$2y$`, `$2a$` or `$2b$`) also works once alongside Keyring's own codes. Changing its case, dashes or internal spaces gives a `422`.
- The challenge without a password first: `422` `{ "message", "errors": { "email": [...] }, "page": "login", "redirect", "reason": "expired" }`, for the page and for an answer alike.

### Passkey login (`passkey-login.test.ts`)

- `GET /login/passkey/options`: `200` `{ "options": { "challenge", "rpId", "allowCredentials": [], "userVerification": "required", "timeout" } }`, where `challenge` is base64url (32 bytes or more) and `rpId` is the server's host.
- `POST /login/passkey` `{ "credential" }` with the assertion: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`, even for a user with an authenticator app as well.
- `422` `{ "message", "errors": { "credential": [...] }, "reason": "invalid_credentials" }` for an assertion sent a second time, from a key nobody registered, made for another origin, with a sign counter that didn't go up, or answering options issued to another browser's session (when this browser has none, or has its own). A failed answer spends the options: a right answer to the same options is refused after it.

### ML-DSA passkeys (`ml-dsa-passkeys.test.ts`)

- `POST /user/authenticators/passkey` offers `pubKeyCredParams` in the order the app lists its algorithms: `-7` (ES256), `-8` (EdDSA), then `-48`, `-49` and `-50` (ML-DSA-44, ML-DSA-65 and ML-DSA-87), each `{ "type": "public-key", "alg" }`.
- A key of each ML-DSA level, attested with its COSE key (`kty` `7`, AKP, its `alg`, and the raw public key as `-1`), is added, and signs in alone: `POST /login/passkey` with a pure ML-DSA signature, with an empty context, over the authenticator data and the SHA-256 of the client data is `200` `{ "status": "authenticated", "redirect", "alerts": [] }`.
- An ML-DSA signature with one bit changed is a `422` `{ "message", "errors": { "credential": [...] }, "reason": "invalid_credentials" }`, and signs nobody in.
- An ML-DSA key with a label in it twice, or with its key type or algorithm tagged (CBOR tag 6), is a `422` with `errors.credential` at `POST /user/authenticators/passkey/confirm`, though a CBOR reader that keeps the last of a label or reads a tagged value as its content would take it.

### Sessions (`sessions.test.ts`)

- `GET /user/sessions`: `200` `{ "sessions": [...] }`, one per browser signed in, only the user's own, each `{ "id", "name", "ip", "device", "remembered": false, "signedInAt", "lastActiveAt", "expiresAt", "current", "impersonated": false, "impersonator": null }`. `id` is the session's handle, 64 lowercase hex characters that are none of its cookies, and only the asking browser's is `current`. `name` is the browser and platform the user agent names, such as `Firefox on Windows`, or `null` for one it names neither of. `device` is the ID of the device the session signed in from, a 26-character ULID. `ip` is `127.0.0.1`.
- `DELETE /user/sessions/{id}` for another session: `200` `{ "status": "session-revoked", "message" }`. That browser's next request is a `401` `{ "status": "signed-out", "message", "page": "login", "redirect" }`, and the others stay signed in. Someone else's session, one that has ended, or one that never existed: `404`. The current session: `204`, signed out.
- `DELETE /user/sessions`: `200` `{ "status": "sessions-revoked", "message" }`. Every other browser gets the `signed-out` `401`, and this one is the only session left.
- Every session that ends is announced, and noted so for the sweep ([session records hook](#post-_keyring-testsession-records)): after one browser signs out and another signs out everywhere else, the user's records are the one left open (`end_reason` `null`, not announced) and two ended, announced, with no failed tries: `logged_out` and `signed_out_everywhere`.
- More than 15 minutes after the browser's last verification, both are a `423` `{ "message", "page": "confirm", "redirect" }`. `GET /confirm` is `200` `{ "page": "confirm", "props": { "purpose": "confirm", "factor": "password", "alternatives": [], ... } }` for a user with a password alone. `POST /confirm/password` `{ "password" }` answers `200` `{ "status": "authenticated", "redirect" }`, without `alerts`, and the request then goes through. A wrong password: `422` on `password`, with `reason` `invalid_proof`.
- A user with an authenticator app confirms with both: the confirm page shows `totp` first, with `password` as an alternative. A right code is a `202` `{ "status": "challenge", "page": "confirm", "redirect" }`, the request is still a `423`, and the confirm page then asks for the password.

### A step-up near the idle limit (`step-up-idle.test.ts`)

A session signed in with a password alone, which idles out after two hours, moved to a new record by a step-up on a signed-in request: its cookie sent from another browser with `session_fingerprint_changed` in the [signals header](#the-signals-header).

- 119 minutes after signing in, the step-up's request is a `200`, logged as `risk_step_up` at `request`. Two minutes later the session is still signed in: the request that moved it used it, so the new record's idle time starts then.
- 121 minutes after signing in, the session has idled out: the request that would step it up is a `401`, the session stays signed out, and so does the browser it started in.

### Devices (`devices.test.ts`)

The contract apps turn `Features::devices()` on, and name devices their own way (`Keyring::describeDevicesUsing()`, `devices.describe_using()` in the Rust app, `Devices.Describe` in the Go app): `Contract App` for a user agent with `KeyringContractApp/` in it, and Keyring's own reading for any other.

- `GET /user/devices`: `200` `{ "devices": [...] }`, the user's devices that haven't been signed out, each `{ "id", "name", "description", "ip", "location": null, "lastActiveAt", "trusted", "current", "sessions" }`. `id` is a 26-character ULID, the one the sessions list names as `device`. `name` is `null` and `description` `Unknown device` for the suite's user agents, `ip` is `127.0.0.1`, `lastActiveAt` is RFC 3339, only the asking browser's device is `current`, and `sessions` counts its sessions. A guest: `401`.
- Device names: a browser whose user agent is `KeyringContractApp/2.0 (Browser)` is listed with the `name` and `description` `Contract App`, in the devices list and the sessions list, and one sent as Firefox on Windows as `Firefox on Windows`.
- `DELETE /user/devices/{id}` for another device: `200` `{ "status": "device-revoked", "message" }`. Its browser gets the `signed-out` `401`, it's gone from the list, and the log has `device_revoked`. This browser's own device, or one its session was on before "remember me" moved it to this browser: `200` `{ "status": "device-revoked", "message", "page": "login", "redirect" }`, and this browser is signed out. The suite copies a remembered browser's cookies without `known_device`, so the copy's session comes back on a device of its own, and signs out the original device from the copy (over cookies only). Someone else's device, or one that doesn't exist: `404`, logged as `access_refused`.
- `DELETE /user/devices`: `200` `{ "status": "sessions-revoked", "message" }`, as `DELETE /user/sessions`.
- Trust: for a user with an authenticator app, the challenge page's `canTrustDevice` is `true`. The code posted with `"trust": true`, or a password posted with it and then the code, marks the device `trusted`. Without it, or with a password alone, the device isn't. Signing out everywhere else stops trusting the other devices.
- The new device email links to `/devices/{id}/report?expires=...&signature=...` (`signature` 64 hex characters). Opening it from any browser is `200` `{ "page": "device-report", "props": { "device": "Unknown device", "url", "expires", "signature" } }`, with `url` the link's path, and signs nobody out. Its button, `POST` to `url` with `{ "expires", "signature" }`, signed in or not, answers `200` `{ "status": "device-reported", "message", "page": "login", "redirect" }`, signs the device's browser out and logs `device_reported`; pressing it again answers the same. Another expiry or signature, opened or posted, the signature posted in the URL rather than the body, or the link opened after it ran out (7 days): `403`.

### Remember me (`remember.test.ts`)

Losing the session is the suite dropping the session cookie, as a browser whose session ran out would have.

- `POST /login` with `"remember": true` gives the browser `remembered_session` (`HttpOnly`, `SameSite=Lax`), besides the framework's own remember cookie, and the session is listed `remembered: true`. Without it there's no such cookie, and a browser that loses its session is signed out.
- A remembered browser that loses its session is signed back in to the same session: the same handle in the list, still `remembered`, with a new `remembered_session`. The log has `session_resumed`.
- The cookies as they were, used again from another browser after the owner's came back: that browser gets the `signed-out` `401`, so does the owner's next request, and the log has `remember_me_reused`.
- A new password (with `sign_out_others` on or off), `DELETE /user/sessions`, adding a sign-in method with `sign_out_others` on, signing out another device, and an applied email change, each keep "remember me" on the browser that asked: once it loses its session it's signed back in, and another remembered browser isn't. One whose framework cookie had stopped working, as another browser's `POST /logout` makes it, isn't brought back. One that wasn't remembered gets no cookie with `remember` in its name.
- Sending the framework cookie from before a password change alongside the current session does not renew it, even with `sign_out_others` off.
- A remembered session ended from another browser isn't brought back. `POST /logout` takes `remembered_session` back.

### Risk (`risk.test.ts`)

Each test names the signals it's about in the [signals header](#the-signals-header), and reads the outcome from the security log's `risk_*` entries (`meta` `{ "checkpoint", "score", "reasons" }`) and the mail hook.

- Locations: a sign in with Cloudflare's headers, through the trusted proxy (`X-Forwarded-For: 127.0.0.1`), keeps `{ "country", "city", "latitude", "longitude" }` (the coordinates as numbers) as the device's `location`, and its `description` is `Unknown device near London`. A later sign in the headers don't place (`CF-IPCountry: XX`) keeps the last place.
- A new device in a new country (15 and 30) is a `200` for a user with only a password, logged as `risk_step_up` at `login` with a score of 45 and both reasons. A sign in nothing is found in logs nothing.
- Signing in 5570 km away ten minutes after the last sign in (`impossible_travel`, 60) is a `200`, logged as `risk_step_up` with `5570 km from the last sign in, 10 minutes later.`, and emails `Unusual activity on your account` with the reason.
- `impossible_travel` and `new_country` together (90) refuse the sign in as a wrong password, `422` on `email`, logged as `risk_denied` with no `factor_failed`, and sign nobody else out.
- A right password after five wrong ones (`success_after_failures`, 30), the first sign in for 91 days (`inactive_account`, 30), and a right password from an address where five other accounts failed (`credential_stuffing`, 40) are each a `200` logged as `risk_step_up` with their reasons.
- A sign in from a new browser with an address both addresses just confirmed (`new_device` and `recently_changed_recovery`, 15 and 25) is a `200`, logged as `risk_step_up` with a score of 40 and `The email address changed recently.`
- A session's cookie sent from another browser (`session_fingerprint_changed`, 60) is let through, but forgets what it proved: signing out the others is then a `423`. It's logged once, at `request`, with `The session moved from Safari on macOS to Firefox on Windows.`, and emailed. The same browser carries on.

### The security log (`security-log.test.ts`)

Read through the [security log hook](#post-_keyring-testsecurity-log).

- A sign in from a new browser writes `signed_in` (`info`, `meta` `{ "factors": ["password"] }`) and then `new_device` (`notice`, `meta` `{ "device": "Unknown device" }` for the suite's user agents), each with the session's device ID, `127.0.0.1`, the browser's user agent, one `request_id` for both, `seen_at` `null` and `created_at` as `Y-m-d H:i:s`. The same browser again is no new device, and signing out writes `signed_out`.
- A wrong password writes `factor_failed` (`warning`, factor `password`, no `meta`).
- A wrong code after a right password writes `factor_failed` and then `second_factor_failed` (factor `totp`), with one `request_id`. The owner's next sign in, on a browser the account already knew when it was written, answers it in `alerts` as `{ "type", "factor", "at", "ip" }` (`at` with a `+00:00` offset), notes `seen_at`, and doesn't answer it again.
- A recovery code writes `recovery_code_used` (`notice`, factor `recovery`, `meta` `{ "remaining": 7 }`) ahead of the `signed_in`, whose `factors` are `["password", "recovery"]`.
- A passkey whose counter didn't go up writes `clone_suspected` (`critical`, factor `passkey`, `meta` `{ "name" }`), then `factor_failed`.
- Asking to end a session that isn't the user's writes `access_refused` (`meta` `{ "resource": "session", "id" }`, the handle sent). Ending another session writes `sessions_revoked` (`{ "count": 1 }`), and that browser's next request `session_ended` (`{ "reason": "revoked" }`).
- A confirm writes `confirmed` (`{ "factors": ["password"] }`), and signing out everywhere else `sessions_revoked` with how many ended.

### Managing authenticators (`authenticators.test.ts`)

Every route needs a verification from the last 15 minutes: more than that after the last one, `POST /user/authenticators/totp` is the `423` naming the confirm page.

- `POST /user/authenticators/totp` for an account with a password and no second factor needs `password`: without it, or with a wrong one, a `422` on `password` (each written as `enrollment_refused`, and a wrong one with `reason` `invalid_proof`). With it: `200` `{ "status": "enrollment-started", "message", "factor": "totp", "enrollment": { "secret", "algorithm": "SHA1", "url", "qr" } }`, where `secret` is 32 base32 characters, `url` an `otpauth://totp/...?secret=...&issuer=...&algorithm=SHA1&digits=6&period=30` URI and `qr` an SVG.
- `POST /user/authenticators/totp/confirm` `{ "code" }`: a wrong code is a `422` on `code` (`reason` `invalid_proof`), and one after the enrollment ran out a `422` with `reason` `expired`. A right one is `200` `{ "status": "authenticator-added", "message", "authenticator": { "factor": "totp", "id", "name", "createdAt", "lastUsedAt": null }, "recoveryCodes" }` with eight codes, and the log has `authenticator_added` and `recovery_codes_generated`. Confirming again is a `422` on `code`, and the next sign in asks for the app. A `name` over 64 characters is a `422` on `name`. `POST /user/authenticators/password` is a `404`.
- `POST /user/authenticators/text` `{ "phone" }` for an account with a password and no second factor needs `password` too, though it's a step and not a factor, since whoever adds it chooses where its codes go: without it, a `422` on `password` and nothing sent. With it, `200` with `enrollment` `{ "length": 8, "sent": true }` and a code mailed to the number. Confirming it answers the `authenticator` (`factor` `text`, `name` `Text message`) with no `recoveryCodes`, and the next sign in asks for it.
- `POST /user/authenticators/passkey` answers `options` for `navigator.credentials.create()`: `challenge`, `rp.id` (the server's host), `user` (`id`, `name` the address), `pubKeyCredParams` with ES256 (`-7`), `authenticatorSelection` with `residentKey` and `userVerification` `required`, `attestation` `none` and `excludeCredentials`. The attested answer as `credential` adds the passkey, with recovery codes, and it signs in alone. An answer made for another origin is a `422` on `credential`, and the options are spent by it: a right answer to them after is a `422` too. So is an answer whose COSE key has a label in it twice, or whose attestation object has a key in it twice, which every implementation refuses though a CBOR reader that keeps the last of a key would take it. So is one whose COSE key nests CBOR more than 16 levels below its map (arrays in arrays under an extra label), while one nested 16 levels deep is added.
- For a user with an app and recovery codes, signed in with both, `POST /user/authenticators/recovery` answers eight new `codes`, and confirming them (`{}`) answers the set with `remaining: 8` and `replace: false`. The old codes stop working and the new ones sign in. For a user with no second factor, confirming recovery codes is a `422` on `authenticator`.
- `PATCH /user/authenticators/{id}` `{ "name", "default": true }`: `200` `{ "status": "authenticator-updated", "message", "authenticator" }`. `default` for recovery codes is a `422` on `default`.
- `DELETE /user/authenticators/{id}` of the last second factor needs `password`: without it or with a wrong one, a `422` on `password` (`reason` `invalid_proof` for a wrong one). The sixth try in a minute, even with the right one, is a `429` on `password` with `reason` `throttled`. With it, `200` `{ "status": "authenticator-removed", "message" }`, the recovery codes go too, the log has `authenticator_removed`, and the password alone signs in.
- An unconfirmed authenticator ([email code hook](#post-_keyring-testemail-code) with `unconfirmed`) isn't asked for, so the password alone signs in, and it's still the user's to rename and remove: `PATCH /user/authenticators/{id}` `{ "name" }` is `200` with the new `name`, and `DELETE /user/authenticators/{id}` `200` `authenticator-removed`, logged as `authenticator_removed`, and a second `DELETE` a `404`.
- Another user's authenticator is a `404` for `PATCH` and `DELETE`, each written as `access_refused`.
- The freeze: a user with an app and codes they've had for a while adds a passkey, and then removing the app is a `422` on `authenticator` with `frozen` `{ "reason": "new-authenticator", "until", "skip": [] }`, and so is renaming it. The new passkey can be removed.
- A user with an app and a passkey they've had for a while signs in with the passkey and adds a second app. Removing the first app is refused with `frozen.skip` `["passkey"]`. `POST /user/authenticators/passkey/proof-options` `{ "action": "remove", "target" }` answers `options` whose `allowCredentials` is that passkey. Its answer to options for another change is a `422` on `proof`; its answer to these, as `proof` `{ "factor": "passkey", "credential" }`, removes the app.
- Proof options from a factor with nothing established are a `422` on `proof`, and a `rename` without `name` a `422` on `name`.

### Email codes (`email-codes.test.ts`)

A user with a password and an emailed code ([email code hook](#post-_keyring-testemail-code)), whose codes the tests read from the [mail hook](#post-_keyring-testmail):

- The password answers `202` naming the challenge page, which shows `email-code`: `{ "factor": "email-code", "id", "name": "Email", "hint" }`, where `hint` is the address's first character, `•••@` and its domain, with `challenge` `{ "length": 8, "sent": false, "expiresAt": null }`. Showing the page sends nothing.
- `POST /login/challenge/email-code/send`: `200` `{ "status": "code-sent", "message" }`, and one email with an eight-digit code. The page then has `sent` `true` and `expiresAt` RFC 3339. The code signs in (`200` `authenticated`), after which renaming the authenticator answers it with a `lastUsedAt`; spaces and dashes in it are ignored. A wrong one is a `422` on `code`, and the sign in can go on.
- Sending again replaces the code: the old one is a `422`, the new one signs in, and then works no more, in another sign in too.
- A wrong code is a `422` on `code` with `reason` `invalid_proof`. The fifth is a `422` on `code`, `Too many wrong codes. Please start again.`, with `reason` `too_many_codes`, after which the right code, a minute on, is the same `422` (not the account's `429`), and the challenge page is the `422` naming `login`, also `too_many_codes`.
- An account is sent three codes in ten minutes, across sign ins: the fourth is a `429` `{ "message", "errors": { "code" }, "reason": "throttled" }`. A new sign in ten minutes on is sent one.
- Those three are for browsers nobody has signed in from. Browsers the user signed in from (with the password, before the emailed code was added) and then signed out of keep their device cookies, and once other browsers' sign ins have used up the account's three, they're still sent codes (`200`) and sign in with one. They share three of their own between them: a fourth from either is a `429`.
- Sending without a pending login: the `422` naming `login`. For `totp`, or for a user without an emailed code: `404`. Beside an authenticator app, the challenge page shows `totp` with no alternatives, and sending an emailed code is a `404`.
- Adding one for a password-only account takes no password: `POST /user/authenticators/email-code` answers `200` `{ "status": "enrollment-started", "message", "factor": "email-code", "enrollment": { "length": 8, "sent": true } }` and emails a code. A wrong code is a `422` on `code` (`That didn't work. Check it and try again.`); the right one is `200` `authenticator-added`, with `{ "factor": "email-code", "id", "name": "Email", "createdAt", "lastUsedAt": null, "hint" }` and no `recoveryCodes`, logged as `authenticator_added` without `recovery_codes_generated`. The next sign in asks for it.
- Five wrong codes stop the enrollment: the fifth, and beginning again, are a `422` on `code`, `Too many wrong codes. Please try again in 15 minutes.`, with `reason` `too_many_codes`, no new code sent, and five `enrollment_refused`.
- `DELETE /user/authenticators/{id}` removes it without the password (`200` `authenticator-removed`, logged), and the next sign in is the password alone.
- A step-up 16 minutes on asks for the password (`202`), then shows `email-code` on the confirm page with its `hint` and `sent` `false`; `POST /confirm/email-code/send` sends one, and it confirms (`200` `authenticated`).

### An emailed code's sign-in link (`sign-in-link.test.ts`)

A user with a password and an emailed code, signing in, sent a code:

- The email has the code, as `Your verification code is 12345678`, and a link to `/login/challenge/email-code/link?token=...`, saying the button only works in the browser where the sign in started. The email that adds the address as a sign-in method has the code and no link.
- Opened in another browser, the link answers `200` `{ "page": "sign-in-link", "props": { "code": null, "sameBrowser": false, "url": null, "expiresAt" } }`, `expiresAt` RFC 3339. The code posted from there to `POST /login/challenge/email-code/link` is the `422` naming `login`, and nothing was used up: typing the code where the sign in started signs in.
- Opened in the browser that started, the page has `code` (the code), `sameBrowser` `true` and `url` `/login/challenge/email-code/link`. Posting `{ code }` there signs in as typing it would (`200` `{ "status": "authenticated", "redirect", "alerts": [] }`), after which the link has ended: `code`, `url` and `expiresAt` `null`, `sameBrowser` `false`. A wrong code posted there is a `422` on `code`.
- A wrong code from its button is the `422` on `code` a typed one is, with `reason` `invalid_proof`.
- A newer code ends the link, and so does the browser starting to sign in again. A token Keyring didn't make opens the page with nothing on it.
- An Inertia visit to the link gets `auth/sign-in-link` with `Referrer-Policy: no-referrer`, and its button pressed with Inertia, once it signs in, is a `409` with `X-Inertia-Location` naming `/dashboard`.

### Registration (`registration.test.ts`)

- `GET /register`: `200` `{ "page": "register", "props": {} }`, and the login page's `canRegister` and `canResetPassword` are `true`.
- `POST /register` `{ "name", "email", "password", "password_confirmation" }` with fields missing: `422` on `name`, `email` and `password`. A password over 72 bytes: `422` on `password`.
- A new address: `200` `{ "status": "registration-received", "message", "page": "login", "redirect" }`, and nobody is signed in. The address is mailed a link to `/email/verify/{id}/{hash}?expires=...&signature=...` (`hash` the SHA-1 of the address, `signature` 64 hex characters), and its right password is refused with the `422` a wrong one gets.
- A taken address: the same answer. It's mailed a link to `/login` and no verification link, and its account is as it was. An address registered again before it's verified is mailed another verification link.
- The link opened signed out: `401` `{ "status": "sign-in-to-verify", "message", "page": "login", "redirect" }`. Signing in from that browser then works, and verifies the address, so any browser can sign in after. The link opened by another browser doesn't let this one sign in.

### Password resets (`password-reset.test.ts`)

- `GET /forgot-password`: `200` `{ "page": "forgot-password", "props": { "status": null } }`.
- `POST /forgot-password` `{ "email" }`: `200` `{ "status": "reset-link-sent", "message" }` for an address with an account, which is mailed a link to `/reset-password/{token}?email=...` (`token` 64 hex characters), and the same for one nobody has, which gets no email. Something that isn't an address: `422` on `email`.
- `GET /reset-password/{token}?email=...`: `200` `{ "page": "reset-password", "props": { "token", "email" } }`.
- `POST /reset-password` `{ "token", "email", "password", "password_confirmation" }` with the link's token: `200` `{ "status": "password-reset", "message", "page": "login", "redirect" }`. Every session is signed out (the `signed-out` `401`), nobody is signed in, the old password is refused and the new one works, and the link works once. The log has `password_reset` (`notice`, `meta` `{ "sign_in_locks_cleared": true }`), and the owner is mailed "Your password was changed".
- Another token, or an address nobody has: `422` on `email`, and the link still works. A new password the action refuses: `422` on `password`. Fields missing: `422` on `token`, `email` and `password`.

### Requiring a second factor (`enrollment.test.ts`)

- A user signed in with a password alone gets `403` `{ "status": "enroll-first", "message", "redirect": "/settings/security" }` from `GET /enrolled`, the app's `enrollment_url` as it's set, and a page visit is redirected there. Recovery codes and an emailed code don't count. A guest, and a user signed in with an authenticator app, get the page. The app isn't enough for `/enrolled/keys`, which asks for a phishing-resistant key.
- The routes for adding a sign-in method, the sessions list and signing out are let through.
- A page the browser navigated to (a page visit with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, or an Inertia visit) and was sent away from comes back as `continue` in the `authenticator-added` answer of the authenticator app added next, as a full URL with its query. A `fetch()`, a prefetch (`Sec-Purpose: prefetch;prerender`) and a visit without `Sec-Fetch-*` aren't remembered, and the answer has no `continue`.
- An emailed code added first answers no `continue`, as it isn't a second factor, and the app added after it does. An app answers none for `/enrolled/keys`.
- A page saved for one account isn't handed to the next to sign in on the browser.
- A browser impersonating a user without a second factor (an admin with an app, as the impersonation tests start one) gets `/enrolled`.

### Changing the password (`password-change.test.ts`)

- `PUT /user/password` `{ "current_password", "password", "password_confirmation" }`: `200` `{ "status": "password-updated", "message" }`. This browser stays signed in on a new session, a copy of its cookies is signed out, and every other browser gets the `signed-out` `401`. The old password is refused and the new one works. The log has `password_changed` (`notice`, no `meta`), and the owner is mailed "Your password was changed".
- The current password again: `422` on `password`, and this browser is still signed in.
- `sign_out_others: false` is taken, and this browser stays signed in. Whether the others do isn't part of the contract: the guards in Laravel for Rust and Laravel for Go sign out every session made before a password changed. Anything but a boolean: `422` on `sign_out_others`.
- A wrong or missing `current_password`: `422` on it, with `reason: "invalid_proof"` for a wrong one and no `reason` for a missing one. A new password the action refuses: `422` on `password`.
- More than 15 minutes after the last verification: the `423` naming the `confirm` page, and the change goes through once confirmed. A guest: `401`.
- A held user ([password hold hook](#post-_keyring-testpassword-hold)) gets `403` `{ "status": "change-password", "message", "redirect": "/settings/password" }` from `GET /user/sessions`, the app's `password_change_url` as it's set, can still sign out, and once the change goes through gets the list again. Changing back to the password the hold was placed over is a `422` on `password`.

After a hold, a page the browser navigated to (`GET /enrolled?tab=billing`, which the hold sends to `/settings/password`) comes back as the `redirect` of `200` `{ "status": "password-updated", "message", "redirect" }`, as a full URL with its query, and a page visit's change is redirected there. It's kept through a wrong current password. With nothing saved, or only a `fetch()` or a page of Keyring's own, the answer has no `redirect`.

### Removing the password (`password-removal.test.ts`)

- `DELETE /user/password` `{ "current_password" }`, from a user who signed in with an established passkey: `200` `{ "status": "password-removed", "message" }`. This browser stays signed in on a new session, a copy of its cookies and every other browser are signed out, the password is refused (`422`, `reason: "invalid_credentials"`), and the passkey still signs in. The log has `password_removed`, and the owner is mailed "Your password was removed".
- `sign_out_others: false` is taken, and this browser stays signed in. Whether the others do isn't part of the contract, as for a change. Anything but a boolean: `422` on `sign_out_others`.
- Again once it's gone: `404`, and `PUT /user/password` then sets a first one without `current_password`.
- A user whose password and an authenticator app are all they have, or whose password is all they have: `422` `{ "message", "errors": { "password" } }`, with no `reason`, and the log has `password_removal_refused`. The password still works.
- A passkey added now, not established: `422` on `password` with `frozen` `{ "reason": "new-authenticator", "until", "skip": [] }`.
- A wrong `current_password`: `422` on it with `reason: "invalid_proof"`; a missing one: `422` on it. More than 15 minutes after the last verification: the `423` naming `confirm`. A guest: `401`.

### An app without passwords (`passwordless/passwords-off.test.ts`)

In [passwordless mode](#passwordless-mode):

- `GET /login`'s props include `canResetPassword: false`, `canSignInWithPassword: false`, `canRegister: true` and `emailSignIn: { "length": 8, "sent": false, "expiresAt": null }`.
- `POST /login`, `GET` and `POST /forgot-password`, `GET /reset-password/{token}` and `POST /reset-password` are `404`, and so are `PUT` and `DELETE /user/password` for a user signed in with an emailed code, for that user more than 15 minutes later (rather than the `423`), and for a guest (rather than the `401`).

### Signing in with an emailed code (`passwordless/email-sign-in.test.ts`)

In [passwordless mode](#passwordless-mode):

- `POST /login/email-code/send` `{ "email" }` answers `200` `{ "status": "code-sent", "message" }` for an address with an account, however it's typed (spaces and case), and for one without, which is sent nothing. Without `email`: `422` on it. Afterwards the login page's `emailSignIn` is `{ "length": 8, "sent": true, "expiresAt" }` for either.
- `POST /login/email-code` `{ "code" }` with the newest code: `200` `{ "status": "authenticated", "redirect": "<base>/dashboard", "alerts": [] }`, signed in, and the log has `signed_in`. A wrong code, and any code for an address without an account or from another browser: `422` `{ "message", "errors": { "code" }, "reason": "invalid_credentials" }`, and a right code still works after a wrong one. An older code, once a newer one was sent: the same `422`.
- After five wrong guesses, with an account or without, the next is `422` `{ "message", "errors": { "email" }, "page": "login", "redirect": "<base>/login", "reason": "too_many_codes" }` and the one after the same with `reason: "expired"`, as is a code sent with nothing asked for, or one used once already.
- Asking again after the fifth wrong guess starts a new sign-in: with an account, the new code signs in within the same minute (the account's own sign-in limits don't count emailed codes), and without one, the next guess is the usual wrong-code `422` rather than `too_many_codes`.
- The code is checked for shape first: `POST /login/email-code` without a `code`, with nothing asked for, is `422` `{ "message", "errors": { "code" } }`, as is an empty one or one over 32 characters, and none of those counts as a guess.
- Three codes per address: the fourth ask is `429` on `email`, `reason: "throttled"`, with an account or without. Someone the app keeps out (`Banished`) gets the same `200` and nothing is sent.
- A user with an established authenticator app gets `202` `{ "status": "challenge", "page": "challenge" }`, the challenge page shows `totp`, and the app's code signs in. The code isn't a factor, so that session doesn't reach `GET /contract/aal2`. With an established passkey instead, the challenge shows `passkey`, and the passkey, user verified, makes that session reach it.
- The email's [sign-in link](#an-emailed-codes-sign-in-link-sign-in-linktestts) shows `sameBrowser: false` and no code anywhere else, and `sameBrowser: true`, the code and `url` `/login/challenge/email-code/link` in the browser that asked, where its button signs in.
- A code, and the link's button, asked for before the account moved to another address (`POST /user/email`, confirmed from both addresses): the wrong-code `422`, signed out, and no session recorded.
- More than 15 minutes later, `DELETE /user/sessions` is a `423`, the confirm page shows `email-code` (`authenticator.id` `null`, a `hint`), `POST /confirm/email-code/send` sends a code, and that code confirms.

### The last login method without passwords (`passwordless/last-login-method.test.ts`)

In [passwordless mode](#passwordless-mode):

- An email sign-in sets `last_login_method` to `email-code`, readable by scripts, and the login page gives `email-code` back as `lastLoginMethod`. A `password` cookie gives `null`, since the page offers no password.

### Registering without a password (`passwordless/registration.test.ts`)

In [passwordless mode](#passwordless-mode):

- `POST /register` with nothing: `422` on `name` and `email` only.
- `{ "name", "email" }` for a new address: the `registration-received` answer, signed out, and the verification email. An email sign-in then signs in, and `GET /email/verify` answers `{ "status": "email-verified", "justNow": false }`. Signed in that way, the user adds a passkey straight away, which then signs in alone.
- A taken address: the same answer, and the "already registered" email, with a link to `/login` and none to `/forgot-password`.
- Through the app's [sign-up routes](#what-a-contract-app-must-be), an account nobody has: `200` `{ "status": "signed-up", "user" }`, signed in, though every user has the emailed code. The same account again, from another browser: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`.

### Email sign-in beside a password (`email-sign-in/email-sign-in.test.ts`)

In [email sign-in mode](#email-sign-in-mode):

- `GET /login`'s props include `canResetPassword: true`, `canSignInWithPassword: true` and `emailSignIn: { "length": 8, "sent": false, "expiresAt": null }`.
- A user with a password signs in with an emailed code (`POST /login/email-code/send`, then `POST /login/email-code`), and with the email's [sign-in link](#an-emailed-codes-sign-in-link-sign-in-linktestts) in the browser that asked: `200` `{ "status": "authenticated", "redirect": "<base>/dashboard", "alerts": [] }` either way.
- The password still signs in, before an email sign-in and after one, with no emailed step after it (`200`, and no email with a code is sent), for a user who has an established `email-code` authenticator stored, as an app with the extra step would have saved one ([email code hook](#post-_keyring-testemail-code)): while codes sign in, that row is left aside. A wrong password is still the `422` `invalid_credentials` on `email`.
- For a user with that row and an established authenticator app, the password is `202` with the challenge page showing `totp` and no `alternatives`, and `POST /login/challenge/email-code/send` is a `404`. `POST /user/authenticators/email-code` is a `404`.
- An email sign-in alone, as a password alone, gets `403` `enroll-first` from `GET /contract/aal2`.
- The code is never a factor. With an established authenticator app, an email sign-in is `202` with the challenge page showing `totp`, and the app's code is another `202` with it showing `password`, signed out still: the code and the app are one factor, so the default policy asks for the password too, and the password then signs in, reaching `GET /contract/aal2`. A `Wary` user with an authenticator app, whom the policy asks for one factor, signs in with the code alone, `200`, and that session gets `423` with `page: "confirm"` from `GET /contract/aal2`.
- An account registered with a password and not yet verified gets the same `200` from `POST /login/email-code/send` and is sent no code (only the verification link), and a code is the usual wrong-code `422`.
- Through the app's [sign-up routes](#what-a-contract-app-must-be), an account nobody has: `200` `{ "status": "signed-up", "user" }`, signed in, as without email sign-in, though every user has the emailed code. The same account again, from another browser: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`.

### The last login method beside a password (`email-sign-in/last-login-method.test.ts`)

In [email sign-in mode](#email-sign-in-mode):

- An email sign-in sets `last_login_method` to `email-code`, readable by scripts, and a password one, in the same browser after signing out, to `password`. The login page gives either back as `lastLoginMethod`.

### Who may have a password (`email-sign-in/passwords-allowed.test.ts`)

In [email sign-in mode](#email-sign-in-mode), for a user whose name starts with `Keyless`, whom the app's [password rule](#what-a-contract-app-must-be) gives no password, and the [name hook](#post-_keyring-testname) to turn it off and on:

- `POST /login` with the stored password is the wrong-password `422` (`invalid_credentials` on `email`), signed out. The user signs in with an emailed code instead.
- Renamed without `Keyless`, the stored password signs in again; renamed back, it's refused again.
- `PUT /user/password`, with the current password or without, and `DELETE /user/password` are `404`, for a session the user started by email, and for one they started with the password before they were renamed, which stays signed in. Renamed back, `PUT /user/password` changes it (`200`).
- `POST /forgot-password` for a `Keyless` user who has never been sent a link answers `200` `{ "status": "reset-link-sent", "message" }` and sends nothing.
- A link sent before a user was renamed `Keyless` is refused with `422` on `email`. Renamed back, the old password still signs in.
- The [password hold hook](#post-_keyring-testpassword-hold) answers `"held": false`, and `true` once they're renamed back.

### A password hold without a second factor (`password-hold-enrollment.test.ts`)

A held user ([password hold hook](#post-_keyring-testpassword-hold)) with a password alone, on the settings pages behind the enrollment middleware:

- `GET /settings/security` is the hold's `403` `change-password`, and a page visit is redirected to `/settings/password`. `GET /settings/password` is `200`, for a JSON request and a page visit alike, rather than the enrollment middleware sending it back to `/settings/security`. Other pages behind it, such as `/enrolled`, are still held.
- Once the change goes through, `GET /settings/password` is the `403` `enroll-first` naming `/settings/security`, a page visit is redirected there, and `GET /settings/security` is `200`.

### Email verification (`email-verification.test.ts`)

- For a verified user, `GET /email/verify` and `POST /email/verification-notification` answer `200` `{ "status": "email-verified", "message", "justNow": false, "redirect" }`. The seventh `POST /email/verification-notification` in a minute is a `429` `{ "message", "reason": "throttled" }`, logged as `rate_limited` (`meta` `{ "limiter": "keyring", "route": "verification.send" }`).
- The emailed link, opened by its owner once verified: the same, with `justNow` `false`. Its page's button, `POST` to the link's path with `{ "expires", "signature" }`: `justNow` `true`.
- The link with another signature, opened or posted, or opened after it ran out (an hour): `403`. Opened by another user: `403`, logged as `access_refused` (`meta` `{ "resource": "email_verification" }`).

### Email changes (`email-changes.test.ts`)

Read through the [mail hook](#post-_keyring-testmail): the new address gets "Confirm your new email address", the current one "Your email address is being changed", and a taken one "Someone tried to use your email address", each with its links as full URLs on the app.

- `POST /user/email` `{ "email" }`: `200` `{ "status": "email-change-requested", "message" }`, for a free address and a taken one alike. `GET /user/email` then answers `{ "pending": { "email", "confirmed": false, "needsCurrentConfirmation", "expiresAt" } }` (`expiresAt` RFC 3339), or `{ "pending": null }`. Something that isn't an address is a `422` on `email`; the sixth request in an hour from one account is a `429` on `email` with `reason` `throttled`. More than 15 minutes after the last verification it's the `423` naming the `confirm` page, and a guest gets a `401`.
- The new address is mailed one link, `/email-changes/{id}/confirm/{token}` (`id` a 26-character lowercase ULID). The current address is mailed `/email-changes/{id}/revert/{token}`, and its own `/confirm/` link. What can stand in for that one is in [`account-changes.test.ts`](#changes-a-session-alone-cant-make-account-changestestts).
- Opening a link (`GET`) answers `{ "page": "email-change", "props": { "action": "confirm" | "revert", "url", "token" } }` and changes nothing. `POST` to `url` `{ "token" }` acts. A confirm answers `email-change-confirmed` while the other address still has to (`page` `login` for a browser that isn't signed in), then `email-changed`: the new address signs in, the old one doesn't, the signed-in browser carries on on a new session (a copy of its cookies is signed out), every other session gets the `401`, both addresses are mailed "Your email address was changed", and the log has `email_change_requested` and `email_changed`. A sign in that was waiting for its second factor is over (the challenge page is the `422` naming `login`).
- The revert link: `email-change-reverted` naming the `forgot-password` page. The old address is back, every session is signed out, an authenticator app the account had for a month stays, the log has `email_change_reverted` (`warning`), both addresses are mailed "Your email address change was undone", and the link works once (then `email-change-invalid` naming `login`).
- While the change can be undone, registering with the old address is answered as a taken one: "You already have an account", and no verification link.
- A taken address: the same answer and pending change; the address is mailed "Someone tried to use your email address" with no link, and the current address its notice.
- A wrong token: `200` `email-change-invalid` naming `login`, logged as `link_refused` (`meta` `{ "link": "email_change_confirm", "reason": "token" }`), and the right one still works. A change that doesn't exist: `404`, for the page and both posts.
- `DELETE /user/email`: `200` `{ "status": "email-change-cancelled", "message" }`, and a `423` without a verification from the last 15 minutes, as for ending a session (the sequences have that one); `pending` is `null`, and the confirm link answers `email-change-invalid`. Changing the password cancels it too.
- Someone [impersonating](#impersonation-impersonationtestts) the user: `POST` and `DELETE /user/email` are the `403` `{ "status": "impersonating", "message" }`, and `GET /user/email` still answers.

### Single sign-on (`sso.test.ts`)

Against the [fake identity provider](#the-fake-identity-provider), as `contract`.

- `GET /login` lists it in `providers`, with the [posting one](#the-fake-identity-provider) and the [stand-in for Apple](#the-stand-in-for-apple): `[{ "name": "contract", "label": "Contract", "url" }, { "name": "contract-post", "label": "Contract (post)", "url" }, { "name": "contract-apple", "label": "Apple", "url" }]`, each `url` being `/auth/{name}/redirect`. A provider that isn't configured is a `404` there and at `/auth/{provider}/callback`. A provider that sends the user back with a `GET`, as `contract` does, takes no `POST` at its callback: `POST /auth/contract/callback` is a `404`. A provider that isn't configured has no `POST` route there at all, so `POST /auth/nobody/callback` is a `405`, and an app's own `POST` route under `/auth/{name}/` for a name that isn't configured is left to answer. That route is where a provider that posts back sends the user: see below.
- `GET /auth/contract/redirect`, for JSON: `200` `{ "url" }`, the provider's authorization endpoint with `response_type=code`, the client ID, `redirect_uri` `/auth/contract/callback` on the server, `openid` among the scopes, a 43-character `state`, `nonce` and `code_challenge` (`S256`), and `claims` `{"id_token":{"auth_time":{"essential":true}}}` (its sign ins count from when the user signed in there), with no `max_age`.
- The callback, `GET /auth/contract/callback?code&state&iss`, for an account a user linked: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`, signed in, logged as `signed_in` with `meta` `{ "factors": ["sso"] }`. For a user with an authenticator app: `202` `{ "status": "challenge", "page": "challenge", "redirect" }`, and the challenge page asks for the code. For an account nobody linked: `422` on `email` with `reason` `invalid_credentials`, as a wrong password.
- `?remember=1` on the redirect remembers the sign in its callback finishes: the `remembered_session` cookie, and the session listed as `remembered`. Without it, neither.
- The user said no at the provider: `200` `{ "status": "sso-cancelled", "message", "page": "login", "redirect" }` (the login page), nobody signed in.
- A callback with another browser's state, or none, is a `422` on `email`. A state works once: the same callback again is a `422` on `provider` for the browser it signed in (signed in, a state it doesn't have fails at once), and a `422` from a fresh browser.
- Linking, `POST /user/authenticators/sso` `{ "provider": "contract", "password" }`, signed in: for a user without a second factor, a missing or wrong `password` is a `422` on `password`. Otherwise `200` `{ "status": "enrollment-started", "message", "factor": "sso", "enrollment": { "provider": "contract", "url" } }`. The provider's callback then answers `200` `{ "status": "authenticator-added", "message", "redirect", "authenticator": { "factor": "sso", "id", "name": "Contract (address)", "createdAt", "lastUsedAt": null, "provider": "contract", "email" } }`, logged as `authenticator_added`. An account linked to someone else: `422` on `provider`. The same account again: `200` `authenticator-updated` with the address the provider has now. Said no at the provider: `200` `sso-cancelled`.
- A user with a link adds a passkey: `POST /user/authenticators/passkey` answers `200`, and `excludeCredentials` lists only their keys, never the link, which has a credential ID too. Empty for the first passkey, and that passkey for the next.
- Confirming: a user who signed in through their link 16 minutes ago gets the `423` from `DELETE /user/sessions`. `GET /confirm/sso` shows the link (`authenticator` with `provider`), with `challenge` `{ "provider": "contract", "label": "Contract", "url" }`. That `url`, for JSON, answers `200` `{ "url" }`, asking the provider for a new sign in (`max_age=0`, `prompt=login`) as the address the link has (`login_hint`). Back from it, the callback answers `200` `{ "status": "authenticated", "redirect" }`, and the sessions can be ended. An `auth_time` from an hour ago, or another account at the provider, is a `422` on `email`, and the `423` stays.

### A provider that posts the user back (`sso-form-post.test.ts`)

Against the fake identity provider as `contract-post`, which posts the user back (`response_mode=form_post`), as Apple does.

- `GET /auth/contract-post/redirect`, for JSON: `200` `{ "url" }` with `response_mode=form_post`, and a cookie named `sso_binding_` and 16 lowercase hex digits (`__Secure-` before it over HTTPS): `HttpOnly`, `Secure`, `SameSite=None`, `Path=/auth/contract-post/callback`, no `Domain`.
- The provider's `POST /auth/contract-post/callback`, form-encoded, from a browser with only that cookie, no session and no XSRF token: `303` to `/auth/contract-post/callback?resume=` and a 43-character key, setting no cookie. `GET` that, from the browser that started it, for an account a user linked: `200` `{ "status": "authenticated" }`, signed in, and the binding cookie removed.
- The `POST` without the cookie, or with another browser's: `303` to `/auth/contract-post/callback` with nothing, which the browser then gets a `422` from. The same state posted twice: the second is that `303` too.
- The key from another browser with the binding cookie copied but not the session: `422`. A `code` and `state` sent straight to the `GET` callback: `422`.
- A link that's no longer fresh when the provider posts back: the key's `GET` is the `423`, and after `POST /confirm/password` the same `GET` answers `200` `authenticator-added`.

### Sign in with Apple (`sso-apple.test.ts`)

Against the [stand-in for Apple](#the-stand-in-for-apple) as `contract-apple`, with each implementation's own `apple` driver.

- `GET /auth/contract-apple/redirect`, for JSON: `200` `{ "url" }` with `response_mode=form_post`, `scope` `name email`, a `nonce`, and no `code_challenge` or `login_hint`.
- Linking and signing in through the `POST` and the key, as for `contract-post`. The code is exchanged with a client secret signed afresh for it and no PKCE verifier. A `user` posted beside the code links as any other callback. An ID token without an address links with `email` `null`, and the link signs in by its subject alone.
- The key's `GET` 61 seconds after the `POST`, from the browser that started it: `422`, nobody signed in.
- `POST /auth/contract-apple/notifications`, from a client with no cookies, `{ "payload" }`:
  - `consent-revoked` for a linked account: `200` `{}`, setting no cookie. The user is signed out everywhere, and the link stays: signing in with Apple again works.
  - `account-delete`: `200` `{}`, the user signed out everywhere, and the link gone: signing in with Apple again is a `422`.
  - The same notification again, after the user signed back in: `200` `{}`, and they stay signed in.
  - One whose event time is zero or an hour before the link was made: `200`, and the user stays signed in.
  - A `consent-revoked` or `account-delete` that happened more than a minute before the latest Apple grant returns `200` and `{}` without cookies. It ends only sessions that began more than a minute before the event. The newer session and link still work.
  - For another audience: `400`. For `com.keyring.contract`, the notification audience: `200`, acted on.
  - Signed with a key the stand-in didn't publish, a `payload` that isn't a JWT, or no `payload`: `400`, setting no cookie.
  - Naming a key ID the stand-in doesn't publish while its keys answer `503`: `503`, and nothing acted on. The same again within the minute, when the keys aren't read again for it: `503` too, so a second run of the suite within a minute passes.

### Signing in from the app's own routes (`own-sign-in.test.ts`)

Through the app's sign-up routes, against the [fake identity provider](#the-fake-identity-provider).

- An account nobody has: `200` `{ "status": "signed-up", "user" }`, signed in, logged as `signed_in` with `meta` `{ "factors": ["sso"] }`. The sign up counts as a fresh verification, so `POST /user/authenticators/totp` answers `200` `enrollment-started` straight away.
- The same account again, from another browser: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`, signed in, logged as `signed_in` with `{ "factors": ["sso"] }`. With an authenticator app the account has had for 30 days: `202` `{ "status": "challenge", "page": "challenge", "redirect" }`, and the code signs them in.
- From New York with `impossible_travel,new_country` in the [signals header](#the-signals-header), after signing up from London: `422` on `email` (`These credentials do not match our records.`), logged as `risk_denied`, and the London browser stays signed in.
- `?remember=1` remembers the sign up and a later sign in alike: the `remembered_session` cookie, and the session listed as `remembered`. Without it, neither.

### A primary factor of the app's own (`primary-factors.test.ts`)

With the app's own `partner` factor and the [partner-token hook](#post-_keyring-testpartner-token).

- `POST /login/partner` `{ "token" }`: `200` `{ "status": "authenticated", "redirect", "alerts": [] }`, signed in, logged as `signed_in` with `meta` `{ "factors": ["partner"] }`.
- A token nobody issued, or one already used: `422` on `token` (`These credentials do not match our records.`) with `reason` `invalid_credentials`, as a wrong password is refused. No `token`: `422` on `token` (`The token field is required.`), with no `reason`.
- For a user with an authenticator app: `202` `{ "status": "challenge", "page": "challenge", "redirect" }`, the challenge page asks for the code, and the code signs them in, logged with `{ "factors": ["partner", "totp"] }`.
- `POST /contract/partner/callback`, the app's own route, answers the same as `POST /login/partner`: a `422` on `token` for a wrong one, and signed in with a right one.
- `POST /login/{factor}` is a `404` for a factor that can't start a sign in or that the app doesn't have (`unknown`, `totp`, `recovery`, `security-key`, `email-code`, `text`), and `GET /login/{factor}/options` for one that doesn't name its own user (`unknown`, `password`, `partner`, `totp`).

### Impersonation (`impersonation.test.ts`)

Someone whose name starts with `Admin` may impersonate anyone whose name doesn't, in both apps (see the [users hook](#post-_keyring-testusers)).

- `POST /impersonate/{id}`, from an admin who signed in with a password and an authenticator app: `200` `{ "status": "impersonation-started", "message", "redirect" }` with `Clear-Site-Data: "storage"`, on a new session. The browser is the user now: its sessions list is the user's, its own entry `{ "name": null, "ip": null, "device": null, "remembered": false, "current": true, "impersonated": true, "impersonator": { "name": "Admin Ada" }, ... }`. The user sees it in their own list beside their sessions. Nothing of the user's sign in is logged.
- An ID nobody has (`999999999`, or `abc`), another admin, and the admin themselves are each a `403` `{ "status": "impersonation-refused", "message" }`, the same for all, logged on the admin as `impersonation_refused` (`warning`, `meta` `{ "reason", "user" }`, with `not_found`, `not_allowed` or `self`). So is someone the app doesn't let impersonate.
- An admin with a password alone: `403` `enroll-first`. One whose two factors are 16 minutes old: `423` naming the confirm page. A `GET` isn't a route.
- The start is logged on both accounts as `impersonation_started` (`notice`, `meta` `{ "impersonator", "user", "role" }`, the IDs as strings): the admin's with `127.0.0.1` and their browser, the user's with neither.
- While impersonating, `PUT /user/password`, `DELETE /user/sessions`, `POST /user/authenticators/totp`, `GET /confirm`, `POST /confirm/password`, `POST /email/verification-notification` and another `POST /impersonate/{id}` are each a `403` `{ "status": "impersonating", "message" }`. The sessions and devices lists still answer.
- `DELETE /impersonate` (or `POST`): `200` `{ "status": "impersonation-ended", "message", "redirect" }` with `Clear-Site-Data: "storage"`, back in the admin's session on a new session ID, and the impersonated session has ended. A second stop is a `409` `{ "status": "not-impersonating", "message", "redirect" }`, still signed in. Back, the admin proves their second factor again before another start (`423`). Logged on both as `impersonation_ended` (`meta` adding `"reason": "stopped"`, `"returned": true`), the user's without an address.
- An admin who ticked "remember me" keeps their `remembered_session` cookie through the start, and gets a new one naming their session's new record on the way back, still listed `remembered`.
- After `impersonation.lifetime` (an hour), the next request is a `409` `impersonation-ended` with `Clear-Site-Data: "storage"`, back as the admin (`reason` `expired`). The user ending the session from their own list does the same (`revoked`), and so does the user changing their password from their own browser (`PUT /user/password`). The admin's own session ended meanwhile, by signing out everywhere else elsewhere: the `signed-out` `401` instead, with `Clear-Site-Data: "cache", "storage"`, signed out (`impersonator_session_ended`, `returned` `false`).
- `POST /logout` while impersonating: `204`, signed out, and the admin's own session has ended too. Logged as `impersonation_ended` with `signed_out` on both accounts, and `signed_out` on the user's without an address.

### The last login method (`last-login-method.test.ts`)

- A password sign in sets `last_login_method` to `password`: readable by scripts, `SameSite=Lax`, `Max-Age` 30 days, and not encrypted. A sign in through the [fake identity provider](#the-fake-identity-provider) sets `sso:contract`, URL-encoded as a cookie's value is. Linking an account there sets nothing.
- A password followed by an authenticator app sets nothing on the `202`, and `password` once the code is proved. A wrong password sets nothing.
- A user the app says no for (`Private Pat`) gets nothing set, and the cookie their browser held is taken back. A step-up, linking an account, and an admin starting to impersonate someone set nothing either.
- Over HTTPS only the prefixed cookie is read, which the suite can't reach, as every contract app serves plain HTTP: each port's own tests cover it.
- `GET /login`'s `lastLoginMethod` is the cookie's method when the page offers it (`password`, `passkey`, `sso:contract`), and `null` for none, or for one it doesn't offer (`nope`, `totp`, `sso`, `sso:`, `sso:gone`, markup).

### Pages and answers for a browser (`pages.test.ts`)

A page visit, a form posted without JSON, or an Inertia visit, which the suite reads through the page object an Inertia visit gets:

- An Inertia visit to `/login`: `200` with `X-Inertia: true`, the component `auth/login`, the `url` `/login`, and the props a JSON client gets, with `errors` `{}`.
- A form posted without JSON with a wrong password, and an Inertia form the same: a `302` back to the `Referer` (`/login`), and the next Inertia visit to `/login` has the error in `errors.email`.
- A lockout (a sixth try): a `302` back with the error on `email`, where a JSON client gets a `429`.
- `POST /forgot-password`: a `302` back, and the page's `status` prop is the message.
- A sign in: a `302` to where a JSON client's `redirect` says. One that needs another factor: a `302` to `/login/challenge`, whose page is `auth/challenge`. A wrong code from an Inertia visit with no `Referer` goes back to the challenge page, which noted itself as the page to go back to, with the error on `code`, and a right one goes on, signed in.
- A stale verification at `DELETE /user/sessions` from a page visit: a `302` to `/confirm` (`auth/confirm`), and once confirmed from an Inertia visit, a `302` back to the page the `Referer` named.
- `POST /logout`: a `302` to the site's root, with `Clear-Site-Data: "cache", "storage"`.
- An Inertia visit that asks for JSON (`Accept: application/json`) is told a lockout as JSON, with its `429` and `reason` `throttled`.
- A page visit whose session ended (another browser signed it out): a `302` to `/login`, and the next JSON sign in's `redirect` is that page. A JSON request whose session ended with no `Referer` and no page visited: the next sign in's `redirect` is the site's root. One with a `Referer` on another site: `home`.
- The pages emailed links open (a reset link, a verification link, an email change's two links and "this wasn't me") are sent with `Referrer-Policy: no-referrer`, and Keyring's other pages with `same-origin`.
- An Inertia form on a reset link's page: refused, a `302` back to the link; done, a `409` with `X-Inertia-Location` naming `/login`, so the next page loads in full.

### What the app decides (`policies.test.ts`)

The contract app's [policy closure, pipeline step, sign-in rule and routes](#what-a-contract-app-must-be):

- A `Trusting` user with an authenticator app, who trusted a browser: the password alone signs in on that browser (`200`), and another browser still gets the `202` challenge. Anyone else is still asked for their second factor on a browser they trusted.
- A `Wary` user with an authenticator app: the password alone signs in (`200`), and with the `new_device` signal, whose score Keyring's own response lets through, the policy closure reads the risk and asks for the second factor (`202`).
- A `Blocked` user's right password: `422` with the wrong-password message on `email`, signed out. Anyone else signs in.
- A `Banished` user's right password: `422`, the same answer a wrong password gets, signed out. Anyone else signs in.
- `GET /contract/aal2`: a guest `401`; a session that proved a password and a code `200` `{ "reached": true }`; a user with only a password `403` `{ "status": "enroll-first" }`; a `Trusting` user signed in with the password alone on their trusted browser `423` `{ "page": "confirm" }`.
- `GET /contract/aal2-device-bound`: a session that proved a password and a code, with no key, `403` `enroll-first`.

### The rules for a new password (`password-rules.test.ts`)

- `POST /register` with a five-character password and a different confirmation: `422` with `errors.password` `["The password field confirmation does not match.", "The password field must be at least 15 characters."]`, in that order, and the `message` the first with `(and 1 more error)`.
- One of the most common passwords, in capitals (`1QAZ2WSX3EDC4RFV`): only `That password is too common. Choose another.` One made up of the name and address given (`jordan-rivers-2026` for Jordan Rivers): only the message that it can't be made up of the user's name, address or the site's name. A passphrase with the name in it passes.
- `PUT /user/password` with a password made of the user's own name: the same message. One of 130 characters: both the `must not be greater than 128 characters` message and bcrypt's 72-byte one. A user with no second factor is refused a ten-character password for 15 characters; one with an authenticator app may have it.

### Pages that also serve guests (`guest-pages.test.ts`)

- A page visit to `GET /welcome?from=email` whose session ended (another browser signed it out): a `302` to the same URL, query string kept, with `Clear-Site-Data: "cache", "storage"`. The page then answers `{ "user": null, "status": "signed-out" }`, and without the status the time after. No intended URL is saved: the next sign in's `redirect` is `home`.
- An Inertia visit: a `409` with `X-Inertia-Location` naming the page. A JSON request: the `signed-out` `401`. A page visit to a page not listed (`/user/sessions`): a `302` to `/login`.
- A page listed by a pattern (`/docs/install`) does the same. So does a session signed out by a new password chosen in another browser.
- An impersonation whose admin's own session ended meanwhile signs out the same way at `/welcome`: a `302` back to it, then a guest.

### Logout (`logout.test.ts`)

- `POST /logout`: `204`, no body. The browser is signed out, on a new session, and a copy of its old cookies is signed out too. Other browsers stay signed in.
- A guest: `401` `{ "message" }`.

### The app's own sign-out (`own-sign-out.test.ts`)

- `POST /contract/logout`, which signs out past Keyring: `204`, the browser signed out, and its session's record ended as `logged_out`, so another browser's sessions list no longer shows it. Nothing is logged: `signed_out` is Keyring's own sign-out's.
- The same while impersonating: the user's impersonated session ends as `logged_out`, the admin's own parked one as `impersonation_ended`, and `impersonation_ended` with `signed_out` is logged on both accounts.

### Bearer tokens (`bearer-tokens.test.ts`)

Every request sends `Keyring-Session: bearer`, and `Authorization: Bearer <token>` once it has one.

- The first answer has a token in `Keyring-Session-Token`, with `Cache-Control: no-store`, and sets neither the session cookie nor `XSRF-TOKEN`. While the session keeps its ID, answers carry no token.
- A sign in that completes gives a new token, which is signed in. A second factor's challenge goes through over bearer with no XSRF token. "Remember me" ticked sets no cookie with `remember` in its name.
- A token in the query string (`?token=`, `?access_token=`) is never read: the request is a guest's. A token that isn't the app's, sent with `Keyring-Session: bearer`, is a new session, with a new token.
- An `Authorization: Bearer` header that holds no token of the app's (garbage, a Sanctum token, a JWT, a tampered token), sent from a signed-in cookie browser without `Keyring-Session: bearer`, leaves the request to its cookies: `200`, no token, and still signed in. Its `POST /logout` with no XSRF token is a CSRF failure, and with one a `204` that signs the cookie session out. With `Keyring-Session: bearer` too, it's a new guest session's `401` with a token, setting no session cookie, and the cookie session stays signed in. A token of the app's whose session was signed out elsewhere, sent with someone else's signed-in cookie, is still the `signed-out` `401`, with a new token and no session cookie.
- The scheme is read in any case, so `Authorization: bearer <token>` is signed in. So is a request with the token and no `Keyring-Session` header, whose answer sets neither the session cookie nor `XSRF-TOKEN`.
- A cookie session sent alongside a token is ignored, and so is one sent with `Keyring-Session: bearer` alone. So are "remember me" cookies sent with `Keyring-Session: bearer`: the request is a guest's `401`, with a token, and its answer sets no cookie with `remember` in its name.
- `GET /user/sessions` lists the bearer session beside the cookie ones, current to its client.
- `POST /logout` is a `204` with a new guest token, and the old token is a guest's. Signing out everywhere else from a cookie session, or revoking the bearer session from its list, makes the token's next request the `signed-out` `401`, which carries a new guest token. A rotation (`PUT /user/password`) and a step-up (`POST /confirm/password`) each give a new token and sign out a copy of the old one. `DELETE /user/sessions` from the bearer client gives it a new token, still signed in, and signs the cookie session out.
- `POST /impersonate/{user}` over bearer is a `403` `{ "status": "impersonation-refused" }`, logged as `impersonation_refused` with `meta.reason` `bearer`. It's refused before any step-up: a session whose two factors are more than 15 minutes old, or that signed in with a password alone, gets the same `403` rather than the `423` or `enroll-first` a cookie session gets first.

### Who can change an account (`sequences.test.ts`)

`sequences.json` has accounts, and what their owner and somebody else do to each, step by step. A test is one of them, and checks whether each step works:

- `account` is what it begins with. Its methods are thirty days old unless it says otherwise, and `a new account` is five minutes old. The owner has just signed in.
- `intruder` is the one thing that somebody else has.
- `steps` are what each means to do, with whether it works. Confirming it's them isn't a step: whoever is asked to does so with what they have.
- `needs` is there when it takes something that not every app has: `another address` (`/user/email`), `no password` (`DELETE /user/password`), `signing in by mail` ([email sign-in mode](#email-sign-in-mode)), `a password from support` ([the hook](#post-_keyring-testsupport)) or `other providers` (the [provider header](#the-provider-header)). One that needs what the app doesn't have is skipped, and says so.

The ones with a name are about one thing each, and the samples are random.

Three need signing in by mail, so the usual app skips them, and an app in email sign-in mode runs only those: there, an account has one more way in, and some steps of the others go differently. `bin/run-php` does both.

What each step comes to:

- A change (adding, renaming or removing a sign-in method, the password, the address) takes what the account counts on, proved in the last 15 minutes. That's what it has had for a week, what was added with the password typed while that was all that guarded it, and for a younger account what it began with. Anything newer signs in, and confirms nothing by itself.
- Ending other sessions and devices, and taking off something new, takes the same without anything new beside it, and a sign in through a provider that never says when will do.

### Changes a session alone can't make (`account-changes.test.ts`)

- `POST /user/email` leaves `needsCurrentConfirmation` `true`, also for a session that proved a password and an authenticator app. With `proof` `{ "factor": "passkey", "credential" }`, answering the options of `POST /user/authenticators/passkey/proof-options` `{ "action": "email", "target": "<the new address>" }` with a passkey the account has had for a while, it's `false`: the new address alone confirms, and the current one only gets the link to undo it. A proof for another address, or a code from an app, is a `422` on `proof`.
- `DELETE /user/password` while something new settles in is a `422` with `frozen.skip` `["passkey"]` for a user with an old passkey, and `200` with its `proof` for `{ "action": "remove", "target": "password" }`. It takes no `current_password` for a password that was set without typing the one before it, and nor does `PUT /user/password`.
- A reset link still works after the password changed, over the new one, and only once.
- Taking the last second factor off with a password that's too short to stand alone: fine where the account didn't count on what goes, once it's typed right.
- A new password of 10 characters: fine in a reset where a second factor stays, also when a newer passkey goes with it, and a `422` on `password` in a change where the only second factor is one the account doesn't count on yet.
- `GET /confirm`, where what was proved is enough by then, as what the page still waited for is off the account: `200`, and it asks from the start again.
- A user whose only sign-in method is at a provider that never says when: `POST /user/authenticators/totp` is a `403` `{ "status": "cannot-confirm", "message" }`, and `DELETE /user/sessions` is `200`.

## Details an Implementation Must Match

What the PHP package does that's easy to get wrong:

- **CSRF.** The `XSRF-TOKEN` cookie holds an encrypted copy of the token, and the header carries that value back. An implementation can put anything in the cookie, as long as sending the cookie's value back in `X-XSRF-TOKEN` passes and anything else is a CSRF failure (a `419`, or a `403` with `X-CSRF-Error: token-mismatch`). Echoing isn't enough: the token must belong to the session, so another browser's token, sent as both cookie and header, is one too. The cookie is set on every answer from Keyring's routes, a JSON page's included.
- **Cookies.** Over plain HTTP the PHP app sets `laravel_session` and `XSRF-TOKEN`, and after a sign in `known_device` (and `remembered_session` with "remember me"), all `Path=/` and `SameSite=Lax`, with `HttpOnly` on all but `XSRF-TOKEN`. A sign in, a confirm and a sign out each move the browser to a new session, and a copy of the old cookies is signed out. The suite checks it that way, not by comparing cookie values: Laravel encrypts the session cookie again on every response, so its value changes anyway.
- **Signing out.** `POST /logout` answers `204` with `Clear-Site-Data: "cache", "storage"`, and sets a new session and `XSRF-TOKEN` for the guest that's left.
- **Session locking.** The routes that read and then write Keyring's session state take a lock on the session, so two requests with one session ID run one after the other: `POST /login`, `GET /login/passkey/options`, `POST /login/passkey`, every challenge and confirm route, `DELETE /user/sessions`, `DELETE /user/devices`, `PUT /user/password`, `POST /email-changes/{change}/confirm`, and `POST /user/authenticators/{factor}`, its `/confirm`, and `PATCH` and `DELETE /user/authenticators/{authenticator}`, and single sign-on's redirects and callback, and starting and stopping an impersonation (`POST /impersonate/{user}`, `POST` and `DELETE /impersonate`). `POST /logout` and the proof options don't. The lock is held for 10 seconds at most, and a request waits up to 10 seconds for it, trying again every 50 milliseconds (11 seconds in Go and Rust, whose database cache stores round a lock's expiry up to `DB_TIME_PRECISION`, and every 250 milliseconds in Go). One that waits the full time fails with a `500`: in Laravel, `LockTimeoutException` goes unrendered, and the Rust crate answers its own lock timeout with a server error to match, rather than Laravel for Rust's `423`, which a client would read as a step-up. The suite sends one request at a time, so it doesn't check this yet.
- **Empty objects.** The challenge page's `challenge` prop is `[]` for a factor with nothing to send, such as `totp` or `password`, since PHP writes an empty array that way. Clients don't read it for those factors.
- **Emailed codes.** Codes, their guesses and the codes already used are kept on the server, in the cache, never in the session, so a copy of an earlier session gets no new guesses and can't bring a replaced code back. A sign in's are kept by its attempt's ID, an enrollment's by the user. Both implementations use the same keys and JSON as the PHP package's `SentCodes` (`keyring:sent:`, `keyring:spent:` and `keyring:guesses:` with the owner's SHA-1), each cache encoding the value its own way, and hash each code with HMAC-SHA256 keyed with HKDF-SHA256 of the `APP_KEY` and `keyring:one-time-codes`, over `email-code|` and the code.
- **Redirects.** The `redirect` in answers is an absolute URL on the server, such as `http://localhost:8765/dashboard` after a sign in. After a confirm for a JSON request, the PHP app answers `APP_URL` itself. The suite only checks that there is one: a headless client goes by `page` and its own routes.
- **Guests only.** `GET /login` and the other guest routes answer a signed-in browser with a `302` redirect, a JSON request too. The suite doesn't rely on it.
- **Timestamps.** `signedInAt`, `lastActiveAt`, `expiresAt` (sessions) and `expiresAt` (the challenge page) are RFC 3339 strings, such as `2026-01-02T03:04:05+00:00`, and the suite checks they parse as such.
- **Session handles.** A session's `id` in the list is the PHP package's handle: HMAC-SHA256, in hex, of the ID of the record the session started on, keyed with HKDF-SHA256 of the `APP_KEY` and `keyring:session-handles`. The record's own ID, 40 random characters, never leaves the server.
- **Refusal reasons.** Keyring's `422` and `429` refusals of a sign in, a step, a code or an enrollment, and its rate limits, carry `reason` beside `message` and `errors`: `invalid_credentials` (a first factor matched nobody), `invalid_proof` (a wrong answer to a step, a confirm or an enrollment), `too_many_codes`, `expired`, `unavailable`, `throttled`, `account_locked` and `factor_locked`, as the PHP package's `Keyring\Enums\RefusalReason` has them. A rate limiter on Keyring's routes answers `{ "message": "Too Many Attempts.", "reason": "throttled" }`. Field validation, `last_factor`, a frozen change and a proof for it, a failed single sign-on callback and a bad password reset token have no `reason`, and nor does a page visit's redirect back. The suite checks each but `account_locked`, `factor_locked` and `unavailable`, which take a hundred failures in a row or an unregistered factor to reach; each port's own tests cover those. A wrong password to add or remove a factor, or a wrong current password to change it, is `invalid_proof`, and the password's limits there `throttled`.
- **Not found.** A session handle that isn't the user's is a `404` `{ "message": "" }`.
- **Emailed links.** Links in email are built from `APP_URL`, not the request's host. An email change's tokens are 48 random characters, kept as their SHA-256 in hex in `keyring_pending_changes`, with both addresses encrypted with the `APP_KEY` as Laravel's `encrypted` cast does and the replaced address's HMAC-SHA256 (keyed with HKDF-SHA256 of the `APP_KEY` and `keyring:reserved-addresses`, over the address lowercased and folded as the PHP package's `Collation::fold()` does) in `previous_value_hash`, so a change either implementation asked for confirms, undoes and reserves on the other. A verification link is signed as Laravel's `temporarySignedRoute(..., absolute: false)` signs it: HMAC-SHA256, in hex, of the path and query without `signature`, keyed with `APP_KEY` as the text it is (`base64:` and all). A reset link's token is kept as its bcrypt hash in `password_reset_tokens`, by address, with its `created_at`, as Laravel's password broker keeps it. Either way, a link one implementation sent works on the other when they share `APP_KEY` and a database.
