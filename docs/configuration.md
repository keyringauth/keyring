# Configuration

- [Introduction](#introduction)
- [Durations](#durations)
- [Guard and Users](#guard-and-users)
- [Features](#features)
- [Registration](#registration)
- [Redirects](#redirects)
- [Routes](#routes)
- [Pages](#pages)
- [WebAuthn](#webauthn)
- [Single Sign-On](#single-sign-on)
- [Account Changes and Enrollment](#account-changes-and-enrollment)
- [Devices](#devices)
- [Sessions](#sessions)
- [Impersonation](#impersonation)
- [Last Login Method](#last-login-method)
- [Protected Attributes and Email Changes](#protected-attributes-and-email-changes)
- [Passwords](#passwords)
- [Risk](#risk)
- [Security Log](#security-log)
- [Pending Logins, Timebox and Rate Limits](#pending-logins-timebox-and-rate-limits)
- [Messages and Translations](#messages-and-translations)
- [The Keyring Facade](#the-keyring-facade)

## Introduction

You configure Keyring in two places:

- `config/keyring.php` holds values: features, timeouts, limits and route options.
- `app/Providers/KeyringServiceProvider.php` holds behaviour: factors, the policy, risk responses, swapped responses and pages. Put these calls in the provider's `boot()` method.

`keyring:install` publishes a short config file with the options most apps change: `guard`, `username`, `home`, `features`, `registration`, `enrollment_url`, `authenticators_url` and `support_contact`. Every other option keeps its default until you copy it in. Keyring merges your file over its defaults key by key, so `'sessions' => ['absolute' => '7d']` changes only that setting. For the full file, run `php artisan vendor:publish --tag=keyring-config`.

## Durations

Options that take a duration accept seconds, or a string such as `"30s"`, `"15m"`, `"12h"` or `"7d"`. Anything else throws an `InvalidArgumentException`. `timebox` and `webauthn.timeout` also accept milliseconds, such as `"250ms"`, and need a unit.

## Guard and Users

```php
'guard' => 'web',

'username' => 'email',

'email' => 'email',
```

- `guard` is the stateful guard users sign in with. Keyring keeps pending logins, step-up state and enrollments in the session, so it needs a guard that uses sessions.
- `username` is the attribute users type at login. The login form posts it as a field with this name. Keyring lowercases input before it looks users up, so store it in lowercase.
- `email` holds the user's address. The [email change flow](protected-changes.md#changing-the-email-address) changes it, the password reset forms post to it, and email codes take their hint from it. Change it only if users sign in with something else, such as a handle. Then set `username` to that attribute and keep `email` on the address.

## Features

```php
use Keyring\Features;

'features' => [
    Features::registration(),
    Features::resetPasswords(),
    Features::emailVerification(),
    Features::updatePasswords(),
    Features::securityLog(),
    // Features::manageAuthenticators(),
    // Features::devices(),
    // Features::emailChanges(),
    // Features::impersonation(),
    // Features::lastLoginMethod(),
    // Features::bearerTokens(),
],
```

Signing in and out, challenges and step-up are always on. Everything else is a feature, which adds its routes only once it's in this list. An unknown feature stops the application from booting. Without a config file, Keyring turns on registration, password resets, email verification, password changes and the security log, which are also the installer's defaults. Your list replaces that default list as a whole, so keep `Features::securityLog()` in it unless you want those events in [your app's log](security-log-and-emails.md#without-the-table). See [Adding Features](quick-start.md#adding-features).

`Features::enabled(Features::devices())` checks one feature in your own code, and `Features::all()` lists them all.

## Registration

```php
'registration' => [
    'reveal_taken' => false,
],
```

By default, registering gives the same answer whether or not the address has an account. New users sign in once they've followed the link emailed to them. An address that already has an account is emailed that someone tried to register with it. This needs `Features::emailVerification()` and a `MustVerifyEmail` user model. The app won't boot with registration hiding addresses and email verification off.

With `reveal_taken` set to `true`, the form says "has already been taken", and new users sign in straight away. That lets anyone check whether an address has an account. See [Registration](sign-in-flow.md#registration) for what each setting reveals.

## Redirects

```php
'home' => '/dashboard',
```

`home` is where users go after signing in or confirming, when there's no intended URL or the intended URL is on another site. See [Where They Go Next](sign-in-flow.md#where-they-go-next). It's also used after email verification, with `?verified=1` added, and after confirming an email change while signed in. It may be a full URL, such as a page on a [frontend of your own](headless.md#where-each-answer-goes). Signed-out users go to the route named `login`.

## Routes

```php
'routes' => true,

'prefix' => '',

'domain' => null,

'middleware' => ['web', AddSecurityHeaders::class],
```

Keyring registers its routes in a group with this prefix, domain and middleware.

`AddSecurityHeaders` sends `Cache-Control: no-store, private`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Cross-Origin-Opener-Policy: same-origin-allow-popups` on every Keyring response, with `Referrer-Policy: same-origin`, or `no-referrer` on pages that emailed links open. It leaves `X-Frame-Options` off a response that already says who may frame it, so a middleware listed after it can allow framing. See [Links and Headers](security.md#links-and-headers).

> [!WARNING]
> If your app sets these headers itself, you may remove `AddSecurityHeaders`. You still need to keep emailed-link URLs out of `Referer` headers some other way, since they carry their token.

If `domain` is a host of Keyring's own, such as `auth.example.com`, a user who stopped on `APP_URL`'s host still goes back to it after signing in or confirming, since both hosts are the app's own origins. Any other host isn't gone back to.

To register nothing and place the routes yourself, set `routes` to `false` and call `Keyring::routes()`:

```php
Route::prefix('account')->middleware('throttle:60,1')->group(fn () => Keyring::routes());
```

`Keyring::routes()` adds the `middleware` option, but not `prefix` or `domain`, so your group sets those. If the group is on its own host, set `domain` to that host too. To change the routes themselves, copy `vendor/keyring/keyring/routes/keyring.php` into your app and keep the route names. Keyring's controllers, emails and middleware link to routes by name, such as `login` and `keyring.devices.report`. The browser package uses the default paths. If you change the prefix, tell it with [`configureRoutes({ prefix })`](frontend.md#changing-routes).

## Pages

```php
'pages' => true,
```

Keyring renders its [pages](sign-in-flow.md#pages) as Inertia components or Blade views. A JSON request for a page gets its name and props. Set `pages` to `false` when every page lives in a frontend Laravel doesn't serve, such as Nuxt. Keyring then answers anything but JSON with a `404`, and never throws `MissingPage`. Pages rendered with a closure through `Keyring::page()` still render. See [Headless Frontends](headless.md).

## WebAuthn

```php
'webauthn' => [
    'relying_party' => [
        'id' => env('KEYRING_WEBAUTHN_RP_ID'),
    ],
    'origins' => [],
    'timeout' => '60s',
    'login_options_for' => '5m',
    'attestation_roots' => [],
    'algorithms' => ['ES256', 'EdDSA'],
    'minimum_rsa_bits' => 2048,
],
```

`relying_party.id` defaults to your `APP_URL` host, and `origins` to `APP_URL`. See [Relying Party and Origins](passkeys.md#relying-party-and-origins).

- `timeout` is how long the browser waits for a passkey or security key.
- `login_options_for` is how long the challenge for a [usernameless sign-in](passkeys.md#signing-in-without-a-username) can be answered. The login page requests one on load for autofill, and again when it gets focus back after autofill failed while the page wasn't in view. It's never shorter than `timeout`.
- `attestation_roots` lists the root certificates a key's attestation must chain to, as PEM text or paths to PEM files. Only a factor set up with [`requireAttestation()`](passkeys.md#requiring-attestation) reads it, and that refuses every key while the list is empty.
- `algorithms` lists the signatures keys may use, in order of preference: `ES256`, `EdDSA`, `RS256`, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. `EdDSA` needs the `sodium` extension. `RS256` is off by default, since OWASP ASVS doesn't approve it, though some Windows Hello setups sign with it. With it on, `minimum_rsa_bits` sets the shortest RSA key accepted, never under 2048. The `ML-DSA` ones are post-quantum, off by default, and need PHP's OpenSSL to be 3.5 or newer. See [Signature Algorithms](passkeys.md#signature-algorithms).

## Single Sign-On

```php
'sso' => [
    'providers' => [],
    'request_for' => '10m',
    'cache_for' => '1h',
    'store' => null,
    'cookie' => null,
],
```

`providers` lists the identity providers users can sign in with, by name. Keyring registers the `/auth/{provider}` routes whenever this isn't empty. They answer `404` until the `SingleSignOn` factor is registered. `request_for` is how long a user sent to a provider has to come back. `cache_for` is how long discovery documents and signing keys are cached in `store`, where `null` is your default store. Both are [durations](#durations). `cookie` names the cookie a sign-in at a provider that posts back, such as Apple, gives the browser: `null` is `sso_binding`, followed by part of the sign-in's state, and prefixed over HTTPS. Each provider's own options, such as `driver`, `client_id` and `freshness`, are in [Single Sign-On](sso.md#configuration).

## Account Changes and Enrollment

```php
'changes_middleware' => ['keyring.fresh:15m'],

'authenticator_changes' => [
    'established_after' => '7d',
    'skip_with_totp' => false,
],

'enrollment_url' => null,

'enrollment_except' => [],

'authenticators_url' => null,

'password_change_url' => null,

'password_change_except' => [],

'support_contact' => null,

'enrollments' => [
    'keep_for' => '15m',
],
```

| Key | Meaning |
|---|---|
| `changes_middleware` | Extra middleware for adding, renaming and removing sign-in methods, ending sessions, revoking devices, changing the password, and starting or cancelling an email change. It's added to `auth:{guard}`, so don't list `auth` here. By default these need a recent verification of what the account counts on ([Step-Up](step-up.md#fresh-verification)). Routes that only end something use `keyring.owner` in place of `keyring.fresh`, also where that's in a middleware group of yours, while any other middleware listed holds for those too. They also refuse a browser [impersonating](impersonation.md#whats-refused-while-impersonating) the user, whatever this says. |
| `authenticator_changes.established_after` | How long an account must have had an authenticator, or a set of recovery codes, before it's [established](authenticators.md#established-authenticators). Until then it doesn't confirm a change by itself and doesn't make `noDowngrade()` ask for a passkey. It also sets how long sign-in methods stay [frozen](authenticators.md#frozen-sign-in-methods) after one is added, or after a counted one is removed or replaced, and how far back undoing an email change or resetting a password removes new methods. At `0` all of this is off, so a stolen session that has just signed in could lock the owner out again. |
| `authenticator_changes.skip_with_totp` | While an account is frozen, the owner can still make one change by proving, in the same request, a passkey or security key the account has had for `established_after`, from before the session signed in ([Making a Change With an Established Key](authenticators.md#making-a-change-with-an-established-key)). `true` lets an established authenticator app do that too. It's off because a six-digit code can be phished as it's typed. |
| `enrollment_url` | Where the `keyring.enrolled` middleware sends users who still need a second factor, and where step-up sends users who lack what a route needs. `null` answers with a `403`. The installer sets `/settings/security` when you require a second factor. See [Requiring a Second Factor](policies.md#requiring-a-second-factor). |
| `enrollment_except` | More route names those users may reach meanwhile, with `*` as a wildcard, such as `['billing.*', 'support']`. The enrollment page, Keyring's own routes, signing out, email verification and changing the password are always allowed, and so is `password_change_url` while the user has to choose a new password. |
| `authenticators_url` | Your page for seeing and removing sign-in methods. The `authenticator_added` and `recovery_codes_generated` emails link to it. A path is put after `APP_URL`, or the root from `Keyring::linkRootUsing()`, and a full URL is used as it is. `null` leaves the link out. See [Email Types](security-log-and-emails.md#email-types). |
| `password_change_url` | Where a user who must choose a new password is sent from every other page, until they do. `null` answers with a `403`. A held user gets past `keyring.enrolled` there, so serve only the change-password page at this path. See [Requiring a Password Change](protected-changes.md#requiring-a-password-change). |
| `password_change_except` | More route names those users may reach meanwhile, with `*` as a wildcard. Only route names are matched. The change-password page, `PUT /user/password`, the confirm routes, signing out and email verification are always allowed. Only list routes that are safe to reach while the password may be compromised. |
| `support_contact` | A page's URL, or an email address, where users can reach you. Every notification receives it as `$contact`, and the security notices, the emailed code and the email change notice end with a line pointing to it. `null` leaves that line out. See [Security Emails](security-log-and-emails.md#a-support-contact). |
| `enrollments.keep_for` | How long a user has to finish adding a sign-in method once started. See [Adding an Authenticator](authenticators.md#adding-an-authenticator). |

> [!WARNING]
> Listing `keyring.*` in `password_change_except` would let whoever has the password add sign-in methods, change the email address and sign out sessions. A passkey added during the hold would also keep working after the password changes.

## Devices

```php
'devices' => [
    'cookie' => null,
    'cookie_lifetime' => '400d',
    'limit' => 50,
    'trust_for' => '30d',
    'report_link_for' => '7d',
    'keep_revoked_for' => '30d',
    'keep_unseen_for' => '365d',
    'locator' => NullLocator::class,
],
```

`cookie` names the device cookie. `null` gives `known_device`, prefixed `__Host-` over HTTPS, or `__Secure-` when `session.domain` is set or `session.path` isn't `/`. See [Keyring's Cookies](devices-and-sessions.md#keyrings-cookies). A name you set is used exactly. `cookie_lifetime` is how long the browser keeps it. 400 days is the most browsers allow.

`limit` is how many devices an account keeps. A sign-in from a new browser past that limit forgets, and signs out, the device seen longest ago. Only a sign-in that proved something makes room this way. A browser returning on ["remember me"](devices-and-sessions.md#remember-me) never pushes another device out. At the limit, a remembered browser the account hasn't used gets no device, and the owner is told anyway. `null` means no limit.

`trust_for` is how long "don't ask again on this device" lasts. `null` hides that option. A trusted device is an input to your policy, never a factor. `report_link_for` is how long a ["this wasn't me" link](devices-and-sessions.md#the-this-wasnt-me-link) works.

[`keyring:prune`](devices-and-sessions.md#pruning) deletes a device `keep_revoked_for` after it's revoked, or `keep_unseen_for` after it was last seen. `locator` is the class that works out a request's location.

## Sessions

```php
'sessions' => [
    'driver' => env('KEYRING_SESSION_DRIVER', 'database'),
    'connection' => null,
    'table' => 'keyring_sessions',
    'store' => null,
    'max' => 100,
    'idle' => '2h',
    'remember_idle' => '14d',
    'absolute' => '30d',
    'levels' => [
        'aal2' => ['idle' => '1h', 'absolute' => '24h'],
        'aal3' => ['idle' => '15m', 'absolute' => '12h'],
    ],
    'end_on_lapse' => false,
    'middleware' => true,
    'overlapping_requests' => true,
    'remember_cookie' => null,
    'remember_grace' => '10s',
    'continue_as_guest' => [],
    'sweep_every' => null,
    'sweep_limit' => 1000,
],
```

Keyring keeps its own registry of signed-in sessions, so they can be listed and revoked on any session driver. See [The Session Registry](devices-and-sessions.md#the-session-registry).

| Key | Meaning |
|---|---|
| `driver` | `database`, `cache`, or a driver you've added. |
| `connection`, `table` | Used by the `database` driver. |
| `store` | The cache store for the `cache` driver. `null` is your default. Pick a store that keeps keys until they expire. One that evicts under memory pressure can drop a user's session list, so a sign-out everywhere would miss sessions. |
| `max` | Sessions one account may have at once. A sign-in past that ends the session unused longest. `null` means no limit. See [How Many Sessions](devices-and-sessions.md#how-many-sessions). |
| `idle` | How long a session may sit unused before it ends. `null` leaves that to Laravel's session lifetime. |
| `remember_idle` | The same, for a browser that ticked "remember me": how long it may stay away and still be signed back in, with nothing proved. `null` allows the whole `absolute` limit. See [Inactivity and "Remember Me"](devices-and-sessions.md#inactivity-and-remember-me). |
| `absolute` | The longest a session can last, however active. |
| `levels` | How long each assurance level keeps counting, keyed `aal1`, `aal2` or `aal3`, with `idle` and `absolute` limits. The defaults follow NIST: AAL2 is 1h and 24h, AAL3 is 15m and 12h. Past them, routes that need the level ask the user to verify again. |
| `end_on_lapse` | Whether a session ends when its level runs out. Otherwise it carries on at a lower level. See [Ending a Session With Its Level](devices-and-sessions.md#ending-a-session-with-its-level). |
| `middleware` | Whether Keyring adds its session middleware to the `web` group. With `false`, add `keyring.session` yourself, to Keyring's own routes, `POST /logout` above all. See [The Session Middleware](devices-and-sessions.md#the-session-middleware). |
| `overlapping_requests` | Whether Keyring's `StartSession` replaces Laravel's, so a request already in flight when a sign-in, step-up or sign-out replaced the session can't write the old one back. This covers every route that starts a session, Sanctum's stateful API included. `false` keeps Laravel's, unless [bearer tokens](headless.md#bearer-tokens) are on: they need Keyring's, which then saves every session as Laravel's does. See [Requests That Overlap a Sign In](devices-and-sessions.md#requests-that-overlap-a-sign-in). |
| `remember_cookie` | The cookie that ties "remember me" to its session. `null` is `remembered_session`, prefixed over HTTPS like the device cookie. |
| `remember_grace` | After the "remember me" cookie is used, the browser's other requests sent with it still get in for this long. Each cookie works once. Sending a used one after the grace period ends the session. `0` leaves no room, so requests sent together end it. See [a cookie used twice](devices-and-sessions.md#a-cookie-used-twice). |
| `continue_as_guest` | Route names, as `Request::routeIs()` takes them, such as `docs.*`. A page visit whose session ended is asked again as a guest, with the `signed-out` status flashed, instead of being sent to log in. JSON requests still get a `401`. See [Pages That Also Serve Guests](devices-and-sessions.md#pages-that-also-serve-guests). |
| `sweep_every` | How often [`keyring:sweep`](devices-and-sessions.md#sweeping-ended-sessions) runs on the `database` driver, such as `'5m'`. It ends sessions that timed out with no request, and announces again any ended session whose event was lost. A bare number counts seconds. Anything longer than 12 hours runs every 12 hours, with a warning. `null` leaves the sweep off. `0` and anything that isn't a duration also turn it off, with a warning in your log. |
| `sweep_limit` | The most sessions one run announces again, and the most it ends. A value that isn't a positive number is taken as `1000`, and the limit is capped at `10000`. |

## Impersonation

```php
'impersonation' => [
    'lifetime' => '1h',
    'show_in_sessions' => true,
    'show_in_activity' => true,
    'middleware' => ['keyring:aal2', 'keyring.fresh:15m'],
    'redirect_url' => null,
    'return_url' => null,
    'sign_out_routes' => [],
],
```

These only matter with `Features::impersonation()` on and [`Keyring::allowImpersonationWhen()`](impersonation.md#who-may-impersonate-whom) set.

| Key | Meaning |
|---|---|
| `lifetime` | How long an impersonation lasts before it ends and returns the impersonator. It's never longer than `sessions.absolute`. `null` is an hour. With the feature on, a value that isn't a duration, or is `0`, throws an `InvalidArgumentException` naming the option when the app boots. See [The Time Limit](impersonation.md#the-time-limit). |
| `show_in_sessions` | Whether the impersonated session shows in the user's [sessions list](impersonation.md#the-sessions-list), marked with who is in it, so they can end it. With `false` it's left out, except from the list the impersonated session asks for. It still ends with the other sessions, and still counts in "sign out everywhere else". |
| `show_in_activity` | Whether `impersonation_started` and `impersonation_ended` appear in [`Keyring::activity()`](security-log-and-emails.md#showing-recent-activity) on both accounts. With `false` they're listed in `Keyring::unlistedActivityTypes()`, and still written. This is the only way to hide Keyring's own types. It doesn't keep the session secret either: what the impersonator does, such as signing out, stays in the user's activity. See [The Security Log and Events](impersonation.md#security-log-and-events). |
| `middleware` | What starting an impersonation takes, on top of being signed in and not already impersonating. By default, two factors proved in the last 15 minutes. An empty list asks for nothing more. |
| `redirect_url` | Where starting goes. `null` is `home`. |
| `return_url` | Where stopping, or running out, goes. `null` is `home`. |
| `sign_out_routes` | Routes of your own that sign out, by name as `routeIs()` takes them (`account.sign-out`, `account.*`), on any method but `GET`, `HEAD` and `OPTIONS`. Like Keyring's `POST /logout`, such a request signs the browser out even when the impersonation is over by the time it arrives, so a broad pattern signs out every such request to a route it matches. See [Signing Out While Impersonating](impersonation.md#signing-out-while-impersonating). |

## Last Login Method

```php
'last_login_method' => [
    'cookie' => null,
    'cookie_lifetime' => '30d',
    'http_only' => false,
],
```

These only matter with `Features::lastLoginMethod()` on. See [Last Login Method](last-login-method.md).

| Key | Meaning |
|---|---|
| `cookie` | The cookie's name. `null` is `last_login_method`, with the same prefix over HTTPS as the [device cookie](#devices): `__Host-last_login_method`, or `__Secure-last_login_method` when `session.domain` is set or `session.path` isn't `/`. A name you set is used as you wrote it. With the feature on, one that another cookie has, the session cookie or Keyring's device, "remember me" or known-browser cookie, plain or prefixed, throws an `InvalidArgumentException` when the app boots, since it would be sent unencrypted. |
| `cookie_lifetime` | How long the browser keeps the cookie after a sign in. `null` is 30 days. With the feature on, one that isn't a duration, or is under a minute, throws an `InvalidArgumentException` naming the option when the app boots. |
| `http_only` | Whether to keep the cookie from JavaScript. With `false`, the default, the browser package's `lastLoginMethod()` can read it. With `true`, only the `login` page's prop has it. See [When the Cookie Is httpOnly](last-login-method.md#when-the-cookie-is-httponly). |

## Protected Attributes and Email Changes

```php
'protected' => [],

'email_changes' => [
    'confirmable_for' => '24h',
    'revertable_for' => '7d',
    'established_after' => '7d',
    'sign_out_others' => true,
    'keep_ended_for' => '30d',
],
```

`protected` lists attributes that only change through Keyring's flows. Any other change throws, unless wrapped in `Keyring::withoutProtection()`. `Features::updatePasswords()` adds `password`, and `Features::emailChanges()` adds the [`email` attribute](#guard-and-users). List others here. See [Protected Changes](protected-changes.md).

`email_changes.confirmable_for` is how long the emailed confirmation link works. `revertable_for` is how long the old address can undo the change. `established_after` is deprecated: undoing a change removes methods newer than `authenticator_changes.established_after`, and `email_changes.established_after` only still counts where it's longer than that. See [Confirming](protected-changes.md#confirming).

When a change applies, `sign_out_others` ends the account's other sessions. `keep_ended_for` is how long a finished change is kept before `keyring:prune` deletes it.

## Passwords

```php
'passwords' => [
    'min_with_mfa' => 8,
    'min_without_mfa' => 15,
    'max' => 128,
    'uncompromised' => null,
    'refuse_unchecked' => false,
    'context' => [],
    'broker' => null,
],
```

For the rules, see [Password Rules](protected-changes.md#password-rules).

`min_with_mfa` and `min_without_mfa` are counted in characters. Neither can go below 8, the shortest that OWASP ASVS 5.0.0 (6.2.1) and NIST SP 800-63B-4 (Sec. 3.1.1.2) allow. A lower value throws a `LogicException` when the app boots, and wherever the option is read. Keyring never quietly uses 8 instead.

`max` is counted in characters, but the hasher decides how many you get. Bcrypt, Laravel's default, reads only the first 72 bytes, so with bcrypt Keyring refuses anything longer instead of ignoring the end. That's 72 plain characters, 36 accented or Cyrillic ones, 24 Chinese, Japanese or Korean ones, or 18 emoji. OWASP ASVS 5.0.0 (6.2.9) asks for at least 64 characters, which bcrypt can't promise.

To accept every password up to `max`, hash with argon2id. Users who still have bcrypt hashes are rehashed as they sign in, so keep `HASH_VERIFY` off while some remain:

```bash
HASH_DRIVER=argon2id
HASH_VERIFY=false
```

The [conformance suite](testing.md#the-conformance-suite) fails on bcrypt until you switch, or say you're keeping it.

`context` lists words a password mustn't be made of: your organisation, products, systems, projects, departments and roles, as OWASP ASVS 5.0.0 (6.1.2) asks. Keyring always adds your app's name and what it knows about the user. See [Context-Specific Words](protected-changes.md#context-specific-words).

`uncompromised` checks new passwords against Have I Been Pwned. `null`, the default, runs the check in production only, so local and test runs make no network calls. `true` or `false` chooses for every environment.

Laravel's check fails open. When Have I Been Pwned can't be reached, times out or errors, the password is let through, and only the [bundled list](protected-changes.md#password-rules) of common passwords stands in the way. Set `refuse_unchecked` to `true` to refuse instead. Keyring makes the request itself, sending only the first five characters of the password's SHA-1. A password with no answer is refused with `keyring::keyring.password_unchecked`, which asks the user to try again. The cost is that nobody can register, change or reset a password while the service is unreachable. Keyring waits up to 10 seconds and asks only `api.pwnedpasswords.com`. It only applies where `uncompromised` runs.

Laravel's check uses the `UncompromisedVerifier` bound in the container, so you may bind your own. `refuse_unchecked` doesn't use that binding. With your own verifier, leave the option off and have it answer `false` when it can't check.

`broker` is the password broker for resets. `null` is your default.

## Risk

```php
'risk' => [
    'levels' => ['medium' => 30, 'high' => 60, 'critical' => 90],
    'recent_change' => '7d',
    'store' => null,
],
```

Signal scores add up to a level from 0 to 100. `levels` sets the thresholds. `recent_change` is how long after an email change the `RecentlyChangedRecovery` signal fires. `store` is the cache store for risk locks, where `null` is your default. Use a database or Redis store, not Octane's `octane` store. See [Octane's Cache Store](security.md#octanes-cache-store) and [Risk](risk.md).

## Security Log

```php
'security_log' => [
    'keep_for' => '180d',
    'channel' => env('KEYRING_LOG_CHANNEL'),
    'context_key' => 'trace_id',
    'refusals' => 20,
    'refusals_per' => '1h',
    'alerts' => ['second_factor_failed', 'device_reported', 'email_change_reverted', 'clone_suspected', 'remember_me_reused', 'session_contested'],
    'unlisted' => [],
],

'prune_at' => '03:00',
```

`keep_for` is how long entries are kept before [`keyring:prune`](devices-and-sessions.md#pruning) deletes them.

`channel` is where events go when `Features::securityLog()` is off. `null` is your default channel. Without the table, "was this you?" alerts and the `RepeatedFactorFailures`, `SuccessAfterFailures` and `CredentialStuffing` risk signals don't work, since they read the table. See [Without the Table](security-log-and-emails.md#without-the-table).

`context_key` is the key in Laravel's Context where your app keeps a request's ID. Each entry the request writes carries it. Without one, Keyring makes an ID per request. `null` leaves the ID out. See [Request IDs](security-log-and-emails.md#request-ids).

`refusals` caps how many refused entries of one type are written about one account, or about one IP address when no account is known, in each `refusals_per` period. `null` writes them all. See [Refusals That Repeat](security-log-and-emails.md#refusals-that-repeat).

`alerts` lists the entry types shown once as ["was this you?" alerts](security-log-and-emails.md#was-this-you-alerts) at the next sign in.

`unlisted` lists entry types that `Keyring::activity` leaves out, for entries about a user that aren't something they did. Strings only, and Keyring's own types are ignored. To hide the impersonation entries, use [`impersonation.show_in_activity`](#impersonation). See [Showing Recent Activity](security-log-and-emails.md#showing-recent-activity).

`prune_at` is the time of day [`keyring:prune`](devices-and-sessions.md#pruning) is scheduled for. It deletes everything past its time, not only log entries. `null` leaves scheduling to you.

## Pending Logins, Timebox and Rate Limits

```php
'pending_logins' => [
    'keep_for' => '10m',
],

'timebox' => '500ms',

'limits' => [
    'per_account' => 5,
    'per_ip' => 20,
    'consecutive' => 100,
    'consecutive_elsewhere' => 80,
    'remember_names_for' => '30d',
    'longest_lock' => '24h',
    'longest_ip_lock' => '15m',
    'lock_after' => null,
    'codes' => 3,
    'codes_per' => '10m',
    'notices' => 5,
    'notices_per' => '1h',
],
```

`pending_logins.keep_for` is how long a half-finished login or confirmation stays valid. It's also the `expiresAt` the challenge page shows.

`timebox` is the minimum time a refused verification takes. Every refusal waits, including ones refused by a rate limit or validation, registrations and refused password resets, so timing doesn't reveal whether an account exists. Verifications that pass return straight away. The timebox only hides work shorter than it. Keep it comfortably longer than one password hash takes on your servers, since an account's password is checked at the cost of its stored hash. Bcrypt at 12 rounds takes around 200ms on current hardware. When a refusal takes longer than `timebox`, Keyring logs a warning, at most once an hour. The [conformance suite](testing.md#the-conformance-suite) also times a hash in your tests.

`per_account` and `per_ip` are the default attempts per minute, for each factor, per account and per IP address. `consecutive` is how many failures in a row one of an account's authenticators allows before it's refused for that account. `null` means no cap. 100 is the most NIST SP 800-63B-4 allows (Sec. 3.2.2). These are counted in `keyring_failure_counts`, and nothing lifts a refusal by itself. See [At the Cap](security.md#at-the-cap). `consecutive_elsewhere` is how many of those may come from browsers the account hasn't signed in from. The rest are kept for the owner's own sign-ins. It only applies with `Features::devices()` on, and `null` keeps nothing back.

`remember_names_for` is how long the cache keeps failures counted under each typed username, from the first one. A sign-in doesn't clear them.

Each lockout lasts twice as long as the last, up to `longest_lock`, or `longest_ip_lock` for a whole IP address. `lock_after` refuses an account as it would be at the cap, once it has been locked out that many times in a day. It stays refused until a password reset. See [Locking Until a Reset](security.md#locking-until-a-reset).

`codes` and `codes_per` cap how many codes an account can be sent for one factor in each period, in each of three buckets: sign-ins from browsers that never signed in to the account, sign-ins from browsers that did, and step-ups and enrollments. So an account is sent at most three times `codes` per factor in each period. See [Rate Limiting](security.md#rate-limiting). `notices` and `notices_per` cap security notices of one kind, or email change requests, per account or address. Registration mails an address at that rate too. See [Rate Limiting](security.md#rate-limiting).

Keyring keeps its counts and locks in the cache store Laravel's rate limiter uses: `cache.limiter` in `config/cache.php`, or your default store. Point it at a database or Redis store. Octane's `octane` store is in memory, isn't atomic across workers, and is emptied by a restart. See [Octane's Cache Store](security.md#octanes-cache-store).

Each of Keyring's four limiters answers with `TooManyAttempts`: a `429` that dispatches `Keyring\Events\RateLimited`, which the security log records as [`rate_limited`](security-log-and-emails.md#entry-types). To change one, define a limiter of the same name in a service provider's `boot()` method.

| Limiter | Covers | Default |
|---|---|---|
| `keyring` | Registration, password resets, asking for an emailed sign-in code, enrollment, email changes, verification emails, and the buttons on pages opened from emailed links | 6 a minute per user, or per IP address for guests |
| `keyring-session-changes` | `PUT /user/password`, `DELETE /user/sessions` and `DELETE /user/devices` | 6 a minute per session, and 30 a minute for all of the user's sessions together |
| `keyring-login-options` | `GET /login/{factor}/options`, the identity provider redirects, and the callbacks a provider such as Apple posts back | 60 a minute per IP address |
| `keyring-provider-notifications` | An identity provider's server-to-server notifications, such as Apple's | 600 a minute per IP address |
| `keyring-pages` | The pages opened from emailed links | 60 a minute per IP address |

Routes that use `keyring` apply it with `keyring.throttle`, which runs after the session middleware and the route's other checks, so requests that are signed out aren't counted. `keyring.throttle:{name}` uses another limiter. For example, to allow 10 requests a minute:

```php
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Keyring\Support\TooManyAttempts;

RateLimiter::for('keyring', fn (Request $request) => Limit::perMinute(10)
    ->by($request->user() ? $request->user()->getMorphClass().':'.$request->user()->getKey() : $request->ip())
    ->response(new TooManyAttempts('keyring')));
```

The 30 in `keyring-session-changes` is the ceiling for guesses at `current_password` from someone signed in on many sessions. A limiter may return a list of limits, as Keyring's does.

## Messages and Translations

Keyring's text lives in two translation files, under the `keyring::` namespace:

| File | What It Holds |
|---|---|
| `lang/en/keyring.php` | Validation and error messages, such as `keyring::keyring.invalid`, and the format of the time in security emails (`keyring::keyring.notice_time`, see [Times in Emails](security-log-and-emails.md#times-in-emails)). |
| `lang/en/status.php` | The message for each status slug, such as `keyring::status.password-updated`. See [Status Responses](sign-in-flow.md#status-responses). |

Publish them to change the wording or add languages. Email wording lives in [your notification classes](security-log-and-emails.md#security-emails).

```bash
php artisan vendor:publish --tag=keyring-lang
```

## The Keyring Facade

The `Keyring\Facades\Keyring` facade is the entry point for what you set in code:

| Method | What It Does |
|---|---|
| `Keyring::factors([...])` | Sets the factors users can use. See [Factors](factors.md). |
| `Keyring::extend($key, $resolver)` | Adds one factor from a closure. Its `key()` must match `$key`. |
| `Keyring::require($requirement)` | Sets the policy. See [Policies](policies.md). |
| `Keyring::pipeline($callback)` | Changes the verification steps. See [The Pipeline](sign-in-flow.md#the-verification-pipeline). |
| `Keyring::respondWith($contract, $implementation)` | Swaps a response. See [Responses](sign-in-flow.md#responses). |
| `Keyring::page($name, $component)` | Changes the component a page renders. See [Pages](sign-in-flow.md#pages). |
| `Keyring::risk()->signals([...])->respond(...)` | Configures risk signals and actions. `push(...)` adds to the signals already on. See [Risk](risk.md). |
| `Keyring::notifications([...])` | Replaces a type's notification with your class, or `null` to send none. Unknown types throw an `InvalidArgumentException`. See [Security Emails](security-log-and-emails.md#security-emails). |
| `Keyring::greetUsing($callback)` | Greets the reader of every email by the name the callback returns, as "Hello Taylor,". See [Greeting the Reader by Name](security-log-and-emails.md#greeting-the-reader-by-name). |
| `Keyring::createUsersUsing($action)` | Sets the registration action. See [Registration](sign-in-flow.md#registration). |
| `Keyring::resetUserPasswordsUsing($action)` | Sets the password reset action. See [Resetting the Password](protected-changes.md#resetting-the-password). |
| `Keyring::updateUserPasswordsUsing($action)` | Sets the password change action. See [Changing the Password](protected-changes.md#changing-the-password). |
| `Keyring::validateEmailChangesUsing($action)` | Sets the email change validation action. See [Requesting a Change](protected-changes.md#requesting-a-change). |
| `Keyring::routes()` | Registers Keyring's routes yourself, when `routes` is `false`. See [Routes](#routes). |
| `Keyring::useAuthenticatorModel($model)`, `useDeviceModel`, `usePendingChangeModel`, `useSecurityEventModel` and `useFailureCountModel` | Use your subclass of the matching `Keyring\Models` class. See [Your Own Device Model](devices-and-sessions.md#your-own-device-model). |
| `Keyring::attempt($request, $factor)` | Starts a sign-in from a route of your own, through the login form's pipeline. See [Starting a Sign In Yourself](sign-in-flow.md#starting-a-sign-in-yourself). |
| `Keyring::requirePasswordChange($user, $reason = null)` | Holds a user until they choose a new password. `requiresPasswordChange($user)` asks if they're held. `cancelPasswordChange($user)` releases them and forgets the password the hold was placed over. See [Requiring a Password Change](protected-changes.md#requiring-a-password-change). |
| `Keyring::unlock($user, $factor = null)` | Lets a locked-out user try again without a reset. It lifts their risk lock and clears limits, locks and failures in a row on the factors that can start a sign-in, such as the password and passkeys. A second factor refused at the cap needs its name: `Keyring::unlock($user, 'totp')`. See [At the Cap](security.md#at-the-cap). |
| `Keyring::allowSignInWhen($callback)` | Decides who may be signed in at all, such as accounts that aren't banned. See [Who May Sign In](sign-in-flow.md#who-may-sign-in). |
| `Keyring::allowEnrollmentWhen($callback)` | Decides who may add a sign-in method, in place of the verified email rule. See [Who May Enroll](authenticators.md#who-may-enroll). |
| `Keyring::allowImpersonationWhen($callback)` | Decides who may sign in as whom. Nobody may until it's called. See [Who May Impersonate Whom](impersonation.md#who-may-impersonate-whom). |
| `Keyring::rememberLastLoginMethodWhen($callback)` | Decides whether a sign in sets the last login method cookie, such as only with consent. `Keyring::lastLoginMethod($request)` reads it, and `Keyring::forgetLastLoginMethod($request)` takes it back. See [Last Login Method](last-login-method.md#asking-for-consent). |
| `Keyring::impersonate($request, $user)` | Signs in as another user from your own controller. `Keyring::stopImpersonating($request)` goes back. See [From Your Own Code](impersonation.md#from-your-own-code). |
| `Keyring::linkRootUsing($callback)` | Where emailed links start, in place of `APP_URL`. See [Emailed Links](security.md#emailed-links). |
| `Keyring::sso()` | The providers in `sso.providers`. `extend($driver, $resolver)` adds a [driver](sso.md#custom-drivers). `start()` and `complete()` sign in [from your own routes](sso.md#signing-up-with-a-provider). |
| `Keyring::recordIpsUsing($callback)` | What Keyring stores as a request's IP address. See [What's Stored](security-log-and-emails.md#whats-stored). |
| `Keyring::describeDevicesUsing($callback)` | Names devices your own way, in place of "Firefox on Windows". See [Device Names](devices-and-sessions.md#device-names). |
| `Keyring::findUsersUsing($callback)` | Finds the user a typed username belongs to, for a password sign-in. See [Finding the User](sign-in-flow.md#finding-the-user). |
| `Keyring::normalizeUsernamesUsing($callback)` | Normalises usernames your own way. See [Finding the User](sign-in-flow.md#finding-the-user). |
| `Keyring::signInAfterRegistering($when)` | Whether registering signs the user in, where `registration.reveal_taken` allows it. See [Saying When an Address Is Taken](sign-in-flow.md#saying-when-an-address-is-taken). |
| `Keyring::findUser($request)` | The user a password sign-in is for, for a primary factor of your own. |
| `Keyring::signsInAfterRegistering($user, $request)` | Whether registering signs this user in, for a registration flow of your own. |
| `Keyring::hidesRegisteredAddresses()` | Whether registration answers the same for a taken address, which it does unless `registration.reveal_taken` is on. |
| `Keyring::withoutProtection($callback, reason: ...)` | Changes protected attributes outside Keyring's flows. See [Protected Changes](protected-changes.md#bypassing-protection). |
| `Keyring::activity($user, $limit = 25)` | Recent security log entries, without the types in `security_log.unlisted` or, with `impersonation.show_in_activity` off, the impersonation entries. See [Showing Recent Activity](security-log-and-emails.md#showing-recent-activity). |
| `Keyring::unlistedActivityTypes()` | The entry types `Keyring::activity` leaves out, for an activity query of your own. |
| `Keyring::for($user)` | The user's keyring, the same as `$user->keyring`. |
| `Keyring::user()` | The user signed in to Keyring's guard. Throws an `AuthenticationException` when nobody is. |
| `Keyring::fake()` | Passes or fails factors in tests. See [Testing](testing.md). |

These answer questions about your setup, and are useful in your own controllers, factors and steps:

| Method | Returns |
|---|---|
| `Keyring::registered()` | The registered factors, keyed by their key. |
| `Keyring::factor($key)` | One registered factor. `Keyring::hasFactor($key)` says whether there is one. |
| `Keyring::guard()` | Keyring's guard. `Keyring::provider()` is its user provider. |
| `Keyring::username()` | The username field, `email` by default. |
| `Keyring::normalizeUsername($username)` | A username as Keyring stores and looks it up. See [Finding the User](sign-in-flow.md#finding-the-user). |
| `Keyring::requirementFor($user, $attempt)` | What this user must prove to finish the attempt. See [Checking Requirements in Code](policies.md#checking-requirements-in-code). |
| `Keyring::statusMessage($status)` | The translated message for a status slug, or `null`. See [Flash Messages and Alerts](frontend.md#flash-messages-and-alerts). |
| `Keyring::render($name, $props)` | Renders one of Keyring's [pages](sign-in-flow.md#pages) from a route of your own. |
| `Keyring::result($key = null, $default = null)` | What the last status response flashed, such as new recovery codes, or one key of it in dot notation. |
| `Keyring::hasNotification($type)` | Whether a notification is sent for a [type](security-log-and-emails.md#email-types). |
| `Keyring::greeting($notifiable)` | The greeting for who an email is for, such as "Hello Taylor,", or `null` for Laravel's own, as plain text for templates of your own. Pass it through `MailText::plain()` for a `MailMessage` or a Markdown view. See [Greeting the Reader by Name](security-log-and-emails.md#greeting-the-reader-by-name). |
| `Keyring::protectedAttributes($user = null)` | The attributes that only change through Keyring's flows. See [Protected Attributes](protected-changes.md#protected-attributes). |
| `Keyring::response($contract, ...$with)` | Builds one of Keyring's [responses](sign-in-flow.md#responses), or yours when you swapped it. |
| `Keyring::describeDevice($userAgent)` | A user agent as a name people recognise, or `null`. |
| `Keyring::linkRoot()` | Where emailed links start. |
| `Keyring::email()` | The attribute holding the user's address, `email` by default. |
| `Keyring::policy($user, $attempt)` | What the policy asks of this user, before considering what they've enrolled. |
| `Keyring::steps()` | The pipeline's steps, in order. `Keyring::dangerouslyChangedSteps()` lists the mandatory ones an application removed. |
| `Keyring::notification($type, $arguments)` | The notification for a type, or `null` when it's turned off. `Keyring::requiredNotification()` throws instead. |
| `Keyring::belongsToGuard($user)` | Whether Keyring's guard would load this user back, so they can be signed in. |
| `Keyring::recordedIp($request)` | The request's IP address as Keyring stores it. |
| `Keyring::allowsSignIn($user)` | Whether the application lets this user be signed in. See [Who May Sign In](sign-in-flow.md#who-may-sign-in). |
| `Keyring::allowsEnrollment($user)` | Whether the user may add a sign-in method. See [Who May Enroll](authenticators.md#who-may-enroll). |
| `Keyring::allowsImpersonation($impersonator, $user)` | Whether one user may impersonate another. `Keyring::impersonationRefusal()` says why not. |
| `Keyring::impersonating()` | Whether the session is impersonating someone. `Keyring::impersonator()` is who, and `Keyring::impersonation()` is what a [banner](impersonation.md#showing-a-banner) needs. |
| `Keyring::authenticatorModel()` | The authenticator model's class. `deviceModel()`, `pendingChangeModel()`, `securityEventModel()` and `failureCountModel()` do the same for theirs. |
