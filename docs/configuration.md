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

`keyring:install` publishes a short config file with the options most apps change: `guard`, `username`, `home`, `features`, `registration`, `enrollment_url` and `support_contact`. Every other option keeps its default until you copy it in. Keyring merges your file over its defaults key by key, so `'sessions' => ['absolute' => '7d']` changes only that setting. Lists, such as `features`, are replaced whole. For the full file, run `php artisan vendor:publish --tag=keyring-config`.

## Durations

Options that take a duration accept seconds, or a string such as `"30s"`, `"15m"`, `"12h"` or `"7d"`. Anything else throws an `InvalidArgumentException`. `timebox` and `webauthn.timeout` also accept milliseconds, such as `"250ms"`, and need a unit.

## Guard and Users

```php
'guard' => 'web',

'username' => 'email',

'email' => 'email',
```

- `guard` is the stateful guard users sign in with. Keyring keeps pending logins, step-up state and enrollments in the session, so it needs a guard that uses sessions.
- `username` is the attribute users type at login. Keyring lowercases input before it looks users up, so store it in lowercase.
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
],
```

Signing in and out, challenges and step-up are always on. Everything else is a feature, which adds its routes only once it's in this list. An unknown feature stops the application from booting. Without a config file, Keyring turns on registration, password resets, email verification, password changes and the security log, which are also the installer's defaults. Your list replaces that default list as a whole, so keep `Features::securityLog()` in it unless you want those events in [your application's log](security-log-and-emails.md#without-the-table). See [Adding Features](quick-start.md#adding-features).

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

`Keyring::routes()` adds the `middleware` option, but not `prefix` or `domain`, so your group sets those. If the group is on its own host, set `domain` to that host too. To change the routes themselves, copy `vendor/keyring/keyring/routes/keyring.php` into your application and keep the route names. Keyring's controllers, emails and middleware link to routes by name, such as `login` and `keyring.devices.report`. The browser package uses the default paths. If you change the prefix, tell it with [`configureRoutes({ prefix })`](frontend.md#changing-routes).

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
- `login_options_for` is how long the challenge for a [usernameless sign-in](passkeys.md#signing-in-without-a-username) can be answered. The login page requests one on load for autofill. It's never shorter than `timeout`.
- `attestation_roots` lists the root certificates a key's attestation must chain to, as PEM text or paths to PEM files. Only a factor set up with [`requireAttestation()`](passkeys.md#requiring-attestation) reads it, and that refuses every key while the list is empty.
- `algorithms` lists the signatures keys may use, in order of preference: `ES256`, `EdDSA` and `RS256`. `EdDSA` needs the `sodium` extension. `RS256` is off by default, since OWASP ASVS doesn't approve it, though some Windows Hello setups sign with it. With it on, `minimum_rsa_bits` sets the shortest RSA key accepted, never under 2048. See [Signature Algorithms](passkeys.md#signature-algorithms).

## Single Sign-On

```php
'sso' => [
    'providers' => [],
    'request_for' => '10m',
    'cache_for' => '1h',
    'store' => null,
],
```

`providers` lists the identity providers users can sign in with, by name. Keyring registers a provider's `/auth/{provider}` routes only when the provider is listed as the app boots, and the `SingleSignOn` factor is registered. Each provider needs a `driver`: `oidc` (with an `issuer`), `google`, `microsoft` (with a `tenant`: an ID or domain, `organizations`, `consumers` or `common`), `github`, or one you add with `Keyring::sso()->extend()`. It also needs a `client_id`, and a `client_secret` unless it's a public client. Optionally, `scopes` replaces the driver's, `name` sets the button label, `parameters` are sent with the user, and `token_endpoint_auth_method` is `client_secret_post` or `none`.

Each provider's `freshness` sets how much its sign-ins and confirms count toward [fresh verification](step-up.md#fresh-verification):

- `reauthenticate` counts a sign-in from the provider's `auth_time`, and a confirm signs in again there. It's the default for `oidc` and `microsoft`, and `microsoft` needs the `auth_time` optional claim on its app registration.
- `round_trip` counts both as proved when the user comes back.
- `never` (or `false`) never counts its sign-ins toward `keyring.fresh`. It's offered on the confirm page only, toward a level. It's the default for `google` and `github`.

See [Freshness](sso.md#freshness).

Every endpoint must use HTTPS, except on localhost. The token endpoint and key set can't be on a private address other than the issuer's host, unless the provider sets `private_endpoints` to `true`.

`request_for` is how long a user sent to a provider has to come back. `cache_for` is how long discovery documents and signing keys are cached in `store`, where `null` is your default store. Both are [durations](#durations). See [Single Sign-On](sso.md#configuration) for every provider option.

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

`changes_middleware` is extra middleware for adding, renaming and removing sign-in methods, ending sessions, revoking devices, changing the password and starting an email change. It's added to `auth:{guard}`, so don't list `auth` here. By default these need a verification from the last 15 minutes, as [Step-Up](step-up.md#fresh-verification) explains. They also refuse a browser [impersonating](impersonation.md#whats-refused-while-impersonating) the user, whatever this says.

`authenticator_changes.established_after` sets how long an account must have had an authenticator, or a set of recovery codes, before it's [established](authenticators.md#established-authenticators). Until then, a new passkey doesn't make `noDowngrade()` ask for one. It also sets how long the account's sign-in methods stay [frozen](authenticators.md#frozen-sign-in-methods) after one is added, or after an established one is removed or replaced. And it sets how long a second factor added to an account with no older one takes [the password](authenticators.md#the-password-for-a-first-second-factor). At `0`, the first two are off. A stolen session that has just signed in could then lock the owner out again. This is separate from `email_changes.established_after`.

While the account is frozen, the owner can still make one change by proving, in the same request, a passkey or security key the account has had for `established_after`, from before the session signed in. See [Making a Change With an Established Key](authenticators.md#making-a-change-with-an-established-key). `skip_with_totp` lets an established authenticator app do that too. It's off because a six-digit code can be phished as it's typed, and then the phisher could make the change.

`enrollment_url` is where the `keyring.enrolled` middleware sends users who still need a second factor. `null` answers with a `403`. The installer sets it to `/settings/security` when you require a second factor. See [Requiring a Second Factor](policies.md#requiring-a-second-factor). `enrollment_except` lists more route names those users may reach meanwhile. Use `*` as a wildcard, such as `['billing.*', 'support']`. The enrollment page, Keyring's own routes, signing out, email verification and changing the password are always allowed.

`authenticators_url` is your page for seeing and removing sign-in methods. The `authenticator_added` and `recovery_codes_generated` emails link to it, so an owner can remove a method they didn't add. A path is put after `APP_URL`, or the root from `Keyring::linkRootUsing()`. A full URL is used as it is. `null` leaves the link out. See [Email Types](security-log-and-emails.md#email-types).

`password_change_url` is where a user who must choose a new password is sent from every other page, until they do. `null` answers with a `403`. See [Requiring a Password Change](protected-changes.md#requiring-a-password-change).

`password_change_except` lists more route names those users may reach meanwhile, with `*` as a wildcard. Only route names are matched, so an unnamed route is never let through. The change-password page, `PUT /user/password`, the confirm routes, signing out and email verification are always allowed.

> [!WARNING]
> List only routes that are safe to reach while the password may be compromised, such as a read-only endpoint a frontend calls on every page. Listing `keyring.*` would let whoever has the password add sign-in methods, change the email address and sign out sessions. A passkey added during the hold would also keep working after the password changes.

`support_contact` is where users can reach you: a page's URL, or an email address. Every notification receives it as `$contact`. The security notices, the emailed code and the email change notice then end with "If this wasn't you and you need help, contact us" and a link. `null` leaves that line out. See [Security Emails](security-log-and-emails.md#a-support-contact).

`enrollments.keep_for` is how long a user has to finish adding a sign-in method once started. See [Adding an Authenticator](authenticators.md#adding-an-authenticator).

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

`limit` is how many devices an account keeps. A sign-in from a new browser past that limit forgets, and signs out, the device seen longest ago. Only a sign-in that proved something makes room this way. A browser returning on ["remember me"](devices-and-sessions.md#remember-me) never pushes another device out. At the limit the new browser gets no device, and the owner is told anyway. `null` means no limit.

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
| `overlapping_requests` | Whether Keyring's `StartSession` replaces Laravel's. A request sent before a sign in, step-up or sign-out, which gave the session a new ID, then doesn't save the old session or send its cookie. So it almost never undoes the change. This covers every route that starts a session, Sanctum's stateful API included. `false` keeps Laravel's. See [Requests That Overlap a Sign In](devices-and-sessions.md#requests-that-overlap-a-sign-in). |
| `remember_cookie` | The cookie that ties "remember me" to its session. `null` is `remembered_session`, prefixed over HTTPS like the device cookie. |
| `remember_grace` | After the "remember me" cookie is used, the browser's other requests sent with it still get in for this long. Each cookie works once. Sending a used one after the grace period ends the session. `0` leaves no room, so requests sent together end it. See [a cookie used twice](devices-and-sessions.md#a-cookie-used-twice). |
| `continue_as_guest` | Route names, as `Request::routeIs()` takes them, such as `docs.*`. A page visit whose session ended is asked again as a guest, with the `signed-out` status flashed, instead of being sent to log in. JSON requests still get a `401`. See [Pages That Also Serve Guests](devices-and-sessions.md#pages-that-also-serve-guests). |
| `sweep_every` | How often [`keyring:sweep`](devices-and-sessions.md#sweeping-ended-sessions) runs on the `database` driver, such as `'5m'`. It ends sessions that timed out with no request, and announces again any ended session whose event was lost. A bare number counts seconds. Longer than 12 hours runs every 12 hours. `null` leaves the sweep off. Anything that isn't a duration also leaves it off, with a warning in your log. |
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
],
```

These only matter with `Features::impersonation()` on and [`Keyring::allowImpersonationWhen()`](impersonation.md#who-may-impersonate-whom) set.

| Key | Meaning |
|---|---|
| `lifetime` | How long an impersonation lasts before it ends and returns the impersonator. It's never longer than `sessions.absolute`. `null` is an hour. With the feature on, a value that isn't a duration, or is `0`, throws an `InvalidArgumentException` naming the option when the app boots. Nothing proved beforehand carries over, and every change to how the user signs in is refused until it ends. See [The Time Limit](impersonation.md#the-time-limit). |
| `show_in_sessions` | Whether the impersonated session shows in the user's [sessions list](impersonation.md#the-sessions-list), marked with who is in it, so they can end it. With `false` it's left out, except from the list the impersonated session asks for. It still ends with the other sessions, and still counts in "sign out everywhere else". |
| `show_in_activity` | Whether `impersonation_started` and `impersonation_ended` appear in [`Keyring::activity()`](security-log-and-emails.md#showing-recent-activity) on both accounts. With `false` they're listed in `Keyring::unlistedActivityTypes()`, and still written. This is the only way to hide Keyring's own types. Listing them in `security_log.unlisted` doesn't hide them. It doesn't keep the session secret either: what the impersonator does, such as signing out, stays in the user's activity. See [The Security Log and Events](impersonation.md#security-log-and-events). |
| `middleware` | What starting an impersonation takes, on top of being signed in and not already impersonating. By default, two factors proved in the last 15 minutes. An empty list asks for nothing more. |
| `redirect_url` | Where starting goes. `null` is `home`. |
| `return_url` | Where stopping, or running out, goes. `null` is `home`. |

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

`email_changes.confirmable_for` is how long the emailed confirmation link works. `revertable_for` is how long the old address can undo the change. `established_after` is how long an account must have had a second factor before proving it lets a change skip the old address's confirmation. It also sets how far back undoing a change removes sign-in methods. See [Confirming](protected-changes.md#confirming). This is separate from [`authenticator_changes.established_after`](#account-changes-and-enrollment).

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

> [!WARNING]
> With bcrypt, passwords over 72 bytes are refused, not truncated, so `max` isn't reached.

To accept every password up to `max`, hash with argon2id. Users who still have bcrypt hashes are rehashed as they sign in, so keep `HASH_VERIFY` off while some remain:

```ini
HASH_DRIVER=argon2id
HASH_VERIFY=false
```

Keyring doesn't pre-hash passwords to get around this, since those hashes wouldn't check with Laravel's hasher. The [conformance suite](testing.md#the-conformance-suite) fails on bcrypt until you switch, or say you're keeping it.

`context` lists words a password mustn't be made of: your organisation, products, systems, projects, departments and roles, as OWASP ASVS 5.0.0 (6.1.2) asks. Keyring always adds your app's name and what it knows about the user. See [Context-Specific Words](protected-changes.md#context-specific-words).

`uncompromised` checks new passwords against Have I Been Pwned. `null`, the default, runs the check in production only, so local and test runs make no network calls. `true` or `false` chooses for every environment.

Laravel's check fails open. When Have I Been Pwned can't be reached, times out or errors, the password is let through, and only the [bundled list](protected-changes.md#password-rules) of common passwords stands in the way. Set `refuse_unchecked` to `true` to refuse instead. Keyring makes the request itself, sending only the first five characters of the password's SHA-1. A password with no answer is refused with `keyring::keyring.password_unchecked`, which asks the user to try again. The cost is that nobody can register, change or reset a password while the service is unreachable. Keyring waits up to 10 seconds, asks only `api.pwnedpasswords.com`, and treats a redirect as no answer. It only applies where `uncompromised` runs.

Laravel's check uses the `Illuminate\Contracts\Validation\UncompromisedVerifier` bound in the container, so you may bind your own, such as one that checks a copy of the breach data you host. `refuse_unchecked` doesn't use that binding, since a verifier can only answer yes or no. With your own verifier, leave the option off and have it answer `false` when it can't check.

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

`per_account` and `per_ip` are the default attempts per minute, for each factor, per account and per IP address. `consecutive` is how many failures in a row one of an account's authenticators allows before it's refused for that account. `null` means no cap. 100 is the most NIST SP 800-63B-4 allows (Sec. 3.2.2). These are counted in `keyring_failure_counts`, and nothing lifts a refusal by itself. See [At the Cap](security.md#at-the-cap). `consecutive_elsewhere` is how many of those may come from browsers the account hasn't signed in from. The rest are kept for the owner's own sign-ins. It only applies with `Features::devices()` on.

`remember_names_for` is how long the cache keeps failures counted under each typed username, from the first one. A sign-in doesn't clear them.

Each lockout lasts twice as long as the last, up to `longest_lock`, or `longest_ip_lock` for a whole IP address. `lock_after` refuses an account as it would be at the cap, once it has been locked out that many times in a day. It stays refused until a password reset. See [Locking Until a Reset](security.md#locking-until-a-reset).

`codes` and `codes_per` cap how many codes an account can be sent for one factor in each period. `notices` and `notices_per` cap security notices of one kind, or email change requests, per account or address. Registration mails an address at that rate too. See [Rate Limiting](security.md#rate-limiting).

Keyring keeps its counts and locks in the cache store Laravel's rate limiter uses: `cache.limiter` in `config/cache.php`, or your default store. Point it at a database or Redis store. Octane's `octane` store is in memory, isn't atomic across workers, and is emptied by a restart. See [Octane's Cache Store](security.md#octanes-cache-store).

Keyring's form routes share a limiter named `keyring`: registration, password resets, enrollment, email changes, verification emails, and the buttons on pages opened from emailed links. It allows 6 requests a minute per user, or per IP address for guests. Keyring applies it with `keyring.throttle`, which runs after the session middleware and the route's other checks, such as `changes_middleware`. Laravel's `throttle` middleware runs earlier, so a "remember me" cookie for an ended session could spend the owner's six on requests that are then signed out. A signed-out request, or one refused for a recent verification, isn't counted. `keyring.throttle:{name}` uses another limiter. To change the limit, define your own `keyring` limiter in a service provider's `boot()` method:

```php
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Keyring\Support\TooManyAttempts;

RateLimiter::for('keyring', fn (Request $request) => Limit::perMinute(10)
    ->by($request->user() ? $request->user()->getMorphClass().':'.$request->user()->getKey() : $request->ip())
    ->response(new TooManyAttempts('keyring')));
```

`keyring-session-changes` covers `PUT /user/password`, `DELETE /user/sessions` and `DELETE /user/devices`. It allows 6 requests a minute for each session, and 30 a minute for all of the user's sessions together. The 30 caps guesses at `current_password` from someone who signs in on many sessions. The per-session count follows the session's first [registry record](devices-and-sessions.md#the-session-registry), so it carries across the records a session moves to. It's kept apart from `keyring`, so another session's cheap form requests can't keep the owner from changing the password or signing out. A request on a record that has ended is signed out before it's counted. With `sessions.middleware` off, such requests are counted apart, at 6 a minute for all of the user's ended records together. Define the same limiter to change it. It may return a list of limits, as Keyring's does. `Sessions::current($request)?->origin()` gives the session's first record ID, which Keyring's own limiter keys on.

`GET /login/{factor}/options` uses `keyring-login-options`: 60 requests a minute per IP address. Login pages fetch options on every load for passkey autofill, and an office can share one address. At the limit, autofill stops offering passkeys until the next minute.

Pages opened from emailed links use `keyring-pages`: 60 requests a minute per IP address. Their buttons are still held to `keyring`, so opening both ends of an email change, or reloading, doesn't use up the buttons' attempts.

To change either, define a limiter of the same name.

`TooManyAttempts` is the response Keyring's own four limiters answer with. It sends Laravel's `429` after dispatching `Keyring\Events\RateLimited`, which the security log records as [`rate_limited`](security-log-and-emails.md#entry-types). A limiter you define without that `response()` still limits requests, but writes nothing to the log.

## Messages and Translations

Keyring's text lives in two translation files, under the `keyring::` namespace:

| File | What It Holds |
|---|---|
| `lang/en/keyring.php` | Validation and error messages, such as `keyring::keyring.invalid`. |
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
| `Keyring::createUsersUsing($action)` | Sets the registration action. See [Registration](sign-in-flow.md#registration). |
| `Keyring::resetUserPasswordsUsing($action)` | Sets the password reset action. See [Resetting the Password](protected-changes.md#resetting-the-password). |
| `Keyring::updateUserPasswordsUsing($action)` | Sets the password change action. See [Changing the Password](protected-changes.md#changing-the-password). |
| `Keyring::validateEmailChangesUsing($action)` | Sets the email change validation action. See [Requesting a Change](protected-changes.md#requesting-a-change). |
| `Keyring::routes()` | Registers Keyring's routes yourself, when `routes` is `false`. See [Routes](#routes). |
| `Keyring::useAuthenticatorModel($model)` | Uses your subclass of `Keyring\Models\Authenticator`. |
| `Keyring::useDeviceModel($model)` | Uses your subclass of `Keyring\Models\Device`. See [Your Own Device Model](devices-and-sessions.md#your-own-device-model). |
| `Keyring::usePendingChangeModel($model)` | Uses your subclass of `Keyring\Models\PendingChange`. |
| `Keyring::useSecurityEventModel($model)` | Uses your subclass of `Keyring\Models\SecurityEvent`. |
| `Keyring::useFailureCountModel($model)` | Uses your subclass of `Keyring\Models\FailureCount`. |
| `Keyring::attempt($request, $factor)` | Starts a sign-in from a route of your own, through the login form's pipeline. See [Starting a Sign In Yourself](sign-in-flow.md#starting-a-sign-in-yourself). |
| `Keyring::requirePasswordChange($user, $reason = null)` | Holds a user until they choose a new password. `requiresPasswordChange($user)` asks if they're held. `cancelPasswordChange($user)` releases them and forgets the password the hold was placed over. See [Requiring a Password Change](protected-changes.md#requiring-a-password-change). |
| `Keyring::unlock($user, $factor = null)` | Lets a locked-out user try again without a reset. It lifts their risk lock and clears limits, locks and failures in a row. With a factor name, as in `'totp'`, it clears only that factor, such as one refused at the cap. See [At the Cap](security.md#at-the-cap). |
| `Keyring::allowSignInWhen($callback)` | Decides who may be signed in at all, such as accounts that aren't banned. See [Who May Sign In](sign-in-flow.md#who-may-sign-in). |
| `Keyring::allowEnrollmentWhen($callback)` | Decides who may add a sign-in method, in place of the verified email rule. See [Who May Enroll](authenticators.md#who-may-enroll). |
| `Keyring::allowImpersonationWhen($callback)` | Decides who may sign in as whom. Nobody may until it's called. See [Who May Impersonate Whom](impersonation.md#who-may-impersonate-whom). |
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
