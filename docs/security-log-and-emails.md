# Security Log & Emails

- [Introduction](#introduction)
- [The Security Log](#the-security-log)
    - [Without the Table](#without-the-table)
    - [Request IDs](#request-ids)
    - [Times](#times)
    - [Refusals That Repeat](#refusals-that-repeat)
    - [Refused Links](#refused-links)
    - [Showing Recent Activity](#showing-recent-activity)
    - [Pruning](#pruning)
    - [What's Stored](#whats-stored)
    - [Severity](#severity)
    - [Entry Types](#entry-types)
- ["Was This You?" Alerts](#was-this-you-alerts)
- [Security Emails](#security-emails)
    - [Email Types](#email-types)
    - [Where a Sign In Came From](#where-a-sign-in-came-from)
    - [Times in Emails](#times-in-emails)
    - [A Support Contact](#a-support-contact)
    - [Greeting the Reader by Name](#greeting-the-reader-by-name)
    - [Emails a Flow Needs](#emails-a-flow-needs)
    - [Your Own Templates](#your-own-templates)
    - [Slack, SMS and Other Channels](#slack-sms-and-other-channels)
    - [Sending Something Else Entirely](#sending-something-else-entirely)
- [Laravel's Auth Events](#laravels-auth-events)

## Introduction

Keyring writes a security log of what happens to your users' accounts, and it emails them when something important changes. This page covers reading the log, showing recent activity, the "was this you?" alerts, and the security emails and how to change them.

## The Security Log

Keyring writes each entry as a `Keyring\Models\SecurityEvent` row in the `keyring_events` table. The log is on by default, through `Features::securityLog()`. Configure it in the `security_log` section of `config/keyring.php`:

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
```

A row has a `type`, a `severity`, the user (`authenticatable_type` and `authenticatable_id`), a `factor`, a `device_id`, an `ip`, a `user_agent`, a `request_id`, `meta`, `seen_at` and `created_at`. The log never holds passwords, codes, tokens, signatures, session IDs or anything else from the request body.

While someone is [impersonating](impersonation.md#security-log-and-events) a user, the requests are the impersonator's. So any entry written on the user's account in those requests has no IP address or user agent, and neither do the user's `impersonation_started` and `impersonation_ended` entries. The impersonator's own entries keep them.

The log never stops a sign in. If a write fails, Keyring reports the error, writes the entry to [your application's log](#without-the-table) instead, and carries on. The one exception is `protection_bypassed`. If that entry can't be written, [`Keyring::withoutProtection()`](protected-changes.md#bypassing-protection) throws before it runs your callback, so a bypass is never unlogged.

### Without the Table

Without `Features::securityLog()`, nothing is written to `keyring_events`. Each event becomes a line in your application's log instead, written as `Keyring: {type}` at the entry's [severity](#severity). The context holds `at` (the time, [with its offset](#times)), `user` (as `{morph class}:{id}`), `factor`, `device_id`, `ip`, `user_agent`, `request_id` and `meta`.

Set `security_log.channel` to the channel to use. Leave it empty for your default channel:

```php
// config/logging.php
'security' => ['driver' => 'daily', 'path' => storage_path('logs/security.log'), 'days' => 180],
```

```bash
KEYRING_LOG_CHANNEL=security
```

The channel decides how long lines are kept and who can read them.

> [!WARNING]
> The "was this you?" alerts, [`Keyring::activity()`](#showing-recent-activity) and the `RepeatedFactorFailures`, `SuccessAfterFailures` and `CredentialStuffing` risk signals all read the table. Without it, they find nothing.

### Request IDs

Every entry a request writes gets the same `request_id`, so you can read them together:

```php
SecurityEvent::query()->where('request_id', $event->request_id)->oldest('id')->get();
```

The ID comes from Laravel's [Context](https://laravel.com/docs/context) feature. If your app already sets one, such as `trace_id`, Keyring uses it:

```php
use Illuminate\Support\Facades\Context;
use Illuminate\Support\Str;

// A middleware of yours
Context::add('trace_id', (string) Str::uuid());
```

Set `security_log.context_key` to your key. Your log lines and any queued job from the request then carry the same ID. Without one, Keyring makes a UUID and keeps it hidden. An ID over 64 characters is cut. Set the key to `null` to leave `request_id` empty.

### Times

`created_at` is a plain timestamp in `app.timezone`, with no offset. Leave `app.timezone` as `UTC`, the Laravel default and what OWASP ASVS 5.0.0 (16.2.2) recommends. Lines in [your application's log](#without-the-table) carry an offset, as `at`, instead.

### Refusals That Repeat

Refused users can ask again as often as they like, so Keyring limits how often refusals are written:

- **A lock is logged when it starts.** `locked_out` is written once per factor and IP address, until the lock's wait is over. `rate_limited` is written once per route, until that limiter has room again. Every refused request still dispatches its event, [`Lockout`](events.md#signing-in-and-confirming) or [`RateLimited`](events.md#refusals), so your listeners see each one.
- **Refusals are counted.** `locked_out`, `rate_limited`, `access_refused`, `enrollment_refused`, `authenticator_removal_refused`, `password_removal_refused`, `link_refused`, `verification_refused`, `impersonation_refused`, and `factor_failed` for an unknown name are each written at most `security_log.refusals` times per `refusals_per`. The default is 20 an hour. The count is per account, or per IP address when no account is named.
- **The log says where it stopped.** The first entry left out is replaced by one `refusals_limited` entry.

A failed factor for a real account isn't limited this way. The account's own [rate limits](security.md#rate-limiting) bound it instead.

Set `refusals` to `null` to write every refusal. The counts live in the rate limiter's cache store.

### Refused Links

The `link_refused` entry covers each emailed link Keyring checks:

| `link` | `reason` |
|---|---|
| `email_change_confirm`, `email_change_revert` | `token` when the token was wrong. `ended` when the change is over (expired, cancelled, used or undone). `unknown` when there's no such change. Only pressing the page's button is logged. |
| `password_reset` | `token` when the token wasn't sent to that address or has expired. The entry holds neither the token nor the address. |
| `sign_in_link` | `token` when the link's token isn't one Keyring made. A link that has ended (used, replaced, expired) isn't logged, since mail scanners open links after they're used. |
| A signed route's name, such as `verification.verify` | `signature` when the signature didn't match. `expired` when it matched but is out of date. |

Signed links are checked by the `keyring.signed` middleware. It works like Laravel's `signed` middleware, with the refusal logged. To log refusals on a route of your own, add the middleware to it:

```php
Route::get('/invitations/{invitation}', AcceptInvitation::class)->middleware('keyring.signed:relative')->name('invitations.accept');
```

### Showing Recent Activity

`Keyring::activity()` returns a user's most recent entries, newest first. It takes an optional limit, which defaults to `25`:

```php
use Keyring\Facades\Keyring;

return Inertia::render('settings/security', [
    'activity' => Keyring::activity($request->user())->map(fn ($event) => [
        'type' => $event->type,
        'factor' => $event->factor,
        'ip' => $event->ip,
        'at' => $event->created_at->toIso8601String(),
    ]),
]);
```

Some entries are about a user without being something they did, such as a token a package issued to another app's server. List those types in `security_log.unlisted`, and `Keyring::activity()` leaves them out:

```php
'security_log' => [
    // ...
    'unlisted' => ['acme.token_issued'],
],
```

A package can add its own types when it boots:

```php
config()->push('keyring.security_log.unlisted', 'acme.token_issued');
```

Start each type with the package's name so it can't clash with another. Your own service provider can push too, with `config()->push()`. Don't assign the option there, since that replaces what packages have pushed. Keep the option a list, even for one type. A string leaves nothing out, and the first package to push to it throws an error.

Keyring's own types are never left out, even if you list them. The impersonation entries are the exception. `Keyring::activity()` leaves out `impersonation_started` and `impersonation_ended` when [`impersonation.show_in_activity`](configuration.md#impersonation) is `false`, and `impersonation_refused` is never hidden.

Unlisted entries still belong to the user. Only `Keyring::activity()` leaves them out. If you build your own activity page, add `->whereNotIn('type', Keyring::unlistedActivityTypes())` to the query. That's the list `Keyring::activity()` uses, including the two impersonation types when `impersonation.show_in_activity` is `false`.

### Pruning

`keyring:prune` deletes entries older than `security_log.keep_for`, which is 180 days by default. Keyring [schedules it daily](devices-and-sessions.md#pruning).

When a user is force deleted, their entries go with them. A soft deleted user keeps theirs.

### What's Stored

Entries keep the request's IP address and user agent. To store less, tell Keyring what to keep. Rate limits always use the real address, but the `ip` in security emails follows this too:

```php
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

// The network, not the machine. Or return null to keep none.
Keyring::recordIpsUsing(fn (Request $request) => IpUtils::anonymize((string) $request->ip()));
```

For everything Keyring keeps, see [What Keyring Keeps](security.md#what-keyring-keeps).

### Severity

Each entry has one of four severities, stored in the `severity` column as a `Keyring\Enums\Severity` case. They're PSR-3 log levels, so a [log channel](#without-the-table) filters them with its usual `level` setting.

| Severity | Means |
|---|---|
| `info` | Someone did what they were allowed to do. |
| `notice` | How the account signs in has changed, or something is worth a look. |
| `warning` | Something failed or was refused, or looks like someone else at work. |
| `critical` | A sign-in method or a safeguard can't be relied on. |

`Severity::of()` returns the severity of a type. Your own types are `info` unless you say otherwise:

```php
use Keyring\Activity\SecurityLog;
use Keyring\Enums\Severity;

app(SecurityLog::class)->record('exported_data', $user, severity: Severity::Notice);
```

To watch the most serious entries, query for them, or send the log to a channel that raises alerts:

```php
use Keyring\Enums\Severity;
use Keyring\Models\SecurityEvent;

SecurityEvent::query()->where('severity', Severity::Critical)->where('created_at', '>', now()->subDay())->get();
```

### Entry Types

| Type | Severity | When | `meta` |
|---|---|---|---|
| `signed_in` | info | A login completed. | `factors` |
| `confirmed` | info | A step-up completed. | `factors` |
| `factor_failed` | warning | A factor failed. | |
| `second_factor_failed` | warning | A factor failed after the password, or after another first step such as an [identity provider](sso.md) sign in. | |
| `locked_out` | warning | A rate limit started refusing an IP address for a factor. Logged once per lock, and not linked to a user. | `retry_after` |
| `rate_limited` | warning | The [form limiter](configuration.md#pending-logins-timebox-and-rate-limits) refused one of Keyring's other routes. Logged once per route for each wait. | `limiter`, `route`, `retry_after` |
| `account_locked` | warning | Failed attempts got the password or a passkey refused until a password reset. | |
| `signed_out` | info | The user signed out. | |
| `authenticator_added`, `authenticator_removed` | notice | A sign-in method was added or removed. | `name` |
| `provider_unlinked` | notice | An identity provider said the user deleted their account there, and Keyring removed the link. See [When a User Leaves](sso-providers.md#when-a-user-leaves). | `name`, `provider`, `reason` |
| `recovery_codes_generated` | info | New recovery codes were made. | |
| `recovery_code_used` | notice | A recovery code was used. | `remaining` |
| `new_device` | notice | A sign in from a new device. | `device` |
| `device_revoked` | info | A device was signed out. | `device` |
| `device_reported` | warning | A device was signed out from the "this wasn't me" link. | `device` |
| `sessions_revoked` | info | Sessions were signed out. | `count` |
| `session_ended` | info | Keyring signed a session out on its own. | `reason`: `revoked`, `expired`, `idle`, `other_user`, `reused`, `risk` or `not_allowed` |
| `session_resumed` | info | ["Remember me"](devices-and-sessions.md#remember-me) signed a browser back in. Nothing was proved. | |
| `remember_me_reused` | warning | A ["remember me" cookie was used twice](devices-and-sessions.md#a-cookie-used-twice), and the session ended for both browsers. | `device` |
| `session_contested` | warning | Two requests holding one session both moved it, so the [session ended for both](devices-and-sessions.md#a-contested-session). | `device` |
| `email_change_requested` | info | An email change was requested. | |
| `email_changed` | notice | An email change was applied. | |
| `email_change_reverted` | warning | An email change was undone. | |
| `password_changed` | notice | The password was changed. | |
| `password_reset` | notice | A reset completed. It cleared the account's [sign-in lockouts](security.md#rate-limiting). | `sign_in_locks_cleared` |
| `password_removed` | notice | The password was [removed](protected-changes.md#removing-the-password), by the user or by your app. | |
| `protection_bypassed` | warning | [`Keyring::withoutProtection`](protected-changes.md#bypassing-protection) was used, by the signed-in user. | `reason` |
| `clone_suspected` | critical | A passkey or security key's counter went backwards. | `name` |
| `risk_step_up`, `risk_reauthenticate`, `risk_notified`, `risk_password_change` | notice | A risk action did something. `risk_password_change` holds the user until [they choose a new password](protected-changes.md#requiring-a-password-change). | `checkpoint`, `score`, `reasons` |
| `risk_denied`, `risk_locked`, `risk_revoked_sessions` | warning | A risk action refused, locked or signed out. | `checkpoint`, `score`, `reasons` |
| `access_refused` | warning | A user asked for an authenticator, device or session that isn't theirs or doesn't exist. Also written when they open another account's verification link. | `resource` (`authenticator`, `device`, `session` or `email_verification`), `id` (cut to 64 characters; a session's [handle](devices-and-sessions.md#listing-and-ending-sessions), never its registry ID) |
| `enrollment_refused` | warning | A sign-in method wasn't added. | `reason`: `invalid`, `not_allowed` (the account [may not add one yet](authenticators.md#who-may-enroll)), `frozen` (see [frozen sign-in methods](authenticators.md#frozen-sign-in-methods)), or `password` (the [password](authenticators.md#the-password-for-a-first-second-factor) was wrong) |
| `authenticator_removal_refused` | warning | A sign-in method was kept, because removing it would break the user's sign-in policy or the methods are [frozen](authenticators.md#frozen-sign-in-methods). | `name`, `reason` (`last_factor` or `frozen`) |
| `password_removal_refused` | warning | The password was kept, for the same reasons. | `reason` (`last_factor` or `frozen`) |
| `link_refused` | warning | An emailed link was refused. | `link` and `reason`, [below](#refused-links) |
| `verification_refused` | critical | A sign in or step-up was refused at the end, because a [mandatory step](sign-in-flow.md#mandatory-steps) hadn't run. | `skipped`, the steps |
| `refusals_limited` | warning | Entries of a refused kind stopped being written for a while. See [Refusals That Repeat](#refusals-that-repeat). | `type`, the entry type left out |
| `impersonation_started` | notice | Someone signed in as another user. Logged on both accounts. See [Impersonation](impersonation.md#security-log-and-events). | `impersonator` and `user` (the two IDs), `role` (`impersonator` or `impersonated`) |
| `impersonation_ended` | info | An impersonation ended. Logged on both accounts, or on the other alone once one is deleted. | `impersonator`, `user`, `role`, `reason` (`stopped`, `expired`, `revoked`, `impersonator_session_ended`, `lost`, `signed_out` or `failed`), `returned` |
| `impersonation_refused` | warning | A start of an [impersonation](impersonation.md#security-log-and-events) was refused. Logged on the impersonator's account. | `reason` (an [`ImpersonationRefusal`](impersonation.md#from-your-own-code) value, such as `not_allowed`, or `not_found` for an ID nobody has), `user` (the ID asked for, cut to 64 characters) |

The [Rust crate](rust/security-log-and-emails.md#entry-types) and the [Go module](go/security-log-and-emails.md#entry-types) also write `password_outcome_unknown` (notice, `meta.via`), for a reset or change whose action they stopped at its deadline. This package runs your action to the end, so it never writes one. Its nearest case is a worker killed between your action's commit and what Keyring does after it, which no package can catch.

A wrong password for an unknown account is logged as `factor_failed`, with no user. Form validation errors aren't logged.

## "Was This You?" Alerts

After a successful sign in, Keyring flashes `keyring.alerts` to the session. These are unseen log entries worth asking the user about.

```json
[
  { "type": "second_factor_failed", "factor": "totp", "at": "2026-11-08T09:12:00+00:00", "ip": "198.51.100.4" }
]
```

With `Features::devices()` on, a browser only gets alerts for entries logged after the account first used that browser. A browser first used after an alert was logged doesn't get it either, since it could belong to whoever caused the event.

The types that become alerts are listed in `security_log.alerts`. Any [entry type](#entry-types) can be added. A `second_factor_failed` alert is the classic sign that someone else knows the password.

To read alerts yourself, call `pullAlerts()`. It returns the unseen alerts, newest first, and marks them seen, so each comes back once. Pass `since:` to get only the entries logged after a time:

```php
use Keyring\Activity\SecurityLog;

$alerts = app(SecurityLog::class)->pullAlerts($request->user());
```

A JSON sign in returns them too, as `alerts` on the `200` `authenticated` answer. The list is empty when there's nothing to ask about. Alerts are also flashed for JSON requests, so a page loaded afterwards can read them. A frontend Laravel doesn't serve should show the ones in the answer, and not also read the flash, or it'll show them twice. See [Where Each Answer Goes](headless.md#where-each-answer-goes).

To show a banner, share the alerts through your Inertia middleware:

```php
// app/Http/Middleware/HandleInertiaRequests.php
public function share(Request $request): array
{
    return [
        ...parent::share($request),
        'keyringAlerts' => fn () => $request->session()->get('keyring.alerts', []),
    ];
}
```

## Security Emails

Keyring's emails are ordinary Laravel notifications in the `Keyring\Notifications` namespace, sent through your mailer. Nothing to publish or register. To replace one, or turn it off, pass a class or `null` to `Keyring::notifications()`, usually from your `KeyringServiceProvider`:

```php
use Keyring\Notifications\CloneSuspected;

Keyring::notifications([
    'new_device' => \App\Notifications\NewDevice::class,   // yours instead of Keyring's
    'recovery_code_used' => null,                            // not sent
    'clone_suspected' => CloneSuspected::class,              // the one notice that starts off
]);
```

Types you leave out keep Keyring's notification. Every security notice starts on except `clone_suspected`, which you turn on by listing it as above. A notice is only sent when its event happens, so these need their feature on:

- `new_device` needs `Features::devices()`.
- `second_factor_failed` needs a sign-in method besides the password.
- `email_changed` and `email_change_reverted` need `Features::emailChanges()`.

Calling `Keyring::notifications()` again adds to earlier calls. An unknown type throws an `InvalidArgumentException`.

An account gets each kind of notice at most `limits.notices` times every `limits.notices_per` (5 an hour by default), so nobody can make your app mail one person without end. The [security log](#the-security-log) records every event either way.

A `MustVerifyEmail` user gets no security emails until the address is verified. The one exception is `password_changed` after a reset, since the reset link went to that address.

To reword an email, translate its strings. Each goes through `__`, so a line in `lang/en.json` replaces it. To restyle them all, publish Laravel's mail template with `php artisan vendor:publish --tag=laravel-mail`.

### Email Types

The security notices, each sent to the user. Each notice receives the named constructor arguments in the Passes column, built through the container.

| Type | Sent When | Passes |
|---|---|---|
| `new_device` | A sign in from a new device. | `url`, the ["this wasn't me" link](devices-and-sessions.md#the-this-wasnt-me-link). None for a ["remember me"](devices-and-sessions.md#remember-me) browser on an account at `devices.limit`. |
| `password_changed` | The password was changed or reset. | |
| `password_removed` | The password was [removed](protected-changes.md#removing-the-password). | |
| `authenticator_added` | A sign-in method was added. | `name`, and `url` when [`authenticators_url`](configuration.md#account-changes-and-enrollment) is set |
| `authenticator_removed` | A sign-in method was removed. | `name` |
| `second_factor_failed` | The password, or an identity provider sign in, was right, but the next factor failed. | `name`, the first step's method, when it wasn't the password |
| `recovery_code_used` | A recovery code was used. | `remaining` |
| `recovery_codes_generated` | A new set of recovery codes was made, including the set that comes with a first extra sign-in method. | `url`, when `authenticators_url` is set |
| `account_locked` | Failed attempts got the password or a passkey refused until a reset. | `url` (the `password.request` route, when the app has one), `device`, `ip` |
| `suspicious_activity` | A [risk action](risk.md#actions) with `notify()` ran. | `reasons` |
| `clone_suspected` | A passkey or security key looked cloned. | `name` |
| `email_changed` | An email change was applied. Sent to both addresses. | |
| `email_change_reverted` | An email change was undone. | |

Every notice also gets `at` (when it happened, as a date), `when` (the same moment as English text, in the same timezone as `at`, the way older releases showed it), `device`, `ip`, `location` ([where the request came from](#where-a-sign-in-came-from)) and `contact`, your [support contact](#a-support-contact). The copy of `email_change_reverted` sent to the new address leaves out `device`, `ip` and `location`, since that address may belong to whoever took over the account.

Most notices tell the user who didn't do it to change their password and check their sign-in methods. `authenticator_added` and `recovery_codes_generated` also say to sign out everywhere, since someone else may be signed in. With `authenticators_url` set, both have a "Review your sign-in methods" button. The link is built from `APP_URL`, carries no token, and does nothing until the owner is signed in on that page.

Values such as `name`, `device` and `reasons` can contain what a user or browser sent. Keyring cuts each to one line of at most 500 characters. Its own emails pass them through `Keyring\Support\MailText::plain`, since Laravel reads mail lines as Markdown, and a name could otherwise add a link. Do the same in your own `MailMessage` lines, and escape them anywhere else you show them.

### Where a Sign In Came From

An IP address alone doesn't tell most people whether a sign in was theirs. With a [locator](devices-and-sessions.md#locations), Keyring's emails also say roughly where the request came from, after the device:

```text
When: Fri, Dec 4, 2026 9:12 AM
Device: Firefox on Windows
Location: near Leeds, United Kingdom
IP address: 203.0.113.7
```

When the locator knows only the country, the line is `Location: United Kingdom`. An IP address only places someone roughly, so a town is "near". Without a location, the line is left out. That's the case with the default `NullLocator`, with a locator that can't place the request, and with one that throws, which is reported while the email still goes.

The location is the request's, as [`Location::of($request)`](devices-and-sessions.md#locations) gives it, so the locator is still asked at most once per request. A sign in that records a device asks it nothing more. Other requests that send a notice, such as a password change, are located too, and a notice you've turned off asks nothing. Each notice gets it as `location`, an array of whichever of `city`, `region` and `country` the locator knew, or `null` when none is left. Since a [header locator](devices-and-sessions.md#locations)'s parts come from the request, each is held to what a place looks like: one line, without control or formatting characters (other than the zero-width joiners some scripts need), and not blank. A `country` must be a two-letter code, which also leaves out Cloudflare's `T1` for Tor. A `city` or `region` must be at most 64 characters, with no `/`, `:` or `@` and no dot between letters or digits, so nothing in the line looks like a link or an address. A part that doesn't fit is left out, and the rest of the location kept. Coordinates, and anything else your locator returns, are left out too, since a queued notice is stored in your queue and, if it fails, in `failed_jobs`. `$notice->place()` gives the line's wording, or `null`.

A two-letter country code, such as `GB`, is named in the email's language. In English, the name comes from Keyring's own table, which the Rust crate and the Go module use too, so every port and every server names a country the same way: `MK` is `North Macedonia` and `TR` is `Türkiye` whatever ICU the server has. `bin/country-names` writes the table from ICU's English names. In another language, the name comes from PHP's `intl` extension, so a Dutch email says `Verenigd Koninkrijk`. `intl` isn't required: without it, an email in another language names the country in English. A code the table doesn't know is shown as the locator gave it. To reword the line, or to send it in another language, translate `Location` in your `lang/{locale}.json`, and `near :place, :country` (`near :place` when there's a town but no country) in `keyring::keyring.near_in` and `keyring::keyring.near`, in a copy [published](configuration.md#messages-and-translations) to `lang/vendor/keyring/{locale}/keyring.php`. Keyring ships English only, so an app in another language that leaves these out gets them in English.

The IP address line follows [`Keyring::recordIpsUsing()`](recipes.md#storing-less-about-requests), as the security log, devices and sessions do: when it returns `null`, the emails show no address. The location is looked up from the real address, as a device's is, so to keep it out of emails and devices alike, leave `devices.locator` unset.

### Times in Emails

Each notice's "When" line comes from `$notice->whenFor($notifiable)`, which formats `at` with Carbon's `isoFormat`. It uses your app's locale and the timezone `at` was made in. Keyring makes `at` with `now()`, so that's PHP's timezone during the request, which Laravel sets from `app.timezone`, the same one `when` has always used. So a Dutch app in `Europe/Amsterdam` shows `do. 3 dec. 2026 20:41`, and an `en` or `en_US` app in UTC shows `Thu, Dec 3, 2026 7:41 PM`, as older releases did. Regional English follows its region: `en_GB` shows `Thu, 3 Dec 2026 19:41`, and `en_IN` leaves out the weekday. For a user model that implements Laravel's `HasLocalePreference`, or a notification given a `locale()`, Laravel switches to that locale while it sends, so the line follows it. If Carbon doesn't know the locale, the line is in English.

The format is the `keyring::keyring.notice_time` translation. It's `llll` by default, Carbon's short date and time for each language. A language with no `notice_time` of its own gets your fallback language's line, or `llll` when that has none either. The month and day names are still the reader's, so a format written for English, such as `MMMM D, YYYY [at] h:mm A`, reaches a Dutch reader as `december 3, 2026 at 7:41 's middags`: give each language you send in its own line. To change it, publish the [translations](configuration.md#messages-and-translations) and set it per language:

```php
// lang/vendor/keyring/nl/keyring.php
'notice_time' => 'D MMMM YYYY [om] HH:mm',   // 3 december 2026 om 20:41
```

To show each user's own timezone, give `SecurityNotice` a callback in your `KeyringServiceProvider`. It receives the notifiable, and returns a timezone, or `null` for the one `at` has. A blank string, such as an empty `timezone` column, counts as `null`:

```php
use Keyring\Notifications\SecurityNotice;

SecurityNotice::timezoneUsing(fn (object $notifiable) => $notifiable->timezone ?? null);
```

The notices are queued, so the line is built on the queue worker. The callback runs there, which is why it reads the timezone from the notifiable rather than from anything the request set. Without a callback, the line keeps the timezone `at` was made in, which survives the queue, so an app that sets PHP's timezone per request with `date_default_timezone_set()` still gets that one, not the worker's. Laravel picks the locale on the worker too: the notifiable's `HasLocalePreference`, or else the worker's own locale, so a locale your app only set for the request is lost. Implement `HasLocalePreference` on your user model to keep each user's language in queued emails.

The copies sent to an address the account no longer has go to an `AnonymousNotifiable`, which has no `timezone`, so they get the one `at` has. If the callback returns a timezone that doesn't exist, Keyring reports the exception and sends the email in the timezone `at` has. A notice built with no `at`, by your own code say, shows `when` as it was given.

### A Support Contact

NIST SP 800-63B-4 (Sec. 4.6) asks that a notice tell a recipient who says it wasn't them how to get help. Keyring can't know your support team, so set it:

```php
// config/keyring.php
'support_contact' => 'https://example.com/support',   // or 'support@example.com'
```

Every notification Keyring builds gets it as `contact`, flow emails included. The security notices, `VerificationCode` and `EmailChangeNotice` end with "If this wasn't you and you need help, contact us", followed by the contact, as a link when it's a URL or an email address. The default is `null`, which leaves the line out. Set it before you say your notices follow NIST.

Section 4.6 also asks for notices to go to every address an account has, at least two. Keyring only knows the `email` attribute. To send to more, return them from your user model:

```php
// app/Models/User.php
public function routeNotificationForMail(): array
{
    return array_filter([$this->email, $this->backup_email]);
}
```

This also changes where Laravel's own mail goes. Keeping and verifying a second address is up to your app.

To show the user's name beside the address in the To header, as `Taylor Smith <taylor@example.com>`, key each address by the name. That's Laravel's own feature, and it works with any number of addresses:

```php
// app/Models/User.php
public function routeNotificationForMail(): array
{
    return array_fill_keys(array_filter([$this->email, $this->backup_email]), $this->name);
}
```

To greet the user by name in the email itself, see the next section. See [Known Limitations](security.md#known-limitations). The [OWASP ASVS](owasp-asvs.md) page lists what each level expects.

### Greeting the Reader by Name

Every email opens with Laravel's greeting, "Hello!". To open with "Hello Taylor," instead, tell Keyring what to call the reader, usually from your `KeyringServiceProvider`. Laravel's users table only has `name`, the full name, so Keyring can't know the first name by itself:

```php
use App\Models\User;
use Illuminate\Support\Str;
use Keyring\Facades\Keyring;

Keyring::greetUsing(fn (object $notifiable) => $notifiable instanceof User && $notifiable->hasVerifiedEmail()
    ? Str::before($notifiable->name, ' ')
    : null);
```

The callback receives who the email is for, and returns the name, as a string or a `Stringable` such as `str($name)->before(' ')`, or `null` for Laravel's "Hello!". An empty string counts as `null`. It applies to every email Keyring builds: the security notices and the [emails a flow needs](#emails-a-flow-needs) alike. [First Names With hosmelq/name-of-person](recipes.md#first-names-with-hosmelqname-of-person) does this with a package, and names a parser for names a first space doesn't split well, such as "Dr. Taylor Smith".

Return no name until the address is verified, as `hasVerifiedEmail()` does above. Anyone can register with someone else's address and a name like "Urgent, verify your account at evil.example", and the emails that go to that address before it's verified, such as an emailed code or a reset link, would greet its owner with it.

The emails sent to a bare address, such as the email change emails, give the callback an `AnonymousNotifiable`, not your user, so the check above gives them the plain greeting. Don't look a name up from that address: the copy of `email_change_reverted` sent to the new address may be read by whoever took over the account.

The security notices are queued, so for those the callback runs on the queue worker, where there's no request and nobody is signed in. Register it in a service provider, not in middleware, and read the name from `$notifiable` rather than from `auth()` or the request. Otherwise the notices say "Hello!" even when the emails a flow needs, which are sent during the request, greet the reader by name.

Password resets and email verification use Laravel's own `ResetPassword` and `VerifyEmail` notifications, which Keyring doesn't build, so they keep "Hello!". To greet the reader of a reset link too, give `ResetPassword` a `toMailUsing()` callback in your `KeyringServiceProvider` that starts from `MailText::message()`. It keeps Laravel's wording, and the link Keyring builds:

```php
use Illuminate\Auth\Notifications\ResetPassword;
use Keyring\Support\MailText;

ResetPassword::toMailUsing(fn (object $notifiable, string $token) => MailText::message($notifiable)
    ->subject(__('Reset your password'))
    ->line(__('You are receiving this email because we received a password reset request for your account.'))
    ->action(__('Reset Password'), (ResetPassword::$createUrlCallback)($notifiable, $token))
    ->line(__('This password reset link will expire in :count minutes.', ['count' => config('auth.passwords.'.config('auth.defaults.passwords').'.expire')]))
    ->line(__('If you did not request a password reset, no further action is required.')));
```

Leave `VerifyEmail` with "Hello!": it only goes to an address that isn't verified yet, which the callback above gives no name.

`ResetPassword::$createUrlCallback` is the reset link Keyring sets up when `Features::resetPasswords()` is on, or your own from `ResetPassword::createUrlUsing()`. With neither, it's `null` and the snippet throws, so an app whose password resets aren't Keyring's builds the link itself there, as Laravel's own does: `url(route('password.reset', ['token' => $token, 'email' => $notifiable->getEmailForPasswordReset()], false))`.

The greeting is the translation of `Hello :name,`, so a line in `lang/*.json` rewords it, in the reader's language like the rest of the email. The name is your user's text: Keyring cuts it to one line of 100 characters, which any real name fits, takes out control and format characters such as a bidi override (keeping the zero-width joiners names and emoji need), and keeps it plain text, as it does a key's name. Mail apps may still turn text that looks like an address, such as `evil.example/login`, into a link, so the cap leaves little room for that. A callback that throws is reported, and the email goes out with the plain greeting.

Your own templates get the same line from `Keyring::greeting($notifiable)`, or `null` without a name, as plain text. Escape it for where it goes:

- **An HTML Blade view**, as in [Your Own Templates](#your-own-templates): Blade's `{{ }}` is enough.
- **A `MailMessage`'s greeting, or a Markdown view**: `{{ }}` isn't enough. Laravel's template prints the greeting as `# {{ $greeting }}` and reads it as Markdown, so a name like `[Reset your password](https://evil.example)` would become a working link at the top of a security email. Start from `Keyring\Support\MailText::message($notifiable)` in place of `new MailMessage`, which opens with the greeting kept plain text, as Keyring's emails do. To word it your own way, pass your line through `MailText::plain()`:

```php
use Illuminate\Notifications\Messages\MailMessage;
use Keyring\Facades\Keyring;
use Keyring\Support\MailText;

// In a notification of your own:
return MailText::message($notifiable)->line(__('Your password was changed.'));

// Or with a greeting of your own:
$greeting = Keyring::greeting($notifiable);

return (new MailMessage)
    ->greeting($greeting === null ? __('Hi!') : MailText::plain($greeting.' '.__('here\'s an update.')))
    ->line(__('Your password was changed.'));
```

### Emails a Flow Needs

Five emails are part of a flow, not notices, and the flow can't work without them. Each is built the same way, with `contact` included. If you set one to `null`, the flow throws a `Keyring\Exceptions\MissingNotification` that names the type:

| Type | Sent To | Passes |
|---|---|---|
| `verification_code` | The user, with an [email code](factors.md#email-codes). | `code`, `minutes`, `enrolling` (true when it confirms a new email code sign-in method), `url`, the [sign-in link](factors.md#signing-in-from-the-email), when the factor sends one, and `signingIn`, `true` for a code that [signs in on its own](factors.md#signing-in-with-an-emailed-code), which anyone can ask for with the address, so it shouldn't tell the user to change their password, and `withoutPassword`, `true` for a user with no password to change, who is told to sign out of their other sessions instead |
| `confirm_email_change` | The new address. | `url`, `expiresAt` |
| `email_change_notice` | The current address. | `email` (the new address, mostly hidden), `revertUrl`, and `confirmUrl` when this address must confirm too |
| `email_address_in_use` | An address someone tried to change to, when it already has an account. | |
| `already_registered` | An address someone tried to [register](sign-in-flow.md#without-revealing-who-has-an-account) with, when it already has an account. | `loginUrl`, and `resetUrl` when password resets are on |

Keyring's `verification_code` puts the code in its body as one run of digits beside the word "code", and not in its subject, so mail apps can offer to copy it without the code reaching mail logs. A replacement should do the same (see [Email Codes](factors.md#email-codes)). One that takes `url` should show it as a button beside the code, and say it only signs in from the browser where the sign in started.

The email change emails and `already_registered` are sent after the response, so timing doesn't reveal whether an address has an account. An email change is refused before saving if one of its three emails is off, and registration is refused without `already_registered`, unless `registration.reveal_taken` is on.

The email change emails, `already_registered`, and any copy sent to an address the account no longer has go to a bare address. Their `$notifiable` is an `AnonymousNotifiable`, so keep `via` and `toMail` in your own classes from reading user attributes.

Password resets and verification use Laravel's own notifications, and you change them the usual Laravel way. See [Resetting the Password](protected-changes.md#resetting-the-password).

### Your Own Templates

Keyring builds each notice with the arguments above, then sends it. To write every security notice's email from your own views, such as Maizzle templates, give `SecurityNotice` a callback in your `KeyringServiceProvider`. It receives the notice and the person it's for:

```php
use Illuminate\Notifications\Messages\MailMessage;
use Keyring\Facades\Keyring;
use Keyring\Notifications\SecurityNotice;

SecurityNotice::toMailUsing(fn (SecurityNotice $notice, object $notifiable) => (new MailMessage)
    ->subject($notice->subject())
    ->view('emails.keyring.notice', [
        'greeting' => Keyring::greeting($notifiable) ?? __('Hello!'),
        'intro' => $notice->intro(),
        'when' => $notice->whenFor($notifiable),
        'device' => $notice->device,
        'location' => $notice->place(),
        'ip' => $notice->ip,
        'actionText' => $notice->action(),
        'actionUrl' => $notice->action() === null ? null : $notice->url,
        'contact' => $notice->contact,
    ]));
```

Blade's `{{ }}` escapes those values in an HTML view like this one. A Markdown view reads them as Markdown too, so pass each through `MailText::plain()` there, as [Greeting the Reader by Name](#greeting-the-reader-by-name) shows. The callback may return a `Mailable` instead. [Emails With Maizzle](recipes.md#emails-with-maizzle) walks through this approach. `toMailUsing` doesn't reach the [emails a flow needs](#emails-a-flow-needs).

Keyring's notices extend the abstract `Keyring\Notifications\SecurityNotice` class. It defines `subject`, `intro`, and `action` when it has a button, and may override `ifNotYou`. Notices are queued once any open database transaction commits, so a rolled-back change is never announced.

For a single notice, extend Keyring's class and register yours:

```php
namespace App\Notifications;

use Illuminate\Notifications\Messages\MailMessage;
use Keyring\Notifications\PasswordChanged as KeyringPasswordChanged;

class PasswordChanged extends KeyringPasswordChanged
{
    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject($this->subject())
            ->view('emails.password-changed', ['when' => $this->whenFor($notifiable), 'device' => $this->device, 'ip' => $this->ip]);
    }
}
```

```php
Keyring::notifications(['password_changed' => \App\Notifications\PasswordChanged::class]);
```

Any class whose constructor takes the arguments it wants will do. It needn't extend Keyring's.

### Slack, SMS and Other Channels

A notification can go to any channel Laravel supports. Choose the channels in `via`, per user if you like, and add a method for each:

```php
namespace App\Notifications;

use Illuminate\Notifications\Slack\SlackMessage;
use Keyring\Notifications\NewDevice as KeyringNewDevice;

class NewDevice extends KeyringNewDevice
{
    public function via(object $notifiable): array
    {
        return $notifiable->slack_webhook ? ['mail', 'slack'] : ['mail'];
    }

    public function toSlack(object $notifiable): SlackMessage
    {
        // Slack reads <...> as a link, and a user agent is whatever the browser sent.
        return (new SlackMessage)->text(htmlspecialchars($this->subject().': '.$this->device, ENT_NOQUOTES));
    }
}
```

Register it with `Keyring::notifications(['new_device' => \App\Notifications\NewDevice::class])`. Slack needs Laravel's `laravel/slack-notification-channel` package. For `database` or `broadcast`, add a `toArray` method.

### Sending Something Else Entirely

Keyring dispatches an [event](events.md) for every notice, whether or not it's on. To do something other than email, set the type to `null` and listen for the event.

## Laravel's Auth Events

Keyring also dispatches Laravel's `Illuminate\Auth\Events\Failed`, `Lockout` and `PasswordReset` events, so your existing listeners keep working. See [Events](events.md#laravels-auth-events).
