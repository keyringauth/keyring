# The Sign In Flow

- [Introduction](#introduction)
- [Signing In With a Password](#signing-in-with-a-password)
    - [Finding the User](#finding-the-user)
    - [Who May Sign In](#who-may-sign-in)
- [Signing In With a Passkey](#signing-in-with-a-passkey)
- [Signing In With an Emailed Code](#signing-in-with-an-emailed-code)
    - [Asking for a Code](#asking-for-a-code)
    - [Typing the Code](#typing-the-code)
- [Starting a Sign In Yourself](#starting-a-sign-in-yourself)
- [The Challenge Page](#the-challenge-page)
    - [Page Props](#page-props)
    - [Choosing an Authenticator](#choosing-an-authenticator)
    - [Verifying](#verifying)
    - [Sending Codes](#sending-codes)
- [Finishing the Login](#finishing-the-login)
    - [Where They Go Next](#where-they-go-next)
- [Registration](#registration)
    - [Without Revealing Who Has an Account](#without-revealing-who-has-an-account)
    - [Registration Without a Password](#registration-without-a-password)
    - [Saying When an Address Is Taken](#saying-when-an-address-is-taken)
- [Signing Out](#signing-out)
- [The Verification Pipeline](#the-verification-pipeline)
    - [Customising the Steps](#customising-the-steps)
    - [Mandatory Steps](#mandatory-steps)
    - [Writing a Step](#writing-a-step)
- [Responses](#responses)
    - [Status Responses](#status-responses)
- [Pages](#pages)
- [Routes](#routes)
- [Events](#events)

## Introduction

Signing in takes three steps:

1. The user proves a first [factor](factors.md), usually their password, by posting to `/login`. A factor is one way of proving who you are, such as a password or a passkey.
2. Keyring asks the [policy](policies.md) what else they need. The policy is the rule you set for what a user must prove.
3. If they need nothing more, they're signed in. Otherwise Keyring saves a pending **attempt** in the session and sends them to the challenge page. This repeats until the requirement is met.

A pending attempt lasts `pending_logins.keep_for`, 10 minutes by default. It ends early if the user's password or email address changes. So a password reset also stops someone who got past the old password.

[Step-up](step-up.md) uses the same challenge page and pipeline, with the purpose `confirm`.

## Signing In With a Password

Post `email` (or your `username` attribute) and `password` to `/login`. Add an optional `remember` for Laravel's "remember me" cookie. Keyring reads these from the body, as a form or as JSON, and ignores the query string.

A wrong password and an unknown account get the same `auth.failed` error on the username field. Both take the same time.

### Finding the User

Keyring finds the user by the `username` option, which is `email` by default. It trims and lowercases the value first. Change either in your `KeyringServiceProvider`:

```php
use App\Models\User;
use Illuminate\Http\Request;

// Sign in with an email address or a username.
Keyring::findUsersUsing(fn (Request $request) => User::query()
    ->where('email', $request->email)
    ->orWhere('username', $request->email)
    ->first());

// Keep usernames' case (for lookups, rate limits, email changes and reservations).
Keyring::normalizeUsernamesUsing(fn (string $username) => trim($username));
```

Case sensitivity depends on your database. MySQL's default collations ignore case. PostgreSQL and SQLite don't.

The finder only finds the user. Keyring still checks the password, and a `null` result gets the same answer as a wrong password.

Failed attempts count against the user the finder returns, however the username was typed. Keyring calls the finder twice per attempt, so keep it a simple lookup.

### Who May Sign In

To keep an account out, such as a banned one, tell Keyring who may sign in:

```php
use App\Models\User;

Keyring::allowSignInWhen(fn (User $user) => ! $user->banned);
```

Keyring checks it:

- when a sign-in starts,
- when a sign-in continues,
- on every request in a signed-in session.

The callback runs on every signed-in request. So answer from the user it receives rather than running a query.

When the callback refuses a session, Keyring:

- signs that session out, with a `session_ended` entry (reason `not_allowed`),
- ends the account's other sessions, cookies, trusted devices and pending email change, with a `sessions_revoked` entry.

A sign-in for the account gets the same answer as one for an account that doesn't exist.

Password resets still work. So do the links that confirm or undo an email change.

> [!WARNING]
> Keyring only learns an account is kept out when one of its sessions makes a request. Until then, those sessions would work again if the account were let back in first. Sign the account out when you set the flag. OWASP ASVS 5.0.0 (7.4.2) also asks for this:

```php
use Keyring\Sessions\Sessions;

$user->forceFill(['banned' => true])->save();

app(Sessions::class)->signOutEverywhere($user);
```

> [!WARNING]
> Don't use a global scope on the user model to keep an account out. Keyring sees the account as missing and ends nothing, so its sessions and cookies survive when the scope lifts.

## Signing In With a Passkey

A passkey signs in without a username, in two requests:

1. `GET /login/passkey/options` returns WebAuthn options under `options`, with an empty `allowCredentials`. It keeps the challenge in the session.
2. `POST /login/passkey` takes the browser's response as `credential`, and optionally `remember`.

The `GET` answer looks like this:

```json
{ "options": { "challenge": "...", "timeout": 60000, "rpId": "example.com", "allowCredentials": [], "userVerification": "required" } }
```

The same options power autofill when the email field has `autocomplete="username webauthn"`. The browser package's `usePasskeyLogin` handles both (see [Frontend](frontend.md#signing-in-with-a-passkey)). [Laravel's Passkeys Client](passkeys.md#laravels-passkeys-client) can use these routes too.

The passkey still goes through the policy. Security keys can't start a sign-in, so their routes return `404`.

## Signing In With an Emailed Code

With [`EmailCode::asSignIn()`](factors.md#signing-in-with-an-emailed-code), users can sign in with a code sent to their address. It takes two requests: one asks for a code, and one types it in.

### Asking for a Code

Post the address as `email` (or your `username` attribute) to `POST /login/email-code/send`:

```json
{ "status": "code-sent", "message": "We sent you a new code." }
```

Every address gets this answer, in the same time (`timebox`), whether or not it has an account. The session remembers the request either way.

Keyring finds the account with your [finder](#finding-the-user), as for a password. Only an account that may sign in is sent a code. The email has a "Sign in" button when `withLink()` is on.

A page visit is sent back to the login page with the `code-sent` status. The login page's `emailSignIn` prop then has `sent: true` (see [Pages](#pages)).

Asking again for the same address sends a new code. The guesses made so far still count.

Asking is limited three ways:

- **By address.** An address is sent three codes every 10 minutes (`limits.codes` and `limits.codes_per`). The count uses the address as typed. Browsers that have signed in to the account before have a separate count, under a key no typed address can spell. A fourth request gets a `429` on `email`.
- **By account.** Several ways of typing an address may find the same account, so the account is counted too. Past three, it's sent nothing, with the usual answer.
- **By IP address.** The `keyring` limiter allows six requests a minute from one IP address, whichever addresses they name. Keyring's other guest forms share it, such as registration and password resets. A request past it gets a `429` with `reason: "throttled"`, whether or not there's an account.

Guesses are capped the same way. An address, and the account it finds, get at most 15 guesses every 10 minutes: three codes, five guesses each. After that, a guess is answered as out of guesses.

### Typing the Code

Post the code as `code` to `POST /login/email-code`, with `remember` and `trust` as for any sign-in.

The code goes through the [pipeline](#the-verification-pipeline) as a password does. So if the policy wants a second factor, the user goes on to the challenge page.

- A missing code, or one over 32 characters, is refused on `code` first. It isn't counted as a guess.
- A wrong code gets an `auth.failed` error on `code`. So does a code for an address with no account.
- Guesses count under `limits.per_ip`, never the account's sign-in limits. So guessing from elsewhere can't lock the owner out.

Some requests are sent back to the login page instead:

- After five wrong guesses, with `keyring::keyring.too_many_codes`. Guesses count the same whether or not the address has an account. Asking for a code again then starts a new sign-in.
- Without a request for a code first, or once it's [timed out](#introduction), with `keyring::keyring.expired`.

JSON requests get these as a `422` with `page`, `redirect` and `reason`, like a [sign-in that ran out](#responses).

A code only works in the browser that asked for it. It also stops working if the account's address or password changes. Keyring checks this again under the user's row lock as the code is used. A code refused this way gets the wrong code answer, and the guess counts. The sign-in link's page treats a request for a code like a pending sign-in, so its button finishes the sign-in in that browser.

## Starting a Sign In Yourself

`POST /login/{factor}` starts a sign-in with any factor that supports it. Sometimes a proof arrives somewhere else, such as a callback from your own partner service. Then call `Keyring::attempt` from your route:

```php
use Illuminate\Http\Request;
use Keyring\Facades\Keyring;

Route::get('/partner/callback', fn (Request $request) => Keyring::attempt($request, 'partner'))
    ->middleware('guest')
    ->block();
```

It runs the same [pipeline](#the-verification-pipeline) as the login form. A failure throws a `ValidationException`, which you may want to turn into a redirect.

Keep your own routes away from `/auth/{provider}/...`. [Single sign-on](sso.md) uses those.

## The Challenge Page

The challenge page asks for the next factor the user needs:

- `GET /login/challenge` shows the next factor.
- `GET /login/challenge/{factor}` shows that factor, if it brings the user closer to the requirement.

With no pending attempt, the user goes back to the login page.

### Page Props

The page (`challenge` for sign-ins, `confirm` for step-up) receives props like these:

```json
{
  "purpose": "login",
  "factor": "security-key",
  "authenticator": { "factor": "security-key", "id": "01JC3...", "name": "Work key" },
  "challenge": { "options": { "challenge": "...", "rpId": "example.com", "allowCredentials": [{ "type": "public-key", "id": "AbC...", "transports": ["usb"] }] } },
  "alternatives": [
    { "factor": "totp", "id": "01JC4...", "name": "Authenticator app" },
    { "factor": "recovery", "id": "01JC5...", "name": "Recovery codes", "remaining": 7, "replace": false }
  ],
  "canTrustDevice": true,
  "expiresAt": "2026-11-08T14:05:00+00:00"
}
```

An **authenticator** is one user's copy of a factor, such as their work security key.

| Prop | |
|---|---|
| `purpose` | `login` or `confirm`. |
| `factor` | The key of the factor to verify now. |
| `authenticator` | `factor`, `id` and `name` (`id` is `null` for the password). Email codes add `hint`, a masked address. Recovery codes add `remaining`, and `replace` is true once a code is used, so the user should [make a new set](authenticators.md#recovery-codes). |
| `challenge` | Props for the factor. See below. |
| `alternatives` | The user's other authenticators that would help, in the same shape. |
| `canTrustDevice` | Whether to offer "don't ask again on this device". See below. |
| `expiresAt` | When the attempt expires, as an ISO 8601 date. |

`canTrustDevice` is true only for sign-ins, and only when:

- `Features::devices()` is on,
- `devices.trust_for` isn't `null`,
- this factor would bring the sign-in to AAL2 (see [Assurance Levels](policies.md#assurance-levels)).

For built-in factors, `challenge` holds:

| Factor | `challenge` |
|---|---|
| `password`, `totp`, `recovery` | Nothing (`[]`). |
| `email-code` | `length`, `sent` and `expiresAt`. |
| `passkey`, `security-key` | `options`. |
| `sso` | On the confirm page only: `provider`, `label` and `url` (see [Single Sign-On](sso.md#step-up)). |

Alternatives only include authenticators that get the user closer to the requirement. With [no downgrade](policies.md#no-downgrade), an established key user is offered only their other keys, plus recovery codes.

### Choosing an Authenticator

By default the page shows the user's default authenticator. Failing that, it shows the first useful one by priority.

To pick a particular authenticator, add `?authenticator={id}` to the factor's URL, such as `/login/challenge/security-key?authenticator={id}`. Keyring remembers the choice for each factor.

### Verifying

Post the proof to `POST /login/challenge/{factor}`:

| Field | Used By |
|---|---|
| `password` | `password` |
| `code` | `totp`, `email-code`, `recovery` and most custom factors. |
| `credential` | `passkey` and `security-key`: the WebAuthn response, as an object or a JSON string. Any of the user's keys for that factor is accepted. |
| `authenticator` | Optional. Defaults to the one shown, or to the only one of that factor. |
| `trust` | Optional boolean. Trusts the device for `devices.trust_for` once the login reaches AAL2. |

A wrong proof fails with `keyring::keyring.invalid` on the factor's field. A wrong code keeps its guess count, so reloading or resending doesn't reset it.

Each factor has a guess limit, five by default. Once an attempt reaches it, verifying fails with `keyring::keyring.too_many_codes`, and the attempt can't be finished.

Opening the challenge page or sending a code then ends the attempt. The user goes back to the start with that message:

- at `/login`, on the username field,
- at `/confirm`, on the field of the factor asked next.

A timed-out attempt gets `keyring::keyring.expired` instead. A JSON request that's sent back to the start gets these as a `422`, with `page` and `redirect` added.

### Sending Codes

Code factors send a code only when asked, by posting to `POST /login/challenge/email-code/send`. Viewing or prefetching the page sends nothing. The response is a `code-sent` [status response](#status-responses).

A new code replaces the last. A code only verifies the authenticator it was sent to.

An account can be sent three codes per factor every 10 minutes ([`limits.codes` and `limits.codes_per`](configuration.md#pending-logins-timebox-and-rate-limits)). Each of three buckets has its own count:

- sign-ins from browsers that never signed in to the account,
- sign-ins from browsers that did,
- step-ups and enrollments.

So sign-ins started from unknown browsers can't use up the owner's codes. The account is sent at most nine per factor in that time (see [Rate Limiting](security.md#rate-limiting)). A fourth request in a bucket gets a `429` on `code`.

With [`EmailCode::asExtraStep()->withLink()`](factors.md#signing-in-from-the-email), the sign-in email also carries a link. What it does depends on where it's opened:

- In the browser that started the sign-in, its page posts the code to `POST /login/challenge/email-code/link`. That verifies it as `POST /login/challenge/email-code` would.
- Anywhere else, the page asks the user to type the code from the email where the sign-in started. It doesn't show the code.

## Finishing the Login

When the requirement is met, Keyring:

1. signs the user into the guard, with "remember me" if ticked,
2. regenerates the session ID, destroying the old one,
3. records what they proved, for [step-up](step-up.md),
4. recognises or registers the [device](devices-and-sessions.md), and registers the session,
5. dispatches `Keyring\Events\Authenticated`,
6. flashes `keyring.alerts` for suspicious activity since the last sign-in, and includes them as `alerts` in JSON (see ["Was This You?" Alerts](security-log-and-emails.md#was-this-you-alerts)),
7. dispatches `NewDeviceSignedIn` if the device is new,
8. redirects to the intended URL, or `home`. A JSON request gets `200` with `{"status": "authenticated", "redirect": "...", "alerts": [...]}`.

### Where They Go Next

The intended URL is Laravel's `url.intended`, usually the page a guest was stopped on. Keyring only follows it on your app's own origins:

- the request's host,
- `APP_URL`'s host,
- the [`domain` option](configuration.md#routes)'s host.

Each counts with its scheme and port. A path such as `/billing` on the request's host is fine too.

Anything else is dropped, like `https://elsewhere.example` or `//elsewhere.example`, and the user goes to `home`. That's because anyone can send a `Referer`. The same rule applies to JSON `redirect`s, and to the other redirects Keyring makes after a sign-in.

## Registration

`POST /register` passes the request to your `CreatesNewUsers` action. `keyring:install` publishes it to `app/Actions/Keyring/CreateNewUser.php` and registers it with `Keyring::createUsersUsing`.

The action has two methods:

- `validate(array $input)` checks the form and returns what `create` needs. The published version uses `PasswordRules::for` (see [Password Rules](protected-changes.md#password-rules)).
- `create(array $input)` creates the user.

Don't check whether the address is free yourself. Keyring does that after `validate` and before `create`. An address counts as taken when:

- an account has it, including a soft-deleted one,
- it's [held for its previous owner](protected-changes.md#the-old-address-is-reserved) during an email change.

`registration.reveal_taken` decides what happens then. A unique field of your own, such as a handle, still reveals when it's taken, because your action checks it.

### Without Revealing Who Has an Account

By default (`registration.reveal_taken` is `false`), the form never shows whether an address has an account. OWASP ASVS 5.0.0 (6.3.8) asks for this.

- The answer is always the login page with the `registration-received` status, or that status as JSON. Nobody is signed in.
- Validation errors are the same for every address, since your action never checks for a taken one.
- Keyring refuses any password the hasher can't handle, such as one over 72 bytes with bcrypt.
- A free address gets its account. Laravel's `Registered` event emails the verification link after the response.
- A taken address gets nothing created. Keyring emails it the `already_registered` [notification](security-log-and-emails.md#emails-a-flow-needs) instead. That links to login and, with `Features::resetPasswords()`, to the forgot password page. If the account was never verified, it gets a new verification link instead.
- Each address gets at most five registration emails an hour (`limits.notices`). Past that, nothing is sent.
- Every request takes at least `timebox` (500ms). The `keyring.throttle` middleware, which uses the `keyring` rate limiter, allows six a minute per IP.
- If `create` throws, Keyring reports the exception and gives the usual answer. Nothing is created.

A new user can't sign in until their address is verified. Until then, a correct password gets the same answer as a wrong one. Otherwise anyone could register an address and learn it was free.

Verifying takes the emailed link and the password together:

1. The user follows the link while signed out. Keyring gives the session a new ID, so only this browser holds the link.
2. Keyring sends them to the login page with `sign-in-to-verify`. A JSON request gets a `401` with `{"status": "sign-in-to-verify", "message": "...", "page": "login", "redirect": "..."}`.
3. The user signs in from that browser. That verifies the address and fires Laravel's `Verified` event.

Opening the link alone verifies nothing, so a mail scanner can't verify an address. The link works for `auth.verification.expire` (60 minutes).

A finished [password reset](protected-changes.md#resetting-the-password) verifies the address too, even when registration hides who has an account. Its link goes to the same inbox.

Email verification must be on:

- With registration on and `Features::emailVerification()` off, the app won't boot (`Keyring\Exceptions\EmailVerificationRequired`).
- A user model without `MustVerifyEmail` makes `POST /register` throw before saving.
- So does a missing `already_registered` notification.

An unverified account can't sign in. A session whose user loses `email_verified_at` is signed out on its next request. Mark accounts you create yourself as verified, such as through an import, a seeder or a social login.

### Registration Without a Password

An app without the `Password` factor (see [Apps Without Passwords](authenticators.md#apps-without-passwords)) registers people without one. Your `CreatesNewUsers` action takes a name and an address and saves no password:

```php
public function validate(array $input): array
{
    $input['email'] = is_string($input['email'] ?? null) ? Keyring::normalizeUsername($input['email']) : null;

    return Validator::make($input, [
        'name' => ['required', 'string', 'max:255'],
        'email' => ['required', 'string', 'email', 'max:255'],
    ])->validate();
}

public function create(array $input): User
{
    return User::create(['name' => $input['name'], 'email' => $input['email'], 'password' => null]);
}
```

Everything else is as above:

- every address gets the same answer,
- a new account gets a verification email,
- a taken one gets `already_registered`, which then has no reset link.

The new user signs in with an [emailed code](#signing-in-with-an-emailed-code). The code proves the address and verifies it. The sign-in is fresh enough to add a passkey straight away.

So registration without passwords needs [email sign-in](factors.md#signing-in-with-an-emailed-code) registered:

```php
Keyring::factors([WebAuthn::passkeys(), EmailCode::asSignIn(), RecoveryCodes::class]);
```

Without `EmailCode::asSignIn()`, a new account would have no way in. So `POST /register` throws `Keyring\Exceptions\EmailSignInRequired` before saving anything. Keyring checks this at `POST /register` rather than at boot, because factors are registered after the app's routes. Every port does the same, answering `500`.

An email sign-in only verifies an account that has no other sign-in method stored. That means no password, linked identity provider, passkey or other authenticator. This holds whatever `registration.reveal_taken` says.

An account registered with any of those still verifies with its link, or a reset. Whoever registered the address set up that method, so it may not belong to the address's owner. Verifying signs out the account's other sessions, such as one left with whoever registered the address.

### Saying When an Address Is Taken

To tell people straight away that an account exists, set the option. Registration then works like Laravel's starter kits:

```php
// config/keyring.php
'registration' => [
    'reveal_taken' => true,
],
```

In this mode:

- A taken address gets Laravel's "has already been taken" error on the email field. Nothing is emailed.
- A new user is signed in straight away, with their password counting as proved. The policy isn't consulted.
- The answer comes from `RegisterResponse`.
- Email verification is optional.

> [!WARNING]
> This tells anyone who asks whether an address has an account, through the error and through being signed in. It doesn't meet ASVS 6.3.8.

To keep new users signed out, for example until an admin approves them, pass `false` or a callback to `signInAfterRegistering`. They go to the login page with the `registered` status:

```php
Keyring::signInAfterRegistering(fn (User $user, Request $request) => ! $user->needs_approval);
```

## Signing Out

`POST /logout` revokes the registered session, signs the user out and invalidates the session. JSON clients get `204 No Content`. Everyone else is redirected to `/`.

The response sends `Clear-Site-Data: "cache", "storage"`. It leaves cookies alone, so the device survives and the next sign-in isn't a new device.

To sign out from your own code, call `out` on `Keyring\Login\SignIn`. It returns the user who was signed out, or `null`:

```php
use Keyring\Login\SignIn;

app(SignIn::class)->out($request);
```

`Auth::logout()` on Keyring's guard ends the registered session too, so an existing sign-out route keeps working. Invalidate the session afterwards, as Laravel's docs say. `out()` does that part for you.

Neither dispatches `LoggedOut`. Dispatch `Keyring\Events\LoggedOut` yourself if you want it in the security log.

## The Verification Pipeline

Every verification, at login or step-up, runs through these steps:

| Step | Does |
|---|---|
| `EnsureNotThrottled` | Checks the factor's rate limits and locks out repeated failures. See [Rate Limiting](security.md#rate-limiting). |
| `VerifyFactor` | Validates the request, identifies the user for primary factors and checks the proof. A failure stops the pipeline. |
| `ResolveDevice` | Notes the device, and the `trust` checkbox. |
| `EnsureNotRiskLocked` | Refuses a user under a [risk lock](risk.md#actions). Skipped for step-up. |
| `AssessRisk` | Runs the [risk signals](risk.md) once per login. Skipped for step-up. |
| `DetermineRequirement` | Asks the policy what the user must prove. |
| `CompleteAttempt` | Signs the user in or confirms them when the requirement is met. Otherwise it saves the attempt for the challenge page. |

### Customising the Steps

Change the pipeline with `Keyring::pipeline`. This adds a step after `ResolveDevice` and replaces `AssessRisk`:

```php
use App\Keyring\BlockSanctionedCountries;
use App\Keyring\MyRiskStep;
use Keyring\Facades\Keyring;
use Keyring\Pipeline\Steps;
use Keyring\Pipeline\Steps\AssessRisk;
use Keyring\Pipeline\Steps\ResolveDevice;

Keyring::pipeline(fn (Steps $steps) => $steps
    ->after(ResolveDevice::class, BlockSanctionedCountries::class)
    ->replace(AssessRisk::class, MyRiskStep::class));
```

`Steps` has `before`, `after`, `replace` and `remove`. Each throws an `InvalidArgumentException` for a step that isn't in the pipeline. Callbacks run as you call `Keyring::pipeline`, so mistakes show at boot.

### Mandatory Steps

`EnsureNotThrottled`, `VerifyFactor`, `EnsureNotRiskLocked`, `DetermineRequirement` and `CompleteAttempt` enforce Keyring's guarantees. `replace` and `remove` throw for them. You may change `ResolveDevice` and `AssessRisk`.

To take out a mandatory step anyway, use `dangerouslyReplace` or `dangerouslyRemove`:

```php
Keyring::pipeline(fn (Steps $steps) => $steps
    ->dangerouslyReplace(EnsureNotThrottled::class, MyRateLimiter::class));
```

> [!WARNING]
> `dangerously` methods log a warning, and the [conformance suite](testing.md#the-conformance-suite) fails until you acknowledge the step. What it checked is then up to you.

`CompleteAttempt` checks four things before signing anyone in:

- the throttle check ran,
- it was verified,
- it was checked for a risk lock,
- the requirement is met.

If any is missing, it refuses and dispatches `VerificationRefused`. That writes a `verification_refused` entry to the [security log](security-log-and-emails.md#entry-types).

### Writing a Step

A step has a `handle()` method that receives a `Keyring\Pipeline\Context` and the next step. Steps are resolved from the container:

```php
namespace App\Keyring;

use Closure;
use Keyring\Devices\Location;
use Keyring\Enums\Purpose;
use Keyring\Pipeline\Context;

class BlockSanctionedCountries
{
    public function handle(Context $context, Closure $next): Context
    {
        $country = Location::of($context->request)['country'] ?? null;

        if ($context->purpose === Purpose::Login && in_array($country, config('app.blocked_countries'), true)) {
            return $context->fail();
        }

        return $next($context);
    }
}
```

The context holds:

| Property | |
|---|---|
| `request` | The request. |
| `purpose` | `Purpose::Login` or `Purpose::Confirm`. |
| `factor` | The factor being verified. |
| `attempt` | The attempt. `null` for a first factor before `VerifyFactor`. |
| `authenticator` | The authenticator being verified. |
| `verification` | Set once `VerifyFactor` passes. |
| `identifying` | True for a sign-in's first factor. |
| `outcome` | The outcome. |

A step can answer in two ways:

- `$context->fail()` gives the generic password error. It counts toward the rate limits like a wrong password.
- `$context->lockout($seconds)` answers as rate limited.

`Location::of($request)` looks up the [locator](devices-and-sessions.md#locations) once per request.

## Responses

Each outcome is answered by a response class, bound to a contract in `Keyring\Contracts\Responses`:

| Contract | When | Default |
|---|---|---|
| `AuthenticatedResponse` | Login or confirmation is complete. | Redirects to the intended URL or `home`. JSON: `{"status": "authenticated", "redirect": "...", "alerts": [...]}`, without `alerts` after a confirm. A response of your own reads them from `$request->attributes->get('keyring.alerts')`. |
| `ChallengeResponse` | Another factor is needed. | Redirects to the challenge page. JSON: `202` with `{"status": "challenge", "page": "challenge", "redirect": "..."}`. `page` is `confirm` for step-up. |
| `FailedResponse` | The proof was wrong, the user wasn't found, or the account was kept out as it signed in. | `auth.failed` on the username field for a password login (a passkey sign-in has no username field, so it goes on `credential`), otherwise `keyring::keyring.invalid` on the factor's field. JSON also has `reason`: `invalid_credentials`, `invalid_proof`, or `too_many_codes` once a code's guesses are used up. |
| `LockoutResponse` | Too many attempts. | A `429` with `auth.throttle`, `keyring::keyring.locked` when a password reset is the way back in, or `keyring::keyring.factor_locked` for a factor that must be set up again. JSON also has `reason`: `throttled`, `account_locked` or `factor_locked`. |
| `LogoutResponse` | The user signed out. | Redirects to `/`. JSON: `204`. |
| `RegisterResponse` | A new user is signed in by [`registration.reveal_taken`](#saying-when-an-address-is-taken). | As `AuthenticatedResponse`. |
| `StatusResponse` | Every other action. | See [Status Responses](#status-responses). |
| `SignedOutResponse` | The session was ended: revoked, timed out, ended by risk, or an [impersonation](impersonation.md#security-log-and-events) with nothing to return to. | Redirects to login with `signed-out`. JSON: `401` with `"page": "login"` and `redirect`. Not used for page visits on [routes that also serve guests](devices-and-sessions.md#pages-that-also-serve-guests); JSON requests there still get the `401`. |
| `SignInToVerifyResponse` | A verification link was opened while signed out, under [hidden registration](#without-revealing-who-has-an-account). | As in that section. |
| `ConfirmationRequiredResponse` | A route needs [step-up](step-up.md). | Redirects to the confirm page. JSON: `423` with `"page": "confirm"` and `redirect`. |
| `EnrollmentRequiredResponse` | A route needs a sign-in method the user hasn't set up. | Redirects to `enrollment_url` with `enroll-first`, or `403`. JSON: `403`. |
| `PasswordChangeRequiredResponse` | The user must [choose a new password](protected-changes.md#requiring-a-password-change). | Redirects to `password_change_url` with `change-password`, or `403`. JSON: `403`. |
| `VerifiedResponse` | The email address is verified. `justNow` is true when the link did it. | Redirects to the intended URL or `home`, with `?verified=1` when `justNow`. JSON: `{"status": "email-verified", "message": "...", "justNow": true, "redirect": "..."}`. |

"JSON" means the request expects JSON and isn't an Inertia request. A JSON answer that redirects to one of Keyring's [pages](#pages) also names it as `page`. So a [frontend of your own](headless.md) needn't parse the URL.

A sign-in or step-up can run out, or use up its guesses. A JSON request then gets a `422` in Laravel's validation shape, with `page`, `redirect` and `reason` added. `reason` is `expired`, `too_many_codes` or `unavailable`:

```json
{
  "message": "Your sign in timed out. Please start again.",
  "errors": { "email": ["Your sign in timed out. Please start again."] },
  "page": "login",
  "redirect": "https://example.com/login",
  "reason": "expired"
}
```

Refusals of a sign-in, a step, a code or an enrollment say why in `reason`. See [Why a Request Was Refused](headless.md#why-a-request-was-refused) for the list.

To keep `reason` in a `FailedResponse` or `LockoutResponse` of your own, throw `Keyring\Exceptions\Refused::because()`. Pass it a `Keyring\Enums\RefusalReason`, the errors by field, and the status. `Refused` answers a JSON request itself, ahead of your exception handler's `render()` callbacks, as any exception with its own `render()` method does.

`FailedResponse` also answers a right proof for an account refused as it signs in. That's one your app [keeps out](#who-may-sign-in), or one ended meanwhile by a change to the account, such as a password reset. `$context->keptOut` is `true` then.

> [!WARNING]
> Answer a kept-out account as you answer a wrong proof. Anything different tells whoever sent it that the proof was right.

Swap any response with `Keyring::respondWith`, passing a class name or a closure:

```php
use App\Http\Responses\WelcomeBack;
use Keyring\Contracts\Responses\AuthenticatedResponse;

Keyring::respondWith(AuthenticatedResponse::class, WelcomeBack::class);
```

Your class must implement the contract. Keyring builds it through the container, passing what it knows by constructor name.

Some contracts take arguments, listed in a `BUILT_WITH` constant:

| Contract | Arguments |
|---|---|
| `StatusResponse` | `status`, `data` and `redirect` |
| `SignedOutResponse` | `reason` |
| `VerifiedResponse` | `justNow` |

A required parameter Keyring can't fill makes `respondWith` throw at boot. Responses of a verification also get the pipeline's `context`.

For a redirect that respects the intended URL, use `Url::redirectToIntended($request, $default)`. Don't use Laravel's `redirect()->intended()`, which can send users to another site.

- `Url::intended()` reads the URL without forgetting it.
- `Url::pullIntended()` reads and forgets it.

Both return `null` without a session.

Build a response from a route of your own with `Keyring::response`:

```php
return Keyring::response(StatusResponse::class, status: 'device-revoked', redirect: route('login'));
```

### Status Responses

Every action that isn't a sign-in or confirmation answers through `StatusResponse`. It's built from:

- `status`, a slug such as `password-updated`,
- `data`, extra data such as a new authenticator, often empty,
- `redirect`, where to go instead, or `null`.

JSON clients get the slug, its translated message, the redirect and the data:

```json
{
  "status": "authenticator-updated",
  "message": "Sign-in method updated.",
  "authenticator": { "factor": "totp", "id": "01JC4...", "name": "Work phone" }
}
```

Other requests are redirected, with the slug flashed as `status`. The flashed data is encrypted with `APP_KEY`, since it can hold a secret being set up or new recovery codes. Read it with `Keyring::result()`, or one key with `Keyring::result('recoveryCodes')`. It's `null` when nothing was flashed.

Sometimes Keyring sends a user away to [add a sign-in method](policies.md#carrying-on-afterwards) or [choose a new password](protected-changes.md#carrying-on-afterwards). Two statuses then carry where they were headed:

- `authenticator-added` carries it as `continue` in its data. So a page showing new recovery codes stays up until they're saved.
- `password-updated` uses it as `redirect`, but only when the user was held for a new password.

```json
{
  "status": "authenticator-added",
  "message": "Sign-in method added.",
  "authenticator": { "factor": "totp", "id": "01JC4...", "name": "Authenticator app" },
  "recoveryCodes": ["..."],
  "continue": "https://example.com/invoices/42"
}
```

Messages live in `lang/en/status.php`, as `keyring::status.{slug}`. The slugs are:

`authenticator-added`, `authenticator-removed`, `authenticator-updated`, `change-password`, `code-sent`, `device-reported`, `device-revoked`, `email-change-cancelled`, `email-change-confirmed`, `email-change-invalid`, `email-change-requested`, `email-change-reverted`, `email-changed`, `email-verified`, `enroll-first`, `enrollment-started`, `impersonating`, `impersonation-ended`, `impersonation-refused`, `impersonation-started`, `not-impersonating`, `password-reset`, `password-updated`, `registered`, `registration-received`, `reset-link-sent`, `session-revoked`, `sessions-revoked`, `sign-in-to-verify`, `signed-out`, `sso-cancelled` and `verification-link-sent`.

## Pages

Keyring renders these pages:

| Name | Props |
|---|---|
| `login` | See the table below. |
| `challenge` | See [Page Props](#page-props). Sign-ins. |
| `confirm` | As `challenge`, with `purpose: "confirm"`. Step-up. |
| `register` | None. The action expects `name`, `email`, `password` and `password_confirmation`. |
| `forgot-password`, `verify-email` | `status`. |
| `reset-password` | `token`, `email`. |
| `email-verification` | `email`, `url`, and `expires` and `signature` (posted in the body). See [Email Verification](protected-changes.md#email-verification). |
| `email-change` | `action` (`confirm` or `revert`), `url`, and `token` (posted in the body). See [Protected Changes](protected-changes.md#the-emailed-links). |
| `device-report` | `device`, `url`, and `expires` and `signature` (posted in the body). See [The "This Wasn't Me" Link](devices-and-sessions.md#the-this-wasnt-me-link). |
| `sign-in-link` | `code`, `sameBrowser`, `url` and `expiresAt`. See [Signing In From the Email](factors.md#signing-in-from-the-email). |

The `login` page's props:

| Prop | |
|---|---|
| `canResetPassword` | Whether the forgot password routes exist and the `Password` factor is registered. |
| `canRegister` | Whether the registration routes exist. |
| `canSignInWithPassword` | Whether the `Password` factor is registered. |
| `emailSignIn` | With [`EmailCode::asSignIn()`](factors.md#signing-in-with-an-emailed-code): `length`, `sent` (whether this browser asked for a code) and `expiresAt` (when that code stops working, or `null` until one is asked for). Otherwise `null`. |
| `status` | A translated message. |
| `providers` | Once `SingleSignOn` is registered: each provider, with `name`, `label` and `url`. |
| `lastLoginMethod` | With `Features::lastLoginMethod()` on: how the browser last signed in, or `null`. See [Last Login Method](last-login-method.md). |

Each page renders like this:

- With Inertia, it renders `auth/{name}`, such as `auth/login`. Inertia only finds a missing component in the browser, unless `pages.ensure_pages_exist` in `config/inertia.php` is on.
- Without Inertia, Keyring renders the Blade view `auth.{name}`. Keyring doesn't ship views, so until you write one, the page throws `Keyring\Exceptions\MissingPage`.

A JSON request for a page gets its name and props instead, with the status and headers it would have had:

```json
{
  "page": "reset-password",
  "props": { "token": "...", "email": "taylor@example.com" }
}
```

For a frontend Laravel doesn't serve, set [`pages`](configuration.md#pages) to `false`. Anything but JSON then gets a `404`. See [Headless Frontends](headless.md).

Change a page's component with `Keyring::page`, or pass a closure:

```php
Keyring::page('challenge', 'Auth/TwoFactor');

Keyring::page('login', fn (array $props) => response()->view('marketing.login', $props));
```

`challenge` and `confirm` are separate, so override `confirm` too.

## Routes

The login and registration routes are for guests only, apart from the sign-in link's page. `/logout` requires `auth:{guard}`.

| Method | URI | Name | Purpose |
|---|---|---|---|
| `GET` | `/login` | `login` | The login page. |
| `POST` | `/login` | `login.store` | Sign in with a password. `404` without the `Password` factor. |
| `POST` | `/login/email-code/send` | `keyring.login.email.send` | Sends a code to sign in with. Rate limited by the `keyring` limiter. `404` unless [`EmailCode::asSignIn()`](factors.md#signing-in-with-an-emailed-code) is registered. |
| `POST` | `/login/email-code` | `keyring.login.email` | Signs in with that code. `404` likewise. |
| `GET` | `/login/{factor}/options` | `keyring.login.options` | Passkey options, for a sign-in without a username. |
| `POST` | `/login/{factor}` | `keyring.login.factor` | Sign in with another primary factor. |
| `GET` | `/auth/{provider}/redirect` | `keyring.sso.redirect` | Sends the user to an identity provider. Registered only when `sso.providers` lists one. See [Single Sign-On](sso.md). |
| `GET` | `/auth/{provider}/callback` | `keyring.sso.callback` | Where the provider sends the user back. |
| `POST` | `/auth/{provider}/callback` | `keyring.sso.hold` | Where a provider that posts back, such as Apple, sends the user. See [How the Callback Comes Back](sso-providers.md#how-the-callback-comes-back). |
| `POST` | `/auth/{provider}/notifications` | `keyring.sso.notifications` | Where a provider such as Apple sends server-to-server notifications. See [When a User Leaves](sso-providers.md#when-a-user-leaves). |
| `GET` | `/confirm/sso/redirect` | `keyring.sso.confirm` | Sends a signed-in user to the provider for a [step-up](sso.md#step-up). |
| `GET` | `/login/challenge/{factor?}` | `keyring.login.challenge` | The challenge page. |
| `POST` | `/login/challenge/{factor}` | `keyring.login.verify` | Verifies the next factor. |
| `POST` | `/login/challenge/{factor}/send` | `keyring.login.send` | Sends a code. |
| `GET` | `/login/challenge/email-code/link` | `keyring.login.link` | The page an email code's [sign-in link](factors.md#signing-in-from-the-email) opens, for any browser, signed in or not. `404` until `withLink()` is on. |
| `POST` | `/login/challenge/email-code/link` | `keyring.login.link.store` | That page's button: verifies the code, in the browser that started the sign-in. |
| `GET` | `/register` | `register` | The registration page. |
| `POST` | `/register` | `register.store` | Creates an account. |
| `POST` | `/logout` | `logout` | Signs out. |

The registration routes exist only when the `registration` feature is on. The `keyring.throttle` middleware, which uses the `keyring` rate limiter, allows six requests a minute (see [Rate Limits](configuration.md#pending-logins-timebox-and-rate-limits)).

The routes that spend session state take the session lock with `->block()`, so parallel requests wait their turn. `PUT /user/password` and `DELETE /user/sessions` take it too. See [Requests That Overlap a Sign In](devices-and-sessions.md#requests-that-overlap-a-sign-in).

> [!NOTE]
> Your cache store must support locks.

A factor key that isn't registered is handled like this:

- `/login/{factor}`, its options route and the enrollment routes always answer `404`.
- The verify and send routes answer `404` too, once a sign-in or step-up is under way.
- The challenge page's `GET` routes send the user back without the key.

## Events

Every event lives in `Keyring\Events`:

| Event | When | Properties |
|---|---|---|
| `Attempting` | A verification starts. | `request`, `factor` (key), `purpose` |
| `FactorChallenged` | The challenge page shows a factor. | `attempt`, `authenticator` |
| `FactorVerified` | A proof was right. | `attempt`, `authenticator`, `verification` |
| `ProviderIdentityAccepted` | An [identity provider](sso.md#hearing-about-accepted-identities) account was accepted as a link. For a sign-in or confirm, it fires before the rest of the pipeline. | `user`, `authenticator`, `identity` (`Keyring\Sso\Identity`), `purpose` (`login`, `confirm` or `link`) |
| `FactorFailed` | A proof was wrong, or the user wasn't found. | `attempt` (nullable), `authenticator` (nullable), `factor`, `request` |
| `Lockout` | A rate limit refused a request. | `request`, `factor`, `retryAfter` (`null` when waiting won't help) |
| `VerificationRefused` | The final gate refused because a [mandatory step](#mandatory-steps) didn't run. | `attempt`, `factor`, `skipped` |
| `AccountLocked` | A factor is refused until a password reset, after the cap on failures or `limits.lock_after`. | `user`, `factor` |
| `Authenticated` | A login completed. | `user`, `attempt`, `device` |
| `Confirmed` | A step-up completed. | `user`, `attempt` |
| `LoggedOut` | The user signed out. | `user` |
| `SessionEnded` | Keyring ended a session itself: revoked, timed out or ended by risk. | `user`, `reason` |

Laravel's `Login`, `Logout` and `Registered` events still fire, because the guard signs users in and out. Keyring also dispatches these Laravel events:

- `Illuminate\Auth\Events\Failed` alongside `FactorFailed`. Its credentials hold only the username, never a password or code.
- Laravel's `Lockout` alongside Keyring's `Lockout`.
- `PasswordReset` for a reset.
