# The Sign In Flow

- [Introduction](#introduction)
- [Signing In With a Password](#signing-in-with-a-password)
    - [Finding the User](#finding-the-user)
    - [Who May Sign In](#who-may-sign-in)
- [Signing In With a Passkey](#signing-in-with-a-passkey)
- [Signing In by Email](#signing-in-by-email)
    - [Asking for a Code](#asking-for-a-code)
    - [Typing the Code](#typing-the-code)
    - [Who May Sign In by Email](#who-may-sign-in-by-email)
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
    - [Saying When an Address Is Taken](#saying-when-an-address-is-taken)
    - [Registering Without a Password](#registering-without-a-password)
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

The attempt is stored as JSON, encrypted with the application key.

The routes, JSON and status codes are the same in every Keyring port. A shared contract suite checks this.

A pending attempt lasts `pending_logins`, 10 minutes by default. It ends early if:

- the user is gone,
- their password changes,
- their address changes,
- an authenticator it proved is taken off the account.

Keyring reads the address through your `ChangesEmails` action. For a user type that derives `MustVerifyEmail`, it uses `email_for_verification()`. A user type with neither has no address Keyring can read. So only a new password ends its pending logins.

[Step-up](step-up.md) uses the same challenge page and pipeline, with the purpose `confirm`.

## Signing In With a Password

Post `email` (or your `username` field) and `password` to `/login`. Add an optional `remember` for "remember me".

A wrong password and an unknown account get the same error on the username field. Both take the same time.

### Finding the User

Keyring finds the user with your provider's `find_for_login()`. It trims and lowercases the value first.

To sign in with an email address or a username, look up both in `find_for_login()`.

To normalise usernames your own way, give the provider `normalize_usernames_using()`. That's used for lookups, rate limits, email changes and reservations:

```rust
KeyringServiceProvider::<Users>::new()
    // Keep usernames' case.
    .normalize_usernames_using(|username: &str| username.trim().to_owned());
```

`laravel_keyring::normalize_username()` normalises one as Keyring does.

### Who May Sign In

To keep an account out, such as a banned one, tell the provider who may sign in:

```rust
KeyringServiceProvider::<Users>::new().allow_sign_in_when(|user: &User| !user.banned);
```

For a check that has to look something up, implement `laravel_keyring::AuthorizesSignIn` instead.

Keyring asks it wherever a session starts or carries on:

- every first factor,
- a pending login,
- "remember me",
- impersonation,
- each signed-in request.

A refused session is signed out, with every other session of the account. The reason is `not_allowed`, and `SessionsRevoked` is dispatched. The account gets the same answer as one that doesn't exist.

To ask it from your own code, call `laravel_keyring::allows_sign_in(&user)`.

> [!WARNING]
> Keyring only learns an account is kept out when one of its sessions makes a request. Sign the account out when you set the flag. OWASP ASVS 5.0.0 (7.4.2) asks for this:

```rust
use laravel_keyring::Sessions;

ban(&user).await?;

Sessions::<Users>::sign_out_everywhere(&user, None).await?;
```

## Signing In With a Passkey

A passkey signs in without a username, in two requests:

1. `GET /login/passkey/options` returns WebAuthn options under `options`, with no `allowCredentials`. It keeps the challenge in the session for `webauthn.login_options_for`.
2. `POST /login/passkey` takes the browser's response as `credential`, and optionally `remember`.

The options are limited to `limits.login_options` (60) a minute from one address. The browser package's `usePasskeyLogin` handles both requests (see [Frontend](frontend.md#signing-in-with-a-passkey)).

Security keys can't start a sign-in, so their routes return `404`.

## Signing In by Email

With [`EmailCodes::as_sign_in()`](factors.md#signing-in-with-an-emailed-code), a user can sign in with a code emailed to their address. It takes two requests: one asks for a code, and one types it in.

Both routes are guest routes that take the session lock. They answer `404` until email sign-in is on.

### Asking for a Code

Post the address to `POST /login/email-code/send`, under the username field (`email` by default). It's required, and a string of at most 255 characters.

Every address gets the same answer, in at least `timebox`:

```json
{ "status": "code-sent", "message": "..." }
```

The answer is a `200`. A page visit goes back with the status flashed.

Keyring normalises the address as it does a username. It finds the account with your provider's `find_for_login()`.

Only an account that [may sign in by email](#who-may-sign-in-by-email) is sent a code, after the answer. The code goes in the `verification_code` email, with its sign-in link when you added `with_link()`.

Every address gets a pending email sign-in in the session all the same. That pending sign-in keeps the same shape and lengths with an account or without. So nothing in the answer or the session tells them apart, even when the browser holds the session itself with the `cookie` driver.

Asking is limited three ways:

- **By address.** Each address is sent `limits.codes` (three) in `limits.codes_per` (ten minutes). The count uses the address typed. The next ask is a `429` on `email`, with `reason: "throttled"`.
- **By account.** Several ways of typing an address may find one account, so the account is counted too. Over the limit, nothing is sent. The answer is the usual one, as for an address with no account.
- **By IP address.** The `keyring` limiter allows `limits.guest_forms` (six a minute) from one IP address, whichever addresses it names. The other guest forms share this budget, such as registration and password resets. A request past it is a `429` with `reason: "throttled"`, whether or not there's an account.

The address and account counts each have two buckets: browsers that have signed in to that address's account, and everyone else. The address's are counted under `email-code|sign-in-known|{address}` and `email-code|sign-in|{address}`, the PHP package's keys, so no address can be typed to share the known browsers'.

Asking again for the same address carries on the same email sign-in. Its wrong guesses still count, and the new code replaces the last. If it's out of guesses, asking starts a fresh email sign-in instead, so the new code can be used.

Asking for a code forgets any other pending login in this browser. Starting any other sign-in forgets a pending email sign-in.

### Typing the Code

Post the `code` to `POST /login/email-code`, with `remember` and `trust` as other sign-ins take them.

The code is required, and at most 32 characters. A missing or malformed one is a `422` on `code` before anything else. It isn't counted as a guess.

The code is checked as any first factor is, through the [verification pipeline](#the-verification-pipeline). Guesses count under `limits.per_ip` for the client's address, not the account's sign-in limits. The account's limits would let guesses from anywhere lock the owner out of signing in.

What happens next:

- **No pending email sign-in** in this browser, or one that expired: the `422` a timed-out sign-in gets. That's the error on `email`, `page: "login"`, its `redirect`, and `reason: "expired"`.
- **Too many wrong codes**, `max_guesses` of them: the same answer, with `reason: "too_many_codes"`. The sign-in is forgotten.
- **A wrong code**: a `422` on `code` with `reason: "invalid_credentials"`, as a wrong password gets.
- **A right code**: signs the user in, or sends them on to the [challenge](#the-challenge-page) when the policy asks for more. It answers as a password sign-in does.

A code for an address with no account gets the wrong code answer. So does a code with no code on record, because it expired or the cache lost it. So does a right code once the account no longer matches it, as [Signing In With an Emailed Code](factors.md#signing-in-with-an-emailed-code) describes. Each still counts as a guess.

Keyring checks a right code against the account again under the lock on the user, as the code is used.

The address, and the account it found, also have a cap across sign-ins and browsers. By default that's at most 15 guesses every 10 minutes: three codes, five guesses each (`limits.codes` times `max_guesses`, every `limits.codes_per`). It uses the same two buckets as sending, so guessing elsewhere can't lock the owner out. Over the cap, the answer is the same as for too many wrong codes.

A right code verifies an address that wasn't verified yet, since the code proved the inbox. It then signs out every session of the account (`revoked`). That's because whoever registered the address may still be signed in.

The [sign-in link](factors.md#signing-in-from-the-email) works for an email sign-in too. In the browser that asked, its button posts to `POST /login/challenge/email-code/link`. That answers as `POST /login/email-code` would.

### Who May Sign In by Email

Email sign-in is open to the same users as [may sign in](#who-may-sign-in) at all, with one difference. The code proves the inbox, so `registration.verified_before_sign_in` doesn't keep an unverified account out. Such an account is a [sign-up made without a password](#registering-without-a-password), and the code verifies its address.

An unverified account with any other sign-in method stored never signs in by email. That holds whatever registration hides. The other sign-in methods are:

- a password, whether or not `allow_passwords_when()` allows it,
- a linked identity provider,
- a passkey,
- any other authenticator.

Whoever registered the address chose that method. Letting the owner in by email would leave it working.

Such an account is verified by the link and that sign-in method, or a reset, as before.

## Starting a Sign In Yourself

`POST /login/{factor}` starts a sign-in with any factor that supports it. Sometimes a proof arrives somewhere else, such as a callback from your own partner service. Then call `sign_in::attempt()` from your route:

```rust
use laravel::auth::Auth;
use laravel::http::{Request, Response};
use laravel::session::Session;
use laravel_keyring::sign_in::{self, SignInWith};

async fn partner_callback(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    sign_in::attempt(&auth, &session, &request, SignInWith::Factor("partner".to_owned())).await
}
```

It runs the same [pipeline](#the-verification-pipeline) as the login form, and answers as that route would:

- signed in,
- on to the challenge (`202`),
- a refusal, as an error: a `422` on the username field, or a `429` for a lockout.

`SignInWith` has other variants:

- `SignInWith::Password` and `SignInWith::Passkey` read what the request sent, as `POST /login` and `POST /login/passkey` do.
- `SignInWith::Sso { identity, remember }` signs in whoever linked an identity provider's account (see [Single Sign-On](sso.md#signing-up-with-a-provider)).

The route needs the session lock. List it in `sessions.block`:

```rust
config.section_mut::<KeyringConfig>().sessions.block.push((Method::POST, "/partner/callback".to_owned()));
```

A browser someone is already signed in on is sent `home`. See [Signing In From Your Own Routes](differences.md#signing-in-from-your-own-routes) for how this differs from PHP.

Keep your own routes away from `/auth/{provider}/...`. [Single sign-on](sso.md) uses those.

## The Challenge Page

The challenge page asks for the next factor the user needs:

- `GET /login/challenge` shows the next factor.
- `GET /login/challenge/{factor}` shows that factor, if it brings the user closer to the requirement.

Without a pending login, a JSON request gets a `422` naming the `login` page.

### Page Props

The page gets these props: `purpose`, `factor`, `authenticator`, `challenge`, `alternatives`, `canTrustDevice` and `expiresAt` (RFC 3339). An **authenticator** is one user's copy of a factor, such as their work security key.

For a factor of your own, `challenge` is what `ChecksProofs::challenge()` gives, or `[]` for a primary factor.

The props are the same in every port. [Page Props](../sign-in-flow.md#page-props) describes each one.

### Choosing an Authenticator

By default the page shows the user's default authenticator. Failing that, it shows the first useful one by priority.

To pick a particular one, add `?authenticator={id}` to the factor's URL.

### Verifying

Post the proof to `POST /login/challenge/{factor}`, with these fields:

- `password`,
- `code`,
- `credential`,
- `authenticator`, optional,
- `trust`, optional.

See [Verifying](../sign-in-flow.md#verifying) for which factor uses which.

A wrong proof is a `422` on the factor's field, and the sign-in can go on. The guess limits, timeouts and messages are the same in every port. The messages are in English.

### Sending Codes

Code factors send a code only when asked, by posting to `POST /login/challenge/{factor}/send`. It answers `code-sent`, or `404` for a factor that sends none. Viewing or prefetching the page sends nothing.

An account can be sent three codes per factor every ten minutes, in each of three buckets ([`limits.codes`](configuration.md#pending-logins-timebox-and-rate-limits)). See [Sending Codes](../sign-in-flow.md#sending-codes) for the buckets. A fourth request in a bucket gets a `429` on `code`.

With [`EmailCodes::as_extra_step().with_link()`](factors.md#signing-in-from-the-email), the sign-in email also carries a link. What it does depends on where it's opened:

- In the browser that started the sign-in, its page posts the code to `POST /login/challenge/email-code/link`. That verifies it as `POST /login/challenge/email-code` would.
- Anywhere else, the page asks the user to type the code from the email where the sign-in started. It doesn't show the code.

## Finishing the Login

When the requirement is met, Keyring:

1. signs the user into the guard, with "remember me" if ticked,
2. moves the browser to a new session ID,
3. records what they proved,
4. recognises or registers the [device](devices-and-sessions.md) and the session,
5. dispatches `Authenticated`,
6. answers the "was this you?" `alerts`,
7. dispatches `NewDeviceSignedIn` if the device is new,
8. redirects to the intended URL or `home`. A JSON request gets `200` with `{"status": "authenticated", "redirect": "...", "alerts": [...]}`.

### Where They Go Next

The intended URL is `url.intended`, usually the page a guest was stopped on. Keyring only follows it on your app's own origins, the request's and `APP_URL`'s. Anything else is dropped, and the user goes to `home`.

To read and forget it from your own code, call `http::pull_intended(&session)`. It makes the same check.

## Registration

`POST /register` passes the form to your `CreatesNewUsers` action. Turn on `features.registration` and give the action to the provider with `create_users_using()`.

The action has two methods:

- `validate()` checks the form and returns what `create()` needs.
- `create()` creates the user.

Passwords are in Unicode's NFC form before your action sees them:

```rust
use laravel::auth::UserProvider;
use laravel::db;
use laravel_keyring::{CreatesNewUsers, Input, PasswordRules};
use serde_json::Value;

struct CreateNewUser;

impl CreatesNewUsers<User> for CreateNewUser {
    async fn validate(&self, input: Input) -> laravel::Result<Input> {
        // There's no user yet, so the name and address given count as theirs.
        let given = ["name", "email"].map(|field| input.get(field).and_then(Value::as_str));
        PasswordRules::new().context(given.into_iter().flatten()).check(&input).await?;

        Ok(input)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let email = input.get("email").and_then(Value::as_str).unwrap_or_default();
        let password = input.get("password").and_then(Value::as_str).unwrap_or_default();
        let hash = laravel::hash::make(password).await?;
        let hash = hash.as_str();

        db::query!("INSERT INTO users (email, password) VALUES ({email}, {hash})").insert().await?;

        Users.find_for_login(email).await?.ok_or_else(|| laravel::Error::msg("the user wasn't saved"))
    }
}
```

The [starter kit's `actions.rs`](../../rust/starter-kit/src/actions.rs) has a fuller one, which validates the name and address too. `PasswordRules` gives Keyring's password rules (see [Password Rules](protected-changes.md#password-rules)).

Keyring refuses a password bcrypt would cut short or can't take, whatever your rules say. That's one over 72 bytes, or with a NUL. It's refused on `password`.

Don't check whether the address is free yourself. Keyring does that after `validate()` and before `create()`. An address counts as taken when:

- your provider's `find_for_login()` finds an account with it,
- it's [held for its previous owner](protected-changes.md#the-old-address-is-reserved) during an email change,
- the insert breaks a unique index.

> [!NOTE]
> The PHP package also counts a soft-deleted account as taken. If you soft-delete users, answer `CreatesNewUsers::taken()` yourself. Return `Some(true)` or `Some(false)`, or `None` for Keyring's own check.

### Without Revealing Who Has an Account

By default (`registration.reveal_taken` is `false`), the form never shows whether an address has an account. OWASP ASVS 5.0.0 (6.3.8) asks for this.

Every address gets the same `200`, in at least `timebox`, and nobody is signed in:

```json
{ "status": "registration-received", "message": "...", "page": "login", "redirect": "..." }
```

The emails go out after the answer:

- a new user gets a verification link,
- an account that was never verified gets another link,
- a taken address gets the `already_registered` email.

Keyring sends the verification link itself, as its own email (see [Emails a Flow Needs](security-log-and-emails.md#emails-a-flow-needs)), not from a listener on Laravel for Rust's `Registered` event, which it dispatches for your own listeners once the user is created.

If your `create()` fails with anything other than `InvalidInput`, Keyring reports it and gives the same answer.

A new user can't sign in until their address is verified. Until then, a right password is refused as a wrong one.

Verifying takes the emailed link and a sign-in from the same browser. The steps are the same in every port. [Without Revealing Who Has an Account](../sign-in-flow.md#without-revealing-who-has-an-account) walks through them, with the `sign-in-to-verify` answer and how long the link lasts.

That gate is its own setting, `registration.verified_before_sign_in`, on by default. So it can match a PHP app sharing your users, whether or not registration is on here.

Email verification must be on, with `verify_emails()` on the provider. Without it, registration that hides who has an account stops the application booting.

### Saying When an Address Is Taken

To tell people straight away that an account exists, set the option:

```rust
config.section_mut::<KeyringConfig>().registration.reveal_taken = true;
```

In this mode:

- A taken address is a `422` "has already been taken" on `email`, beside the form's other errors.
- A new user is signed in straight away, with their password counting as proved. The answer is the same as for a sign-in.

> [!WARNING]
> This tells anyone who asks whether an address has an account, through the error and through being signed in. It doesn't meet ASVS 6.3.8.

To keep new users signed out, for example until an admin approves them, give the provider `sign_in_after_registering()`. Pass `false`, or a closure of the user and the request. They get the `registered` status, naming the login page:

```rust
KeyringServiceProvider::<Users>::new()
    .sign_in_after_registering(|user: &User, _request: &laravel::http::Request| !user.needs_approval);
```

### Registering Without a Password

With `factors.password` off and `features.registration` on, registration takes no password. Your `CreatesNewUsers` action validates what you ask for, such as a name and an address. It creates the user with no password. Keyring's own check that a password can be hashed passes when there isn't one.

A new account has no password, so it signs in [by email](#signing-in-by-email). Registration needs email sign-in turned on:

```rust
config.section_mut::<KeyringConfig>().email_codes = Some(EmailCodes::as_sign_in());
```

Without it, `POST /register` fails with a server error before saving anything.

The account's first email sign-in verifies its address. That sign-in is fresh, so the user can add a passkey straight away.

Everything else is as above. With `reveal_taken` off:

- every address gets `registration-received`,
- a new account gets the verification email,
- a taken one gets `already_registered`, with no reset link.

With it on, a new user is signed in straight away with nothing proved.

## Signing Out

`POST /logout` ends the registered session, signs the user out and moves the browser to a new session. JSON clients get `204 No Content`. Everyone else is redirected to `/`.

The response sends `Clear-Site-Data: "cache", "storage"`. It leaves cookies alone, so the device survives.

> [!NOTE]
> Explicit sign-outs (`POST /logout`) use Laravel for Rust's `Auth::logout`, which gives the user a new remember token. Automatic sign-outs (such as an expired or revoked session) and impersonation sign-outs use `Auth::logout_current_device`, leaving other remembered browsers signed in. See [Signing In and Out](differences.md#signing-in-and-out).

To sign out from your own code, call `Sessions::sign_out()`. It returns the user who was signed out, or `None`, and dispatches `LoggedOut`:

```rust
use laravel_keyring::Sessions;

let user = Sessions::<Users>::sign_out(&auth, &session, &request, false).await?;
```

Pass `true` as the last argument to sign out only this browser (`Auth::logout_current_device`), leaving the user's remember token alone.

Your own `auth.logout()` and `auth.logout_current_device()` end the session's record (and any active impersonation) as soon as Laravel for Rust dispatches `LoggedOut` or `CurrentDeviceLoggedOut`, on routes in the `web` group.

## The Verification Pipeline

Every verification, at login or step-up, runs through these steps, in this order:

1. `EnsureNotThrottled`
2. `VerifyFactor`
3. `ResolveDevice`
4. `EnsureNotRiskLocked`
5. `AssessRisk`
6. `DetermineRequirement`
7. `CompleteAttempt`

The steps are the same in every port. [The Verification Pipeline](../sign-in-flow.md#the-verification-pipeline) says what each does.

`EnsureNotThrottled`, `VerifyFactor` and `CompleteAttempt` are fixed places in the crate's code, wrapped around the others. You can see and change the four steps between them.

### Customising the Steps

Change the pipeline with the provider's `pipeline()`. This adds a step after `ResolveDevice` and replaces `AssessRisk`:

```rust
use laravel_keyring::pipeline;

KeyringServiceProvider::<Users>::new()
    .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseGuestNetwork).replace(pipeline::ASSESS_RISK, StrictRisk));
```

`before()`, `after()`, `replace()` and `remove()` take a step's name:

- Keyring's steps are named by constants in `pipeline`: `RESOLVE_DEVICE`, `ASSESS_RISK` and the rest.
- Yours is named by its type's own name, without its path. Implement `name()` to name it something else.

The application stops booting for a step that isn't there. It also stops for a step placed before `VerifyFactor` or after `CompleteAttempt`.

`pipeline::names()` lists the steps in order.

### Mandatory Steps

`EnsureNotRiskLocked` and `DetermineRequirement` are mandatory. `replace()` and `remove()` refuse them, which stops the application booting.

To change them anyway, use `dangerously_replace()` or `dangerously_remove()`:

```rust
KeyringServiceProvider::<Users>::new()
    .pipeline(|steps| steps.dangerously_replace(pipeline::DETERMINE_REQUIREMENT, MyRequirement));
```

> [!WARNING]
> `dangerously` methods log a warning at boot, and `pipeline::dangerously_changed_steps()` lists them. [`KeyringConformance`](testing.md#the-conformance-suite) fails until you acknowledge the step with `acknowledge_dangerous_steps()`.

`EnsureNotThrottled`, `VerifyFactor` and `CompleteAttempt` can't be changed, even dangerously.

A verification is refused if it would complete without its mandatory check having run. That only applies when the step wasn't dangerously changed. Keyring dispatches `VerificationRefused` and writes a critical `verification_refused` entry.

A replacement that does the risk lock check itself marks it with `context.risk_lock_checked`. It checks with `risk::is_locked()`.

### Writing a Step

A step implements `laravel_keyring::pipeline::Step`. It gets the `Context` and returns `Flow::Next` or `Flow::Fail`:

```rust
use laravel_keyring::pipeline::{Context, Flow, Handling, Step};

#[derive(Debug)]
struct RefuseGuestNetwork;

impl Step for RefuseGuestNetwork {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            let guest = context.request.header("x-network") == Some("guest");

            Ok(if guest { Flow::Fail } else { Flow::Next })
        })
    }
}
```

The context holds:

| Field | |
|---|---|
| `request` | The request. |
| `factor` | The factor's key. |
| `identifying` | True for a sign-in's first factor. |
| `attempt` | The attempt as the policy sees it, with `purpose`. |
| `requirement` | Set once `DetermineRequirement` has run. |
| `risk_lock_checked` | Whether the risk lock was checked. |

`context.user::<User>()` gives the user. There's no `authenticator`, `verification` or `outcome`.

`Flow::Fail` refuses the verification as a wrong proof is refused. It counts toward the rate limits, but doesn't dispatch `FactorFailed`.

`context.lockout(retry_after)` locks the attempt out instead, matching PHP's `$context->lockout()`. Pass `Some(Duration)` for a timed lockout (`429` `throttled`), or `None` for an indefinite lock (`429` `account_locked` or `factor_locked`). It dispatches `Lockout`, writes a `locked_out` security log entry, and releases the attempt's rate limits without counting a failure or dispatching `FactorFailed`.

> [!WARNING]
> Custom pipeline steps run after `VerifyFactor`, once the proof has already succeeded. Calling `context.lockout()` returns `429` for a valid proof while a wrong proof returns `422`, letting a caller tell the two apart. Only call `lockout()` when that distinction is acceptable, such as on confirm or challenge steps or checks where credential confirmation is expected. Return `Flow::Fail` to refuse quietly like a wrong proof.

Every verification runs the steps:

- a sign-in's first factor,
- each answer on the challenge page,
- each confirm.

So a step that should act once per sign-in checks the attempt itself. `AssessRisk` does it like this: `attempt.purpose == Purpose::Login && attempt.risk.is_none()`.

A factor checked inside another request doesn't run the steps. One example is the password that adds a first second factor.

`Context::new()` makes a context to test a step with.

To read the request's location, use a [risk signal](risk.md#writing-a-signal). There's no public way to look it up from a step.

## Responses

Each outcome is answered by a `laravel_keyring::http::KeyringResponse`. Each variant matches a response contract in the PHP package:

| Variant | PHP Contract |
|---|---|
| `Authenticated { home, alerts }` | `AuthenticatedResponse` |
| `Registered { home, alerts }` | `RegisterResponse` |
| `Challenge { page, redirect }` | `ChallengeResponse` |
| `ConfirmationRequired { redirect }` | `ConfirmationRequiredResponse` |
| `EnrollmentRequired { redirect }` | `EnrollmentRequiredResponse` |
| `PasswordChangeRequired { redirect }` | `PasswordChangeRequiredResponse` |
| `SignedOut { reason }` | `SignedOutResponse` |
| `SignInToVerify` | `SignInToVerifyResponse` |
| `Logout` | `LogoutResponse` |
| `Status { status, data, redirect }` | `StatusResponse` |
| `Verified { just_now, home }` | `VerifiedResponse` |

Each answers the same in every port. [Responses](../sign-in-flow.md#responses) describes what each one sends.

"JSON" means the request expects JSON and isn't an Inertia visit. `http::wants_json(&request)` tells you which.

To replace any of them, use `responses.respond_with()`. Give it a closure that takes the request and the response. Return `None` for the ones you leave to Keyring:

```rust
use laravel::http::{IntoResponse, Redirect};
use laravel_keyring::http::{KeyringResponse, wants_json};

config.section_mut::<KeyringConfig>().responses.respond_with(|request, response| match response {
    KeyringResponse::Logout if !wants_json(request) => Some(Redirect::to("/goodbye").into_response()),
    _ => None,
});
```

There's no variant for a failure or a lockout. A refused sign-in or step-up is Laravel for Rust's `InvalidInput` error.

To render it your own way, use `Errors::render`. It runs ahead of Keyring's own renderer.

Keyring's renderer adds a [`reason`](../headless.md#why-a-request-was-refused) to the JSON of:

- each refusal Keyring decided,
- a rate limiter's `429` on its routes.

So a renderer of your own leaves `reason` out unless it adds it. `laravel_keyring::http::refusal_reason(&error)` gives it. That's a `RefusalReason` whose `as_str()` is what the JSON says, or `None` for ordinary validation:

```rust
use laravel::http::Json;
use laravel::validation::InvalidInput;
use laravel_keyring::http::{RefusalReason, refusal_reason};
use serde_json::json;

errors.render(|error: &InvalidInput, request, status| {
    // A browser's form gets its errors back as Laravel for Rust gives them.
    if !request.expects_json() {
        return None;
    }

    let reason = refusal_reason(&error).map(RefusalReason::as_str);

    Some((status, Json(json!({ "message": error.to_string(), "errors": error, "reason": reason }))))
});
```

A browser's refusal on fields is given a `422`, so Laravel for Rust redirects it back with the errors and the input. A JSON client gets its own status, such as a lockout's `429`.

### Status Responses

Every action that isn't a sign-in or confirmation answers with `KeyringResponse::Status`. The slugs, messages and data are the same in every port (see [Status Responses](../sign-in-flow.md#status-responses)).

A JSON request gets the slug, its message, the redirect and the data. Other requests are redirected, with the slug flashed as `status`. The data is flashed encrypted, under `keyring.result`.

- `http::result(&session, None)` reads the data.
- `http::result(&session, Some("recoveryCodes"))` reads one key.
- `http::status_message("password-updated")` gives a slug's message, in English.

## Pages

Keyring renders these pages:

- `login`,
- `challenge` and `confirm`,
- `register`,
- `forgot-password` and `verify-email`,
- `reset-password`,
- `email-verification`,
- `email-change`,
- `device-report`,
- `sign-in-link`, with [`with_link()`](factors.md#signing-in-from-the-email).

The props are the same in every port. [Pages](../sign-in-flow.md#pages) lists them.

The `login` page's props include these two:

| Prop | |
|---|---|
| `canSignInWithPassword` | Whether the password factor is on. |
| `emailSignIn` | `null` unless [email sign-in](#signing-in-by-email) is on. Otherwise `{ "length", "sent", "expiresAt" }`. `sent` is whether this browser has asked for a code, whatever the address. `expiresAt` is when the last one runs out. |

How a page renders depends on the request:

- With the crate's `inertia` feature, a request that ran Laravel for Rust's Inertia middleware gets the Inertia component `auth/{name}`, such as `auth/login`. An Inertia component that doesn't exist isn't checked for.
- Otherwise Keyring renders the view `auth.{name}`, with the props as its data. A view that doesn't exist is a `MissingPage` error, naming what it would get.

A JSON request for a page gets its name and props instead. With [`pages.enabled`](configuration.md#pages) off, anything but JSON gets a `404`.

Change a page's component with `pages.page()`. To answer it your own way, use `pages.render_using()`. It's given the request and the props, and answers JSON requests too:

```rust
let pages = &mut config.section_mut::<KeyringConfig>().pages;

pages.page("challenge", "Auth/TwoFactor");
pages.render_using("login", |_request, props| {
    Ok(laravel::http::IntoResponse::into_response(laravel::view::view("marketing.login", props)))
});
```

`challenge` and `confirm` are separate, so change `confirm` too.

To render one of Keyring's pages from a route of your own, call `http::render(&request, name, props)`.

## Routes

The paths are the same in every port. Laravel for Rust's routes have no names.

| Method | URI | Purpose |
|---|---|---|
| `GET` | `/login` | The login page. |
| `POST` | `/login` | Sign in with a password. |
| `GET` | `/login/passkey/options`, `/login/{factor}/options` | Options for a sign-in without a username. |
| `POST` | `/login/passkey`, `/login/{factor}` | Sign in with another primary factor. |
| `POST` | `/login/email-code/send` | Asks for a code to sign in by email. Only with [`as_sign_in()`](factors.md#signing-in-with-an-emailed-code). |
| `POST` | `/login/email-code` | Signs in with the emailed code. Only with `as_sign_in()`. |
| `GET` | `/auth/{provider}/redirect` | Sends the user to an identity provider. See [Single Sign-On](sso.md). |
| `GET` | `/auth/{provider}/callback` | Where the provider sends the user back. |
| `POST` | `/auth/{provider}/callback` | Where a provider that posts back, such as Apple, sends the user. See [Sign in with Apple](sso-providers.md#sign-in-with-apple). |
| `POST` | `/auth/{provider}/notifications` | Where a provider that sends server-to-server notifications, such as Apple, sends them. See [Apple's Notifications](sso-providers.md#apples-notifications). |
| `GET` | `/confirm/sso/redirect` | Sends a signed-in user to the provider for a [step-up](sso.md#step-up). |
| `GET` | `/login/challenge/{factor?}` | The challenge page. |
| `POST` | `/login/challenge/{factor}` | Verifies the next factor. |
| `POST` | `/login/challenge/{factor}/send` | Sends a code. |
| `GET` | `/login/challenge/email-code/link` | The page an emailed code's [sign-in link](factors.md#signing-in-from-the-email) opens, for any browser, signed in or not. Only with `with_link()`. |
| `POST` | `/login/challenge/email-code/link` | That page's button: verifies the code, in the browser that started the sign-in. Only with `with_link()`. |
| `GET` | `/register` | The registration page. |
| `POST` | `/register` | Creates an account. |
| `POST` | `/logout` | Signs out. |

The registration routes exist only when `features.registration` is on. They're under the `keyring` limiter (`limits.guest_forms`, six a minute per address).

The routes that spend session state take the session lock, so parallel requests wait their turn. Keyring holds the lock for at most 10 seconds, as in Laravel, and a request waits at most 11 seconds for it, a second past the hold, as the `database` cache store rounds a lock's expiry up to `DB_TIME_PRECISION`. A request that waits the full 11 seconds gets a `500`, not a `423`.

> [!NOTE]
> Your default cache store must support locks.

A signed-in browser at a guest page is redirected to `home`. Guest pages are `/login`, `/register`, the challenge page and the rest, but not the sign-in link's page.

## Events

Keyring dispatches these events, from `laravel_keyring::events`:

- `Attempting`, `FactorChallenged`, `FactorVerified` and `ProviderIdentityAccepted`,
- `FactorFailed`, `Lockout`, `VerificationRefused` and `AccountLocked`,
- `Authenticated`, `Confirmed`, `LoggedOut` and `SessionEnded`.

They're dispatched at the same points in every port. They carry plain values rather than the request or models. `FactorFailed` has the `username` that was typed, and `Lockout` and `Attempting` the factor. See [Events](events.md).

Keyring also dispatches Laravel for Rust's `LoggedIn`, `UserAuthenticated`, `LoggedOut`, `CurrentDeviceLoggedOut`, `LoginFailed`, `LoginThrottled`, `Registered`, `EmailVerified`, `PasswordResetLinkSent` and `PasswordReset` events (`laravel::auth::events`). See [Laravel's Auth Events](events.md#laravels-auth-events).
