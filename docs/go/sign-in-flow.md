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
    - [Signing In a User You Just Created](#signing-in-a-user-you-just-created)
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

The routes, JSON and status codes are the same in every Keyring port. A shared contract suite checks this.

A pending attempt lasts `Config.PendingLogins`, 10 minutes by default. It ends early if:

- the user is gone,
- their password or address changes,
- an authenticator it proved is taken off the account.

[Step-up](step-up.md) uses the same challenge page and pipeline, with the purpose `keyring.PurposeConfirm`.

## Signing In With a Password

Post `email` (or your `Config.Username` field) and `password` to `/login`. Add an optional `remember` for "remember me".

A wrong password and an unknown account get the same error on the username field. Both take at least `Config.Timebox` (500 milliseconds).

`POST /login` is a `404` while `Factors.Password` is off (see [Apps Without Passwords](authenticators.md#apps-without-passwords)).

### Finding the User

Keyring finds the user with the `FindForLogin` method of your users. It trims and lowercases the value first.

By default your users are Laravel for Go's `auth.ModelUsers[U]`, looking in the `Config.Username` column. If yours are your own `auth.Users[U]`, give them to Keyring as well:

```go
k := keyring.New[models.User]().FindUsersWith(users.Users{})
```

Keyring can't find them otherwise, because Laravel for Go doesn't let a package reach the users the application registered.

To sign in with an email address or a username, look up both in your `FindForLogin`. Usernames are always normalised Keyring's way. That applies to lookups, rate limits, email changes and reservations alike.

### Who May Sign In

To keep an account out, such as a banned one, tell Keyring who may sign in:

```go
k.AllowSignInWhen(func(ctx context.Context, user *models.User) bool {
    return user.BannedAt == nil
})
```

Keyring asks it wherever a session starts or carries on:

- a password,
- a passkey alone,
- a pending login,
- "remember me",
- impersonation,
- each signed-in request.

It runs on every signed-in request. So answer from the user you're given rather than with a query.

The first request it refuses signs the account out everywhere, with its "remember me" cookies and trusted devices. The reason is `not_allowed`, and `SessionsRevoked` is dispatched. The account gets the same answer as one that doesn't exist.

To ask it from your own code, call `k.AllowsSignIn(r, user)`. Pass a nil `r` outside a request.

> [!WARNING]
> Keyring only learns an account is kept out when one of its sessions makes a request. Sign the account out when you set the flag. OWASP ASVS 5.0.0 (7.4.2) asks for this:

```go
_, err := keyring.From[models.User](ctx).SignOutEverywhere(ctx, user, nil)
```

Or from the console with `go run . keyring:sign-out 42`. See [For Administrators](devices-and-sessions.md#for-administrators).

> [!WARNING]
> A passkey alone loads its user with `Find`, not `FindForLogin`. So a user your `FindForLogin` hides still gets in with a passkey. Use `AllowSignInWhen` to keep someone out of every factor.

## Signing In With a Passkey

A passkey signs in without a username, in two requests:

1. `GET /login/passkey/options` returns WebAuthn options under `options`, with no `allowCredentials`. It keeps the challenge in the session for `WebAuthn.LoginOptionsFor`.
2. `POST /login/passkey` takes the browser's response as `credential`, and optionally `remember`.

The options are limited to `Limits.LoginOptions` (60) a minute from one address. The browser package's `usePasskeyLogin` handles both requests (see [Frontend](frontend.md#signing-in-with-a-passkey)).

Both routes are a `404` while `Factors.Passkeys` is off.

## Signing In With an Emailed Code

While [emailed codes sign in](factors.md#signing-in-with-an-emailed-code), a user can sign in with a code sent to their address. Turn it on with `EmailCodesAsSignIn()`:

```go
cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
```

It takes two requests: one asks for a code, and one types it in.

### Asking for a Code

Post `email` (your `Config.Username` field) to `POST /login/email-code/send`. Every address gets the same answer, whether or not it has an account:

```json
{ "status": "code-sent", "message": "..." }
```

The answer is a `200`, and takes at least `Config.Timebox`. A page visit goes back to the login page with the status.

Only an account that may sign in by email is sent a code, after the answer. One that [`AllowSignInWhen`](#who-may-sign-in) keeps out is sent nothing.

The browser keeps the sign-in it asked for in its session, encrypted, for `Config.PendingLogins`. That stored sign-in is the same shape and length whether or not the address has an account. So a session the browser holds itself, with the cookie driver, doesn't reveal which.

Asking again:

- For the same address, the sign-in carries on, and so do its wrong guesses.
- If it's out of guesses, asking starts a new sign-in, so the new code can be used.
- Asking for another address, or starting any other sign-in, forgets it.

The codes follow the [email code rules](factors.md#email-codes):

- Each code has `EmailCodes.Length` digits.
- Each code expires after `ExpireAfter`.
- Each code takes `MaxGuesses` wrong guesses, then stops working.
- Each code works once.
- A new code replaces the last.

Asking is limited three ways:

- **By address.** An address is sent `Limits.Codes` every `Limits.CodesPer` (three every ten minutes). The count uses the address typed rather than its account, so the limit says nothing about whether it has one. A fourth ask is a `429` on `email`.
- **By account.** Several ways of typing an address may find the same account, so the account is counted too. Past `Limits.Codes`, it's sent nothing, with the usual answer.
- **By IP address.** One IP address can ask `Limits.GuestForms` times a minute (six), whichever addresses it names. The other guest forms share this budget, such as registration and password resets. A request past it is a `429` with `reason` `throttled`, whether or not there's an account.

The address and account counts each have two buckets: browsers that signed in to that account before, and everyone else. The address's are counted under `email-code|sign-in-known|{address}` and `email-code|sign-in|{address}`, the PHP package's keys, so no address can be typed to share the known browsers'.

Guesses are capped the same way. An address, and the account it finds, get at most as many guesses as their codes could take, every `Limits.CodesPer`. That's `Limits.Codes` times `MaxGuesses`, 15 by default. After that, a guess is answered as out of guesses (`too_many_codes`).

A guess counts even when there's no code on record, such as one that expired. So does a guess for an address with no account.

### Typing the Code

Post `code` to `POST /login/email-code`, in the browser that asked. `remember` and `trust` are optional.

It's answered as `POST /login` is:

- signed in,
- a `202` to the challenge page, when the [policy](policies.md) asks for a second factor,
- a `422` on `code` with `reason` `invalid_credentials`, for a wrong code. A code for an address with no account gets the same `422`.

Keyring checks the `code` first. It's required, and at most 32 characters. A missing or malformed one is a `422` on `code`, and isn't counted as a guess.

Guesses count under `Limits.PerIP` for the client's address, not the account's sign-in limits. The account's limits would let guesses from anywhere lock the owner out.

Some requests answer `422` with `page` `login` and a `redirect`, as the challenge does when an attempt ends:

- With no sign-in in the browser, `reason` is `expired`.
- Once the sign-in has run out of guesses, `reason` is `too_many_codes`.

A code also stops working if the account's address or password changes. Keyring checks this again under the user's row as the code is used. A code refused this way gets the wrong code answer, and the guess counts.

With `WithLink()`, the email carries a [sign-in link](factors.md#signing-in-from-the-email). It signs in from the browser that asked, as for a challenge.

## Starting a Sign In Yourself

`POST /login/{factor}` starts a sign-in with any factor that supports it. That's the password, a passkey, or a [primary factor of your own](factors.md#primary-factors).

Sometimes a proof arrives somewhere else, such as a callback from your own partner service. Then call `Keyring.Attempt` from your route:

```go
route.Post("/partner/callback", func(r *web.Request) *web.Response {
	res, err := keyring.From[models.User](r).Attempt(r, "partner")
	if err != nil {
		return web.Fail(err)
	}

	return res
}).Middleware(keyring.Guest[models.User]{}, keyring.BlockSession{})
```

It runs the same [pipeline](#the-verification-pipeline) as the login form, and answers as that route would:

- signed in,
- on to the challenge: a `202` for JSON, or a redirect to the challenge page for a browser,
- a refusal, as the error.

`web.Fail` answers a refusal as Keyring's routes do. A lockout is a `429`. Anything else is a `422` on the factor's field:

- the username, for the password,
- `credential`, for a passkey,
- a primary factor's first `IdentifiedBy` field.

`"password"` and `"passkey"` read what the request sent, as `POST /login` and `POST /login/passkey` do. A factor the application doesn't have, or that can't start a sign-in, is a `404`.

Put the route behind `keyring.Guest` and `keyring.BlockSession`, as Keyring's own routes are:

- A browser someone is already signed in on is sent on, as `Guest` sends it.
- A sign-in half done in the browser is forgotten before the new one starts.

See [Signing In From Your Own Routes](differences.md#signing-in-from-your-own-routes) for how this differs from PHP.

Keep your own routes away from `/auth/{provider}/...`. [Single sign-on](sso.md) uses those.

`Keyring.AttemptSSO(r, identity, remember)` signs in whoever linked an identity provider's account (see [Single Sign-On](sso.md#signing-up-with-a-provider)).

### Signing In a User You Just Created

`Keyring.SignInAs` signs in a user who just proved something outside the pipeline. Use it for an account you've just created, with what creating it proved:

```go
alerts, err := k.SignInAs(r, &user, []keyring.Proved{keyring.ProvedPassword()}, remember)
```

> [!WARNING]
> Neither the policy nor risk runs, so never use `SignInAs` for an existing account.

Pass what the user proved:

- `ProvedPassword()` is the user's password.
- `ProvedAuthenticator(id)` is one of their sign-in methods by its ID, such as the link `LinkNewAccount` returns.

Each counts as proved now, so as a fresh verification.

It refuses in these cases, and signs nobody in:

- Anything that isn't one of the user's own sign-in methods is an error.
- So is a sign-in method of a factor the application doesn't have.
- A user who may not sign in is refused as a wrong password. Whoever was signed in on the browser stays signed in.

It returns the "was this you?" alerts. It also flashes them as `keyring.alerts`.

## The Challenge Page

The challenge page asks for the next factor the user needs:

- `GET /login/challenge` shows the next factor.
- `GET /login/challenge/{factor}` shows that factor, if it brings the user closer to the requirement.

Without a pending login, a JSON request gets a `422` naming the `login` page.

### Page Props

The page gets these props: `purpose`, `factor`, `authenticator`, `challenge`, `alternatives`, `canTrustDevice` and `expiresAt` (RFC 3339). An **authenticator** is one user's copy of a factor, such as their authenticator app or a passkey.

`challenge` depends on the factor:

- a passkey's is `{options}`,
- a code factor's is `{length, sent, expiresAt}`.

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

A wrong answer doesn't save the attempt. The guesses are counted on the server either way. An attempt that a wrong code leaves out of guesses is saved, so its page starts again.

### Sending Codes

Code factors send a code only when asked, by posting to `POST /login/challenge/{factor}/send`. It answers `code-sent`, or `404` for a factor that sends none. Viewing or prefetching the page sends nothing.

An account can be sent three codes per factor every ten minutes, in each of three buckets ([`Limits.Codes` and `Limits.CodesPer`](configuration.md#pending-logins-timebox-and-rate-limits)). See [Sending Codes](../sign-in-flow.md#sending-codes) for the buckets. A fourth request in a bucket gets a `429` on `code`.

The code goes out in the request. So a sender's error is the request's `500`, with the new code already kept.

With [`EmailCodesAsExtraStep().WithLink()`](factors.md#signing-in-from-the-email), the sign-in email also carries a link. What it does depends on where it's opened:

- In the browser that started the sign-in, its page posts the code to `POST /login/challenge/email-code/link`. That verifies it as `POST /login/challenge/email-code` would.
- Anywhere else, the page asks the user to type the code from the email where the sign-in started. It doesn't show the code.

## Finishing the Login

When the requirement is met, Keyring:

1. signs the user in with `auth.Login`, with "remember me" if ticked,
2. moves the browser to a new session ID,
3. records what they proved,
4. recognises or registers the [device](devices-and-sessions.md) and the session,
5. dispatches `Authenticated`,
6. answers the "was this you?" `alerts`,
7. dispatches `NewDeviceSignedIn` if the device is new,
8. redirects to the intended URL or `Config.Home`. A JSON request gets `200` with `{"status": "authenticated", "redirect": "...", "alerts": [...]}`.

### Where They Go Next

The intended URL is `url.intended` in the session, usually the page a guest was stopped on. Keyring only follows it on your app's own site. A path counts too, made a full URL on the site.

Anything else is dropped, and the user goes to `Config.Home`. That's `/dashboard`, or `KEYRING_HOME`.

## Registration

`POST /register` passes the form to your `CreatesNewUsers[U]` action. Turn on `Features.Registration` and give Keyring the action with `CreateUsersWith`:

```go
k := keyring.New[models.User](func(cfg *keyring.Config) {
    cfg.Features.Registration = true
    cfg.Features.EmailVerification = true
}).CreateUsersWith(actions.CreateNewUser{})
```

The action has two methods:

- `Validate` checks the request and returns what `Create` needs, as a map.
- `Create` creates the user and returns them as stored, with their ID, address and password hash. Keyring reads these to mail the link and to sign them in.

Passwords are in Unicode's NFC form before your action sees them. This is the contract app's action:

```go
package actions

import (
    "context"
    "time"

    "go.laravel.com/date"
    "go.laravel.com/db"
    "go.laravel.com/hash"
    "go.laravel.com/validation"
    "go.laravel.com/validation/rule"
    "go.laravel.com/web"

    keyring "keyringauth.com/go"

    "app/models"
)

type CreateNewUser struct{}

type registration struct {
    Name     string `json:"name"`
    Email    string `json:"email" transform:"lowercase"`
    Password string `json:"password"`
}

// Rules checks the form, with Keyring's password rules. There's no user
// yet, so the name and address given count as theirs.
func (f *registration) Rules(r *web.Request) (validation.Rules, error) {
    passwords, err := keyring.From[models.User](r).PasswordRules(r, nil)
    if err != nil {
        return validation.Rules{}, err
    }

    return validation.For(f,
        rule.Field(&f.Name, rule.Required, rule.Max(255)),
        rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255)),
        rule.Field(&f.Password, passwords.Context(f.Name, f.Email)),
    ), nil
}

func (CreateNewUser) Validate(r *web.Request) (map[string]any, error) {
    form, err := r.Validate[registration]()
    if err != nil {
        return nil, err
    }

    return map[string]any{"name": form.Name, "email": form.Email, "password": form.Password}, nil
}

func (CreateNewUser) Create(ctx context.Context, input map[string]any) (*models.User, error) {
    name, _ := input["name"].(string)
    email, _ := input["email"].(string)
    password, _ := input["password"].(string)

    hashed, err := hash.Make(ctx, password)
    if err != nil {
        return nil, err
    }

    now := date.Now(ctx).UTC().Truncate(time.Second)
    id, err := db.Table("users").InsertGetID(ctx, db.Values{
        "name": name, "email": email, "password": hashed, "created_at": now, "updated_at": now,
    })
    if err != nil {
        return nil, err
    }

    return &models.User{ID: id, Name: name, Email: email, Password: &hashed, CreatedAt: &now, UpdatedAt: &now}, nil
}
```

`PasswordRules` gives Keyring's password rules (see [Password Rules](protected-changes.md#password-rules)). It also refuses a password bcrypt would cut short or can't take: over 72 bytes, or with a NUL. So use it as the password's only rule.

Don't check whether the address is free yourself. Keyring does that after `Validate` and before `Create`. It reads the address from what `Validate` returned, under `Config.Email`. An address counts as taken when:

- the users table has it in the `Config.Email` column, including users you keep from signing in,
- it's [held for its previous owner](protected-changes.md#the-old-address-is-reserved) during an email change,
- the insert breaks a unique index.

For users that aren't Laravel for Go models, implement `keyring.TakenAddresses` on the action. That's a `Taken(ctx, email) (bool, error)` method, and Keyring asks it instead.

`Create` runs in a database transaction of Keyring's own. If a unique index refuses it, Keyring looks for the address again:

- If it's taken by then, it's answered as taken.
- Otherwise it's an error like any other.

With `Factors.Password` off, the action takes no password. See [Registering Without a Password](#registering-without-a-password).

### Without Revealing Who Has an Account

By default (`Registration.RevealTaken` is `false`), the form never shows whether an address has an account. OWASP ASVS 5.0.0 (6.3.8) asks for this.

Every address gets the same `200`, in at least `Config.Timebox`, and nobody is signed in:

```json
{ "status": "registration-received", "message": "...", "page": "login", "redirect": "..." }
```

The emails go out after the answer, off the request:

- a new user gets a verification link,
- an account that was never verified gets another link,
- a taken address gets the `already_registered` email.

The `already_registered` email goes to the address the account has. It's only sent when that's the address typed, once both are normalised. Otherwise, on a collation that ignores accents, a typed lookalike would learn another address is registered.

A new user can't sign in until their address is verified. Until then, a right password is refused as a wrong one. This gate is on whenever registration is on and hides who has an account.

Verifying takes the emailed link and a sign-in from the same browser. The steps are the same in every port. [Without Revealing Who Has an Account](../sign-in-flow.md#without-revealing-who-has-an-account) walks through them, with the `sign-in-to-verify` answer and how long the link lasts.

A Go app sharing users with a PHP app that registers should turn registration on too. Then both hold unverified users back.

Email verification must be on. Without it, registration that hides who has an account stops `Register`.

### Saying When an Address Is Taken

To tell people straight away that an account exists, set the option:

```go
cfg.Registration.RevealTaken = true
```

In this mode:

- A taken address is a `422` "has already been taken" on `email`, beside the form's other errors.
- A new user is signed in straight away, with their password counting as proved. The answer is the same as for a sign-in.

> [!WARNING]
> This tells anyone who asks whether an address has an account, through the error and through being signed in. It doesn't meet ASVS 6.3.8.

To keep new users signed out, for example until an admin approves them, refuse them in your [`AllowSignInWhen`](#who-may-sign-in). A new user it refuses isn't signed in. They get the `registered` status, naming the login page.

`Registered[U]` is dispatched for a new user either way. It's Keyring's own event, since Laravel for Go has none.

### Registering Without a Password

In an [app without passwords](authenticators.md#apps-without-passwords), your action takes a name and an address. It creates the user with no password.

A new account has no password, so it signs in with an emailed code. Registration needs [email sign-in](factors.md#signing-in-with-an-emailed-code) turned on:

```go
cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
```

Without it, every `POST /register` answers `500` and nothing is saved. The error says what to turn on.

Everything else is as above. While registration hides who has an account:

- every address gets `registration-received`, in the same time,
- a free address gets its account and the verification link,
- a taken one gets the `already_registered` email, with no reset link, since resets are off.

The new user signs in with an emailed code, which verifies their address. That sign-in is fresh enough to add a passkey straight away, as a [sign-up with a provider](sso.md#signing-up-with-a-provider) is.

With `Registration.RevealTaken` on, a new user is signed in straight away with nothing proved.

## Signing Out

`POST /logout` ends the registered session, signs the user out and moves the browser to a new session. JSON clients get `204 No Content`. Everyone else is redirected to `/`. `LoggedOut[U]` is dispatched.

The response sends `Clear-Site-Data: "cache", "storage"`. It leaves cookies alone, so the device survives.

> [!NOTE]
> Signing out uses Laravel for Go's `auth.Logout`, which gives the user a new remember token. So their other remembered browsers are signed out too. See [Signing In and Out](differences.md#signing-in-and-out).

To sign out from your own code, call `auth.Logout(r)` (or `auth.LogoutCurrentDevice(r)` to keep other remembered browsers signed in) on a route in the `web` group, which runs `AuthenticateSession`. Keyring's listeners on `auth.LoggedOut` and `auth.CurrentDeviceLoggedOut` end the session's record immediately at dispatch.

## The Verification Pipeline

Every verification, at login or step-up, runs through these steps, in this order:

1. `EnsureNotThrottled`
2. `VerifyFactor`
3. `ResolveDevice`
4. `EnsureNotRiskLocked`
5. `AssessRisk`
6. `DetermineRequirement`
7. `CompleteAttempt`

The steps are the same in every port, apart from one difference in `ResolveDevice` (see [Writing a Step](#writing-a-step)). [The Verification Pipeline](../sign-in-flow.md#the-verification-pipeline) says what each does. Their names are constants: `keyring.StepResolveDevice`, `keyring.StepAssessRisk` and the rest.

`EnsureNotThrottled`, `VerifyFactor` and `CompleteAttempt` are fixed places in Keyring's code, wrapped around the others. You can see and change the four steps between them. Steps of your own go between them too.

### Customising the Steps

Change the pipeline with `Pipeline`. Your function gets the steps as they are and returns them changed. This adds a step after `ResolveDevice` and replaces `AssessRisk`:

```go
k.Pipeline(func(steps keyring.Steps[models.User]) keyring.Steps[models.User] {
    return steps.
        After(keyring.StepResolveDevice, RefuseGuestNetwork{}).
        Replace(keyring.StepAssessRisk, StrictRisk{})
})
```

`Before`, `After`, `Replace` and `Remove` take a step's name:

- Keyring's steps are named by the `Step*` constants.
- Yours is named by its type's name, without its package. Give it a `Name() string` method to name it something else.

`Register` stops, with the reason, for a step that isn't there. It also stops for a step placed before `VerifyFactor` or after `CompleteAttempt`.

`k.StepNames()` lists the steps in order. Call `Pipeline` before `Register`, as it panics after.

### Mandatory Steps

`EnsureNotRiskLocked` and `DetermineRequirement` are mandatory. `Replace` and `Remove` refuse them, which stops `Register`.

To change them anyway, use `DangerouslyReplace` or `DangerouslyRemove`:

```go
k.Pipeline(func(steps keyring.Steps[models.User]) keyring.Steps[models.User] {
    return steps.DangerouslyReplace(keyring.StepDetermineRequirement, MyRequirement{})
})
```

> [!WARNING]
> Dangerous changes log a warning as Keyring registers. `k.DangerouslyChangedSteps()` lists them, for a test to acknowledge. The [conformance suite](testing.md#the-conformance-suite) fails until `AcknowledgedDangerousSteps` lists them.

```go
keyringtest.Conformance[models.User]{
    // App, User, ...
    AcknowledgedDangerousSteps: []string{keyring.StepDetermineRequirement},
}.Run(t)
```

`EnsureNotThrottled`, `VerifyFactor` and `CompleteAttempt` can't be changed, even dangerously.

A verification is refused if it would complete without a mandatory check having run. That only applies when the step wasn't dangerously changed. Keyring dispatches `VerificationRefused` and writes a critical `verification_refused` entry.

A replacement that does the risk lock check itself sets `c.RiskLockChecked`. It checks with `k.IsRiskLocked(r, c.User)`.

With `DetermineRequirement` dangerously removed or replaced, Keyring still refuses an account with a factor it can't check.

### Writing a Step

A step implements `keyring.Step[U]`, a `Handle(r *web.Request, c *keyring.StepContext[U]) error` method. Call `c.Fail()` to refuse the verification, or return an error to fail the request with it:

```go
// RefuseGuestNetwork refuses verifications from the guest network.
type RefuseGuestNetwork struct{}

func (RefuseGuestNetwork) Handle(r *web.Request, c *keyring.StepContext[models.User]) error {
    if r.Header.Get("X-Network") == "guest" {
        c.Fail()
    }

    return nil
}
```

The context holds:

| Field | |
|---|---|
| `User` | The user. |
| `Factor` | The factor's key. |
| `Identifying` | True for a sign-in's first factor. |
| `Attempt` | The attempt as the policy sees it, with `Purpose`. |
| `Requirement` | Set once `DetermineRequirement` has run. |
| `RiskLockChecked` | Whether the risk lock was checked. |

There's no authenticator, verification or outcome on it.

`c.Fail()` refuses the verification as a wrong proof is refused. It counts toward the rate limits, but doesn't dispatch `FactorFailed`. A step can't answer with a lockout.

Every verification runs the steps:

- a password,
- a passkey alone,
- each answer on the challenge page,
- each confirm.

So a step that should act once per sign-in checks the attempt itself. `AssessRisk` does it like this: `c.Attempt.Purpose == keyring.PurposeLogin && c.Attempt.Risk == nil`.

A step that runs its own risk check sets `c.Attempt.Risk` and `c.Attempt.StepUp` before `DetermineRequirement`. `k.AssessmentOf(r, c)` gives it the [risk](risk.md#running-risk-yourself) assessment for the request.

A step that replaces `ResolveDevice` notes the device with `c.Attempt.ResolveDevice(device)`. Find the device with `k.FindDevice(r, c.User)`.

> [!NOTE]
> In Go, `ResolveDevice` doesn't note "don't ask again on this device". That stays with the form that sent `trust`, so replacing the step doesn't lose it. See [Policies and the Pipeline](differences.md#policies-and-the-pipeline).

The contract app's [`policies` package](../../go/contract-app/policies/policies.go) has a step of its own, `RefuseBlocked`, placed after `ResolveDevice`.

## Responses

Each outcome gets the same answer in every port. [Responses](../sign-in-flow.md#responses) describes each one:

- `authenticated` and `registered`,
- the challenge's `202`,
- the confirm's `423`,
- `enroll-first` and `change-password`,
- `signed-out`,
- the logout's `204`,
- the status responses.

"JSON" means the request expects JSON and isn't an Inertia visit.

The responses can't be replaced. A refused sign-in or step-up is a Laravel for Go validation error, `*web.InputError`. For JSON, it's wrapped to answer with a [`reason`](../headless.md#why-a-request-was-refused), and with a `429` for a lockout.

To render it your own way, use Laravel for Go's error handling, `Errors.Render`. It runs ahead of Keyring's own handling, so a renderer of your own leaves `reason` out unless it adds it. `keyring.RefusalReasonOf(err)` gives the reason:

- a `keyring.RefusalReason`, such as `keyring.ReasonThrottled`,
- or `""` for ordinary validation.

A browser's refusal on fields is given a `422`, so Laravel for Go redirects it back with the errors and the input. A JSON client gets its own status. See [Pages and Responses](differences.md#pages-and-responses).

### Status Responses

Every action that isn't a sign-in or confirmation answers with a status response. The slugs, messages and data are the same in every port (see [Status Responses](../sign-in-flow.md#status-responses)).

- A JSON request gets `{status, message, ...data}`.
- Other requests are redirected back, with the slug flashed as `status`. The data is flashed as JSON under `keyring.result`. It's encrypted with `crypt.EncryptString`, whatever the session driver.

`keyring.FlashedResult(r)` reads the data on the next request. `keyring.StatusMessage(slug)` gives a slug's message:

```go
result := keyring.FlashedResult(r) // such as {"recoveryCodes": [...]}, or nil
message, ok := keyring.StatusMessage("authenticator-added")
```

See [Flash Messages and Alerts](frontend.md#flash-messages-and-alerts) for sharing both with every page.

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
- `sign-in-link`.

The props are the same in every port. [Pages](../sign-in-flow.md#pages) lists them, and `sign-in-link`'s are in [Signing In From the Email](factors.md#signing-in-from-the-email).

The `login` page's props:

| Prop | |
|---|---|
| `canResetPassword` | Whether the reset routes are there: `Features.ResetPasswords` with `Factors.Password` on. |
| `canRegister` | Whether the registration routes are there. |
| `canSignInWithPassword` | Whether `Factors.Password` is on, so the form takes a password. |
| `emailSignIn` | `null` unless emailed codes sign in. Otherwise `{ "length", "sent", "expiresAt" }`: how many digits a code has, whether this browser asked for one (for any address), and when that code stops working, as an ISO 8601 date, or `null`. |
| `status` | A flashed status's message, such as a sign-out's, or `null`. |
| `providers` | The identity providers to offer, while single sign-on is on. |

Each page is the Inertia component `auth/{name}`, such as `auth/login`, unless you name another. It's rendered with Laravel for Go's `inertia.Render`. Add `inertia.Middleware{}` to the web group, as the contract app does, so an Inertia visit gets a page object. There are no Blade-style views.

A JSON request for a page gets `{"page": name, "props": {...}}` instead. With [`Config.Pages`](configuration.md#pages) off, anything but JSON gets a `404`. A page you answer with `RenderPage`, below, is the exception to both.

Change a page's component with `Page`, or answer it your own way with `RenderPage`:

```go
keyring.New[models.User](func(cfg *keyring.Config) {
	cfg.Page("login", "Auth/Login")
	cfg.Page("challenge", "Auth/TwoFactor")
	cfg.Page("confirm", "Auth/TwoFactor")

	cfg.RenderPage("register", func(r *web.Request, props map[string]any) *web.Response {
		return inertia.Render("Marketing/Register", inertia.Props(props))
	})
})
```

- `challenge` and `confirm` are separate, so name `confirm` too.
- A JSON request for a renamed page still gets the page's own name, such as `"page": "login"`.
- `RenderPage` answers every request for the page, JSON included. It still answers with `Config.Pages` off.
- Names are the page names above. `Register` refuses any other name, an empty component or a nil function.

There's no way to render one of Keyring's pages from a route of your own. See [Pages and Responses](differences.md#pages-and-responses).

## Routes

The paths and names are the same in every port. The routes go in the web group, under `Config.Prefix` (empty by default). To place them yourself, turn `Config.Routes` off and call `k.Routes(route)`.

| Method | URI | Name | Purpose |
|---|---|---|---|
| `GET` | `/login` | `login` | The login page. |
| `POST` | `/login` | `login.store` | Sign in with a password. A `404` while `Factors.Password` is off. |
| `POST` | `/login/email-code/send` | `keyring.login.email.send` | Asks for a code to sign in with. Only there while emailed codes sign in. |
| `POST` | `/login/email-code` | `keyring.login.email` | Signs in with that code. Only there while emailed codes sign in. |
| `GET` | `/login/passkey/options` | `keyring.login.options` | Options for a sign-in without a username. |
| `GET` | `/login/{factor}/options` | | Options for a sign-in with a [primary factor of your own](factors.md#primary-factors) that gives some (`DiscoversUsers`). |
| `POST` | `/login/{factor}` | `keyring.login.factor` | Sign in with a passkey, or a primary factor of your own. |
| `GET` | `/auth/{provider}/redirect` | `keyring.sso.redirect` | Sends the user to an identity provider. See [Single Sign-On](sso.md). |
| `GET` | `/auth/{provider}/callback` | `keyring.sso.callback` | Where the provider sends the user back. |
| `POST` | `/auth/{name}/callback`, `/auth/{name}/notifications` | | Where a provider that posts back, such as Apple, sends the user, and sends its notifications. See [Sign in with Apple](sso-providers.md#sign-in-with-apple). |
| `GET` | `/confirm/sso/redirect` | `keyring.sso.confirm` | Sends a signed-in user to the provider for a [step-up](sso.md#step-up). |
| `GET` | `/login/challenge/{factor?}` | `keyring.login.challenge` | The challenge page. |
| `POST` | `/login/challenge/{factor}` | `keyring.login.verify` | Verifies the next factor. |
| `POST` | `/login/challenge/{factor}/send` | `keyring.login.send` | Sends a code. |
| `GET` | `/login/challenge/email-code/link` | `keyring.login.link` | The page an emailed code's [sign-in link](factors.md#signing-in-from-the-email) opens, for any browser, signed in or not. Only there while `EmailCodes.Link` is on. |
| `POST` | `/login/challenge/email-code/link` | `keyring.login.link.store` | That page's button: verifies the code, in the browser that started the sign-in, or that asked for an emailed code to sign in with. Only there while `EmailCodes.Link` is on. |
| `GET` | `/register` | `register` | The registration page. |
| `POST` | `/register` | `register.store` | Creates an account. |
| `POST` | `/logout` | `logout` | Signs out. |

`GET /login/{factor}/options` is routed for each primary factor of your own that gives options. It's under `Limits.LoginOptions`, as the passkey's options are. It's a `404` when the factor has nothing to give, and for any other factor.

The registration routes exist only when `Features.Registration` is on. `POST /register` is limited to `Limits.GuestForms` (six a minute per address).

The routes that spend session state take the session lock (`keyring.BlockSession`), so parallel requests wait their turn. Keyring holds the lock for at most 10 seconds, and a request waits at most 11 seconds for it, a second past the hold, as the database cache store rounds a lock's expiry up to `DB_TIME_PRECISION`. A request that waits the full 11 seconds gets a `500`, not a `423`.

> [!NOTE]
> Your default cache store must support locks.

Guest pages are `/login`, `/register`, the challenge page and the rest. The sign-in link's page isn't one, as it answers any browser. A signed-in browser at a guest page is redirected to:

1. the route named `dashboard`,
2. else the one named `home`,
3. else the site's root.

Laravel for Go has no `redirectUsersTo()`, so name the route you want `dashboard`.

## Events

Keyring dispatches these events:

- `Attempting`, `FactorChallenged`, `FactorVerified` and `ProviderIdentityAccepted`,
- `FactorFailed`, `Lockout`, `VerificationRefused` and `AccountLocked`,
- `Authenticated`, `Confirmed`, `LoggedOut` and `SessionEnded`,
- `Registered` and `Verified`.

They're dispatched at the same points in every port. Most are generic over your user type, as `keyring.Authenticated[models.User]`.

They carry plain values rather than the request. `FactorFailed` has the `Username` that was typed, and `Attempting` the factor. See [Events](events.md).

Laravel's own `Login`, `Logout`, `Failed` and `Lockout` events aren't dispatched, as Laravel for Go has none of them.
