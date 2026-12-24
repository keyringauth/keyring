# Step-Up

- [Introduction](#introduction)
- [Raising Assurance](#raising-assurance)
- [Fresh Verification](#fresh-verification)
- [Asking From a Controller](#asking-from-a-controller)
    - [Passing a Fixed Moment](#passing-a-fixed-moment)
    - [Asking Without Starting a Confirm](#asking-without-starting-a-confirm)
    - [An Example](#an-example)
- [Reading What Was Proved](#reading-what-was-proved)
- [The Confirm Flow](#the-confirm-flow)
- [JSON Requests](#json-requests)
- [Laravel's Password Confirmation](#laravels-password-confirmation)
- [Events](#events)
- [Verification Properties](#verification-properties)
- [How It Works](#how-it-works)

## Introduction

Step-up asks a signed-in user to prove something again before a sensitive action, such as changing their password. Keyring has three middleware for it:

- `RequireAssurance[U]` requires the session to have reached an [assurance level](policies.md#assurance-levels), as `keyring:{level}`.
- `RequireFreshVerification[U]` requires a recent verification of what the account counts on, as `keyring.fresh:{window}`.
- `RequireOwner[U]` requires a recent proof of what the account counts on, for ending sessions or removing new methods, as `keyring.owner:{window}`.

Laravel for Go's middleware are typed values with fields, so they go on a route or group as values rather than strings:

```go
func Web(route *routing.Router, _ *config.Config) {
	route.Middleware(keyring.RequireAssurance[models.User]{}).Group(func(route *routing.Router) {
		route.Get("/billing", billing.Show)

		route.Middleware(keyring.RequireFreshVerification[models.User]{Within: 5 * time.Minute}).Group(func(route *routing.Router) {
			route.Delete("/account", account.Destroy)
		})
	})
}
```

Put them on routes in the `web` group, inside `AuthenticateSession`, which Keyring adds to the group. Without the session they fail closed with a `500`, never a way past them. A guest is turned away as Laravel for Go's `auth.Authenticate` turns one away: a `401` for JSON, and a browser is sent to the login page.

What the session proved counts only for the user its record belongs to. See [Second Factors and Step-Up](security.md#second-factors-and-step-up).

## Raising Assurance

`RequireAssurance[models.User]{}` lets the request through at AAL2 or higher, as `keyring:aal2`. A zero `Level` is AAL2. `Level: keyring.AAL1` and `Level: keyring.AAL3` ask for the others.

AAL3 needs a key added with a verified attestation, and Keyring for Go doesn't check attestation yet, so no key it adds reaches AAL3. `DeviceBound: true` asks for a phishing-resistant key that stays on its device, as `keyring:aal2,device-bound`, and `PhishingResistant: true` for any passkey, as `keyring:aal2,phishing-resistant`. [`RequireEnrollment`](policies.md#requiring-a-second-factor) takes the same fields.

```go
route.Get("/admin", admin.Show).Middleware(keyring.RequireAssurance[models.User]{Level: keyring.AAL2, PhishingResistant: true})
```

A session short of the level starts a confirm that builds on what still counts toward it, as in the PHP package. One difference: `Level: keyring.AAL1` takes no recovery code alone, where the PHP package's `keyring:aal1` does. A recovery code stands in for a lost factor beside another one, never as the whole of what's asked, as the Rust crate's audit settled.

A level lapses on its own clock, as in the PHP package. At AAL2, it lapses after an hour without a request, or 24 hours overall. See [Timeouts](devices-and-sessions.md#timeouts). The idle limit is kept by `AuthenticateSession`. A [risk response](risk.md#checkpoints) can clear a level, and removing an authenticator stops it counting everywhere.

A browser [impersonating](impersonation.md#whats-refused-while-impersonating) the user can't step up as them, and gets the `403` `impersonating` instead of a confirm.

A user without the authenticators for a level gets the `403` `enroll-first`, and a browser is sent to your [`EnrollmentURL`](configuration.md#account-changes-and-enrollment).

To check the level in your own code:

```go
level, err := keyring.From[models.User](r).SessionAssurance(r).Level(nil)
if err != nil {
	return web.Fail(err)
}
if level.AtLeast(keyring.AAL2) {
	// ...
}
```

## Fresh Verification

`RequireFreshVerification[models.User]{}` lets the request through when the user verified what their account counts on within the last 15 minutes. `Within` gives a route a window of its own, as `keyring.fresh:5m` is `Within: 5 * time.Minute`. What the account counts on matches the [PHP docs](../step-up.md#fresh-verification). Where nothing counted can confirm recently, it answers `403` `cannot-confirm` instead of `enroll-first`.

Keyring asks for this on its own sensitive routes through `ChangesMiddleware`, as the PHP package's `changes_middleware`. It starts as `RequireFreshVerification` for your user type, with the 15-minute window. Routes that only end something — sessions, devices, a pending email change, or a new authenticator or password — swap direct `RequireFreshVerification` values (not wrapped ones) for `RequireOwner`. Any other middleware listed in `ChangesMiddleware` holds for those too. Set `ChangesMiddleware` to `nil` to ask for nothing more than a signed-in user, or list others in its place:

```go
cfg.ChangesMiddleware = []web.Middleware{keyring.RequireFreshVerification[models.User]{Within: 5 * time.Minute}}
```

`ChangesMiddleware` only changes Keyring's own routes. A route of yours that runs `RequireFreshVerification` still asks.

## Asking From a Controller

An integration, such as an OpenID Connect provider, may need to decide what to ask from parameters like `acr_values` and `max_age`. `Keyring.StepUp()` makes the same decision in a handler:

```go
func authorize(r *web.Request) *web.Response {
	// acr_values=aal2, with the moment this authorization started for max_age,
	// kept from before the user was sent anywhere.
	started := storedMoment(r)

	res, err := keyring.From[models.User](r).StepUp().UnlessMet(r, new(keyring.AAL2), &started)
	if err != nil {
		return web.Fail(err)
	}
	if res != nil {
		return res
	}

	// Issue the authorization code...
	return web.NoContent()
}
```

`UnlessMet` returns `nil` when the user has already proved what's asked. Otherwise it returns what the middleware returns: a redirect to the confirm page, a `423` for JSON, or the enroll-first answer. `level` works like `RequireAssurance`, building on what still counts toward it. `since` works like `RequireFreshVerification`.

With nobody signed in, `UnlessMet` returns `auth.ErrUnauthenticated`, which `web.Fail` answers with `401` for JSON or a redirect to log in. It returns an error when asked for nothing, for `keyring.LevelNone`, or for a moment more than `keyring.StepUpClockLeeway` (5 seconds) in the future.

### Passing a Fixed Moment

A moment that moves with every request can never be met. Store the moment the authorization request arrived, for that one request only, and pass it, as the [PHP docs](../step-up.md#passing-a-fixed-moment) describe.

### Asking Without Starting a Confirm

For requests that must get an answer without showing the user anything, such as `prompt=none`, call `Meets`:

```go
met, err := keyring.From[models.User](r).StepUp().Meets(r, new(keyring.AAL2), &started)
```

It takes the same arguments as `UnlessMet` and returns `true` when `UnlessMet` would return `nil`, without starting a confirm. It returns `auth.ErrUnauthenticated` for a guest too, so check for a guest first.

### An Example

The [PHP example](../step-up.md#an-example) translates directly. Read `acr_values`, `max_age` and `prompt`, check outside values before they reach `UnlessMet`, store the moment under an ID only this request carries, then call `UnlessMet` or `Meets`. `keyring.LevelFromName` maps a name such as `aal2` to a `keyring.Level`, and returns an error for one it doesn't know.

## Reading What Was Proved

An integration may need to say how the user authenticated, such as `amr`, `acr` and `auth_time` in an ID token. Read that from `Keyring.SessionAssurance(r)`:

- `Level(since)` returns the highest `keyring.Level` the session holds now. Pass `nil` for everything, or a `*time.Time` to count only what was proved since then.
- `CountingToward(level, since)` returns the verifications that still count toward `level`, within its limits.
- `All()` returns every verification in the session, including ones that no longer count. Report from `Level` and `CountingToward` instead, or `All` overstates the session.
- `Since(at)` returns verifications made at or after `at`, and `ProvedSince(at)` returns those the user really proved at or after `at`.
- `SignedInLevel()` returns the level the session signed in at.

```go
assurance := keyring.From[models.User](r).SessionAssurance(r)
level, err := assurance.Level(nil)
if err != nil {
	return web.Fail(err)
}

var proved []keyring.Verification
if level != keyring.LevelNone {
	proved, err = assurance.CountingToward(level, nil)
	if err != nil {
		return web.Fail(err)
	}
}

// auth_time: the oldest known moment behind amr, left out when one isn't known.
var authTime time.Time
for _, v := range proved {
	at := v.ProvedAt()
	if at.IsZero() {
		authTime = time.Time{}
		break
	}
	if authTime.IsZero() || at.Before(authTime) {
		authTime = at
	}
}
```

Each item is a `keyring.Verification`, listed under [Verification Properties](#verification-properties). `Requirement.IsMetBy(verifications)` checks a set against a requirement, and `keyring.LevelOf(verifications)` returns the highest level it reaches. See the [PHP docs](../step-up.md#reading-what-was-proved) for `auth_time`, `since` and `mfa`.

## The Confirm Flow

When a request needs step-up, Keyring starts a confirm attempt and redirects to the confirm page. It works like the [login challenge](sign-in-flow.md#the-challenge-page), with its own routes, under a session key of its own (`keyring.attempt.confirm`), so options a sign in was given never answer a confirm:

| Method | URI |
|---|---|
| `GET` | `/confirm/{factor?}` |
| `POST` | `/confirm/{factor}` |
| `POST` | `/confirm/{factor}/send` |
| `GET` | `/confirm/sso/redirect` |

The page is `confirm`, with `purpose: "confirm"` and `canTrustDevice: false`. Visiting `/confirm` with no attempt in progress starts one. Each factor is a page of its own (`202` `{ "status": "challenge", "page": "confirm" }` between, with a new session ID), and a passkey that verified the user is both. `/confirm/{factor}/send` sends a code factor's code, and `/confirm/sso/redirect` confirms through an identity provider (see [Single Sign-On](sso.md)).

Once the user has verified enough, Keyring answers `200` `{ "status": "authenticated", "redirect" }`, moves the browser to a new session ID and record (a copy of the session from before is signed out), records what it proved, raises the record's level, and dispatches `Confirmed`. Its `redirect` is where the step-up was asked for: the page itself for a `GET` that isn't for JSON, otherwise the last page the session visited when it's on this site, or `Home`.

The confirm page has the sign in's limits: the failures in a row, the limit per IP address, and the timebox. An account with a sign-in method of a factor Keyring for Go can't check never passes a step-up: it gets the `423`, and the confirm page answers the `unavailable` `422`, as at sign in.

## JSON Requests

A JSON request, which isn't an Inertia visit, gets a `423 Locked` instead of a redirect, as in the PHP package:

```json
{
  "message": "Please confirm it's you to continue.",
  "page": "confirm",
  "redirect": "https://example.com/confirm"
}
```

Send the user to `redirect` and let them try again. See [Handling Step-Up in JavaScript](frontend.md#handling-step-up-in-javascript).

## Laravel's Password Confirmation

Confirming through Keyring sets `auth.password_confirmed_at` in the session, as in the PHP package, for anything of yours that reads it. Laravel for Go has no `password.confirm` middleware to satisfy.

## Events

`Confirmed[U]` is dispatched with `User` and `Factors` (the factors the confirm counted, in the order they were proved) when a confirmation completes. `FactorVerified` and `FactorFailed` fire as they do at login, with `PurposeConfirm`. A wrong code on the confirm page logs `factor_failed` alone, not `second_factor_failed`. See [Events](events.md).

## Verification Properties

Each `keyring.Verification` has these fields:

| Field | Type | Meaning |
|---|---|---|
| `Factor` | `string` | The factor's key, such as `password`, `totp`, `passkey` or `recovery`. |
| `AuthenticatorID` | `string` | The stored authenticator's ID, or `""` for a factor with no row of its own, such as the password. |
| `Categories` | `[]string` | What it proved, such as `possession`. |
| `PhishingResistant` | `bool` | Whether it was a passkey. |
| `DeviceBound` | `bool` | Whether the key can't leave its device. |
| `Attested` | `bool` | Whether the key was added with a verified attestation. |
| `At` | `time.Time` | When it was verified, or the zero time when that isn't known. |
| `AuthenticatedAt` | `*time.Time` | When the user really proved it, if earlier than `At`, from an identity provider's `auth_time`. `nil` when it's `At`, and a pointer to the zero time when the provider should have said and didn't, so it never counts as recent. |
| `ProviderAMR`, `ProviderACR` | `[]string`, `string` | What an identity provider's ID token sent. Counted toward nothing. |

`ProvedAt()` returns when the user really proved it, or the zero time when unknown. Use it whenever you report a time.

## How It Works

Fresh verification's other rules are the PHP package's, as its [How It Works](../step-up.md#how-it-works) describes: recovery codes stand in for a lost key beside the password, never alone; a policy the user can't fully meet yet counts as far as they can go; a policy closure is asked about this browser and about one nothing is known of, and the stricter answer stands; the window doesn't slide with activity; and a sign in counts as a verification. The limits on what a copy of a just-signed-in session can add to an account (the password for a first second factor, established authenticators and the freeze) are the same. See [Frozen Sign-In Methods](authenticators.md#frozen-sign-in-methods).
