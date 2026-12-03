# Impersonation

- [Introduction](#introduction)
- [Turning It On](#turning-it-on)
- [Who May Impersonate Whom](#who-may-impersonate-whom)
- [Routes](#routes)
    - [Starting](#starting)
    - [Stopping](#stopping)
- [From Your Own Code](#from-your-own-code)
- [What Happens to the Sessions](#what-happens-to-the-sessions)
    - [Going Back](#going-back)
    - [Signing Out While Impersonating](#signing-out-while-impersonating)
- [What's Refused While Impersonating](#whats-refused-while-impersonating)
    - [Your Own Routes](#your-own-routes)
- [Showing a Banner](#showing-a-banner)
- [The Time Limit](#the-time-limit)
- [The Sessions List](#the-sessions-list)
- [Security Log and Events](#security-log-and-events)
- [How It Works](#how-it-works)
- [Migrating From Another Package](#migrating-from-another-package)

## Introduction

Impersonation lets support staff or an administrator sign in as another user, see the app as they do, then go back to their own account, as in the PHP package:

- Nobody may impersonate anyone until you say who may.
- The impersonated session starts with nothing the impersonator proved. It ends after an hour, or sooner if the user ends it.
- While it lasts, Keyring refuses every change to how the user signs in.

Impersonation is being ported to Keyring for Go. The routes, JSON, statuses and log entries will be the PHP package's, as the [contract suite](../../contract/README.md) checks them, and the sessions it writes are the PHP package's rows. This page follows the [PHP docs](../impersonation.md) until the Go API is in.

## Turning It On

<!-- TODO(go): fill in once impersonation lands -->

The migration that adds the impersonation columns to `keyring_sessions` already runs with Keyring's others, so the table is ready, and sessions a PHP application impersonates on a shared database keep their columns.

Starting needs AAL2 and two factors proved in the last 15 minutes, as the PHP package's default `impersonation.middleware`.

> [!WARNING]
> Every server must share the default cache store. An impersonation's end is claimed there, so servers with separate caches can each log it.

## Who May Impersonate Whom

Until you say who may, nobody may (`no_callback`, with a warning in the application's log). Whatever your answer, Keyring refuses yourself, a user who may not sign in, an ID nobody has, a second impersonation, and a session with no record.

The answer is asked on every request of a running impersonation, so decide from the impersonator and the user alone.

<!-- TODO(go): fill in once impersonation lands -->

An admin without a second factor can still impersonate someone if you let them, since `RequireEnrollment` doesn't stand in front of Keyring's `POST /impersonate/{user}`. If you require a second factor of admins, check it in your answer.

## Routes

| Method | URI | Does |
|---|---|---|
| `POST` | `/impersonate/{user}` | Signs in as the user with that ID. |
| `POST`, `DELETE` | `/impersonate` | Stops, and goes back. |

They're in the `web` group with its CSRF check, and take the session lock.

### Starting

The browser package's `impersonate(user.id)` works unchanged. One who hasn't proved what starting asks is sent to confirm, with a `423` for JSON. One with no second factor gets `enroll-first`. A refusal is a `403` `impersonation-refused`, the same for every reason. Keyring's start and stop send `Clear-Site-Data`, and an Inertia visit loads the next page in full.

<!-- TODO(go): fill in once impersonation lands -->

### Stopping

A successful stop answers `impersonation-ended`. A second stop is a `409` with `not-impersonating`, as in the PHP package.

<!-- TODO(go): fill in once impersonation lands -->

## From Your Own Code

Routes of your own start and stop an impersonation, as the PHP package's `Keyring::impersonate()` and `stopImpersonating()` do. Put the start on a `POST` in the `web` group, behind the middleware that refuses a second impersonation, and send `Clear-Site-Data: "cache", "storage"` yourself, as Keyring's routes do.

<!-- TODO(go): fill in once impersonation lands -->

## What Happens to the Sessions

As in the PHP package: starting gives the browser a new session ID and a record for the user that names the impersonator and their parked record, at no level, never remembered, on no device, with no address or browser, lasting the impersonation's lifetime at most. The impersonator's session is parked, not ended, and kept from idling out while they're busy. `Authenticated` doesn't fire for the user.

> [!WARNING]
> Your app's other session data carries over both ways, as in the PHP package. Keyring only forgets its own keys, `auth.password_confirmed_at` and the intended URL as the browser changes hands. Look up roles and "is admin" flags from the signed-in user rather than keeping them in the session.

### Going Back

Going back, on a stop, when the lifetime runs out, or when the user ends the session, takes the impersonator's record still being good, the impersonator still allowed to sign in, not held for a new password, on the password they had when it started, and under `Sessions.EndOnLapse` a level that hasn't lapsed. They come back on a new session ID and record, at AAL1 at most with nothing counting as fresh. Otherwise the browser is signed out. The rules are the [PHP package's](../impersonation.md#going-back).

<!-- TODO(go): fill in once impersonation lands -->

### Signing Out While Impersonating

Keyring's `POST /logout` signs the browser out of both sessions, and leaves every remember token as it is.

<!-- TODO(go): fill in once impersonation lands -->

## What's Refused While Impersonating

As in the PHP package, these get the `403` `{"status": "impersonating", "message": "..."}`: the confirm routes, every changes route, `/confirm/sso/redirect` and an identity provider's callback for a link or a confirm, posting a verification link and sending another, cancelling or requesting an email change, and starting another impersonation. A fresh verification or AAL2 asked anywhere else, your own `RequireFreshVerification` and `RequireAssurance` included, answers the same rather than sending the browser to confirm. `RequireEnrollment` and a password hold let the impersonator through.

In the PHP package, the risk signals that run on every request skip an impersonated session. `InactiveAccount` already doesn't count an impersonated session's use as the owner's. See [Risk](risk.md#checkpoints).

<!-- TODO(go): fill in once impersonation lands -->

### Your Own Routes

Put the PHP package's `keyring.not-impersonating` counterpart on routes only the user should use, such as deleting the account.

<!-- TODO(go): fill in once impersonation lands -->

## Showing a Banner

A banner needs what the PHP package's `Keyring::impersonation()` gives: nothing when nobody is impersonating, otherwise `impersonator` (`id` and `name`), `startedAt`, `expiresAt` and `stopUrl`. It's read from the session, so it costs no query. Share it with your pages. The browser package's `Impersonation` type describes it.

<!-- TODO(go): fill in once impersonation lands -->

## The Time Limit

An impersonation lasts an hour by default, and can't last zero. `Sessions.Absolute` caps it. It ends by itself once its lifetime is up, and the next request goes back, as in the PHP package.

<!-- TODO(go): fill in once impersonation lands -->

## The Sessions List

The impersonated session shows in the user's sessions list with `"impersonated": true` and `"impersonator": { "name" }`, with no name, address or device of its own, as in the PHP package.

<!-- TODO(go): fill in once impersonation lands -->

## Security Log and Events

As in the PHP package: the start and end are logged on both accounts as `impersonation_started` and `impersonation_ended`, with `impersonator`, `user` and `role`, and the end's `reason` and `returned`. A refused start is logged as `impersonation_refused` on the impersonator's account. The end reasons are `stopped`, `expired`, `revoked`, `impersonator_session_ended`, `lost` and `signed_out`.

<!-- TODO(go): fill in once impersonation lands -->

## How It Works

As in the [PHP docs](../impersonation.md#how-it-works).

<!-- TODO(go): fill in once impersonation lands -->

## Migrating From Another Package

The PHP packages this section covers have no Go counterparts. Their concepts map as the [PHP docs](../impersonation.md#migrating-from-another-package) show.

<!-- TODO(go): fill in once impersonation lands -->
