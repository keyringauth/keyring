# Security

- [Introduction](#introduction)
- [Guarantees](#guarantees)
    - [Signing In](#signing-in)
    - [Rate Limiting](#rate-limiting)
    - [Single-Use Codes](#single-use-codes)
    - [Second Factors and Step-Up](#second-factors-and-step-up)
    - [Sessions and Devices](#sessions-and-devices)
    - [Account Changes](#account-changes)
    - [Links and Headers](#links-and-headers)
    - [Request Input](#request-input)
    - [Storage](#storage)
    - [Logging](#logging)
- [What Keyring Keeps](#what-keyring-keeps)
- [What Your App Must Provide](#what-your-app-must-provide)
    - [HTTPS and HSTS](#https-and-hsts)
    - [Trusted Proxies](#trusted-proxies)
    - [Secure Cookies](#secure-cookies)
    - [A Content Security Policy](#a-content-security-policy)
    - [Headers on Your Other Responses](#headers-on-your-other-responses)
    - [Bot Checks](#bot-checks)
    - [A Shared Lock Store](#a-shared-lock-store)
- [Cryptography](#cryptography)
    - [Keys](#keys)
    - [Algorithms](#algorithms)
    - [Random Values](#random-values)
    - [Post-Quantum](#post-quantum)
    - [Changing an Algorithm](#changing-an-algorithm)
    - [Peppering Passwords](#peppering-passwords)
- [What a Request Costs](#what-a-request-costs)
- [Standards](#standards)
- [Known Limitations](#known-limitations)
    - [Where Keyring Departs From a Standard](#where-keyring-departs-from-a-standard)
    - [Other Limits](#other-limits)

## Introduction

The crate makes the PHP package's guarantees, held to the same routes, answers and status codes by the [contract suite](../../contract/README.md), which runs the same HTTP tests against both. This page goes through the [PHP security page](../security.md) section by section, and says where the crate's guarantee differs, and why. Where a section says nothing more, the PHP page holds as written.

## Guarantees

### Signing In

As in the PHP package. A refused sign in takes at least `timebox` (500 ms), a wrong password and an unknown account get the same answer, and a password hash still runs for an unknown address. Passwords are put in NFC form before they're checked.

An OpenID Connect provider's token endpoint, key set and userinfo endpoint have to be on public addresses, as in the PHP package, and here the request connects only to the addresses that were checked, so DNS rebinding can't point it at the server's own network in between. Behind a proxy (`HTTPS_PROXY`), the proxy resolves the name again. See [Security Notes](sso.md#security-notes).

### Rate Limiting

The limits are the PHP package's `Throttle`, counted under the same keys: attempts a minute per address (shared, so a success only gives back its own attempt), per username as typed and per account; locks that double each time up to `longest_lock` (`longest_ip_lock` for an address), counted for a day; failures in a row up to `consecutive` (100), kept in `keyring_failure_counts`; and `lock_after`. Browsers the account has signed in from count apart, so someone guessing elsewhere can only make `consecutive_elsewhere` (80) of them, under keys a typed name can't spell: `{factor}|consecutive-known|typed:{name}` for their failures in a row under a name, and `{factor}|account-known|{account}` for their per-minute counts and locks, where everyone else's are `{factor}|consecutive|typed:{name}` and `{factor}|account|{account}`. An email sign-in's codes and guesses for an address as typed count the same way, under `email-code|sign-in-known|{address}` for known browsers and `email-code|sign-in|{address}` for everyone else. A second factor's limits are counted under its own keys.

Laravel for Rust's limiter is a token bucket, so the throttle keeps its own counts in the default cache store, as Laravel's `RateLimiter` would count them. The limiters on Keyring's other routes (`keyring`, `keyring-pages`, `keyring-login-options` and `keyring-session-changes`) are settings in `limits`, not limiters you redefine.

#### At the Cap

As in the PHP package: an authenticator that has failed `limits.consecutive` times in a row is refused until it's set up again, or for the password and the factors that start a sign in, until a reset or `laravel_keyring::clear_account(&user)`. `lock_after` never holds a factor that only comes second.

```rust
laravel_keyring::clear_account(&user).await?;
```

`clear_account()` starts the account's minute counts and locks over too, and the failures in a row on every factor that starts a sign in. It leaves the limits on addresses, on the names typed and on second factors. Call it from a support tool once the owner has proved who they are. `unlock(&user)` also lifts a risk lock, and `unlock_factor(&user, factor)` starts one factor's limits over.

#### Locking Until a Reset

`limits.lock_after` works as in the PHP package: the account's password is refused after that many failures until a reset or `clear_account()`.

#### Octane's Cache Store

There's no Octane here, but the same goes for Laravel for Rust's `memory` store: it's one process's alone, so with more than one process or server each keeps counts, locks and spent challenges of its own. Use a store every process shares. See [A Shared Lock Store](#a-shared-lock-store).

### Single-Use Codes

As in the PHP package: a TOTP code can't be reused (each authenticator keeps the last step it accepted, under a row lock), a recovery code works once, an emailed code works once and only for the authenticator it was sent to (its [sign-in link](factors.md#signing-in-from-the-email) posts the code, so the two are used up together, and finishes only the sign in it was sent for, in the browser that holds it), and a passkey challenge is answered once, in the session and in the cache. Codes and challenges are in the default cache store.

### Second Factors and Step-Up

As in the PHP package, with one tightening: `RequireAssurance::aal1()` takes no recovery code alone, where the PHP package's `keyring:aal1` does.

The gates (`RequireFreshVerification`, `RequireAssurance`, `StepUp::unless_met()` and `meets()`, and the step-up before impersonating) count what the browser session proved only for the user its Keyring record belongs to, and only that user's own authenticators. The PHP package gets this by working with session guards only. Here a route can take its user from a request guard, with Laravel for Rust's `Authenticate::via()`, while the browser session is someone else's: that session counts as having proved nothing, so the gate asks for a confirm (or enrollment) and never lets the request through on another account's proofs. Put the gate after `Authenticate::via()` on such a route. A gate ahead of it checks the session's own user, and the request guard changes who the handler acts as afterwards. When an application can't order the two, such as a gate added to a whole group whose routes pick their own guards, one middleware of its own that runs the guard and then the gate does the same.

`SessionAssurance` reads the session alone, and says what the session's own user proved. Don't report it for a user a request guard gave.

### Sessions and Devices

As in the PHP package, with these differences, each down to Laravel for Rust:

- Ending another session ends its record, and `AuthenticateSession` signs that browser out on its next request. Its session data stays in the store until it expires, and a request it has in flight still finishes.
- Signing out on purpose (`POST /logout`, ending this browser's own session or signing its device out, and `Sessions::sign_out(.., false)`) gives the user a new remember token, so it also stops "remember me" in their other browsers. A sign-out Keyring does itself, such as for a session that ran out or was revoked, leaves the token alone, unless the session's record couldn't be ended.
- A new password signs out every other session, whatever `sign_out_others` says.
- Requests that overlap a sign in, step-up or sign-out aren't kept from saving the old session again, as `sessions.overlapping_requests` isn't there. Keyring's own routes that spend session state take the session lock, and a copy of a session that moved on is signed out by its record.

[Bearer tokens](headless.md#bearer-tokens) are the session ID, signed with an HMAC-SHA-256 under a purpose key of its own (`bearer-tokens`) and encrypted with `APP_KEY`, as the PHP package's are, so they're the session cookie in a header and nothing more is kept on the server. The signature means nothing else your app encrypts, such as a value a visitor chose, reads as a token. A token made before `APP_KEY` rotated keeps working while the old key is in `APP_PREVIOUS_KEYS`. Keyring reads one only from the `Authorization` header, never the query string, the body or a cookie, and never logs it. A token that doesn't decrypt to a session ID, sent with `Keyring-Session: bearer`, starts a new session rather than failing; sent without it, it leaves the request a cookie request, CSRF check and all. A bearer request skips the CSRF check, `origin_only()` included, since it carries no cookie for another site's page to ride on and a browser can't add the header to another site's request without a CORS preflight, and starting an impersonation over one is refused. Keep the `Authorization` request header, and the `Keyring-Session-Token` response header a new token comes back in, out of what your app, its proxies and its error reporter log, and keep the token where the PHP page's [Bearer Tokens](../security.md#bearer-tokens) says.

### Account Changes

As in the PHP package, except that Laravel for Rust has no model events: `password` and the address only stay inside Keyring's flows where you call `protection::guard()` as you save users. See [Protected Attributes](protected-changes.md#protected-attributes).

### Links and Headers

As in the PHP package: every Keyring response gets `Cache-Control: no-store, private`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Cross-Origin-Opener-Policy: same-origin-allow-popups`, with `Referrer-Policy: same-origin`, or `no-referrer` on pages that emailed links open, from `http::SecurityHeaders`. Signing out sends `Clear-Site-Data`. An Inertia form on a page an emailed link opened that goes anywhere but back loads the next page in full. Unlike the PHP package, an Inertia `GET` to one of Keyring's routes that's refused with a `403` or a `404`, such as someone else's verification link followed once signed in, or a link that ran out, loads that URL in full (`409` with `X-Inertia-Location`), so the browser shows the error page rather than Inertia's modal. The form on an emailed link's page, refused that way, loads the link's page in full when that's the page it was sent from (the `Referer`, or else the page the session last showed, on this site, for the same link). That page checks the link as the form does, so it shows the error too. Otherwise the form keeps its `403` or `404`, and so does every emailed link's form while the browser is impersonating, since the verification button is refused then and its page isn't. Any other Inertia form keeps its error too. JSON clients and page loads still get the `403` or `404`, an Inertia page of your own with that status (one that sends `X-Inertia`) is left as it is, and Keyring's routes registered without `SecurityHeaders` aren't covered. The refused visit and the page load that follows it are each checked, so a refusal both of them log is on record twice for one click: a verification or "this wasn't me" link's signature (`link_refused`), and someone else's verification link (`access_refused`). An email change's link that doesn't exist is on record once, from its form: its page's `404` logs nothing. See [the security log](security-log-and-emails.md).

#### Emailed Links

Links start at `APP_URL`, never the request's host. An app on several domains starts them elsewhere with the provider's `link_root_using()`:

```rust
KeyringServiceProvider::<Users>::new().link_root_using(|| tenant_url());
```

`laravel_keyring::link_root()` says where they start. `tenant_url()` is yours.

#### Tokens in Emailed Links

As in the PHP package: the links' tokens and signatures are in the URL of the page they open, which changes nothing, and the page posts them in the body. An emailed code's sign-in link carries its code there, encrypted, works once, and lasts as long as its code and no longer than its sign in.

### Request Input

As in the PHP package: Keyring reads its fields from the body, as a form or as JSON, and ignores the query string.

The routes that take a passkey or security key's answer read a body of up to 64 KB rather than Laravel for Rust's 2 MB, and answer a larger one with a `413`, as decoding a crafted answer takes many times its size in memory. See [Signing In Without a Username](passkeys.md#signing-in-without-a-username).

### Storage

As in the PHP package: secrets are encrypted with the application key, recovery codes, sent codes and session handles are keyed hashes, device tokens are kept as their SHA-256, and reset tokens as their bcrypt hash. [Imported recovery codes](factors.md#recovery-codes) keep the bcrypt hash they came with.

### Logging

As in the PHP package. The security log never holds a password, code, token, signature or session ID. Without the table, entries go to `tracing`.

## What Keyring Keeps

The tables are the PHP package's, so what Keyring keeps is what its [list](../security.md#what-keyring-keeps) says. `record_ips_using` stores less of an address.

## What Your App Must Provide

### HTTPS and HSTS

As in the PHP package: serve the whole app over HTTPS, redirect HTTP to it, and send `Strict-Transport-Security`.

### Trusted Proxies

Per-address limits go by `Request::ip()`. Behind a load balancer or proxy, list it with Laravel for Rust's `trust_proxies`, or every request comes from the proxy's address and shares one count:

```rust
laravel::Application::configure().with_middleware(|middleware, _| {
    middleware.trust_proxies(["10.0.0.10"]);
});
```

`trust_proxies` panics on a value that isn't an IP address or network. For a list read from the environment, use `try_trust_proxies`.

`trust_proxies` reads `X-Forwarded-For`. A host that gives the visitor's address in a header of its own, such as Fly.io's `Fly-Client-IP` or Cloudflare's `CF-Connecting-IP`, needs `client_ip_using`, a plain function of the request that returns the address Keyring goes by everywhere: the limits keyed by address, the security log, the emails, the sessions and the devices:

```rust
use std::net::IpAddr;

config.section_mut::<laravel_keyring::KeyringConfig>().client_ip_using = Some(|request| {
    request
        .header("fly-client-ip")
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .unwrap_or_else(|| request.ip())
});
```

Only read a header your host sets on every request, replacing any a client sent. Whoever can set it chooses their address: they get a fresh per-IP limit with each one, and write what they like as the address in the security log, the sessions list, the devices and the emails. Cloudflare's `CF-Connecting-IP` is only safe to read when your origin accepts requests from Cloudflare's addresses alone, so check the peer, `request.ip()`, is one of them before believing it. The function runs on every request Keyring reads an address on, so one that panics breaks them all: fall back to `request.ip()` rather than unwrap.

`laravel_keyring::client_ip(&request)` gives the address Keyring goes by, for your own limits. The PHP package has no such setting, since a PHP application has Laravel's trusted proxies read the header instead (see its [Trusted Proxies](../security.md#trusted-proxies)). See [Differences From PHP](differences.md#what-laravel-for-rust-would-need).

### Secure Cookies

Set `SESSION_SECURE_COOKIE=true` and an `https://` `APP_URL` in production. Keyring's cookies are `Secure` and `__Host-` or `__Secure-` prefixed over HTTPS, as in the PHP package. See [Keyring's Cookies](devices-and-sessions.md#keyrings-cookies).

### A Content Security Policy

As in the PHP package: Keyring sends no `Content-Security-Policy`, so yours must include `frame-ancestors`.

### Headers on Your Other Responses

`SecurityHeaders` runs only on Keyring's routes. Send `X-Content-Type-Options: nosniff` on your whole app, and decide your own `Referrer-Policy` and `Cache-Control` for pages that show account details.

### Bot Checks

As in the PHP package: Keyring has no CAPTCHA. Add one of your own where you need it.

### A Shared Lock Store

The default cache store has to support locks and be shared by every server, as it holds what Keyring has to see the same everywhere: the session lock, the locks on each user's sessions and sign-in methods, the sign-in rate limits and their marks (`known-since`, `cleared`), the `keyring-session-changes`, `keyring-login-options` and `keyring` limiters, the passkey challenges already answered, the single sign-on states and links already used and identity providers' discovery documents and keys (in `sso.store`), the codes a code factor sent with their guesses and the codes already used, the enrollments in progress (encrypted, secret included), the enrollments and freeze proofs already used, risk locks and the records a risk step-up moved sessions to, the counts that keep the security log's refusals and the security emails to a few an hour, the claim on each impersonation's end, the marks on accounts whose password reset or change was stopped early, and the scheduler's lock that keeps `keyring:sweep` to one runner.

Keyring trusts what this store holds. Don't share one store between applications unless each has a prefix of its own (`CACHE_PREFIX`): another application writing the same keys could hold a user's lock or plant a mark on their account.

The `memory` store is one process's alone, so with it each server keeps counts, locks and spent challenges of its own. The contract app uses the `database` store (`CACHE_STORE=database`). Where the PHP package splits these between `cache.limiter`, `risk.store` and `session.block_store`, the crate keeps them all in the default store, apart from `sso.store`.

Every change to a user's sessions, password and sign-in methods runs under one cache lock keyed on the user, where the PHP package uses a row lock on the user's model. The cache lock doesn't keep the PHP side out, so some changes also lock the user's row as the PHP package does: `SELECT ... FOR UPDATE` on their `id` in the table `session_user_type` names, in a transaction on the default connection. Changing sign-in methods always takes it. On the `database` session driver, so does moving a session to a new record (a step-up, "remember me" or a rotation), and a sign in when `sessions.max` is set, as the PHP package's `register()` does. A PHP sign out everywhere then can't miss a session moving on this side at the same moment, and a sign in on each side can't each count the sessions without the other's. The row is waited for 5 seconds at most; past that the change fails rather than going ahead without the lock. On SQLite, and when that table isn't there, no row is locked: a missing table is logged as a warning once, and looked for again each time, so one made after the application started is locked from then on.

## Cryptography

The crate adds no cipher or hash of its own. Everything belongs to Laravel for Rust or a Rust crate, chosen to make the PHP package's values, so the two read each other's.

### Keys

| Key | Used For |
|---|---|
| `APP_KEY` (and `APP_PREVIOUS_KEYS`) | Encrypting pending logins, authenticators' secrets, flashed results and Keyring's cookies, as Laravel encrypts them. Keys derived from it (HKDF) for recovery codes, sent codes, session handles, reserved addresses and passkey user handles. Signing verification and "this wasn't me" links, as Laravel signs them. |

Use the PHP side's `APP_KEY` when the two share a database.

### Algorithms

| Algorithm | Where |
|---|---|
| Laravel's encryption, through Laravel for Rust | Secrets, pending logins, flashed results, cookies. |
| HMAC-SHA256 | Recovery codes, sent codes, session handles, reserved addresses, signed links. |
| SHA-256 | Device tokens, `sso` credential IDs. |
| bcrypt, through Laravel for Rust | Passwords, reset tokens. |
| ES256, RS256 (webauthn-rs-core) | Passkeys and security keys. |
| EdDSA / Ed25519 (`ed25519-dalek`) | Passkeys and security keys, on by default. |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 (`ml-dsa`, off by default) | Passkeys and security keys, when [`webauthn.algorithms`](passkeys.md#ml-dsa-post-quantum) lists them. |
| RS256, PS256, ES256, EdDSA (`rsa`, `p256`, `ed25519-dalek`) | Identity providers' ID tokens. |
| HMAC-SHA1, SHA-256, SHA-512 | Authenticator app codes, as each was set up. |

### Random Values

Every random value comes from the operating system's generator, through the `getrandom` crate or Laravel for Rust's `str::random()`.

### Post-Quantum

As the [PHP docs](../security.md#post-quantum) say: turn on a hybrid key exchange (`X25519MLKEM768`) in your web server, load balancer or CDN, as Keyring never sees the connection; passkeys can use ML-DSA once [`webauthn.algorithms`](passkeys.md#ml-dsa-post-quantum) lists it; the keyed hashes, tokens and codes already hold up; and single sign-on stays classical, as identity providers don't sign with ML-DSA yet.

### Changing an Algorithm

Not available: there's no hasher to swap, as Laravel for Rust only hashes passwords with bcrypt. See [Signature Algorithms](passkeys.md#signature-algorithms) for passkey algorithms.

### Peppering Passwords

Not available, as in the PHP package, for the reasons its [docs](../security.md#peppering-passwords) give.

## What a Request Costs

As in the PHP package's [table](../security.md#what-a-request-costs): bcrypt on a sign in, a reset and a password change, Have I Been Pwned on a new password in production and with `BreachedPassword`, and an identity provider's endpoints on single sign-on, each behind a rate limit. The password actions run with a deadline inside the user's lock, and the breach checks fit within it. The account-locked email is sent in the background, off the refused sign in's answer.

## Standards

The crate keeps the PHP package's standards, as its [page](../security.md#standards) lists them, and [OWASP ASVS and NIST SP 800-63B](owasp-asvs.md) goes through where the crate stands.

## Known Limitations

### Where Keyring Departs From a Standard

As in the PHP package, plus:

- **`RequireAssurance::aal1()`** is stricter than the PHP package's, not looser: no recovery code alone.
- **`sign_out_others: false`** can't be honoured on a password change, so every other session ends. This is stricter, not looser.

### Other Limits

The PHP package's [other limits](../security.md#other-limits) hold. These are the crate's own:

- **Overlapping requests.** A request that overlapped a sign in, step-up or sign-out can save the old session again, as `sessions.overlapping_requests` isn't there.
- **Ended sessions' data.** An ended session's data stays in the store until it expires, as Laravel for Rust can't destroy another browser's session.
- **Reserved lookalikes** in scripts beyond Latin, Greek and Cyrillic only match themselves, and a reservation for such an address isn't found by the other side.
- **Lock timeouts.** A request that waits the full 11 seconds for the session lock gets a `500`, not a `423`.

See [Differences From PHP](differences.md) for everything else.
