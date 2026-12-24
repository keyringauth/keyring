# Headless Frontends

- [Introduction](#introduction)
- [Choosing a Layout](#choosing-a-layout)
- [Configuring Laravel](#configuring-laravel)
    - [Pages and Redirects](#pages-and-redirects)
    - [Session Cookies](#session-cookies)
    - [Sanctum](#sanctum)
    - [CORS](#cors)
    - [CSRF](#csrf)
    - [Passkeys](#passkeys)
    - [Emailed Links](#emailed-links)
    - [Single Sign-On](#single-sign-on)
    - [Local Development](#local-development)
- [One Origin](#one-origin)
- [Pages as JSON](#pages-as-json)
- [Where Each Answer Goes](#where-each-answer-goes)
- [Bearer Tokens](#bearer-tokens)
    - [Getting and Sending a Token](#getting-and-sending-a-token)
    - [CORS for Bearer Tokens](#cors-for-bearer-tokens)
    - [What Changes Over a Token](#what-changes-over-a-token)
- [Building the Frontend With Nuxt](#building-the-frontend-with-nuxt)
    - [Calling Laravel](#calling-laravel)
    - [Signing In](#signing-in)
    - [Step-Up](#step-up)
    - [The Pages Emailed Links Open](#the-pages-emailed-links-open)
    - [Rendering on the Server](#rendering-on-the-server)
- [What Doesn't Work](#what-doesnt-work)

## Introduction

This guide is for a frontend that Laravel for Rust doesn't serve, such as a Nuxt app on `app.example.com` calling the application on `api.example.com`. The crate's routes and JSON are the PHP package's, so the frontend side of the [PHP guide](../headless.md) holds unchanged. This page covers the server side, in Laravel for Rust's terms.

## Choosing a Layout

As in the [PHP guide](../headless.md#choosing-a-layout): the frontend and the application have to be on one site, such as `app.example.com` and `api.example.com`, so the browser sends the session cookie. A frontend on another site, or a mobile app, uses [bearer tokens](#bearer-tokens) instead.

## Configuring Laravel

### Pages and Redirects

Turn `pages.enabled` off, so anything but a JSON request for one of Keyring's pages is a `404`, and point `home` and the other URLs Keyring sends people to at the frontend:

```rust
let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
keyring.pages.enabled = false;
keyring.home = "https://app.example.com/dashboard".to_owned();
keyring.enrollment_url = Some("https://app.example.com/settings/security".to_owned());
keyring.password_change_url = Some("https://app.example.com/settings/password".to_owned());
```

A page given with `render_using()` still answers.

### Session Cookies

Set the session cookie's domain to the site, so every subdomain gets it, with Laravel for Rust's session settings: `SESSION_DOMAIN=.example.com`, `SESSION_SECURE_COOKIE=true`, and `SESSION_SAME_SITE` left at `lax`. Keyring's own cookies follow the session cookie's domain, and are `__Secure-` prefixed when it's shared with subdomains.

### Sanctum

Not needed: there's no Sanctum in Laravel for Rust. Keyring's routes are in the `web` group and use the session cookie, and so should any route of your own the frontend calls while signed in, so `AuthenticateSession` checks it.

### CORS

The frontend's requests are cross-origin, so the application has to allow them with credentials, with Laravel for Rust's `cors` config:

```rust
use laravel::config::cors::Allowed;
use laravel::http::header::HeaderName;

laravel::Application::configure().with_config(|config, _| {
    config.cors.paths = vec!["*".to_owned()];
    config.cors.origins = Allowed::only(["https://app.example.com"]);
    config.cors.exposed_headers = vec![HeaderName::from_static("x-csrf-error")];
    config.cors.credentials = true;
});
```

List every path the frontend calls, Keyring's included. The PHP guide's [advice](../headless.md#cors) on which origins to allow holds. `exposed_headers` lets the frontend read `X-CSRF-Error`, which tells a refused CSRF token from any other `403` (see [CSRF](#csrf)): a browser hides a cross-origin answer's headers unless CORS exposes them, and Laravel for Rust exposes none by default.

### CSRF

Keyring's routes keep Laravel for Rust's CSRF protection. Its middleware sets the `XSRF-TOKEN` cookie on every response in the `web` group, and takes the token back in the `X-XSRF-TOKEN` header, so the frontend reads the cookie and sends it, as the browser package's `json()` does. There's no `/sanctum/csrf-cookie`: point `csrfCookie` in `configureRequests()` at any `GET` route in the `web` group, such as one of your own that answers `204`.

A request whose token is missing or doesn't match is refused with Laravel for Rust's `403` and an `X-CSRF-Error: token-mismatch` header, where Laravel answers `419`. Where the PHP guide says `419`, look for that header, since a `403` alone can also be an authorization refusal.

### Passkeys

A WebAuthn ceremony runs in the frontend's page, so the browser checks keys against the frontend's origin. Set `webauthn.relying_party_id` to the site, and list the frontend's origin in `webauthn.origins`:

```rust
let webauthn = &mut config.section_mut::<laravel_keyring::KeyringConfig>().webauthn;
webauthn.relying_party_id = Some("example.com".to_owned());
webauthn.origins = vec!["https://app.example.com".to_owned()];
```

A relying party ID that isn't each origin's host or a parent domain of it stops the application booting.

### Emailed Links

Keyring builds emailed links from `APP_URL`. Start them at the frontend instead, with the provider's `link_root_using()`:

```rust
KeyringServiceProvider::<Users>::new().link_root_using(|| "https://app.example.com".to_owned());
```

The frontend then serves the pages those links open, at Keyring's paths, and passes them on as the [PHP guide](../headless.md#the-pages-emailed-links-open) shows. That includes an emailed code's [sign-in link](factors.md#signing-in-from-the-email), at `/login/challenge/email-code/link`, once `with_link()` is on.

### Single Sign-On

With `link_root_using()` set, the callback URL Keyring gives identity providers starts at the frontend too. Register that URL with the provider, and have the frontend pass the callback's path and query on as JSON, as the [PHP guide](../headless.md#single-sign-on) describes.

### Local Development

As in the [PHP guide](../headless.md#local-development): with the frontend on `http://localhost:3000` and the application on `http://localhost:8000`, both are the same site. Set `APP_URL` to the application, and `webauthn.origins` to the frontend's origin.

## One Origin

As in the [PHP guide](../headless.md#one-origin): the frontend can proxy the application under a path of its own, such as `/backend`. Set Keyring's `prefix` to match the routes the proxy passes through, and tell the browser package with `configureRoutes({ prefix })`.

## Pages as JSON

As in the PHP package: a request for one of Keyring's pages that expects JSON, and isn't an Inertia visit, gets `{ "page", "props" }`, with the status and headers it would have had. `http::wants_json()` says whether a request does.

## Where Each Answer Goes

The answers are the PHP package's, as its [guide](../headless.md#where-each-answer-goes) lists them: go by `page` when there is one, then `redirect`, then stay where you are.

## Bearer Tokens

A client that can't keep the application's cookies, such as a frontend on another site or a mobile app, can carry its session in a header instead. Turn on `features.bearer_tokens`:

```rust
config.section_mut::<laravel_keyring::KeyringConfig>().features.bearer_tokens = true;
```

A token is the session ID, signed with a keyed hash and encrypted with `APP_KEY`, so it names the same session a cookie would, and signing in, step-up, the sessions list and signing out work as they do with cookies. Sessions have to be kept on the server: a bearer request on the `cookie` session driver is a `500`.

### Getting and Sending a Token

Send `Keyring-Session: bearer` on every request, and the first answer carries a token in `Keyring-Session-Token`. Send it back on every request after as `Authorization: Bearer <token>`, beside `Keyring-Session: bearer`:

```ts
let token: string | null = null

async function call(path: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers)
    headers.set('Accept', 'application/json')
    headers.set('Keyring-Session', 'bearer')
    if (token) {
        headers.set('Authorization', `Bearer ${token}`)
    }

    const response = await fetch(`https://api.example.com${path}`, { ...init, headers })
    token = response.headers.get('Keyring-Session-Token') ?? token

    return response
}
```

Keep sending `Keyring-Session: bearer` with the token. A token that stops being read as one, such as one made under a key you've since dropped from `APP_PREVIOUS_KEYS`, then gets a new guest session and token, where without the header the request would be a cookie request with no cookie, refused until the client starts over.

Whenever the session moves to a new ID, the answer carries a new token, with `Cache-Control: no-store, private`: signing in, step-up, a new password, signing out other sessions, and signing out, which leaves a new guest session. Always keep the newest one. An answer that leaves the session's ID as it was sends none. A token that isn't one of the application's, sent with `Keyring-Session: bearer`, starts a new session, with a token of its own, rather than failing. A token of the application's whose session has ended is still read as one, whatever cookies come with it: the request is signed out, as a cookie for that session would be, and gets a guest session's token.

Keep the token as you'd keep a password, such as in the platform's secure storage. Keyring only reads it from the `Authorization` header, never the query string, the body or a cookie.

### CORS for Bearer Tokens

A frontend on another origin needs the token header exposed to its JavaScript. It sends no cookies, so it doesn't need `credentials`:

```rust
use laravel::config::cors::Allowed;
use laravel::http::header::HeaderName;

laravel::Application::configure().with_config(|config, _| {
    config.cors.paths = vec!["*".to_owned()];
    config.cors.origins = Allowed::only(["https://app.example.com"]);
    config.cors.exposed_headers = vec![HeaderName::from_static("keyring-session-token")];
});
```

Laravel for Rust allows any request header by default. If you list them in `cors.headers`, include every header the browser package sends: `Authorization`, `Keyring-Session`, `Content-Type`, `Accept` and `X-Requested-With`.

### What Changes Over a Token

- **Cookies.** The request's session, `XSRF-TOKEN` and "remember me" cookies are ignored, and the answer sets none of them. When a request carries both cookies and a token, the token wins. The device cookie is still read and set, so a client that keeps cookies keeps device trust.
- **CSRF.** A bearer request needs no CSRF token: it proved the session with its token, carries no cookie for another site's page to ride on, and a browser can't add the header to another site's request without a CORS preflight. It passes `PreventRequestForgery`, `PreventRequestForgery::new().origin_only()` included. To pass it, `BearerCsrf` sets the bearer request's `X-CSRF-TOKEN` to the session's token and its `Sec-Fetch-Site` to `same-origin`, so your own middleware and handlers after it see those values. Requests with cookies are checked as ever.
- **"Remember me"** is accepted, and the session is recorded as remembered, but no cookie is sent: once the server's session is gone, nothing brings it back.
- **Impersonation** can't be started over a token, and is refused with the reason `bearer`, before any step-up. See [Impersonation](impersonation.md#who-may-impersonate-whom).
- **Other bearer tokens.** Only a token `APP_KEY`, or a previous key, decrypts and signed is read as Keyring's. Any other `Authorization: Bearer` header on a `web` route, such as an API gateway's JWT, is left alone: the request keeps its cookie session, the CSRF check is a cookie request's, and its answer carries no token. A request that also sends `Keyring-Session: bearer` is asking for a token, so it gets a new guest session and its cookies are ignored.
- **Single sign-on** needs the token to outlast the trip to the identity provider and back, which a token kept only in memory doesn't. See [What's Different Over a Token](../headless.md#whats-different-over-a-token).

## Building the Frontend With Nuxt

The Nuxt frontend in the [PHP guide](../headless.md#building-the-frontend-with-nuxt) works against the crate unchanged, apart from the CSRF cookie route above, and from telling an expired session apart: a refused CSRF token is a `403`, so check it with `isCsrfMismatch()`, which needs `X-CSRF-Error` exposed in [CORS](#cors) when the frontend is on another origin.

### Calling Laravel

See the [PHP guide](../headless.md#calling-laravel).

### Signing In

See the [PHP guide](../headless.md#signing-in).

### Step-Up

See the [PHP guide](../headless.md#step-up).

### The Pages Emailed Links Open

See the [PHP guide](../headless.md#the-pages-emailed-links-open). The headers Keyring sends on those pages are the PHP package's.

### Rendering on the Server

See the [PHP guide](../headless.md#rendering-on-the-server).

## What Doesn't Work

As in the [PHP guide](../headless.md#what-doesnt-work):

- **Different sites with cookies.** A frontend that uses cookies must be on [one site](#choosing-a-layout) with the application. Use [bearer tokens](#bearer-tokens) otherwise.
- **Other kinds of token.** Pending logins and step-up live in the session, so Keyring only signs in with Laravel for Rust's session guard. A [bearer token](#bearer-tokens) carries that session, rather than being an API token of its own.
- **Going back after signing in, confirming or enrolling.** Keyring only goes back to pages on its own origins, so keep the page the user was going to in the frontend.
- **Guest pages for a signed-in browser.** Keyring redirects a signed-in browser at its guest pages to `home`, a JSON request too, rather than answering it. Check whether the user is signed in first.
- **Clearing the browser's data on sign out.** `Clear-Site-Data` only clears what the browser keeps for the application's origin. Clear what the frontend kept itself.
- **The Inertia helpers.** Use `vue-headless`, `react-headless` or `headless` instead.
