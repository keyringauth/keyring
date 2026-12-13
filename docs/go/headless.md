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
- [Building the Frontend With Nuxt](#building-the-frontend-with-nuxt)
    - [Calling Laravel](#calling-laravel)
    - [Signing In](#signing-in)
    - [Step-Up](#step-up)
    - [The Pages Emailed Links Open](#the-pages-emailed-links-open)
    - [Rendering on the Server](#rendering-on-the-server)
- [Bearer Tokens](#bearer-tokens)
    - [Turning Them On](#turning-them-on)
    - [Asking for a Token](#asking-for-a-token)
    - [CORS for Bearer Tokens](#cors-for-bearer-tokens)
- [What Doesn't Work](#what-doesnt-work)

## Introduction

This guide is for a frontend that Laravel for Go doesn't serve, such as a Nuxt app on `app.example.com` calling the application on `api.example.com`. Keyring for Go's routes and JSON are the PHP package's, so the frontend side of the [PHP guide](../headless.md) holds unchanged. This page covers the server side, in Laravel for Go's terms.

## Choosing a Layout

As in the [PHP guide](../headless.md#choosing-a-layout): the frontend and the application have to be on one site, such as `app.example.com` and `api.example.com`, so the browser sends the session cookie. A frontend on another site, or a mobile app, can carry the session in a header instead, with [bearer tokens](#bearer-tokens).

## Configuring Laravel

### Pages and Redirects

Turn `Config.Pages` off, so anything but a JSON request for one of Keyring's pages is a `404` (apart from a page you answer yourself with [`Config.RenderPage`](sign-in-flow.md#pages)), and point `Home` and the other URLs Keyring sends people to at the frontend:

```go
keyring.New[models.User](func(cfg *keyring.Config) {
    cfg.Pages = false
    cfg.Home = "https://app.example.com/dashboard"
    cfg.EnrollmentURL = "https://app.example.com/settings/security"
    cfg.PasswordChangeURL = "https://app.example.com/settings/password"
})
```

`KEYRING_HOME` sets `Home` without code.

### Session Cookies

Set the session cookie's domain to the site, so every subdomain gets it, with Laravel for Go's session settings: `SESSION_DOMAIN=.example.com`, `SESSION_SECURE_COOKIE=true`, and `SESSION_SAME_SITE` left at `lax`. Keyring's own cookies take the session cookie's path and domain, and over HTTPS they're `Secure` and get the `__Host-` or `__Secure-` prefix, unless you named them yourself.

### Sanctum

Not needed: there's no Sanctum in Laravel for Go. Keyring's routes are in the `web` group and use the session cookie, and so should any route of your own the frontend calls while signed in, so `AuthenticateSession` checks it.

### CORS

The frontend's requests are cross-origin, so the application has to allow them with credentials. Laravel for Go's `middleware.HandleCORS` is in the global stack, opening `api/*` to everyone by default. Replace it with one for the frontend:

```go
laravel.Options{
    Middleware: func(m *laravel.Middleware, _ *config.Config) {
        m.Global.Replace(middleware.HandleCORS{
            Paths:            []string{"*"},
            AllowedOrigins:   []string{"https://app.example.com"},
            ExposedHeaders:   []string{"X-CSRF-Error"},
            AllowCredentials: true,
        })
    },
}
```

List every path the frontend calls, Keyring's included. The PHP guide's [advice](../headless.md#cors) on which origins to allow holds. `ExposedHeaders` lets the frontend read `X-CSRF-Error`, which tells a refused CSRF token from any other `403` (see [CSRF](#csrf)): a browser hides a cross-origin answer's headers unless CORS exposes them, and Laravel for Go exposes none by default.

### CSRF

Keyring's routes keep Laravel for Go's CSRF protection, `middleware.ValidateCSRFToken` in the `web` group. It sets the `XSRF-TOKEN` cookie on every response in the `web` group, and takes the token back in the `X-XSRF-TOKEN` header, so the frontend reads the cookie and sends it, as the browser package's `json()` does. There's no `/sanctum/csrf-cookie`: point `csrfCookie` in `configureRequests()` at a `GET` route of your own in the `web` group that answers `204`.

A request from `app.example.com` to `api.example.com` comes with `Sec-Fetch-Site: same-site`, which the check doesn't take on its own unless you set `AllowSameSite`. Keep the token: Keyring takes that header away from a request whose session was ended under it, so the token decides, as it does in PHP.

A token that doesn't match is answered `403` with an `X-CSRF-Error: token-mismatch` header (`middleware.ErrCSRFTokenMismatch`), where PHP answers `419`. Check for the header rather than the status to tell an expired page from any other `403`.

### Passkeys

A WebAuthn ceremony runs in the frontend's page, so the browser checks keys against the frontend's origin. Set `WebAuthn.RelyingPartyID` to the site, and list the frontend's origin in `WebAuthn.Origins`:

```go
cfg.WebAuthn.RelyingPartyID = "example.com"
cfg.WebAuthn.Origins = []string{"https://app.example.com"}
```

`KEYRING_WEBAUTHN_RP_ID` sets the relying party ID without code. A relying party ID that isn't each origin's host or a parent domain of it stops `Register`, so the application doesn't boot.

### Emailed Links

Keyring builds emailed links from `APP_URL`. Start them at the frontend instead, with `Config.LinkRoot`:

```go
cfg.LinkRoot = func(ctx context.Context) string {
    return "https://app.example.com"
}
```

The links are signed relative to the site, so the same link opens wherever it's put. An emailed code's [sign-in link](factors.md#signing-in-from-the-email) isn't signed: it carries its code encrypted, and its page only shows the code in the browser that holds the sign in, so start it at the host people sign in on. The frontend then serves the pages those links open, at Keyring's paths (`/login/challenge/email-code/link` for the sign-in link's), and passes them on as the [PHP guide](../headless.md#the-pages-emailed-links-open) shows.

### Single Sign-On

With `LinkRoot` set, the callback URL Keyring gives identity providers starts at the frontend too. Register that URL with the provider, and have the frontend pass the callback's path and query on as JSON, as the [PHP guide](../headless.md#single-sign-on) describes.

### Local Development

As in the [PHP guide](../headless.md#local-development): with the frontend on `http://localhost:3000` and the application on `http://localhost:8000`, both are the same site. Set `APP_URL` to the application, and `WebAuthn.Origins` to the frontend's origin.

## One Origin

As in the [PHP guide](../headless.md#one-origin): the frontend can proxy the application under a path of its own, such as `/backend`. Set `Config.Prefix` to match the routes the proxy passes through, and tell the browser package with `configureRoutes({ prefix })`.

## Pages as JSON

As in the PHP package: a request for one of Keyring's pages that expects JSON, and isn't an Inertia visit, gets `{ "page", "props" }`, with the status and headers it would have had. Page props are maps, so their keys can come in any order. A page you answer yourself with [`Config.RenderPage`](sign-in-flow.md#pages) answers JSON requests too, so that's where to change what a JSON client gets.

## Where Each Answer Goes

The answers are the PHP package's, as its [guide](../headless.md#where-each-answer-goes) lists them: go by `page` when there is one, then `redirect`, then stay where you are.

## Building the Frontend With Nuxt

The Nuxt frontend in the [PHP guide](../headless.md#building-the-frontend-with-nuxt) works against Keyring for Go unchanged, apart from the CSRF cookie route above, and from telling an expired session apart: a refused CSRF token is a `403`, so check it with `isCsrfMismatch()`, which needs `X-CSRF-Error` exposed in [CORS](#cors) when the frontend is on another origin.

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

## Bearer Tokens

A client that can't keep the session cookie, such as a frontend on another site or a mobile app, can carry its session in a header instead. The token is the session cookie in another form: it names the same server-side session, so signing in, step-up, the sessions list and signing out work as they do with cookies.

### Turning Them On

Turn on `Features.BearerTokens`:

```go
keyring.New[models.User](func(cfg *keyring.Config) {
    cfg.Features.BearerTokens = true
})
```

Bearer tokens need a session driver that keeps sessions on the server, such as `database` or `redis`. A bearer request with the `cookie` driver fails with a `500` saying so.

Only a token your application's key decrypts and signed, under the current key or a previous one, is read as Keyring's. Any other `Authorization: Bearer` header on a `web` route, such as an API gateway's JWT, is left alone: the request keeps its cookie session, the CSRF check is a cookie request's, and its answer carries no token. A request that also sends `Keyring-Session: bearer` is asking for a token, so it gets a new guest session and its cookies are ignored.

### Asking for a Token

The client sends `Keyring-Session: bearer` on every request. The first answer carries the token in the `Keyring-Session-Token` header. Send it back on every request after that, beside `Keyring-Session`:

```http
Keyring-Session: bearer
Authorization: Bearer <token>
```

Keep sending `Keyring-Session: bearer` with the token. A token that stops being read as one, such as one made under a key you've since dropped from `APP_PREVIOUS_KEYS`, then gets a new guest session and token, where without the header the request would be a cookie request with no cookie, refused until the client starts over.

Keep the newest token you're given. A new one comes back whenever the session gets a new ID: on signing in, stepping up, signing out, changing the password and every other change that moves the session. A request that doesn't change it gets no header. A token that isn't one of your app's, sent with `Keyring-Session: bearer`, starts a fresh guest session and is answered with a new token. A token of your app's whose session has ended is still read as one, whatever cookies come with it: the request is signed out, as a cookie for that session would be, and gets a guest session's token.

Keyring reads the token from the `Authorization` header only, never the query string, the body or a cookie. A bearer request ignores the session, `XSRF-TOKEN` and "remember me" cookies, even when it sends them, and its answers set none of them. It needs no CSRF token, and passes `ValidateCSRFToken`, with `OriginOnly: true` too, as it carries no cookie for another site's page to ride on. To pass it, Keyring sets the bearer request's `X-CSRF-TOKEN` to the session's token and its `Sec-Fetch-Site` to `same-origin`, so your own middleware and handlers after `StartSession` see those values. Cookie requests are checked as ever. The device cookie still works for a client that keeps cookies.

> [!NOTE]
> "Remember me" is accepted, but sets no cookie, so nothing brings a bearer session back once it ends. Impersonating someone over a bearer token is refused with the `bearer` reason, before any step-up. See [Impersonation](impersonation.md#bearer-tokens).

For single sign-on, the token has to outlast the trip to the identity provider and back, which a token kept only in memory doesn't. See [What's Different Over a Token](../headless.md#whats-different-over-a-token).

### CORS for Bearer Tokens

A browser frontend on another site needs CORS to allow `Keyring-Session`, `Authorization` and the other headers the browser package sends, and to let it read the token:

```go
m.Global.Replace(middleware.HandleCORS{
    Paths:          []string{"*"},
    AllowedOrigins: []string{"https://app.example.org"},
    AllowedHeaders: []string{"Authorization", "Keyring-Session", "Content-Type", "Accept", "X-Requested-With"},
    ExposedHeaders: []string{"Keyring-Session-Token"},
})
```

Leave `AllowCredentials` off: a bearer client sends no cookies. Keep the token where your frontend keeps other secrets, and out of URLs and logs.

## What Doesn't Work

As in the [PHP guide](../headless.md#what-doesnt-work):

- **Different sites, with cookies.** A frontend on another site has to use [bearer tokens](#bearer-tokens).
- **Going back after signing in, confirming or enrolling.** Keyring only goes back to pages on its own origins, so keep the page the user was going to in the frontend.
- **Guest pages for a signed-in browser.** Keyring redirects a signed-in browser at its guest pages to the route named `dashboard`, else `home`, else the site's root, a JSON request too, rather than answering it. Check whether the user is signed in first.
- **Clearing the browser's data on sign out.** `Clear-Site-Data` only clears what the browser keeps for the application's origin. Clear what the frontend kept itself.
- **The Inertia helpers.** Use `vue-headless`, `react-headless` or `headless` instead.
