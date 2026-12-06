# Last Login Method

- [Introduction](#introduction)
- [Turning It On](#turning-it-on)
- [Leaving the Cookie Unencrypted](#leaving-the-cookie-unencrypted)
- [What's Remembered](#whats-remembered)
- [Showing It on the Login Page](#showing-it-on-the-login-page)
- [Privacy and Shared Browsers](#privacy-and-shared-browsers)
- [Asking for Consent](#asking-for-consent)
- [From Your Own Code](#from-your-own-code)

## Introduction

Keyring can remember how each browser last signed in, so your login page can show "Last used" next to that method, as in the PHP package. The method is kept in a cookie, `last_login_method`, not in the database: the login page is shown to a guest, so there's no account to look it up on yet. The cookie holds only the method's name, such as `password` or `sso:google`: no user ID, address or token, though it still says someone signed in there, and how.

The [PHP docs](../last-login-method.md) cover the feature in full. This page covers what's different in Rust.

## Turning It On

Turn on `features.last_login_method`:

```rust
let keyring = config.section_mut::<KeyringConfig>();

keyring.features.last_login_method = true;
```

| Setting | Default | Notes |
|---|---|---|
| `last_login_method.cookie` | `None` | The cookie's name. `None` is `last_login_method`, prefixed over HTTPS like the [device cookie](devices-and-sessions.md#keyrings-cookies): `__Host-last_login_method`, or `__Secure-last_login_method`. A name you set is used as written. One another cookie has (the session cookie, or Keyring's device, "remember me" or known-browser cookie, plain or prefixed) stops the application booting while the feature is on. |
| `last_login_method.cookie_lifetime` | 30 days | How long the browser keeps it after each sign in. Under a minute stops the application booting while the feature is on. |
| `last_login_method.http_only` | `false` | Whether to keep the cookie from JavaScript. With `true`, only the `login` page's prop has it. |

## Leaving the Cookie Unencrypted

The cookie isn't encrypted, so the page's scripts can read it. The PHP package leaves it out of `EncryptCookies` by itself, but Laravel for Rust's `EncryptCookies` only takes the list your application gives it. Add `last_login_method::unencrypted_cookies()` to that list in `with_middleware`:

```rust
use laravel::cookie::EncryptCookies;
use laravel_keyring::KeyringConfig;

.with_middleware(|middleware, config| {
    middleware.replace(EncryptCookies::except(
        laravel_keyring::last_login_method::unencrypted_cookies(config.section::<KeyringConfig>()),
    ));
})
```

It gives the cookie's names: `last_login_method.cookie` when you set one, or else `last_login_method` and its `__Host-` and `__Secure-` forms. With the feature off, it gives none. If you already leave cookies of your own unencrypted, chain them together, as the starter kit does with its `PLAIN_COOKIES`.

Without it, the cookie is encrypted like any other. The `login` page's prop still has the method, and only the page's scripts can't read it.

## What's Remembered

A sign in that completes sets the cookie to the method that started it: `password`, `passkey`, `email-code` for an [email sign-in](factors.md#signing-in-with-an-emailed-code), `sso:` and the provider's name, or the key of a [primary factor](factors.md) of your own. When it asks for a second factor too, the cookie still names the first, and it's only set once the second is proved. Registration that signs the new user in counts as a sign in with their password. `sign_in::as_user()` sets it like any other sign in, and one with nothing in `verified` sets nothing.

A wrong password, a step-up, linking an account at a provider, impersonating someone, "remember me" signing someone back in, and signing out leave it as it was.

For single sign-on, the name is the provider the user's link was made with, not the button they pressed, as in the PHP package.

Anything that fails while it's set, such as an empty `last_login_method.cookie`, is reported and sets nothing. The user is still signed in.

## Showing It on the Login Page

With the feature on, the `login` page gets a `lastLoginMethod` prop: the method the browser last used, or `null`. Without it, the prop isn't there.

The prop is only ever a method the page offers: the password while `factors.password` is on, passkeys while `factors.passkeys` is, an emailed code while codes sign in (`EmailCodes::as_sign_in()`), a provider single sign-on has a button for, or a primary factor of your own. Every primary factor of your own counts, since starting a sign in is all one does. Anything else gives `null`, as does the cookie under its plain name over HTTPS, which another subdomain could have set.

The `@keyringjs/keyring` package's `lastLoginMethod()` and `isLastLoginMethod()` read the cookie in the browser, as the [PHP docs](../last-login-method.md#in-javascript) describe.

## Privacy and Shared Browsers

The cookie tells the next person on a shared browser, any script on your pages while it isn't httpOnly, and every subdomain when the session cookie is shared with them, that someone signed in there and how, including an identity provider's key that may name an organisation. For shared devices or a provider per tenant, turn on `last_login_method.http_only` and give providers generic keys. It survives signing out on purpose: call `last_login_method::forget()` where you don't want that, such as when a user deletes their account or signs out everywhere. `GET /login` differs by the cookie, so a CDN or page cache mustn't store the login page for guests, or must vary on it. Only ever compare the method: never use it as an object's key or part of a URL. See [Privacy and Shared Browsers](../last-login-method.md#privacy-and-shared-browsers).

## Asking for Consent

To ask your own consent records first, give the provider `remember_last_login_method_when()`. It's given the request, the user and the method:

```rust
KeyringServiceProvider::<Users>::new().remember_last_login_method_when(
    |request: &laravel::http::Request, _: &User, _: &str| request.cookie("consent").as_deref() == Some("all"),
);
```

A consent cookie your page's scripts set reads as nothing unless it's in `EncryptCookies::except` too. For one that has to look something up, implement `RemembersLastLoginMethod`, whose `remembers()` returns a `laravel::Result<bool>`.

Anything but `Ok(true)` sets no cookie and takes back the one the browser has. An error is reported and counts as a no. The sign in goes ahead either way. Without it, every sign in is remembered.

## From Your Own Code

| PHP | Rust |
|---|---|
| `Keyring::lastLoginMethod($request)` | `last_login_method::of(&request)`: the method, checked as the prop is, or `None`. `None` with the feature off. |
| `Keyring::forgetLastLoginMethod($request)` | `last_login_method::forget(&request)`: the browser drops the cookie with the response. It needs `AuthenticateSession` on the route, as Keyring's other cookies do, unless the browser has nothing to drop. |
| `LastLoginMethod::COOKIE` | `last_login_method::COOKIE`. |
