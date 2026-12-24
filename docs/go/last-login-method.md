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

The [PHP docs](../last-login-method.md) cover the feature in full. This page covers what's different in Go.

## Turning It On

Turn on `Features.LastLoginMethod`:

```go
keyring.New[models.User](func(cfg *keyring.Config) {
	cfg.Features.LastLoginMethod = true
})
```

| Setting | Default | Notes |
|---|---|---|
| `LastLoginMethod.Cookie` | Empty | The cookie's name. Empty is `last_login_method`, prefixed over HTTPS like the [device cookie](devices-and-sessions.md#keyrings-cookies): `__Host-last_login_method`, or `__Secure-last_login_method`. A name you set is used as written. `Register` refuses one another cookie has (the session cookie, or Keyring's device, "remember me" or known-browser cookie, plain or prefixed) while the feature is on. |
| `LastLoginMethod.CookieLifetime` | 30 days | How long the browser keeps it after each sign in. `Register` refuses anything under a minute while the feature is on. |
| `LastLoginMethod.HTTPOnly` | `false` | Whether to keep the cookie from JavaScript. With `true`, only the `login` page's prop has it. |

Set the fields one at a time: assigning `cfg.LastLoginMethod` whole leaves `CookieLifetime` at zero, which `Register` refuses.

## Leaving the Cookie Unencrypted

The cookie isn't encrypted, so the page's scripts can read it. The PHP package leaves it out of `EncryptCookies` by itself, but Laravel for Go's `EncryptCookies` only takes the list your application gives it. Add `Keyring.UnencryptedCookies()` to its `Except` in `laravel.Options.Middleware`, keeping the `Keyring` you list in `Packages`:

```go
k := keyring.New[models.User](configure)

return laravel.Options{
	Packages: []laravel.Package{k},
	Middleware: func(m *laravel.Middleware, _ *config.Config) {
		m.Web.Replace(middleware.EncryptCookies{Except: k.UnencryptedCookies()})
	},
}
```

It gives the cookie's names: `LastLoginMethod.Cookie` when you set one, or else `last_login_method` and its `__Host-` and `__Secure-` forms. With the feature off, it gives none. It reads Keyring's settings, which `Register` has worked out by the time your `Middleware` runs. If you already leave cookies of your own unencrypted, append them, as the starter kit does with its `PlainCookies`.

Without it, the cookie is encrypted like any other. The `login` page's prop still has the method, and only the page's scripts can't read it.

## What's Remembered

A sign in that completes sets the cookie to the method that started it: `password`, `passkey`, `email-code` for an [email sign-in](factors.md#signing-in-with-an-emailed-code), `sso:` and the provider's name, or the key of a [primary factor](factors.md) of your own. When it asks for a second factor too, the cookie still names the first, and it's only set once the second is proved. Registration that signs the new user in counts as a sign in with their password. `SignInAs` sets it like any other sign in, and one with nothing in `verified` sets nothing.

A wrong password, a step-up, linking an account at a provider, impersonating someone, "remember me" signing someone back in, and signing out leave it as it was.

For single sign-on, the name is the provider the user's link was made with, not the button they pressed, as in the PHP package.

Anything that fails while it's set, such as a `LastLoginMethod.Cookie` that isn't a valid cookie name, is reported and sets nothing. The user is still signed in.

## Showing It on the Login Page

With the feature on, the `login` page gets a `lastLoginMethod` prop: the method the browser last used, or `null`. Without it, the prop isn't there.

The prop is only ever a method the page offers: the password while `Factors.Password` is on, passkeys while `Factors.Passkeys` is, an emailed code while codes sign in (`EmailCodesAsSignIn()`), a provider single sign-on has a button for, or a primary factor of your own. Anything else gives `null`, as does the cookie under its plain name over HTTPS, which another subdomain could have set.

The `@keyringjs/keyring` package's `lastLoginMethod()` and `isLastLoginMethod()` read the cookie in the browser, as the [PHP docs](../last-login-method.md#in-javascript) describe.

## Privacy and Shared Browsers

The cookie tells the next person on a shared browser, any script on your pages while it isn't httpOnly, and every subdomain when the session cookie is shared with them, that someone signed in there and how, including an identity provider's key that may name an organisation. For shared devices or a provider per tenant, turn on `LastLoginMethod.HTTPOnly` and give providers generic keys. It survives signing out on purpose: call `Keyring.ForgetLastLoginMethod` where you don't want that, such as when a user deletes their account or signs out everywhere. `GET /login` differs by the cookie, so a CDN or page cache mustn't store the login page for guests, or must vary on it. Only ever compare the method: never use it as an object's key or part of a URL. See [Privacy and Shared Browsers](../last-login-method.md#privacy-and-shared-browsers).

## Asking for Consent

To ask your own consent records first, give Keyring `RememberLastLoginMethodWhen`. It's given the request, the user and the method:

```go
k.RememberLastLoginMethodWhen(func(r *web.Request, _ *models.User, _ string) bool {
	return r.CookieValue("consent") == "all"
})
```

A consent cookie your page's scripts set reads as nothing unless it's in `EncryptCookies`'s `Except` too.

Anything but `true` sets no cookie and takes back the one the browser has. One that panics is reported and counts as `false`. The sign in goes ahead either way. Without it, every sign in is remembered.

## From Your Own Code

| PHP | Go |
|---|---|
| `Keyring::lastLoginMethod($request)` | `Keyring.LastLoginMethod(r)`: the method, checked as the prop is, or `""`. `""` with the feature off. |
| `Keyring::forgetLastLoginMethod($request)` | `Keyring.ForgetLastLoginMethod(r)`: the browser drops the cookie with the response. It fails on a route without `AuthenticateSession`, as Keyring's other cookies do, unless the browser has nothing to drop. |
| `LastLoginMethod::COOKIE` | `keyring.LastLoginMethodCookie`. |
