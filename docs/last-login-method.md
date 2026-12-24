# Last Login Method

- [Introduction](#introduction)
- [Turning It On](#turning-it-on)
- [What's Remembered](#whats-remembered)
- [Showing It on the Login Page](#showing-it-on-the-login-page)
    - [In JavaScript](#in-javascript)
- [When the Cookie Is httpOnly](#when-the-cookie-is-httponly)
- [Privacy and Shared Browsers](#privacy-and-shared-browsers)
- [Caching the Login Page](#caching-the-login-page)
- [Asking for Consent](#asking-for-consent)
- [From Your Own Code](#from-your-own-code)

## Introduction

Keyring can remember how each browser last signed in, so your login page can show "Last used" next to that method. A user who signed in with Google last time sees the Google button marked, and a user who used a passkey sees the passkey button marked.

The method is kept in a cookie, not in the database. The login page is shown to a guest, so there's no account to look it up on until they've signed in. The cookie holds only the method's name, such as `password` or `sso:google`: no user ID, address or token. That still says something about whoever signed in last. See [Privacy and Shared Browsers](#privacy-and-shared-browsers).

## Turning It On

Add `Features::lastLoginMethod()` to the features in `config/keyring.php`:

```php
'features' => [
    // ...
    Features::lastLoginMethod(),
],
```

By default, the cookie lasts 30 days, and JavaScript can read it. See [Last Login Method](configuration.md#last-login-method) in the configuration for the options.

## What's Remembered

Keyring sets the cookie when a sign in completes, with the method that started it:

| Signed In With | Value |
|---|---|
| A password | `password` |
| A passkey | `passkey`, or the key of your own [WebAuthn profile](passkeys.md) |
| A code emailed to sign in ([`EmailCode::asSignIn()`](factors.md#signing-in-with-an-emailed-code)) | `email-code` |
| An [identity provider](sso.md) | `sso:` and the provider's name, such as `sso:google` |
| A [factor of your own](factors.md) that starts a sign in | its key |

For an identity provider, the name is the provider the user's link was made with, not the button they pressed this time. The two only differ when two providers in `sso.providers` share an issuer, such as `google` and a `google-quick` that asks less often: someone who linked their account through `google` and signs in with `google-quick` gets `sso:google`, so the hint marks the other button. Both buttons sign them in to the same account.

When a sign in also asks for a second factor, the cookie still names the first one, and it's only set once the second one is proved too. Registration that signs the new user in counts as a sign in with the password they chose.

Nothing else changes the cookie. A wrong password, a sign in left at the challenge page, a [step-up](step-up.md), linking an account at a provider, [impersonating](impersonation.md), and "remember me" signing someone back in all leave it as it was. Signing out leaves it too, since the point is to show it at the next sign in.

The cookie belongs to the browser, not to an account. When two people sign in on the same browser, it names the method of whoever signed in last.

## Showing It on the Login Page

The `login` page gets a `lastLoginMethod` prop: the method the browser last used, or `null`. With Inertia, it's a page prop. With Blade, it's the `$lastLoginMethod` variable. A [headless frontend](headless.md) gets it in the props of `GET /login`. The prop is only there with the feature on.

The prop is only ever a method your login page still offers. Keyring gives `null` for a factor that isn't registered or can't start a sign in, for a provider the page has no button for, such as one that's no longer in `sso.providers` or one that can't be built, and for any other value, such as one the browser was given by someone else. That makes it safe to compare against your buttons. Only ever compare it: render it as text, never as HTML, and never use it as an object's key or part of a URL.

A Blade login page may mark the button like this:

```blade
<a href="{{ route('keyring.sso.redirect', 'google') }}">
    Sign in with Google
    @if ($lastLoginMethod === 'sso:google')
        <span>Last used</span>
    @endif
</a>
```

### In JavaScript

With Inertia, or any frontend that has the props, compare the prop:

```tsx
import type { LoginProps } from '@keyringjs/keyring'

export default function Login(props: LoginProps) {
  return (
    <button type="button" onClick={signInWithPasskey}>
      Sign in with a passkey
      {props.lastLoginMethod === 'passkey' && <span>Last used</span>}
    </button>
  )
}
```

To read the cookie in the browser instead, the `@keyringjs/keyring` package has two helpers, exported from every entry point. `lastLoginMethod()` gives the method from the cookie, and `isLastLoginMethod(method)` says whether it's the one given:

```ts
import { isLastLoginMethod } from '@keyringjs/keyring'

if (isLastLoginMethod('sso:google')) {
  googleButton.append(lastUsedBadge)
}
```

| Function | Gives |
|---|---|
| `lastLoginMethod({ cookie? })` | The cookie, decoded, under `__Host-last_login_method`, `__Secure-last_login_method` or `last_login_method`, in that order, or under `cookie` when you named the cookie yourself. `cookie` also takes a list of names, read in the order given, for a name that differs between environments, such as one you prefix with `__Host-` only over HTTPS. `null` when there's none, when it doesn't look like a method's name, or when there's no page to read it from, as when rendering on the server. |
| `isLastLoginMethod(method, { cookie? })` | Whether `lastLoginMethod()` gives `method`, with the same `cookie`. |

The helpers only check that the value looks like a method's name: a factor key, optionally followed by `:` and a provider's name, with no `..` and no part that's `__proto__`, `constructor` or `prototype`. They don't check it against the methods you offer, so only compare it, never use it as an object's key or part of a URL. On an HTTPS page, they read only the prefixed names, as the server does, never the plain one another subdomain can set. A name you give in `cookie` is read as you gave it. The prop is checked against what the page offers as well. A frontend on another subdomain can only read the cookie when [`SESSION_DOMAIN`](headless.md#session-cookies) is set to the domain both share, since Keyring sets it for that domain. Without it, ask `GET /login` for the props.

## When the Cookie Is httpOnly

With `last_login_method.http_only` set to `true`, the browser keeps the cookie from JavaScript. Nothing changes on the server: Keyring still sets it, reads it, and gives the `login` page its prop.

In the browser, `document.cookie` doesn't have it, so the helpers give `null`. Use the `lastLoginMethod` prop instead, which an Inertia or Blade login page already has, and a headless frontend gets from `GET /login`:

```ts
import type { LoginProps } from '@keyringjs/keyring'
import { loadPage } from '@keyringjs/keyring/headless'

const { props } = await loadPage<LoginProps>('/login')

const lastUsed = props?.lastLoginMethod ?? null
```

Either way, the cookie isn't encrypted, since there's nothing secret in it and Keyring checks the value before using it. Switching `http_only` on or off doesn't lose the method a browser has.

## Privacy and Shared Browsers

The cookie says that someone signed in on this browser, and how. On a shared or public computer, the next person to open the login page sees "Last used" next to that method. So can any script on your pages while the cookie isn't httpOnly, and every subdomain when [`SESSION_DOMAIN`](headless.md#session-cookies) is set, since Keyring then shares the cookie with them. For single sign-on, the value carries the provider's key, such as `sso:acme-corp`, which can name the organisation the user belongs to when you configure a provider per customer.

- For apps used on shared devices, or with a provider per tenant, turn on `last_login_method.http_only`, so only the login page's prop has it, and give providers generic keys, such as `sso:saml-1` rather than the customer's name.
- Signing out leaves the cookie on purpose, since the point is to show it at the next sign in. Take it back with `Keyring::forgetLastLoginMethod()` where you don't want that, such as when a user deletes their account, or signs out everywhere from a page of yours.
- Ask for consent first where you need it. See [Asking for Consent](#asking-for-consent).

## Caching the Login Page

With the feature on, `GET /login` differs by this cookie. Keyring's answers are sent with `Cache-Control: no-store, private`, but if a CDN or a page cache of yours stores the login page for guests anyway, one guest's "Last used" would be shown to the next. Don't cache it, or vary the cache on the cookie.

## Asking for Consent

Depending on where your users are, you may need their consent before setting a cookie that isn't strictly needed for what they asked for, and a "Last used" hint isn't. To ask your own consent records first, pass a closure to `Keyring::rememberLastLoginMethodWhen` in your `KeyringServiceProvider`. It receives the request, the user, and the method:

```php
use App\Models\User;
use Illuminate\Http\Request;
use Keyring\Facades\Keyring;

Keyring::rememberLastLoginMethodWhen(fn (Request $request, User $user, string $method) => $request->cookie('consent') === 'all');
```

A consent banner usually sets its cookie from JavaScript, and Laravel's `EncryptCookies` middleware gives `null` for a cookie it didn't encrypt, so the closure above would always say no, without an error. Leave the banner's cookie unencrypted in `bootstrap/app.php`, or ask a consent record you keep on the user instead:

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->encryptCookies(except: ['consent']);
})
```

When the closure gives anything but `true`, Keyring doesn't set the cookie, and takes back the one the browser has, so a user who withdraws consent loses it at their next sign in. A closure that throws is reported, and counts as `false`. The sign in itself goes ahead either way. Without a closure, Keyring sets the cookie for every sign in.

To take it back straight away, such as when the user declines in your consent banner, see the next section.

## From Your Own Code

You may read the method, or take the cookie back, from a controller of your own:

```php
use Keyring\Facades\Keyring;

$method = Keyring::lastLoginMethod($request);

Keyring::forgetLastLoginMethod($request);
```

`Keyring::lastLoginMethod` gives what the `login` page's prop gives, checked the same way, whether the cookie is httpOnly or not. With the feature off, it gives `null`. `Keyring::forgetLastLoginMethod` has the browser drop the cookie with the response.
