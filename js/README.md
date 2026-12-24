# @keyringjs/keyring

This package holds the browser side of [Keyring](https://github.com/keyringauth/keyring), the factor-driven authentication package for Laravel. It runs the WebAuthn ceremonies for passkeys and security keys, wraps the enrollment routes, starts sign ins and links with identity providers, and provides Vue and React bindings for the login and challenge pages, for Inertia or for a frontend Laravel doesn't serve.

To install it, run:

```bash
npm install @keyringjs/keyring
```

For example, you may enroll a passkey like this:

```ts
import { enroll } from '@keyringjs/keyring'

// The password is needed while the account has no established second factor.
const { authenticator, recoveryCodes } = await enroll('passkey', { name: 'Laptop', password })
```

Or link an account at an identity provider, such as Google, which sends the browser there and back:

```ts
import { linkProvider } from '@keyringjs/keyring'

await linkProvider('google')
```

The package has seven entry points:

| Import | Contains |
|---|---|
| `@keyringjs/keyring` | WebAuthn helpers, enrollment and session helpers, `passkeyCredential()`, `signInWithProvider()`, `linkProvider()` and `confirmWithProvider()` for single sign-on, `impersonate()` and `stopImpersonating()` for impersonation, `requestSignInCode()`, `signInWithCode()` and `followSignInLink()` for email sign-in, `lastLoginMethod()` and `isLastLoginMethod()` for a "Last used" hint, `json()` and `configureRequests()`, routes, and types. No framework code. |
| `@keyringjs/keyring/inertia` | The challenge helpers, for Inertia with any framework. |
| `@keyringjs/keyring/vue` | Everything above, plus `useChallenge()` and `usePasskeyLogin()` for Vue. |
| `@keyringjs/keyring/react` | Everything above, plus `useChallenge()` and `usePasskeyLogin()` for React. |
| `@keyringjs/keyring/headless` | The challenge page and passkey sign in posting with `json()`, for a frontend without Inertia. No framework code. |
| `@keyringjs/keyring/vue-headless` | The main entry point and the headless helpers, plus `useForm()`, `useChallenge()` and `usePasskeyLogin()` for Vue without Inertia. |
| `@keyringjs/keyring/react-headless` | The same for React without Inertia. |

A frontend that Laravel doesn't serve, such as a Nuxt application on another subdomain, points the package at Laravel with `configureRequests({ baseUrl })`, and uses the headless entry points, which take a `navigate` callback for the app's own router. One on another site, or a mobile app, holds its session in a bearer token with `configureRequests({ bearerToken: { get, set } })`. The package needs the Keyring Composer package on the server. For the full details, see the [frontend documentation](https://github.com/keyringauth/keyring/blob/main/docs/frontend.md).

## License

MIT
