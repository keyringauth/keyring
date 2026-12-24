# Keyring Starter Kit for Laravel for Go

A [Laravel for Go](https://laravel.com/go) application with Inertia, React 19, TypeScript, Tailwind CSS v4 and shadcn/ui, signing users in with [Keyring](../keyring). It's laid out like [Laravel's React starter kit](https://github.com/laravel/react-starter-kit): the same sidebar, layouts, components and light and dark themes, with Keyring's pages in place of Fortify's. Copy this directory out and you have an app with every page Keyring renders, and settings pages for the rest:

- Signing in with a password or a passkey (from a button or the email field's autofill), or with an emailed code once `EmailCodesAsSignIn()` is on, registering, forgotten and reset passwords, and verifying the email address. With the last login method remembered, the login page marks the one this browser used last.
- The challenge page for the next step of a sign in, and the confirm page for a step-up: an authenticator app, a recovery code, an emailed code or a passkey.
- Settings for the name and email address (changing it confirms the new address first), the password, security (the sign-in methods: passkeys, an authenticator app with its QR code, emailed codes and recovery codes, each renamed, made the default or removed), sessions and devices, and appearance (light, dark or the system's).
- The pages emailed links open: resetting the password, verifying the address, confirming or undoing an email change, "this wasn't me" for a new device, and the sign-in link beside an emailed code, which it sends once `EmailCodes` has `WithLink()`.

It uses SQLite, sends email to the log, and queues nothing, so it runs with no other services.

Keyring for Go's documentation is in [`docs/go`](../../docs/go/README.md).

## Setting Up

You need Go (at least the version in `go.mod`) and [Bun](https://bun.sh). Inside this repository, `@keyringjs/keyring` comes from `../../js` and `bun install` copies it, so build it first: `(cd ../../js && bun install && bun run build)`.

```bash
go run . key:generate   # creates .env from .env.example, with a new APP_KEY
go run . migrate
bun install
bun run build
go run .
```

The app is at <http://localhost:8000>. `migrate` creates `database/database.sqlite` with the users, sessions, cache and password reset tables, and Keyring's own tables, which come with its package.

While you work on the frontend, run Vite's dev server next to the app instead of building. It writes `public/hot`, and the pages load from it with hot reloading:

```bash
bun run dev
go run .
```

Email goes to the log: to the terminal `go run .` is in, and to `storage/logs` (`LOG_CHANNEL=stderr,daily`). A new account's verification link, a password reset link and the codes Keyring emails are all there. Set `MAIL_MAILER` and Laravel for Go's mail settings to send them for real.

## Signing Up and In

Registration never says whether an address already has an account, as OWASP ASVS asks: everyone goes back to the login page, and the new account's verification link arrives by email. Open the link, sign in from the same browser, and the address is verified. Keyring's [sign in flow docs](../../docs/go/sign-in-flow.md#registration) explain why.

Once you're in, the app asks you to add a second factor, a passkey or an authenticator app, in **Settings → Security**, and takes you back where you were going once you have. The next sign in asks for it on the challenge page, unless you tick "Don't ask again on this device" there: `Policy` in `bootstrap/app.go` lets that browser sign in with the password alone for 30 days (Keyring's `Devices.TrustFor`), and the sessions page marks it trusted. Trust does nothing without a policy that reads it, as [Trusted Devices](../../docs/go/devices-and-sessions.md#trusted-devices) says. Changing your password, your sign-in methods or your sessions needs a recent verification: the pages ask for one as they load, on the confirm page, when the last one is more than 15 minutes old.

## How It's Structured

```text
main.go              Runs it
bootstrap/
    app.go           The application: Keyring's package, features, settings and sign-in policy, and the middleware
    inertia.go       The props every page gets (Laravel's HandleInertiaRequests), and the root view's appearance (HandleAppearance)
routes/web.go        The home page, the dashboard and the settings pages
handlers/            Their handlers: pages/ for the home page and dashboard, settings/ for the rest
models/user.go       The users table's model
actions/             The account actions Keyring calls: registering, passwords (with PasswordRules), email changes
database/migrations/ The users, sessions, cache and password reset tables
resources/
    resources.go     Embeds resources/views in the binary
    views/app.html   The root view, which loads Vite's entry points and the page, and sets dark mode before it draws
    css/app.css      Tailwind, with shadcn/ui's theme for light and dark
    js/
        app.tsx      Inertia's entry point, which picks each page's layout
        pages/       One component per page: auth/ for Keyring's, settings/ for the app's
        layouts/     app-layout.tsx (the sidebar, or app/app-header-layout.tsx for a header),
                     auth-layout.tsx (auth/auth-simple-layout.tsx, or the card or split one),
                     and settings/layout.tsx with the settings navigation
        components/  The app shell (sidebar, header, user menu, breadcrumbs), shared pieces
                     (heading, text-link, input-error, password-input, code-input), and the
                     sign-in method list and dialogs
        components/ui/  shadcn/ui components, from components.json
        hooks/       use-appearance, use-clipboard, use-initials, use-mobile and the rest
        keyring/     The challenge page's factor components, and the JSON requests' errors
        types/       auth.ts, navigation.ts and ui.ts, and the shared props in global.d.ts
tests/               tests.go starts the app; feature/ tests who reaches the dashboard and settings, the appearance, and the settings from the environment
```

Keyring registers its own routes (`/login`, `/register`, `/confirm`, `/user/...` and the emailed links) and renders its pages as the Inertia components `auth/login`, `auth/challenge` and so on, which `resources/js/pages/auth` holds. Each page's props are the same as the PHP package's and the Rust crate's. The [frontend docs](../../docs/go/frontend.md) and [Pages](../../docs/go/sign-in-flow.md#pages) cover each page and its props, and [Configuration](../../docs/go/configuration.md) Keyring's settings.

The app's own routes are in `routes/web.go`:

| Path | Page |
|---|---|
| `/` | `welcome` |
| `/dashboard` | `dashboard`, for a signed-in user with a verified address |
| `/settings/profile` | `settings/profile`, and `PATCH` to save the name |
| `/settings/password` | `settings/password`, posting to Keyring's `PUT /user/password` |
| `/settings/security` | `settings/security`, the sign-in methods from `Keyring.SignInMethods()` |
| `/settings/sessions` | `settings/sessions`, which loads `GET /user/sessions` and `GET /user/devices` |
| `/settings/appearance` | `settings/appearance`, light, dark or the system's |

The sign-in methods page uses `@keyringjs/keyring`'s helpers (`beginEnrollment()`, `confirmEnrollment()`, `renameAuthenticator()`, `proveWithKey()`, `linkProvider()` and the rest), which make JSON requests. While the account's sign-in methods are frozen, renaming or removing an established method or replacing recovery codes offers an established passkey (or authenticator app when `SkipFreezeWithTotp` is on) to confirm the change immediately; when single sign-on is configured, each provider is offered to link from the same page. When a request needs a fresh verification, Keyring answers `423` and the page goes to the confirm page, which comes back once it's done.

### Layouts and Appearance

`app.tsx` picks each page's layout from its name, as Laravel's kit does: Keyring's `auth/` pages get `layouts/auth-layout.tsx`, the `settings/` pages the sidebar with the settings navigation, `welcome` none, and the rest the sidebar. A page sets its breadcrumbs, or its auth title and description, with `Page.layout`. For a header instead of a sidebar, have `layouts/app-layout.tsx` use `layouts/app/app-header-layout.tsx`, and for a card or a split screen around Keyring's pages, have `layouts/auth-layout.tsx` use `auth/auth-card-layout.tsx` or `auth/auth-split-layout.tsx`.

The appearance page keeps its choice in the browser, in local storage and the `appearance` cookie. `HandleAppearance` in `bootstrap/inertia.go` reads the cookie for the root view, which marks the page dark before it draws, so it doesn't flash light first. The browser writes that cookie and the sidebar's `sidebar_state` itself, so `bootstrap/app.go` leaves both out of `EncryptCookies`, along with Keyring's [last login method](../../docs/go/last-login-method.md) cookie once you turn that feature on (`Keyring.UnencryptedCookies()`).

The font is Instrument Sans, bundled with the app from `@fontsource/instrument-sans` (the regular, medium and semibold weights, latin only), so Vite builds the font files into `public/build` and the pages load nothing from third parties. To use another font, change the imports at the top of `resources/css/app.css` and the font stack beside them.

### Requiring a Second Factor

Every user needs a second factor: a passkey or an authenticator app. Recovery codes and emailed codes don't count. Without passwords (`PASSWORD_SIGN_IN=false`), it has to be a passkey: an emailed code isn't a factor, so an authenticator app beside it is one factor, not two, and the page asks for a passkey instead. `bootstrap/app.go` appends Keyring's `RequireEnrollment` (the PHP package's `keyring.enrolled`) to the `web` group, and a signed-in user without one is sent to `/settings/security`, Keyring's `EnrollmentURL`, from any page but Keyring's own, signing out and verifying their address. The page says why (the `enroll-first` status). Once they've added one, Keyring's answer carries the page they were going to as `continue`, and the page offers it as a "Continue" link once the recovery codes it showed are saved, for as long as the account has a second factor, as [Carrying On Afterwards](../../docs/go/policies.md#carrying-on-afterwards) describes. A JSON request from the app's pages that gets the `403` `{ "status": "enroll-first", "redirect" }` goes there too.

It's on because OWASP ASVS asks for a second factor from everyone at Level 2 (6.3.3), and Keyring's own `keyring:install` prints it whenever there's a second factor to set up. Set `REQUIRE_SECOND_FACTOR=false` to make it optional: Keyring then asks for the second factor of whoever has one (`keyring.AAL2.Requirement().IfEnrolled()`), and a password alone is enough for the rest. See [Requiring a Second Factor](../../docs/go/policies.md#requiring-a-second-factor) for `RequireEnrollment`'s options.

Three more settings change how people sign in:

- `EMAIL_SIGN_IN=true` lets people sign in with a code emailed to them (`keyring.EmailCodesAsSignIn()`), with an "Email me a sign-in code" button on the login page.
- `PASSWORD_SIGN_IN=false` turns passwords off (Keyring's password factor). The login page drops the password field, registration asks only for a name and an address, and the password settings page is gone. New accounts sign in with an emailed code, so it needs `EMAIL_SIGN_IN=true`: the app refuses to start without it. While a second factor is required, users then need a passkey (see [Requiring a Second Factor](#requiring-a-second-factor)).
- `LAST_LOGIN_METHOD=true` marks the way this browser last signed in as "Last used".

The end-to-end suite runs the kit with each of them.

### Factors

`bootstrap/app.go` turns on emailed codes next to the passkeys, authenticator apps and recovery codes Keyring always has. Remove that line to leave them out. The challenge page finds a component for each factor in `resources/js/keyring/factors.tsx`: add a line there when you add one of your own. Keyring for Go has no security keys yet, so the frontend's security key components go unused.

## Copying It Out

Inside this repository, the starter kit uses the Go module and the browser package from their directories here. Copied anywhere else, point both somewhere else.

**The Go module.** Inside this repository, `go.mod` requires a placeholder version that only resolves through its `replace` line, so the starter kit builds against `../keyring`. Drop both, require the latest release instead, then run `go mod tidy`:

```bash
go mod edit -dropreplace=keyringauth.com/go -droprequire=keyringauth.com/go
go get keyringauth.com/go@latest
go mod tidy
```

**The browser package.** Replace the `file:` dependency in `package.json` with the published version, then run `bun install`:

```json
"@keyringjs/keyring": "^0.8.0"
```

The `dedupe` list in `vite.config.ts` only matters for the local copy, which brings its own `node_modules`. It's harmless to keep.

## Going to Production

- **Build it.** `bun run build` for the assets in `public/build`, and `go build` for the server, a single binary named `app` with the views inside. Run it from the app's directory, or set `APP_BASE_PATH` to it, so it finds `public/` and `.env`. Outside debug mode, Laravel reads Vite's build once, so restart the server after rebuilding the assets.
- **The environment.** `APP_ENV=production` and `APP_DEBUG=false`: debug pages show the request and its errors to whoever gets them. Generate a new `APP_KEY` for production and keep it: Keyring encrypts pending sign ins and authenticator apps' secrets with it, and keys recovery codes and sent codes with it.
- **HTTPS.** Set `APP_URL` to the `https://` address people use, and `SESSION_SECURE_COOKIE=true`. Passkeys are tied to `APP_URL`'s host (or `KEYRING_WEBAUTHN_RP_ID`), so changing it later strands the keys people added.
- **Email.** `MAIL_MAILER=log` writes every email to the logs, and with them the links to verify an address, reset a password, confirm an email change and sign a device out. Anyone who can read the logs can use them. Set up a real mailer before anyone else signs up.
- **The schedule.** Keyring schedules `keyring:prune` every day at 03:00 UTC (`PruneAt`), to delete old devices, ended sessions, email changes, security log entries, sign-in changes and lifted password holds, so run the scheduler every minute, for example from cron: `* * * * * cd /path/to/app && ./app schedule:run`, or keep `./app schedule:work` running. Set `Sessions.SweepEvery` in `bootstrap/app.go` to have it run `keyring:sweep` too, which announces every session that ends.
- **Behind a proxy or load balancer,** list it in `m.Proxies` in the `Middleware` function in `bootstrap/app.go`, or every request looks like it comes from the proxy: they'd share one rate limit, and the sessions page would show its address. Every server needs the same cache, a database or Redis store with locks, as [A Shared Lock Store](../../docs/go/security.md#a-shared-lock-store) says.
- **A queue.** Keyring queues its emails, and `QUEUE_CONNECTION=sync` sends them as the request runs. With a real queue, run a worker.

## Checks

```bash
bun run types          # tsc --noEmit
bun run build          # the production bundle in public/build
go vet ./...
go test ./...          # tests/: guests, unverified users, the second factor, trusted devices, fresh verification, profile edits (and refusing them while impersonating), the sign-in-link page, status messages and appearance on the app's routes, and the settings from the environment
```

In this repository, `bin/ci js` builds, audits and typechecks the frontend, `bin/ci go-checks` vets the Go modules and tests the starter kit, and `bin/ci go` tests the Go module under the race detector.
