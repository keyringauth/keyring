# Keyring Starter Kit for Laravel for Rust

A [Laravel for Rust](https://crates.io/crates/laravel-rust) application with Inertia, React 19, TypeScript, Tailwind CSS v4 and shadcn/ui, signing users in with [Keyring](../laravel-keyring/README.md). It's laid out like [Laravel's React starter kit](https://github.com/laravel/react-starter-kit): the same sidebar, layouts, components and light and dark themes, with Keyring's pages in place of Fortify's. Copy this directory out and you have an app with every page Keyring renders, and settings pages for the rest:

- Signing in with a password or a passkey (from a button or the email field's autofill), or with an emailed code once `EmailCodes::as_sign_in()` is on, registering, forgotten and reset passwords, and verifying the email address. With the last login method remembered, the login page marks the one this browser used last.
- The challenge page for the next step of a sign in, and the confirm page for a step-up: an authenticator app, a recovery code, an emailed code, a passkey or a security key.
- Settings for the name and email address (changing it confirms the new address first), the password, security (the sign-in methods: passkeys, security keys, an authenticator app with its QR code, emailed codes and recovery codes, each renamed, made the default or removed), sessions and devices, and appearance (light, dark or the system's).
- The pages emailed links open: resetting the password, verifying the address, confirming or undoing an email change, "this wasn't me" for a new device, and the sign-in link beside an emailed code, which it sends once `email_codes` has `with_link()`.

It uses SQLite, sends email to the log, and queues nothing, so it runs with no other services.

Keyring for Rust's documentation is in [`docs/rust`](../../docs/rust/README.md).

## Setting Up

You need Rust (stable, at least the `rust-version` in `Cargo.toml`) and [Bun](https://bun.sh). Inside this repository, `@keyringjs/keyring` comes from `../../js` and `bun install` copies it, so build it first: `(cd ../../js && bun install && bun run build)`.

```bash
cp .env.example .env
cargo run -- key:generate
cargo run -- migrate
bun install
bun run build
cargo run
```

The app is at <http://localhost:8000>. `migrate` creates `database/database.sqlite` with the users, sessions, cache and password reset tables, and Keyring's own tables, which come with its service provider.

While you work on the frontend, run Vite's dev server next to the app instead of building. It writes `public/hot`, and the pages load from it with hot reloading:

```bash
bun run dev
cargo run
```

Email goes to the log: to the terminal `cargo run` is in, and to `storage/logs` (`LOG_CHANNEL=stderr,daily`). A new account's verification link, a password reset link and the codes Keyring emails are all there. Set `MAIL_MAILER` and Laravel for Rust's mail settings to send them for real.

## Signing Up and In

Registration never says whether an address already has an account, as OWASP ASVS asks: everyone goes back to the login page, and the new account's verification link arrives by email. Open the link, sign in from the same browser, and the address is verified. Keyring's [sign in flow docs](../../docs/rust/sign-in-flow.md#registration) explain why.

Once you're in, the app asks you to add a second factor, a passkey, a security key or an authenticator app, in **Settings → Security**, and takes you back where you were going once you have. The next sign in asks for it on the challenge page, unless you tick "Don't ask again on this device" there: `policy` in `src/lib.rs` lets that browser sign in with the password alone for 30 days (Keyring's `devices.trust_for`), and the sessions page marks it trusted. Trust does nothing without a policy that reads it, as [Trusted Devices](../../docs/rust/devices-and-sessions.md#trusted-devices) says. Changing your password, your sign-in methods or your sessions needs a recent verification: the pages ask for one as they load, on the confirm page, when the last one is more than 15 minutes old.

## How It's Structured

```text
src/
    main.rs          Runs it
    lib.rs           The application: Keyring's provider, features, settings and sign-in policy, and the middleware
    routes.rs        The home page, the dashboard and the settings pages
    inertia.rs       The props every page gets (HandleInertiaRequests), and the root view's appearance (HandleAppearance)
    users.rs         The users table and the user provider
    actions.rs       The account actions Keyring calls: registering, passwords (with PasswordRules), email changes
database/migrations/ The users, sessions, cache and password reset tables
resources/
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
tests/               routes.rs tests who reaches the dashboard and settings, and the appearance; settings.rs the settings from the environment
```

Keyring registers its own routes (`/login`, `/register`, `/confirm`, `/user/...` and the emailed links) and renders its pages as the Inertia components `auth/login`, `auth/challenge` and so on, which `resources/js/pages/auth` holds. Each page's props are the same as the PHP package's and the Go module's. The [frontend docs](../../docs/rust/frontend.md) and [Pages](../../docs/rust/sign-in-flow.md#pages) cover each page and its props, and [Configuration](../../docs/rust/configuration.md) the crate's settings.

The app's own routes are in `src/routes.rs`:

| Path | Page |
|---|---|
| `/` | `welcome` |
| `/dashboard` | `dashboard`, for a signed-in user with a verified address |
| `/settings/profile` | `settings/profile`, and `PATCH` to save the name |
| `/settings/password` | `settings/password`, posting to Keyring's `PUT /user/password` |
| `/settings/security` | `settings/security`, the sign-in methods from `laravel_keyring::sign_in_methods()` |
| `/settings/sessions` | `settings/sessions`, which loads `GET /user/sessions` and `GET /user/devices` |
| `/settings/appearance` | `settings/appearance`, light, dark or the system's |

The sign-in methods page uses `@keyringjs/keyring`'s helpers (`beginEnrollment()`, `confirmEnrollment()`, `renameAuthenticator()`, `proveWithKey()`, `linkProvider()` and the rest), which make JSON requests. While the account's sign-in methods are frozen, renaming or removing an established method or replacing recovery codes offers an established passkey or security key (or authenticator app when `skip_with_totp` is on) to confirm the change immediately; when single sign-on is configured, each provider is offered to link from the same page. When a request needs a fresh verification, Keyring answers `423` and the page goes to the confirm page, which comes back once it's done.

### Layouts and Appearance

`app.tsx` picks each page's layout from its name, as Laravel's kit does: Keyring's `auth/` pages get `layouts/auth-layout.tsx`, the `settings/` pages the sidebar with the settings navigation, `welcome` none, and the rest the sidebar. A page sets its breadcrumbs, or its auth title and description, with `Page.layout`. For a header instead of a sidebar, have `layouts/app-layout.tsx` use `layouts/app/app-header-layout.tsx`, and for a card or a split screen around Keyring's pages, have `layouts/auth-layout.tsx` use `auth/auth-card-layout.tsx` or `auth/auth-split-layout.tsx`.

The appearance page keeps its choice in the browser, in local storage and the `appearance` cookie. `HandleAppearance` reads the cookie for the root view, which marks the page dark before it draws, so it doesn't flash light first. The browser writes that cookie and the sidebar's `sidebar_state` itself, so `src/lib.rs` leaves both out of `EncryptCookies`, along with Keyring's [last login method](../../docs/rust/last-login-method.md) cookie once you turn that feature on (`laravel_keyring::last_login_method::unencrypted_cookies()`).

The font is Instrument Sans, bundled with the app from `@fontsource/instrument-sans` (the regular, medium and semibold weights, latin only), so Vite builds the font files into `public/build` and the pages load nothing from third parties. To use another font, change the imports at the top of `resources/css/app.css` and the font stack beside them.

### Requiring a Second Factor

Every user needs a second factor: a passkey, a security key or an authenticator app. Recovery codes and emailed codes don't count. Without passwords (`PASSWORD_SIGN_IN=false`), it has to be a passkey: an emailed code isn't a factor, so a security key or an authenticator app beside it is one factor, not two, and the page asks for a passkey instead. `src/lib.rs` appends Keyring's `RequireEnrollment` (the PHP package's `keyring.enrolled`) to the `web` group, and a signed-in user without one is sent to `/settings/security`, Keyring's `enrollment_url`, from any page but Keyring's own, signing out and verifying their address. The page says why (the `enroll-first` status). Once they've added one, Keyring's answer carries the page they were going to as `continue`, and the page offers it as a "Continue" link once the recovery codes it showed are saved, for as long as the account has a second factor, as [Carrying On Afterwards](../../docs/rust/policies.md#carrying-on-afterwards) describes. A JSON request from the app's pages that gets the `403` `{ "status": "enroll-first", "redirect" }` goes there too.

It's on because OWASP ASVS asks for a second factor from everyone at Level 2 (6.3.3), and Keyring's own installer suggests it whenever there's a second factor to set up. Set `REQUIRE_SECOND_FACTOR=false` to make it optional: Keyring then asks for the second factor of whoever has one (`Requirement::aal2().if_enrolled()`), and a password alone is enough for the rest. See [Requiring a Second Factor](../../docs/rust/policies.md#requiring-a-second-factor) for `RequireEnrollment`'s options.

Three more settings change how people sign in:

- `EMAIL_SIGN_IN=true` lets people sign in with a code emailed to them (`EmailCodes::as_sign_in()`), with an "Email me a sign-in code" button on the login page.
- `PASSWORD_SIGN_IN=false` turns passwords off (Keyring's password factor). The login page drops the password field, registration asks only for a name and an address, and the password settings page is gone. New accounts sign in with an emailed code, so it needs `EMAIL_SIGN_IN=true`: the app refuses to start without it. While a second factor is required, users then need a passkey (see [Requiring a Second Factor](#requiring-a-second-factor)).
- `LAST_LOGIN_METHOD=true` marks the way this browser last signed in as "Last used".

The end-to-end suite runs the kit with each of them.

### Factors

`src/lib.rs` turns on security keys and emailed codes next to the passkeys, authenticator apps and recovery codes Keyring always has. Remove either line to leave that factor out. The challenge page finds a component for each factor in `resources/js/keyring/factors.tsx`: add a line there when you add one of your own.

## Copying It Out

Inside this repository, the starter kit uses the crate and the browser package from their directories here, and builds as part of the `rust/` workspace. Copied anywhere else, it's a package of its own: Cargo makes a `Cargo.lock` on the first build, which you commit. To start from the versions this repository tests, copy `rust/Cargo.lock` in first. Then point both packages somewhere else.

**The crate.** Depend on the published `laravel-keyring` instead of the path in `Cargo.toml`. Pick `sqlite`, `postgres` or `mysql` to match the app's database. That feature turns on `laravel-rust`'s matching `database-*` feature, so the app doesn't name the driver twice.

```toml
laravel-keyring = { version = "0.7", features = ["inertia", "sqlite"] }
```

**The browser package.** Replace the `file:` dependency in `package.json` with the published version, then run `bun install`:

```json
"@keyringjs/keyring": "^0.7.1"
```

The `dedupe` list in `vite.config.ts` only matters for the local copy, which brings its own `node_modules`. It's harmless to keep.

## Going to Production

- **Build it.** `bun run build` for the assets in `public/build`, and `cargo build --release` for the server. Run the server from the app's directory, or set `APP_BASE_PATH` to it, so it finds `public/`, `resources/views` and `.env`.
- **The environment.** `APP_ENV=production` and `APP_DEBUG=false`: debug pages show the request and its errors to whoever gets them. Generate a new `APP_KEY` for production and keep it: Keyring encrypts pending sign ins and authenticator apps' secrets with it, and keys recovery codes and sent codes with it.
- **HTTPS.** Set `APP_URL` to the `https://` address people use, and `SESSION_SECURE_COOKIE=true`. Passkeys and security keys are tied to `APP_URL`'s host (or `KEYRING_WEBAUTHN_RP_ID`), so changing it later strands the keys people added.
- **Email.** `MAIL_MAILER=log` writes every email to the logs, and with them the links to verify an address, reset a password, confirm an email change and sign a device out. Anyone who can read the logs can use them. Set up a real mailer before anyone else signs up.
- **The schedule.** Keyring schedules `keyring:prune` every day at 03:00 UTC (`prune_at`), to delete old devices, ended sessions, email changes, security log entries, sign-in changes and lifted password holds, so run the scheduler every minute, for example from cron: `* * * * * cd /path/to/app && ./target/release/app schedule:run`, or keep `./target/release/app schedule:work` running. Set `sessions.sweep_every` in `src/lib.rs` to have it run `keyring:sweep` too, which announces every session that ends.
- **Behind a proxy or load balancer,** list it with Laravel for Rust's `trust_proxies` in `with_middleware` in `src/lib.rs`, or every request looks like it comes from the proxy: they'd share one rate limit, and the sessions page would show its address. Every server needs the same cache, a database or Redis store with locks, as [A Shared Lock Store](../../docs/rust/security.md#a-shared-lock-store) says.
- **A queue.** Keyring queues its emails, and `QUEUE_CONNECTION=sync` sends them as the request runs. With a real queue, run a worker.

## Checks

```bash
bun run types          # tsc --noEmit
bun run build          # the production bundle in public/build
cargo clippy --all-targets -- -D warnings
cargo test             # tests/: guests, unverified users, the second factor, trusted devices, fresh verification, profile edits (and refusing them while impersonating), status messages and appearance on the app's routes, and the settings from the environment
```

In this repository, `bin/ci js` builds, audits and typechecks the frontend, and `bin/ci rust rust-lint` tests and lints the workspace, the starter kit with it.
