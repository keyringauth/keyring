# Keyring Starter Kit for Laravel for Rust

A [Laravel for Rust](https://crates.io/crates/laravel-rust) application with Inertia, React 19, TypeScript and Tailwind CSS v4, signing users in with [Keyring](../laravel-keyring/README.md). Copy this directory out and you have an app with every page Keyring renders, and settings pages for the rest:

- Signing in with a password or a passkey (from a button or the email field's autofill), registering, forgotten and reset passwords, and verifying the email address.
- The challenge page for the next step of a sign in, and the confirm page for a step-up: an authenticator app, a recovery code, an emailed code, a passkey or a security key.
- Settings for the name and email address (changing it confirms the new address first), the password, sign-in methods (passkeys, security keys, an authenticator app with its QR code, emailed codes and recovery codes, each renamed, made the default or removed), and sessions and devices.
- The pages emailed links open: resetting the password, verifying the address, confirming or undoing an email change, and "this wasn't me" for a new device.

It uses SQLite, sends email to the log, and queues nothing, so it runs with no other services.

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

The app is at <http://localhost:8000>. `migrate` creates `database/database.sqlite` with the `users` table and Keyring's own tables, which come with its service provider.

While you work on the frontend, run Vite's dev server next to the app instead of building. It writes `public/hot`, and the pages load from it with hot reloading:

```bash
bun run dev
cargo run
```

Email goes to the log: to the terminal `cargo run` is in, and to `storage/logs`. A new account's verification link, a password reset link and the codes Keyring emails are all there. Set `MAIL_MAILER` and laravel-rust's mail settings to send them for real.

## Signing Up and In

Registration never says whether an address already has an account, as OWASP ASVS asks: everyone goes back to the login page, and the new account's verification link arrives by email. Open the link, sign in from the same browser, and the address is verified. Keyring's [sign in flow docs](../../docs/sign-in-flow.md#registration) explain why.

Once you're in, add a second factor in **Settings → Sign-in methods**. The next sign in asks for it on the challenge page. Changing your password, your sign-in methods or your sessions needs a recent verification: the pages ask for one as they load, on the confirm page, when the last one is more than 15 minutes old.

## How It's Structured

```text
src/
    main.rs          The application: Keyring's provider, features and settings
    routes.rs        The home page, the dashboard and the settings pages
    inertia.rs       The props every page gets (HandleInertiaRequests)
    users.rs         The users table and the user provider
    actions.rs       The account actions Keyring calls: registering, passwords, email changes
database/migrations/ The users, sessions, cache and password reset tables
resources/
    views/app.html   The root view, which loads Vite's entry point and the page
    css/app.css      Tailwind
    js/
        app.tsx      Inertia's entry point
        pages/       One component per page: auth/ for Keyring's, settings/ for the app's
        layouts/     The auth card, the signed-in header and the settings navigation
        components/  Buttons, inputs, and the sign-in method list and forms
        keyring/     The challenge page's factor components, and the JSON requests' errors
```

Keyring registers its own routes (`/login`, `/register`, `/confirm`, `/user/...` and the emailed links) and renders its pages as the Inertia components `auth/login`, `auth/challenge` and so on, which `resources/js/pages/auth` holds. The [frontend docs](../../docs/frontend.md) list each page's props, and [docs/laravel-rust.md](../../docs/laravel-rust.md) the crate's settings and routes.

The app's own routes are in `src/routes.rs`:

| Path | Page |
|---|---|
| `/` | `welcome` |
| `/dashboard` | `dashboard`, for a signed-in user with a verified address |
| `/settings/profile` | `settings/profile`, and `PATCH` to save the name |
| `/settings/password` | `settings/password`, posting to Keyring's `PUT /user/password` |
| `/settings/security` | `settings/security`, the sign-in methods from `laravel_keyring::sign_in_methods()` |
| `/settings/sessions` | `settings/sessions`, which loads `GET /user/sessions` and `GET /user/devices` |

The sign-in methods page uses `@keyringjs/keyring`'s helpers (`beginEnrollment()`, `confirmEnrollment()`, `renameAuthenticator()` and the rest), which make JSON requests. When one needs a fresh verification, Keyring answers `423` and the page goes to the confirm page, which comes back once it's done.

### Requiring a Second Factor

`/settings/security` is Keyring's `enrollment_url`, so a user who has to add a sign-in method before going on lands there with the `enroll-first` status, and the page says so. Once they've added one, Keyring's answer carries the page they were going to as `continue`, and the page offers it as a "Continue" link once any recovery codes it showed are saved, as [Carrying On Afterwards](../../docs/policies.md#carrying-on-afterwards) describes.

Requiring a second factor from everyone (the PHP package's `keyring.enrolled` middleware) isn't in the Rust crate yet. The page already reads the PHP package's status and props for it, so it works once the crate has it.

### Factors

`src/main.rs` turns on security keys and emailed codes next to the passkeys, authenticator apps and recovery codes Keyring always has. Remove either line to leave that factor out. The challenge page finds a component for each factor in `resources/js/keyring/factors.tsx`: add a line there when you add one of your own.

## Using the Published Packages

Inside this repository, the starter kit uses the crate and the browser package from their directories here. Once it's copied out, point both somewhere else.

**The crate.** `laravel-keyring` isn't on crates.io yet, so depend on the repository instead of the path in `Cargo.toml`, pinned to a commit:

```toml
laravel-keyring = { git = "https://github.com/keyringphp/keyring", rev = "<commit>", features = ["inertia"] }
```

Then remove the starter kit's line from the repository's `rust/Cargo.toml` workspace, or give your copy a `[workspace]` of its own.

**The browser package.** Replace the `file:` dependency in `package.json` with the published version, then run `bun install`:

```json
"@keyringjs/keyring": "^0.2.0"
```

The `dedupe` list in `vite.config.ts` only matters for the local copy, which brings its own `node_modules`. It's harmless to keep.

## Checks

```bash
bun run types          # tsc --noEmit
bun run build          # the production bundle in public/build
cargo clippy -- -D warnings
```

In this repository, `bin/ci js` builds and typechecks the frontend, and `bin/ci rust` lints and tests the workspace, the starter kit with it.
