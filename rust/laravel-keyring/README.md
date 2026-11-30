# laravel-keyring

Keyring for [Laravel for Rust](https://crates.io/crates/laravel-rust): signing in with a password and other factors, and a registry of where each user is signed in. It's the Rust implementation of the PHP package in this repository. The two share no code, and share a database: the crate's migrations are the PHP package's tables, and the HTTP contract suite in [`contract/`](../../contract/README.md) holds both to the same behaviour.

**Early.** It covers password sign in, the challenge step with an authenticator app or a recovery code, and sign out so far, and passes the contract's `requests`, `password-login`, `challenge` and `logout` files. It isn't published, and its API will change.

## What's Ported

- `GET /login`, `POST /login` and `POST /logout`, answering JSON as the contract describes, with the PHP package's security headers.
- The default policy: a user with a confirmed second factor is asked for it. `POST /login` then answers `202` `{ "status": "challenge", "page": "challenge", "redirect" }` and keeps a pending login in the session, as JSON encrypted with the application key, on a new session ID. It lasts `pending_logins` (ten minutes), and ends early when the user is gone, their password changed, or an authenticator it proved was taken off the account.
- The challenge step, `/login/challenge`: `GET /login/challenge/{factor?}` shows the user's default authenticator, or the one asked for (`?authenticator=` picks one of two of a factor), with the others as `alternatives`, and the PHP package's props (`challenge` is `[]`, `canTrustDevice` is `false`, `expiresAt` is RFC 3339). `POST /login/challenge/{factor}` `{ "code" }` signs the user in at AAL2 with a right answer. A wrong one is a `422` on `code`, and the sign in can go on. Without a pending login, both are a `422` naming the `login` page. `POST /login/challenge/{factor}/send` answers `404`, as the PHP package does for a factor that sends no code. All three take the session lock.
- Authenticator apps (`totp`): RFC 6238 with SHA-1, SHA-256 or SHA-512 as the authenticator's `meta.algorithm` says, six digits, a step either side of now (`totp_window`, 0 or 1), and each step used once per authenticator, kept as `meta.last_timestep` and spent under a row lock. The secret is base32, encrypted with the application key, as the PHP package stores it.
- Recovery codes (`recovery`): the PHP package's keyed hashes (HMAC-SHA256 with a key derived from `APP_KEY`), as a JSON list in the encrypted secret, in Keyring's form (26 base32 characters, either case) or Fortify's (20 letters and digits), each used once, with every key in `APP_PREVIOUS_KEYS` tried too. The page shows `remaining` and `replace`. `RecoveryCodes::generate()` makes a set.
- A second factor's rate limits, as the PHP package's: attempts a minute from the address and for the account under the factor's own keys, and failures in a row on the authenticator the answer is aimed at, up to `consecutive`, after which it's refused until it's set up again. `lock_after` never holds a factor that only comes second.
- The sign-in rate limits of the PHP package's `Throttle`: attempts a minute per IP address (shared, so a success only gives back its own attempt), per username as typed, and per account (refusing quietly, like a wrong password); locks that double each time up to `longest_lock` (`longest_ip_lock` for an address), counted for a day; failures in a row on the password, up to `consecutive` (100), kept in `keyring_failure_counts` and refused until cleared; `lock_after`; and a success clearing the account's counts.
- Keyring's session registry, `keyring_sessions`: each sign in recorded at AAL1, with a 40-character record ID kept in the session and never sent anywhere. `GET /user/sessions` lists the user's sessions as the PHP package does, each by its handle (the PHP package's keyed hash of the record it started on), named after its browser and platform.
- `AuthenticateSession`, on every request in the `web` group: a session whose record has ended, expired, idled out (`sessions.idle`) or can't be found is signed out, with the PHP package's `signed-out` answer, and activity is noted at most once a minute. A session the application signed in itself with `Auth::login` is recorded.
- The session lock (`BlockSession`) on `POST /login`, as the PHP package's `->block()`: Laravel's 10 seconds to hold and 10 to wait, and a `500` when the wait runs out.

## Not Ported Yet

Everything else in the PHP package, including: passkeys (to sign in, or as a second factor), emailed codes, step-up and `/confirm`, ending other sessions, remember me, devices and the `known_device` cookie, registration, password resets, single sign-on, events, notifications and the security log.

Some of what is ported behaves as the PHP package does with a feature off:

- **Known browsers.** Browsers the account has signed in from don't get rate limits of their own, so a stranger guessing at a password can use up its 100 failures in a row for the owner too. That needs the `known_device` cookie.
- **Remember me.** A browser that laravel-rust's remember cookie signs in has no Keyring record to carry on, so it's signed out, as the PHP package signs out one whose own cookie is missing.
- **Signing out.** Signing a browser out uses `Auth::logout`, which gives the user a new remember token and so signs out their other remembered browsers too. laravel-rust has no way to sign out one browser alone, as the PHP package's `logoutCurrentDevice` does.
- **JSON only.** Keyring's routes answer JSON whatever the request accepts, where the PHP package redirects a browser that doesn't ask for JSON.
- **Pending logins and email changes.** A pending login ends when the user's password changes, but not when their email address does, as the PHP package's does: laravel-rust's `Authenticatable` doesn't give the address, and email changes aren't ported.
- **User IDs.** Users need integer IDs (the `IntegerId` bound): the tables' `authenticatable_id` columns are big integers, as the PHP package's `morphs()` makes them by default.

## Setting It Up

Add `KeyringServiceProvider` for your user provider, register that provider as a service, and register the session guard for it. Keyring resolves the provider to find the user a typed username names before it checks the password, so an account's rate limits are its user's.

```rust
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};

laravel::Application::configure()
    .with_providers(|providers| {
        providers.add(KeyringServiceProvider::<Users>::new());
    })
    .with_services(|app| {
        app.singleton(|_| async { Ok(Users) });
    })
    .with_auth(|auth, _| {
        auth.session::<Users>();
    })
    .with_config(|config, _| {
        let keyring = config.section_mut::<KeyringConfig>();
        keyring.authenticatable_type = "App\\Models\\User".into();
        keyring.session_user_type = "pgsql:users".into();
    });
```

The provider registers the migrations, the routes and the middleware. Keyring uses the application key: to encrypt pending logins and authenticators' secrets, and for the keyed hashes of recovery codes and session handles, so it has to be the PHP side's `APP_KEY` when the two share a database. In the `web` group it puts `BlockSession` and `EndUnsavedSignIns` just ahead of `StartSession`, and `AuthenticateSession` at the end. Keyring's tables need the database, so the application's `laravel-rust` dependency picks a driver. The session lock needs a cache store with locks that every server shares.

### The Two User Types

The PHP package names a user's type differently in two places, and so does this crate:

| Setting | Column | What the PHP package writes | Default |
|---|---|---|---|
| `authenticatable_type` | `keyring_authenticators.authenticatable_type`, `keyring_failure_counts.authenticatable_type` | The user model's morph class: its class name, such as `App\Models\User`, or its morph map alias | `App\Models\User` |
| `session_user_type` | `keyring_sessions.user_type` | The connection and table the user's ID is unique in, `connection:table`, such as `pgsql:users` | `DB_CONNECTION`, then `:users`; `KEYRING_SESSION_USER_TYPE` sets it |

Set both to what the PHP side writes when the two share a database. A sign in fails closed when they don't match: a user ID with authenticators stored under any other type than `authenticatable_type` gets a server error naming both, rather than signing in without its second factor. So the crate supports one user type per application.

## Configuration

`KeyringConfig` holds the settings ported so far, with the PHP package's defaults: `home` (`KEYRING_HOME`), `username`, `guard`, the two user types above, `timebox`, `limits` (`per_account`, `per_ip`, `consecutive`, `remember_names_for`, `longest_lock`, `longest_ip_lock`, `lock_after`), `sessions` (`idle`, `absolute`), `pending_logins` (the PHP package's `pending_logins.keep_for`) and `totp_window` (the `Totp` factor's `window`). Change them in `with_config`.

## Testing

```bash
cd rust
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cd .. && contract/bin/run-rust
```

`contract/bin/run-rust` builds the contract app in `rust/contract-app`, and needs `bun install` in `contract/`, `python3` and `curl`. With no files named it runs the contract files the crate passes. `bin/ci rust` runs all of it.
