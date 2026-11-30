# laravel-keyring

Keyring for [Laravel for Rust](https://crates.io/crates/laravel-rust): signing in with a password and other factors, and a registry of where each user is signed in. It's the Rust implementation of the PHP package in this repository. The two share no code, and share a database: the crate's migrations are the PHP package's tables, and the HTTP contract suite in [`contract/`](../../contract/README.md) holds both to the same behaviour.

**Early.** It covers password sign in, passkeys (to sign in alone, or as a second factor), the challenge step with an authenticator app or a recovery code, and sign out so far, and passes the contract's `requests`, `password-login`, `challenge`, `passkey-login` and `logout` files. It isn't published, and its API will change.

## What's Ported

- `GET /login`, `POST /login` and `POST /logout`, answering JSON as the contract describes, with the PHP package's security headers.
- The default policy: a user with a confirmed second factor is asked for it. `POST /login` then answers `202` `{ "status": "challenge", "page": "challenge", "redirect" }` and keeps a pending login in the session, as JSON encrypted with the application key, on a new session ID. It lasts `pending_logins` (ten minutes), and ends early when the user is gone, their password changed, or an authenticator it proved was taken off the account.
- The challenge step, `/login/challenge`: `GET /login/challenge/{factor?}` shows the user's default authenticator, or the one asked for (`?authenticator=` picks one of two of a factor), with the others as `alternatives`, and the PHP package's props (`challenge` is `[]`, or `{ "options" }` for a passkey, `canTrustDevice` is `false`, `expiresAt` is RFC 3339). `POST /login/challenge/{factor}` `{ "code" }` (`{ "credential" }` for a passkey) signs the user in with a right answer, at the level what they proved reaches: AAL2 for two kinds of factor, one of them something they have, as the PHP package's `Assurance::of()`. A wrong one is a `422` on `code` (`credential`), and the sign in can go on. Without a pending login, both are a `422` naming the `login` page. `POST /login/challenge/{factor}/send` answers `404`, as the PHP package does for a factor that sends no code. All three take the session lock.
- Authenticator apps (`totp`): RFC 6238 with SHA-1, SHA-256 or SHA-512 as the authenticator's `meta.algorithm` says, six digits, a step either side of now (`totp_window`, 0 or 1), and each step used once per authenticator, kept as `meta.last_timestep` and spent under a row lock. The secret is base32 of at least 16 characters (a shorter or invalid one matches nothing, as Google2FA refuses it), encrypted with the application key, as the PHP package stores it.
- Recovery codes (`recovery`): the PHP package's keyed hashes (HMAC-SHA256 with a key derived from `APP_KEY`), as a JSON list in the encrypted secret, in Keyring's form (26 base32 characters, either case) or Fortify's (20 letters and digits), each used once, with every key in `APP_PREVIOUS_KEYS` tried too. The page shows `remaining` and `replace`. `RecoveryCodes::generate()` makes a set.
- A second factor's rate limits, as the PHP package's: attempts a minute from the address and for the account under the factor's own keys, and failures in a row on the authenticator the answer is aimed at, up to `consecutive`, after which it's refused until it's set up again. `lock_after` never holds a factor that only comes second.
- The sign-in rate limits of the PHP package's `Throttle`: attempts a minute per IP address (shared, so a success only gives back its own attempt), per username as typed, and per account (refusing quietly, like a wrong password); locks that double each time up to `longest_lock` (`longest_ip_lock` for an address), counted for a day; failures in a row on the password, up to `consecutive` (100), kept in `keyring_failure_counts` and refused until cleared; `lock_after`; and a success clearing the account's counts.
- Keyring's session registry, `keyring_sessions`: each sign in recorded at the level it reached, with a 40-character record ID kept in the session and never sent anywhere. `GET /user/sessions` lists the user's sessions as the PHP package does, each by its handle (the PHP package's keyed hash of the record it started on), named after its browser and platform.
- `AuthenticateSession`, on every request in the `web` group: a session whose record has ended, expired, idled out (`sessions.idle`) or can't be found is signed out, with the PHP package's `signed-out` answer, and activity is noted at most once a minute. A session the application signed in itself with `Auth::login` is recorded.
- Passkeys (`passkey`), the PHP package's `WebAuthn::passkeys()`. `GET /login/passkey/options` answers `{ "options" }` for `navigator.credentials.get()`: a 32-byte challenge, the relying party, no `allowCredentials`, `userVerification: "required"` and the `timeout`. They're kept in the session for `webauthn.login_options_for` (five minutes, never less than the timeout), and limited to `limits.login_options` (60) a minute from one address, the PHP package's `keyring-login-options` limiter. `POST /login/passkey` `{ "credential" }`, with the JSON `PublicKeyCredential.toJSON()` gives, finds the account by the credential ID and signs in, under only the per-address sign-in limit: a passkey that verified the user is two factors, so it's enough at AAL2 even for a user with an authenticator app. On the challenge page a passkey is offered first, with options for any of the user's passkeys, kept in the pending login, and any of them may answer. Options are used once, right or wrong, in the session and on the server (in the cache until they'd have run out, as the PHP package's `SpentChallenges`), so an answer sent again, or one to options another browser was given, is refused, as is one from another origin, a key nobody added, a count that didn't go up, or a user handle that isn't the key's. A passkey's record stays the PHP package's: web-auth/webauthn-lib's `CredentialRecord` JSON in `public_key`, its count in `sign_count` and its backup flags in `meta`, updated under a row lock. `PasskeyRecord` writes one, for code that adds passkeys without an enrollment.
- The session lock (`BlockSession`) on `POST /login`, the passkey routes and the challenge routes, as the PHP package's `->block()`: Laravel's 10 seconds to hold and 10 to wait, and a `500` when the wait runs out.

## Not Ported Yet

Everything else in the PHP package, including: adding and removing passkeys and other authenticators (`/user/authenticators`), security keys (`WebAuthn::securityKeys()`), attestation, emailed codes, step-up and `/confirm`, ending other sessions, remember me, devices and the `known_device` cookie, registration, password resets, single sign-on, events, notifications and the security log.

Some of what is ported behaves as the PHP package does with a feature off:

- **Known browsers.** Browsers the account has signed in from don't get rate limits of their own, so a stranger guessing at a password can use up its 100 failures in a row for the owner too. That needs the `known_device` cookie.
- **Remember me.** A browser that laravel-rust's remember cookie signs in has no Keyring record to carry on, so it's signed out, as the PHP package signs out one whose own cookie is missing.
- **Signing out.** Signing a browser out uses `Auth::logout`, which gives the user a new remember token and so signs out their other remembered browsers too. laravel-rust has no way to sign out one browser alone, as the PHP package's `logoutCurrentDevice` does.
- **JSON only.** Keyring's routes answer JSON whatever the request accepts, where the PHP package redirects a browser that doesn't ask for JSON.
- **Pending logins and email changes.** A pending login ends when the user's password changes, but not when their email address does, as the PHP package's does: laravel-rust's `Authenticatable` doesn't give the address, and email changes aren't ported.
- **Passkey algorithms.** Only ES256 keys sign in. The PHP package also takes EdDSA (Ed25519) by default, and RS256 when the app lists it: webauthn-rs-core, which checks the signatures, can't verify Ed25519, so an Ed25519 passkey added on the PHP side is refused here like a wrong answer.
- **Clone warnings.** A passkey whose count didn't go up is refused, but nothing is told: the PHP package's `CloneSuspected` event and the rest of its events aren't ported.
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

`KeyringConfig` holds the settings ported so far, with the PHP package's defaults: `home` (`KEYRING_HOME`), `username`, `guard`, the two user types above, `timebox`, `limits` (`per_account`, `per_ip`, `consecutive`, `remember_names_for`, `longest_lock`, `longest_ip_lock`, `lock_after`, `login_options`), `sessions` (`idle`, `absolute`), `pending_logins` (the PHP package's `pending_logins.keep_for`), `totp_window` (the `Totp` factor's `window`; a value over 1 stops the application booting), and `webauthn`: `relying_party_id` (`KEYRING_WEBAUTHN_RP_ID`, otherwise `APP_URL`'s host), `origins` (otherwise `APP_URL`'s origin; every answer is refused when none is a full URL), `timeout` (60 seconds), `login_options_for` (five minutes) and `require_user_verification` (on, as `WebAuthn::passkeys()`; off, as `requireUserVerification(false)`, a passkey on the challenge page that didn't verify the user is one factor, though signing in with one alone always asks for it). Change them in `with_config`.

## Testing

```bash
cd rust
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cd .. && contract/bin/run-rust
```

`contract/bin/run-rust` builds the contract app in `rust/contract-app`, and needs `bun install` in `contract/`, `python3` and `curl`. With no files named it runs the contract files the crate passes. `bin/ci rust` runs all of it.
