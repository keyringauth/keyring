# Laravel for Rust

- [Introduction](#introduction)
- [Status](#status)
- [What's Supported](#whats-supported)
- [Installing It](#installing-it)
- [Registering It](#registering-it)
    - [Registration, Resets and Password Changes](#registration-resets-and-password-changes)
    - [Email Changes](#email-changes)
    - [Email Codes and Code Factors of Your Own](#email-codes-and-code-factors-of-your-own)
    - [Flow Emails](#flow-emails)
    - [Single Sign-On](#single-sign-on)
    - [Impersonation](#impersonation)
    - [Risk Signals](#risk-signals)
    - [Policies and the Pipeline](#policies-and-the-pipeline)
    - [The Two User Types](#the-two-user-types)
    - [Middleware](#middleware)
    - [Your Own Routes](#your-own-routes)
    - [A Settings Page](#a-settings-page)
    - [Requiring a Second Factor](#requiring-a-second-factor)
    - [Events](#events)
    - [Console Commands](#console-commands)
- [Settings](#settings)
- [Routes and JSON](#routes-and-json)
    - [Pages and Redirects](#pages-and-redirects)
- [Running on More Than One Server](#running-on-more-than-one-server)
- [Caveats](#caveats)

## Introduction

Keyring has an early implementation for [Laravel for Rust](https://crates.io/crates/laravel-rust): the `laravel-keyring` crate in [`rust/`](../rust/laravel-keyring/README.md). It signs users in with a password, their other factors and identity providers, and keeps a record of the browsers each user is signed in from.

It isn't a port of the PHP package's code. The two share no code, but they share a database: the crate's migrations create the PHP package's tables. The [HTTP contract suite](../contract/README.md) holds both to the same routes, JSON and status codes, so a frontend built against one should work with the other.

This page covers what the crate does and how to set it up. Everything else in these docs describes the PHP package.

## Status

The crate is version 0.1.0 and early. It tracks `laravel-rust` `=0.1.2` exactly, since laravel-rust makes no promises between 0.x releases. It isn't on crates.io yet, so an application depends on this repository, pinned to a commit, and its API will change before 1.0.

## What's Supported

Compared with the PHP package:

| Area | In `laravel-keyring` | Notes |
|---|---|---|
| Password sign in | Yes | `GET /login`, `POST /login` and `POST /logout`. |
| Pages | Yes | JSON for a JSON client, and for any other request the page as an Inertia component (with the `inertia` feature and laravel-rust's Inertia middleware) or a view, `pages.enabled` (`keyring.pages`), `pages.page()` and `pages.render_using()` (`Keyring::page()`). See [Pages and Redirects](#pages-and-redirects). |
| Responses | Yes | Statuses, redirects and errors flashed for a browser, as the PHP package's response contracts, and `responses.respond_with()` for your own (`Keyring::respondWith()`). `http::result()` is `Keyring::result()`. |
| Throttling | Yes | The sign-in limits, the second factor limits and the session changes limiter. `clear_account()` starts an account's limits over. |
| Authenticator apps | Yes | Signing in with a code (SHA-1, SHA-256 or SHA-512, as it was set up), and adding one, with `factors.totp`'s digest (SHA-1 by default) and issuer. |
| Recovery codes | Yes | Signing in with one, the challenge page's `remaining` and `replace`, and making a new set. |
| Passkeys | Yes, ES256 and RS256 keys | Signing in alone, or as a second factor, and adding one. EdDSA isn't, as [the caveats](#caveats) say. |
| Email codes | Yes, with `email_codes` | `EmailCodes::as_extra_step()`, as `EmailCode::asExtraStep()`: sending (`/login/challenge/email-code/send`), signing in, step-up and adding one, a step that's never a factor. See [Email Codes](#email-codes-and-code-factors-of-your-own). |
| Code factors of your own | Yes | `code_factor()` with your `SendsCodes`, as a `CodeFactor` subclass, such as text messages, with categories and limits of its own. |
| Security keys | Yes | `webauthn.security_keys`, as `WebAuthn::securityKeys()`, with attestation against `webauthn.attestation_roots`, or each model's roots from your `webauthn.trusts` (`TrustsAuthenticators`), when a profile asks for it. |
| Managing authenticators | Yes, with `features.manage_authenticators` | `/user/authenticators`: adding, confirming, renaming, choosing the default and removing, the password for a first second factor or to remove the last one, the freeze, and proving a change with an established key, with `allow_enrollment_when()` for who may add one (`Keyring::allowEnrollmentWhen()`). |
| Sessions and devices | Yes, devices with `features.devices` | Listing sessions, ending one or every other one, the `known_device` cookie (moved over from its plain name once the app is on HTTPS), `/user/devices`, signing a device out, trusted devices, the "this wasn't me" link, locations from `devices.locator` (`HeaderLocator` for a proxy's headers), devices named your own way with `devices.describe_using()`, and every session that ends announced (`RegisteredSessionEnded`), with `keyring:sweep` announcing again any that were lost. |
| Remember me | Yes | `"remember": true` on the login form, carried on by Keyring's `remembered_session` cookie as in the PHP package: once, while the session's record lasts (`sessions.remember_idle`), with a cookie used twice ending the session for both browsers. |
| Step-up | Yes | `/confirm`, and `RequireFreshVerification` on an application's own routes. A fresh verification asks for an established key that can't leave its device when the account has one, and AAL3 for an attested one. Each level lapses on its own clock (`sessions.levels`, `sessions.end_on_lapse`). |
| Policies | Yes | `KeyringConfig::policy`, a `Requirement` (`aal1()` to `aal3()`, or `steps(n)`) with `if_enrolled`, `no_downgrade`, `phishing_resistant`, `device_bound` and `attested_key`, or a closure of the user and the attempt given to the provider's `policy()`, as `Keyring::require()` takes one. See [Policies and the Pipeline](#policies-and-the-pipeline). |
| Assurance middleware | Yes | `RequireAssurance` on routes of your own, as `keyring:aal2` (`aal1()`, `aal2()`, `aal3()`, with `device_bound()` and `phishing_resistant()`). See [Your Own Routes](#your-own-routes). |
| The pipeline | Yes, after the proof | Steps of your own with the provider's `pipeline()`, as `Keyring::pipeline()`, between `VerifyFactor` and `CompleteAttempt`, replacing or removing `ResolveDevice` and `AssessRisk`, and `risk::assess()` and `risk::enforce()` to run risk yourself. `dangerously_replace()` and `dangerously_remove()` for `EnsureNotRiskLocked` and `DetermineRequirement`, with `VerificationRefused` when a check didn't run. A step can fail a verification, not lock it out. |
| Events | Yes | `laravel_keyring::events`, dispatched through laravel-rust's events where the PHP package dispatches them, every event. |
| Security log | Yes | `keyring_events`, written as the PHP package writes it, with the "was this you?" alerts on sign in and `security_log::activity()`. |
| Security emails | Yes | `new_device` (with its "this wasn't me" button), `password_changed`, `second_factor_failed`, `recovery_code_used`, `account_locked`, `clone_suspected`, `authenticator_added`, `authenticator_removed`, `recovery_codes_generated`, `email_changed`, `email_change_reverted` and `suspicious_activity`, queued through laravel-rust's notifications. |
| Flow emails | Yes | The reset and verification links, the emailed code, `already_registered` and the three email change emails, each replaceable with an email of your own. See [Flow Emails](#flow-emails). |
| Registration | Yes | `GET` and `POST /register`, through your `CreatesNewUsers`, answering the same for every address unless `registration.reveal_taken` is on. |
| Password resets | Yes | `/forgot-password` and `/reset-password`, through your `ResetsUserPasswords`, with links kept in Laravel's `password_reset_tokens` table, so one either side sends works on the other. |
| Changing the password | Yes | `PUT /user/password`, through your `UpdatesUserPasswords`. |
| Password rules | Yes | `PasswordRules`, the PHP package's `PasswordRules::for()`, for your actions to check a new password with: lengths, the breach check, common passwords, the user's and the app's words and bcrypt's limit, with the same messages. |
| Password holds | Yes | `require_password_change()` and the rest, in `keyring_password_holds`. |
| Requiring a second factor | Yes | `RequireEnrollment` (`keyring.enrolled`), sending users to `enrollment_url` until they have one, and `continue` once they do. See [Requiring a Second Factor](#requiring-a-second-factor). |
| Risk signals | Yes | Every built-in signal, with the PHP package's scores and findings, and your own through `risk::Signal`. Keyring's own response, or yours in `risk.respond`, at sign in and on signed-in requests, with risk locks and `unlock()`. See [Risk Signals](#risk-signals). |
| Email verification | Yes | `/email/verify` and its emailed link, signed relative to the site as Laravel signs it. |
| Email changes | Yes, with `features.email_changes` | `/user/email` and its emailed links, through your `ChangesEmails`: the new address confirms, the current one too unless the session proved an established second factor, and the old one can undo it while it stays reserved. See [Email Changes](#email-changes). |
| Protected attributes | Yes, called from your code | `protection::guard()` where you save users, and `protection::without_protection()` for admin tooling. There are no model events to check every save, as [the caveats](#caveats) say. |
| Single sign-on | Yes | Signing in, linking an account (`POST /user/authenticators/sso`) and confirming a step-up with Google, Microsoft, GitHub and any OpenID Connect provider. A password reset unlinks them, as in the PHP package. Drivers of your own with `sso.extend()` and an `IdentityProvider`, built on `OAuth2` or `Oidc` as on `OAuth2Provider` or `OidcProvider`, or on `Google`, `Microsoft` and `GitHub`, and `sso::start()` and `sso::complete()` for routes of your own. |
| Signing in from your own routes | Yes | `sign_in::attempt()`, as `Keyring::attempt()`, through the pipeline, risk and the policy, and `sign_in::as_user()`, as `SignIn::as()`, for a new account. See [Single Sign-On](#single-sign-on). |
| Console commands | Yes | `keyring:prune`, `keyring:sweep`, `keyring:sign-out` and `keyring:import fortify` (the two-factor columns and laravel/passkeys' passkeys), and a `keyring:install` that prints the config to set, requiring a second factor by default once there's one to set up. Prune and sweep are scheduled as in the PHP package. See [Console Commands](#console-commands). |
| Impersonation | Yes, with `features.impersonation` | `POST /impersonate/{user}` and `POST` or `DELETE /impersonate`, with who may impersonate whom given to the provider, the time limit, going back to the impersonator's own session, the refusals while it runs, the sessions list and the log, and `impersonation::impersonate()`, `stop_impersonating()` and `refusal()` for routes of your own. |
| Factors of your own | Yes | First factors that start a sign in (`primary_factor()`, as `Keyring::extend()` with a `PrimaryFactor`), at `POST /login/{factor}` and `GET /login/{factor}/options` and with `sign_in::attempt()`, through the same limits, pipeline, policy and risk as the password; second factors (`second_factor()`, a `Factor` and `Enrollable`), enrolled at `/user/authenticators/{factor}`; and which of Keyring's own there are, with their options (`factors`, `webauthn.keys`), as `Keyring::factors()`. |
| Who may sign in | Yes | `allow_sign_in_when()`, `sign_in_after_registering()`, `normalize_usernames_using()` and `link_root_using()`, as `Keyring::allowSignInWhen()` and the rest, with `allows_sign_in()`, `signs_in_after_registering()`, `normalize_username()`, `link_root()` and `allows_enrollment()` to ask them. |
| Session limit and registry | Yes | `sessions.max`, and `sessions.driver` (`database` or `cache`), `connection`, `table` and `store`, with `sessions.extend()` for a driver of your own, as the PHP package's `SessionRegistry`. `user_deleted()` and `user_soft_deleted()` do what the PHP package's `HasKeyring` does when a user is deleted, and your own `auth.logout()` ends the session's record. |
| Routes | Yes | `routes`, `prefix` and `domain`, with `http::routes()` for registering them yourself, as `Keyring::routes()`, and `sessions.middleware`. |
| Services for your own code | Yes | `Sessions`, `StepUp::unless_met()`, `SessionAssurance`, the `Requirement` builder, `UserKeyring` (`$user->keyring`), `unlock_factor()`, `impersonation::impersonator()`, `sso::providers()` and the rest, and `ValidateSignature`, `sign_link()` and `ThrottleForms` for routes of your own (`keyring.signed`, `keyring.throttle`). |
| Testing | Yes, with the `testing` feature | `testing::fake()`, `InteractsWithKeyring`, `AuthenticatorFactory`, `VirtualAuthenticator`, `VirtualManufacturer`, `FakeIdentityProvider` and `KeyringConformance`, as `Keyring\Testing`. |

Not yet:

- Laravel's own `Failed`, `Lockout`, `PasswordReset`, `Registered` and `Verified` events, `sessions.overlapping_requests` and translations, which laravel-rust has nothing for.
- Rehashing a password on sign in, which would sign out every other session through laravel-rust's guard.
- Ed25519 passkeys, which webauthn-rs-core can't verify.
- Not done yet: a pipeline step that locks the attempt out, dangerously replacing `EnsureNotThrottled`, `VerifyFactor` or `CompleteAttempt`, which are fixed places in the crate's code, a second passkey factor that signs in alone (`WebAuthn::passkeys()->as()`), and reserved lookalikes in scripts beyond Latin, Greek and Cyrillic.

The [crate's README](../rust/laravel-keyring/README.md#not-ported-yet) has the full list, and what each missing piece would take.

Keyring's pages answer a JSON client with their name and props, and render for any other request, as [Pages and Redirects](#pages-and-redirects) describes.

## Installing It

The crate isn't on crates.io yet, so depend on this repository, pinned to a commit, along with laravel-rust and a database driver:

```toml
[dependencies]
laravel-rust = { version = "=0.1.2", features = ["database-postgres"] }
laravel-keyring = { git = "https://github.com/keyringphp/keyring", rev = "<commit>" }
```

The crate needs laravel-rust's `database` feature, and laravel-rust refuses that without a driver, so the application picks one: `database-postgres`, `database-mysql` or `database-sqlite`.

For an Inertia frontend, turn on the crate's `inertia` feature (`features = ["inertia"]`), which turns on laravel-rust's, and add laravel-rust's Inertia middleware to the `web` group. Keyring's pages are then the components `auth/login` and the rest. Without it they're views.

To start a new application, copy the [starter kit](../rust/starter-kit/README.md) in `rust/starter-kit`: Inertia, React, TypeScript and Tailwind CSS on SQLite, with a page for every page Keyring renders, settings pages for the email address, the password, sign-in methods, and sessions and devices, and a second factor required of everyone (`REQUIRE_SECOND_FACTOR=false` turns that off). Its README says how to point it at the published browser package and at this repository once it's copied out.

## Registering It

Your application needs a user provider for its session guard. It finds users by ID and by the username on the login form, and Keyring uses the same provider to find the user a typed username names. Its user implements laravel-rust's `ReceivesMail`, the address Keyring's security emails go to, or `None` for a user who gets none. A user type that derives laravel-rust's `MustVerifyEmail` gets no security emails until its address is verified, as in the PHP package. If your application tracks verification some other way, return `None` from `mail_address()` for an address nobody has verified yet, since it may be anyone's. Register the provider as a service, register the session guard for it, and add `KeyringServiceProvider` for the same provider:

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

`Users` is your own provider. The `with_config` lines only need changing when the defaults don't match what the PHP side writes. A user's ID must be an integer, as the [caveats](#caveats) say.

### Registration, Resets and Password Changes

Registration, password resets, changing the password and email verification start off, where the PHP package's config turns them on, since each runs code of yours. Give the provider your actions, as `Keyring::createUsersUsing()` and the rest do, and turn the features on:

```rust
use laravel::auth::UserProvider;
use laravel::db;
use serde_json::Value;
use laravel_keyring::{
    CreatesNewUsers, Input, KeyringConfig, KeyringServiceProvider, PasswordRules,
    ResetsUserPasswords, UpdatesUserPasswords,
};

struct Accounts;

impl CreatesNewUsers<User> for Accounts {
    async fn validate(&self, input: Input) -> laravel::Result<Input> {
        // There's no user yet, so the name and address given count as theirs.
        let given = ["name", "email"].map(|field| input.get(field).and_then(Value::as_str));
        PasswordRules::new().context(given.into_iter().flatten()).check(&input).await?;

        Ok(input)
    }

    async fn create(&self, input: Input) -> laravel::Result<User> {
        let email = input.get("email").and_then(Value::as_str).unwrap_or_default();
        let password = input.get("password").and_then(Value::as_str).unwrap_or_default();
        let hash = laravel::hash::make(password).await?;
        let hash = hash.as_str();

        db::query!("INSERT INTO users (email, password) VALUES ({email}, {hash})").insert().await?;

        Users.find_for_login(email).await?.ok_or_else(|| laravel::Error::msg("the user wasn't saved"))
    }
}

impl ResetsUserPasswords<User> for Accounts {
    async fn reset(&self, user: &User, input: Input) -> laravel::Result<()> {
        let password = PasswordRules::for_user(user).await?.check(&input).await?;

        Users.update_password(user, &laravel::hash::make(password).await?).await
    }
}

impl UpdatesUserPasswords<User> for Accounts {
    async fn update(&self, user: &User, input: Input) -> laravel::Result<()> {
        let password = PasswordRules::for_user(user).await?.check(&input).await?;

        Users.update_password(user, &laravel::hash::make(password).await?).await
    }
}

laravel::Application::configure()
    .with_providers(|providers| {
        providers.add(
            KeyringServiceProvider::<Users>::new()
                .create_users_using(Accounts)
                .reset_user_passwords_using(Accounts)
                .update_user_passwords_using(Accounts)
                .verify_emails(),
        );
    })
    .with_services(|app| {
        app.singleton(|_| async { Ok(Users) });
    })
    .with_auth(|auth, _| {
        auth.session::<Users>();
        laravel_keyring::http::verification_page::<User>(auth);
    })
    .with_config(|config, _| {
        let keyring = config.section_mut::<KeyringConfig>();
        keyring.features.registration = true;
        keyring.features.reset_passwords = true;
        keyring.features.email_verification = true;
        keyring.features.update_passwords = true;
    });
```

`User` and `Users` are your user and provider, as above, with `User` deriving `MustVerifyEmail` and `Users` implementing `mark_email_as_verified()`.

`ResetsUserPasswords::reset()` and `UpdatesUserPasswords::update()` validate the new password and save its hash with your provider's `update_password()`. Keyring checks the current password itself, refuses one bcrypt would cut short, and does everything around the save, as the PHP package does.

`laravel_keyring::PasswordRules` is the PHP package's `PasswordRules::for()`, with the same rules, order and messages, all on `password`, as [Password Rules](protected-changes.md#password-rules) describes them: confirmed, `passwords.min_with_mfa` or `min_without_mfa` characters (8 once the user has a second factor, 15 otherwise and at registration) up to `passwords.max`, not breached when `passwords.uncompromised` asks (in production by default, failing closed with `passwords.refuse_unchecked`), not one of the most common passwords, not made up of `app.name`, `passwords.context` or the user's own words, and within bcrypt's 72 bytes. `PasswordRules::for_user(&user)` reads the user's second factor, and the name and address of their `mail_address()`, which stand in for the PHP package's `name`, username and email attributes. `PasswordRules::new()` is for registration, with `.context([...])` for the name and address given. `check(&input)` returns the password or an `InvalidInput`, and `validate(&input, &mut errors)` adds to errors of your own. `.min(20)` asks for more, as adding `min:20` to the PHP package's `Password` rule does; it only ever raises the minimum, and never under eight. A password bcrypt can't take is refused on a change or a reset before your action runs, with every rule it breaks, as your action would answer it.

`verify_emails()` is for a user type that derives laravel-rust's `MustVerifyEmail`, with a provider that implements `mark_email_as_verified()`. laravel-rust asks such an application to mark its verification page, which a service provider can't do, so `verification_page()` marks Keyring's in `with_auth`. A feature that's on without what it needs stops the application booting, and so does registration that hides who has an account (the default) without email verification.

Reset links are kept in the `password_reset_tokens` table a new Laravel app has, which your migrations create, as a Laravel app's do: `email` (primary), `token` and `created_at`.

The provider adds Keyring's migrations, routes and middleware, its [console commands](#console-commands) and their schedule, and its listeners for its own events, which write the security log and queue the security emails. Run the application's `migrate` command to create the tables. The contract app does this with `keyring-contract-app migrate --force`. Run a queue worker for the emails, or use the `sync` queue connection, and run `schedule:run` every minute for the daily prune.

### Email Changes

Changing the email address starts off, as the PHP package's config starts `Features::emailChanges()`. It runs code of yours that the PHP package does on the model itself: reading the user's address and saving a new one. Give the provider a `ChangesEmails`, as `Keyring::validateEmailChangesUsing()` takes a `ValidatesEmailChanges`, and turn the feature on:

```rust
use laravel::db;
use laravel::validation::InvalidInput;
use laravel_keyring::{ChangesEmails, Input, KeyringConfig, KeyringServiceProvider};

struct ChangeEmail;

impl ChangesEmails<User> for ChangeEmail {
    async fn validate(&self, _user: &User, input: Input) -> laravel::Result<String> {
        // Check the address and return it, lowercased. Don't check whether
        // it's taken: Keyring does, without telling anyone.
        let email = input.get("email").and_then(|email| email.as_str()).unwrap_or_default();
        let email = email.trim().to_lowercase();
        let looks_right = email.split_once('@').is_some_and(|(name, domain)| {
            !name.is_empty() && domain.contains('.') && !email.contains(char::is_whitespace)
        });

        if !looks_right || email.chars().count() > 255 {
            return Err(InvalidInput::new()
                .with("email", "The email field must be a valid email address.")
                .into());
        }

        Ok(email)
    }

    fn email(&self, user: &User) -> String {
        user.email.clone()
    }

    async fn update(&self, user: &User, email: &str, verified: bool) -> laravel::Result<()> {
        // Keyring calls this inside its flow, so the guard lets it through.
        laravel_keyring::protection::guard(&["email"])?;
        let id = user.id;

        if verified {
            let now = laravel::now();
            db::query!("UPDATE users SET email = {email}, email_verified_at = {now} WHERE id = {id}")
                .update()
                .await?;
        } else {
            db::query!("UPDATE users SET email = {email} WHERE id = {id}").update().await?;
        }

        Ok(())
    }
}

laravel::Application::configure()
    .with_providers(|providers| {
        providers.add(KeyringServiceProvider::<Users>::new().change_emails_using(ChangeEmail));
    })
    .with_config(|config, _| {
        config.section_mut::<KeyringConfig>().features.email_changes = true;
    });
```

`update()` is called with `verified` true when a new address has just confirmed, so mark it verified, and false when an undo puts the old address back. `taken()` answers whether another account has an address. By default Keyring asks your provider's `find_for_login()`, which finds users by what they sign in with: if that's a username rather than the address, answer `taken()` yourself, or every address looks free. Answer it too for an account `find_for_login()` doesn't find, such as a soft-deleted one. The flow, its emails, its links and the reserved address are the PHP package's, as [Changing the Email Address](protected-changes.md#changing-the-email-address) describes, and changes are kept in the same `keyring_pending_changes` rows, so a change either side asked for confirms and undoes on the other. `pending_email_change()`, `cancel_email_changes()`, `email_last_changed_at()` and `address_reserved()` are the PHP package's `EmailChanges` and `ReservedAddresses` methods. Check `address_reserved()` in your own code that creates users or changes addresses, as the PHP package's `UnreservedAddress` rule does. A reservation the PHP side made for an address in a script other than Latin, Greek or Cyrillic, such as Chinese or Japanese, isn't found here, nor this side's there, as [the caveats](#caveats) say. An undo finds the account with your provider's `find()`, so a deactivated account that `find()` doesn't load can't be put back, where the PHP package finds it anyway.

A confirmation and an undo each run in one database transaction, which starts by locking the change's row, under Keyring's lock on the user. Write the address in `update()` through the default connection, from the same task (`db::query!` does): that write joins the transaction, so a confirmation that fails after it takes the address back. Laravel for Rust holds an event's listeners until the transaction commits, so what an undo removed is announced (`AuthenticatorRemoved`) after it, each in turn whatever happened to the one before, and a listener that fails can't take the undo back. For one of your own that does run inside a transaction, and so rolls back what it's in when it fails, as in PHP, register it with `listen_at_dispatch`. Don't call `cancel_email_changes()` from `update()` or from a password action: it takes the lock on the user those run under.

With `update_passwords` or `email_changes` on, the password or the address is [protected](protected-changes.md#protected-attributes), with whatever you list in `protected`. laravel-rust has no model events, so call `laravel_keyring::protection::guard(&[...])` with the attributes a save changes wherever you save users: it fails outside Keyring's flows for a protected one. Keyring runs your password and email actions inside its flows, which let them through. For admin tooling, `protection::without_protection(Some(&admin), Some("Support ticket 42"), async { ... })` lets a change through, logged as `protection_bypassed` against the admin first.

### Email Codes and Code Factors of Your Own

Email codes start off, as in the PHP package, where `EmailCode::asExtraStep()` has to be registered. Turn them on with `email_codes`:

```rust
use laravel_keyring::config::EmailCodes;

laravel::Application::configure().with_config(|config, _| {
    config.section_mut::<laravel_keyring::KeyringConfig>().email_codes = Some(EmailCodes {
        length: 6,
        expire_after: std::time::Duration::from_secs(5 * 60),
        ..EmailCodes::as_extra_step()
    });
});
```

The defaults are eight digits, ten minutes and five wrong guesses. Under six digits, or over ten minutes, stops the application booting. As in the PHP package, a code is sent only when the client posts to `/login/challenge/email-code/send` (or `/confirm/email-code/send`), an account is sent three per factor every ten minutes (`limits.codes`, `limits.codes_per`) in each of three buckets (sign ins from unknown browsers, sign ins from browsers that signed in before, and step-ups and enrollments), codes are kept in the cache as keyed hashes, and an emailed code is a step, never a factor: a password and a code are AAL1. See [Email Codes](factors.md#email-codes) for what turning them on means. The code goes out at once, in Keyring's own email with the PHP package's wording, to the user's `mail_address()`. `email_codes.mail_using` builds your own instead, given a `notifications::VerificationCode`, and so does `notifications.verification_code()`, which goes before it (see [Flow Emails](#flow-emails)).

A code factor of your own, such as a text message, is a `CodeFactor` given to the provider, with a sender that implements `SendsCodes`, as a `CodeFactor` subclass's `deliver()` and `newAuthenticator()`:

```rust
use laravel_keyring::KeyringServiceProvider;
use laravel_keyring::codes::{CodeFactor, Input, NewAuthenticator, Recipient, SendsCodes};

struct TextMessage;

impl SendsCodes<User> for TextMessage {
    async fn deliver(&self, _user: &User, to: &Recipient, code: &str) -> laravel::Result<()> {
        let number = to.secret.as_deref().unwrap_or_default();
        laravel::sms::to(number).send(format!("Your sign-in code is {code}")).await?;

        Ok(())
    }

    // Collect the number as the user adds the factor. Validate it here.
    async fn new_authenticator(&self, _user: &User, input: &Input) -> laravel::Result<NewAuthenticator> {
        let phone = input.get("phone").and_then(|phone| phone.as_str()).unwrap_or_default();

        Ok(NewAuthenticator { secret: Some(phone.to_owned()), ..NewAuthenticator::default() })
    }
}

KeyringServiceProvider::<Users>::new()
    .code_factor(CodeFactor::new("sms", "Text message", TextMessage).length(6));
```

It gets the same routes, rules and limits as email codes under its own key, with `length`, `expire_after` and `max_guesses` of its own. It counts as something the user has, so a password and a code are AAL2 and the first one comes with recovery codes, unless `sent_to_an_address()` makes it a step like an emailed code. Unlike an emailed code, such a step goes wherever whoever added it said, so it's guarded as a factor is, as in the PHP package: adding it takes the password where a first second factor would, and one added without it isn't asked for until it's established. `one_per_user()` keeps a user to one. `categories([...])` says what it proves in place of something the user has, as a subclass's own `categories()` (`Category::Knowledge`, `Possession`, `Inherence` or `Address`, from `laravel_keyring::codes`), and `limits(FactorLimits { .. })` gives its answers limits of their own, as a subclass's own `limits()`, in place of `limits.per_ip`, `per_account`, `consecutive` and `consecutive_elsewhere`: each a `Limit::At(n)`, `Limit::Off` for none (never `per_account`), or `Limit::Inherit`, the default, for the config's:

```rust
use laravel_keyring::codes::{Category, CodeFactor, FactorLimits, Limit};

CodeFactor::new("sms", "Text message", TextMessage)
    .categories([Category::Possession])
    // Three answers a minute for an account, at most 20 wrong in a row, and the
    // config's limit on an address.
    .limits(FactorLimits {
        per_account: Limit::At(3),
        consecutive: Limit::At(20),
        ..FactorLimits::default()
    });
```

Its key is lowercase letters, digits and dashes, none of Keyring's own, and classifies it across the whole process.

### Flow Emails

The emails a flow needs, as [Emails a Flow Needs](security-log-and-emails.md#emails-a-flow-needs) lists them, and the reset and verification links are Keyring's own plain-text and HTML emails, with the PHP package's wording and Laravel's for the two links, until you give one of your own. Each has a method on `notifications`, given a closure that takes what the email says and returns the message, where the PHP package takes a class in `Keyring::notifications()`, or `toMailUsing()` on Laravel's `ResetPassword` and `VerifyEmail`:

| Method | Given | What's in it |
|---|---|---|
| `reset_link()` | `ResetLink` | `url`, `token`, `address`, `minutes` (`passwords.expire`), and `user::<User>()` |
| `verification_link()` | `VerificationLink` | `url` (the signed link), `address`, `minutes` (`verification_expire`), and `user::<User>()` |
| `already_registered()` | `AlreadyRegistered` | `login_url`, and `reset_url` while password resets are on |
| `confirm_email_change()` | `ConfirmEmailChange` | `url`, `expires_at` |
| `email_change_notice()` | `EmailChangeNotice` | `email` (the new address, mostly hidden), `revert_url`, `confirm_url` when this address must confirm too, and `contact` |
| `email_address_in_use()` | `EmailAddressInUse` | Nothing |
| `verification_code()` | `VerificationCode` | `code`, `minutes`, `enrolling` and `contact` |

The types are in `laravel_keyring::notifications`, and each one's `message()` is Keyring's own email, to start from:

```rust
use laravel::mail::Message;
use laravel_keyring::KeyringConfig;

laravel::Application::configure().with_config(|config, _| {
    config
        .section_mut::<KeyringConfig>()
        .notifications
        // An email of your own.
        .reset_link(|link| {
            Message::new()
                .subject("Reset your Acme password")
                .text(format!("Reset it within {} minutes: {}", link.minutes, link.url))
        })
        // Keyring's, under a subject of your own.
        .already_registered(|email| email.message().subject("You already have an Acme account"));
});
```

Keyring adds the recipient's address, and a later call replaces an earlier one. The links, the counting, the throttles and what's stored stay as they are. A replacement is always an email on the mail channel, sent when Keyring's would be: the links are queued and the code goes out at once. Only the two links carry the user, as in the PHP package, where the others go to an address with no user. There's no `createUrlUsing()`: to link to a page of your own, use the reset token, and Keyring still checks the link it stores. None of these can be turned off, as a PHP `null` only makes the flow refuse with `MissingNotification`: turn the flow off instead. `notifications.verification_code()` goes before `email_codes.mail_using`, which still works. Each link signs someone in, resets a password or moves an account, so keep it out of your logs: the types' `Debug` leaves the links and the token out.

### Single Sign-On

Turn on `features.sso` and list the providers in `sso.providers`, built with `SsoProvider::oidc`, `google`, `microsoft` or `github`. Its routes are only registered while there's at least one. The [single sign-on docs](sso.md) describe what to register with each provider, its options and how `freshness` works, and those hold here, with the options as fields of `SsoProvider`. What they say of `Keyring::linkRootUsing()` and `FakeIdentityProvider` doesn't: neither is in the crate. `Keyring::sso()->extend()`, `start()` and `complete()` are below. `?remember` on the redirect remembers the sign in it finishes, as the login form's "remember me" does, and "don't ask again on this device" is ticked on the challenge page, once a second factor brings the sign in to AAL2.

```rust
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::{SsoFreshness, SsoProvider};

laravel::Application::configure()
    .with_config(|config, env| {
        let keyring = config.section_mut::<KeyringConfig>();
        keyring.features.sso = true;
        // Linking, with the other sign-in methods.
        keyring.features.manage_authenticators = true;
        keyring.sso.providers = vec![
            SsoProvider::google(
                "google",
                env.get::<String>("GOOGLE_CLIENT_ID").unwrap_or_default(),
                env.get::<String>("GOOGLE_CLIENT_SECRET"),
            ),
            SsoProvider {
                label: Some("Okta".into()),
                freshness: Some(SsoFreshness::RoundTrip),
                ..SsoProvider::oidc(
                    "okta",
                    "https://example.okta.com",
                    env.get::<String>("OKTA_CLIENT_ID").unwrap_or_default(),
                    env.get::<String>("OKTA_CLIENT_SECRET"),
                )
            },
        ];
    });
```

Each provider's redirect URI is `/auth/{name}/callback` on `APP_URL`, such as `https://example.com/auth/google/callback`, whatever host a request names. A provider is checked when a request builds it, as the PHP package's drivers are: one that can't work, an empty `client_id` say, fails its routes with a server error and is left off the login page. The other fields are the PHP package's options: `scopes`, `parameters`, `token_endpoint_auth_method`, `tenant` (Microsoft), `private_endpoints` and `label` (its `name`).

Users link accounts from your settings page, with `manage_authenticators` on: `POST /user/authenticators/sso` `{ "provider", "password" }` answers `{ "enrollment": { "provider", "url" } }` to send them to, and the provider's callback finishes it. The password is needed as for any new factor: when the account has one and no established second factor.

A driver of your own, as `Keyring::sso()->extend()` registers one, implements `sso::IdentityProvider`: `name()` (the name it's configured under), `label()`, `supports_reauthentication()` and `freshness()` (`false` and `Never` unless you say otherwise), `authorization_url()` from the `AuthorizationRequest` Keyring made and keeps in the session, and `identify()` from the callback's query string, returning an `Identity` (`Identity::new(request, name, issuer, subject)`, then whichever of the rest the provider says) or failing with an `SsoFailed`. Keyring puts the provider's name and the request it took from the session on the identity, whatever the driver says, and refuses one with no issuer or subject. Build it on Keyring's own pieces, as [below](#building-on-keyrings-drivers), and follow the [checklist](sso-providers.md#writing-your-own). Register it under a driver name, or one of Keyring's to replace that, and configure providers with it. Whatever else it reads goes in the provider's `options`:

```rust
use laravel_keyring::sso::SsoProvider;

let sso = &mut config.section_mut::<KeyringConfig>().sso;
sso.extend("discord", Discord::new);
sso.providers.push(SsoProvider::custom(
    "discord",
    "discord",
    env.get::<String>("DISCORD_CLIENT_ID").unwrap_or_default(),
    env.get::<String>("DISCORD_CLIENT_SECRET"),
));
```

#### Building on Keyring's Drivers

Keyring's own drivers are built on pieces in `laravel_keyring::sso` that yours can use too, as the PHP package's are on `OAuth2Provider` and `OidcProvider`. A Rust driver keeps one of them rather than extending a class.

For an OAuth 2.0 provider without OpenID Connect, keep an `OAuth2` and implement `IdentityProvider` with it, as the GitHub driver does. `OAuth2::new()` checks the provider's entry as `OAuth2Provider`'s constructor does (`with_auth_methods()` stands in for `allowedAuthMethods()`), and `default_scopes()` and `default_label()` for `defaultScopes()` and `defaultLabel()`. It handles the state, PKCE, the code exchange and client authentication: `authorization_parameters()` and `authorization_url()` build where to send the user, and `tokens()` checks the callback (`check_callback()`), takes its `code()` and exchanges it (`exchange()`). You pass it the endpoints and read who signed in, usually from the provider's API with `read_api()` and `sso::http()`, Keyring's client, which has short timeouts and follows no redirects. This is the [Discord driver](sso-providers.md#discord):

```rust
use laravel_keyring::sso::{
    self, AuthorizationRequest, Identity, IdentityProvider, OAuth2, SsoFailed, SsoFailure,
    SsoProvider,
};
use serde_json::{Map, Value};

pub struct Discord {
    oauth: OAuth2,
}

impl Discord {
    pub fn new(provider: &SsoProvider) -> laravel::Result<Self> {
        Ok(Self {
            oauth: OAuth2::new(provider)?
                .default_scopes(["identify", "email"])
                .default_label("Discord"),
        })
    }
}

impl IdentityProvider for Discord {
    fn name(&self) -> &str {
        self.oauth.name()
    }

    fn label(&self) -> String {
        self.oauth.label()
    }

    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        Ok(self.oauth.authorization_url(
            "https://discord.com/oauth2/authorize",
            self.oauth.authorization_parameters(request),
        ))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        // Checks the callback, then exchanges its code with PKCE.
        let tokens = self
            .oauth
            .tokens("https://discord.com/api/oauth2/token", request, query)
            .await?;

        let user = self
            .oauth
            .read_api(
                sso::http()
                    .get("https://discord.com/api/v10/users/@me")
                    .token(tokens.access_token()),
                "/users/@me",
            )
            .await?;

        // The permanent ID, never the username.
        let Some(id) = user.get("id").and_then(Value::as_str) else {
            return Err(SsoFailed::because(SsoFailure::Unavailable, "Discord named no account.").into());
        };
        let email = user.get("email").and_then(Value::as_str).map(str::to_owned);

        Ok(Identity {
            // "verified", whether Discord has verified it, and only the boolean.
            email_verified: email.is_some() && user.get("verified") == Some(&Value::Bool(true)),
            email,
            ..Identity::new(request, self.name(), "https://discord.com", id)
        })
    }
}
```

Its freshness is `never` and it can't be asked for a new sign in, as for `OAuth2Provider`, since `IdentityProvider`'s defaults say so. `read_api()` turns a failed request, an error status or an answer that isn't JSON into `SsoFailure::Unavailable`, naming only what you pass it, so keep the token out of that.

For an OpenID Connect provider, keep an `Oidc` and implement `OpenIdConnect`. `Oidc::new()` checks the entry as `OidcProvider`'s constructor does, and on its own it's the `oidc` driver, with `default_scopes()`, `default_label()` and `default_freshness()`. `OpenIdConnect`'s methods are `OidcProvider`'s override points, each doing what Keyring does unless you say otherwise: `trusts_discovered_issuer()`, `accepts_issuer_parameter()`, `accepted_issuer()`, `trusts_key()`, `takes_claims_parameter()`, `reauthentication_parameters()`, `auth_method()`, `email_verified()` and `identity_from()`. Anything that implements it is an `IdentityProvider`. Where a PHP override calls `parent::`, call Keyring's step in `sso::oidc` (`oidc::identity_from()`, `oidc::verify()`, `oidc::authorization_url()` and the rest). `Google`, `Microsoft` and `GitHub` are public too, so the [Workspace driver](sso.md#custom-drivers) builds on Google's, passing on each hook Google changes:

```rust
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::{
    AuthorizationRequest, Google, Identity, Oidc, OpenIdConnect, SsoFailed, SsoFailure, Tokens,
    oidc,
};
use serde_json::{Map, Value};

struct Workspace {
    google: Google,
    domain: String,
}

impl OpenIdConnect for Workspace {
    fn oidc(&self) -> &Oidc {
        self.google.oidc()
    }

    // What Google changes, passed on.
    fn accepted_issuer(&self, claims: &Map<String, Value>, discovered: &str) -> Option<String> {
        self.google.accepted_issuer(claims, discovered)
    }

    fn takes_claims_parameter(&self, discovery: &Map<String, Value>) -> bool {
        self.google.takes_claims_parameter(discovery)
    }

    fn reauthentication_parameters(&self, max_age: i64) -> Vec<(String, String)> {
        self.google.reauthentication_parameters(max_age)
    }

    async fn identity_from(
        &self,
        request: &AuthorizationRequest,
        tokens: &Tokens,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        // parent::identityFrom(): the ID token, once it's passed every check.
        let identity = oidc::identity_from(self, request, tokens, query).await?;

        if identity.claims.get("hd").and_then(Value::as_str) != Some(self.domain.as_str()) {
            return Err(SsoFailed::because(
                SsoFailure::InvalidToken,
                format!("[{}] signed in an account outside the workspace.", self.oidc().name()),
            )
            .into());
        }

        Ok(identity)
    }
}

laravel::Application::configure().with_config(|config, _| {
    let sso = &mut config.section_mut::<KeyringConfig>().sso;

    sso.extend("workspace", |provider| {
        Ok(Workspace {
            google: Google::new(provider)?,
            domain: provider.options.get("domain").and_then(Value::as_str).unwrap_or_default().to_owned(),
        })
    });

    // The oidc driver, asking for less.
    sso.extend("okta", |provider| Ok(Oidc::new(provider)?.default_scopes(["openid", "email"])));
});
```

A driver that keeps `Google` or `Microsoft` inherits none of its hooks, where a PHP subclass inherits every override: each one you don't write is Keyring's default, not that driver's. So pass on every hook the driver changes. For `Google` that's `accepted_issuer()`, `takes_claims_parameter()` and `reauthentication_parameters()`, as above. For `Microsoft` it's `trusts_discovered_issuer()`, `accepts_issuer_parameter()`, `accepted_issuer()`, `trusts_key()`, `reauthentication_parameters()`, `email_verified()` and `identity_from()`. Most fail closed when they're forgotten, but two don't, so never leave them out: without `trusts_key()`, any key Microsoft publishes is believed for any tenant on the `common` and `organizations` endpoints, and without `email_verified()`, Keyring goes by an `email_verified` claim rather than `xms_edov`. Pass on `identity_from()` by calling `oidc::identity_from(self, ...)` and then refusing a request with `max_age` whose token has no `auth_time`, as Microsoft's does: calling `self.microsoft.identity_from()` checks the token with Microsoft's hooks rather than yours.

Microsoft's keys are filtered one at a time with `trusts_key()`, where its PHP driver overrides `signedByOneOf()`. The callback's checks, the authorization parameters, the exchange and the private-address guard (`checkCallback()`, `authorizationParameters()`, `exchange()`, `tokens()`, `mayFetch()` and `endpointIn()` in PHP) have no hook: a driver that changes them implements `IdentityProvider` itself, calling the rest of `sso::oidc`'s steps. ID tokens are checked with `oidc::verify()`, as the PHP package's `SignedToken` isn't public here. `oidc::userinfo(&driver, access_token, subject)` reads the discovered userinfo endpoint, behind the private-address guard, and refuses an answer about another subject. The PHP package has no counterpart, so a PHP subclass makes that request itself. `is_secure()`, `is_local()`, `same_host()` and `is_inward()` are the address checks Keyring makes, for the requests your driver makes itself.

#### Your Own Routes for Single Sign-On

`sso::start()` and `sso::complete()` send users to a provider and take them back at routes of your own, as `Keyring::sso()->start()` and `complete()` do, to [sign people up with a provider](sso.md#signing-up-with-a-provider), say. Give the request a purpose other than `login`, `link` or `confirm` (those are refused), build the URL the provider sends users back to with `sso::redirect_uri()`, from `APP_URL` as Keyring's own callback is, never with `laravel::url::to()`, which goes by the request's host, and check the purpose when the identity comes back. `sso::link_new_account(&user, &identity)` links the provider's account to a user you just created with it, as the PHP example's `authenticators()->create()` does, stored under `sso::credential_id()` (`SingleSignOn::credentialId()`) so Keyring's own button signs them in, and dispatching `AuthenticatorAdded`. It refuses a user who already has any sign-in method, a password included, since it skips the password and the freeze adding one asks for, and an account someone already linked.

`laravel_keyring::sign_in` signs people in from those routes, as `Keyring::attempt()` and `SignIn::as()` do. `sign_in::attempt(&auth, &session, &request, SignInWith::Sso { identity, remember })` signs in whoever linked the account, through Keyring's pipeline, so the policy, risk and a second factor apply as at Keyring's own callback, and answers as that would (signed in, the `202` challenge, or a refusal as a `422` error). `SignInWith::Password` and `SignInWith::Passkey` take what the request sent, as `POST /login` and `POST /login/passkey` do. `sign_in::as_user(&auth, &session, &request, &user, &[Verified::authenticator(link)], remember)` signs in a new account with what creating it proved, as `SignIn::as($request, $user, [Verification::of($link)])`. The sign up counts as a fresh verification, so the new user can set a password or add a passkey straight away. Both finish as Keyring's own sign ins do: the session's record, the device, "remember me", the security log and the new device email. The PHP example translates like this:

```rust
use laravel::auth::Auth;
use laravel::http::{IntoResponse, Redirect, Request, Response};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use laravel_keyring::http::wants_json;
use laravel_keyring::sign_in::{self, SignInWith, Verified};
use laravel_keyring::sso::{self, SsoFailed, StartOptions};

// GET /sign-up/google, for guests.
async fn sign_up_with_google(session: Session) -> laravel::Result<Response> {
    let url = sso::start(&session, "google", "sign-up", &sso::redirect_uri("/sign-up/google/callback"), StartOptions::default()).await?;

    Ok(Redirect::to(url).into_response())
}

// GET /sign-up/google/callback, for guests. List it in `sessions.block`, as `->block()`.
async fn signed_up_with_google(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    let identity = match sso::complete(&session, &request, "google").await {
        Ok(identity) => identity,
        Err(error) if error.downcast_ref::<SsoFailed>().is_some() => {
            let errors = InvalidInput::new().with("email", "We couldn't sign you up with Google.");
            return Ok(Redirect::to("/register").with_errors(&errors).into_response());
        }
        Err(error) => return Err(error),
    };

    if identity.request.purpose != "sign-up" {
        return Err(laravel::abort(404));
    }

    // Someone who already signed up: an ordinary sign in. A refusal goes to
    // the login page, as Keyring's own callback sends it: back would be
    // Google.
    if sso::linked(&identity).await?.is_some() {
        let signed_in = sign_in::attempt(&auth, &session, &request, SignInWith::Sso { identity, remember: false }).await;

        return to_login(&request, signed_in);
    }

    let email = identity.email.as_deref().map(|email| email.trim().to_lowercase());

    // Google only vouches for who owns a Gmail address, or one in a Google
    // Workspace domain (the "hd" claim). Any other address was verified
    // once, when the Google account was made, and may have changed hands
    // since.
    let workspace = identity.claims.get("hd").and_then(|hd| hd.as_str()).is_some_and(|hd| !hd.is_empty());
    let vouched = identity.email_verified && email.as_deref().is_some_and(|email| email.ends_with("@gmail.com") || workspace);

    let Some(email) = email.filter(|_| vouched) else {
        let errors = InvalidInput::new().with("email", "Sign up with your email address, then link Google from your settings.");
        return Ok(Redirect::to("/register").with_errors(&errors).into_response());
    };

    if address_taken(&email).await? {
        let errors = InvalidInput::new().with("email", "Sign up with your email address, then link Google from your settings.");
        return Ok(Redirect::to("/register").with_errors(&errors).into_response());
    }

    // Your own: a user with this address, verified, and no password.
    let user = create_user_without_password(&identity, &email).await?;
    let link = sso::link_new_account(&user, &identity).await?;

    // The account didn't exist until this request, so this sign in counts
    // as fresh: long enough to choose a password or add a passkey.
    let signed_in = sign_in::as_user(&auth, &session, &request, &user, &[Verified::authenticator(link)], false).await;

    to_login(&request, signed_in.map(|_| Redirect::to("/settings/security").into_response()))
}

// A sign in Keyring refused, as the PHP example catches its
// ValidationException: to the login page with the errors, or the 422 for
// JSON.
fn to_login(request: &Request, answer: laravel::Result<Response>) -> laravel::Result<Response> {
    match answer {
        Err(error) if !wants_json(request) => match error.downcast_ref::<InvalidInput>() {
            Some(errors) => Ok(Redirect::to("/login").with_errors(errors).into_response()),
            None => Err(error),
        },
        answer => answer,
    }
}
```

The [PHP example's notes](sso.md#signing-up-with-a-provider) hold here too. `address_taken()` and `create_user_without_password()` are yours: check the address as registration does, counting `laravel_keyring::address_reserved()` too. The PHP example creates the user and the link in one transaction; here, delete the user you just created if `link_new_account()` fails, so nobody is left with an account they can't sign in to. Only a new account goes through `as_user()`, which asks neither the policy nor risk, so never call it for an existing one. Put the routes behind laravel-rust's `RedirectIfAuthenticated`, as the PHP example puts them behind `guest`: `attempt()` sends a browser someone is signed in on `home`, as Keyring's own routes do, and `as_user()` refuses one that's impersonating someone with a `403`, as Keyring's routes do. The PHP example limits its callback with `throttle:keyring-login-options`, as each call may create an account. The crate has no named limiter to give a route of yours, so put a rate limit of your own on the callback with `laravel::rate_limit`. `remember` is "remember me", which the PHP package reads from the request: keep it with the request's data in `StartOptions` and read it back from `identity.request.data`, as Keyring's own redirect does with `?remember`.

### Impersonation

Turn on `features.impersonation` and say who may sign in as whom, given the impersonator and then the user. Until you do, nobody may. The [impersonation docs](impersonation.md) describe how it works, and they hold here, with the settings as fields of `KeyringConfig::impersonation`, apart from `Keyring::impersonator()`, which the crate doesn't have (`impersonation::banner()` names who).

```rust
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};

laravel::Application::configure()
    .with_providers(|providers| {
        providers.add(
            KeyringServiceProvider::<Users>::new()
                .allow_impersonation_when(|impersonator: &User, user: &User| impersonator.is_admin && !user.is_admin),
        );
    })
    .with_config(|config, _| {
        config.section_mut::<KeyringConfig>().features.impersonation = true;
    });
```

The closure runs on every request of a running impersonation, so decide from its two arguments alone. When it needs to look something up, implement `laravel_keyring::AuthorizesImpersonation` instead: an error then counts as a no while it runs, and is a server error before it starts.

Starting needs AAL2 and two factors proved in the last 15 minutes, as the PHP package's default `impersonation.middleware`. For an application that only signs in with a password, set `impersonation.requires_aal2` to `false`, and `impersonation.fresh_for` to `None` to ask for nothing more. They're two settings rather than a list of middleware, as laravel-rust has no middleware names (`keyring:aal2`) for a config list to hold: `requires_aal2` asks what `RequireAssurance::aal2()` asks. A banner reads `laravel_keyring::impersonation::banner(&session)`, and `impersonation::allows(&impersonator, &user)` says whether to show a button. Put `laravel_keyring::http::RefuseWhileImpersonating` on routes of your own that only the user should use, as `keyring.not-impersonating`.

Routes of your own start and stop one with `impersonation::impersonate()` and `stop_impersonating()`, as [From Your Own Code](impersonation.md#from-your-own-code) describes `Keyring::impersonate()` and `stopImpersonating()`:

```rust
use laravel::auth::Auth;
use laravel::http::{IntoResponse, Redirect, Request, Response};
use laravel::session::Session;
use laravel_keyring::impersonation::{self, ImpersonationStart};

async fn start(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    let user = find_user(&request).await?;

    // Fails with ImpersonationRefused, a 403, whose reason() says why.
    match impersonation::impersonate(&auth, &session, &request, &user).await? {
        ImpersonationStart::Started => Ok(Redirect::to("/dashboard").into_response()),
        // The step-up first: the confirm page, or enroll-first.
        ImpersonationStart::StepUp(answer) => Ok(answer),
    }
}

async fn stop(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Redirect> {
    if !impersonation::active(&session) {
        return Ok(Redirect::to("/admin/users")); // back already: a second stop, from a stale tab say
    }

    // None when it signed out instead.
    let impersonator = impersonation::stop_impersonating(&auth, &session, &request).await?;

    Ok(Redirect::to(if impersonator.is_none() { "/login" } else { "/admin/users" }))
}
```

Put the start on a `POST` in the `web` group, behind `RefuseWhileImpersonating`, as Keyring's route refuses a second impersonation. Keyring's session lock only covers its own routes, so list the start route in `sessions.block`, as `->block()` would, so two starts sent at once take turns. `impersonate()` asks what Keyring's route asks first (`impersonation.requires_aal2` and `fresh_for`), and returns `ImpersonationStart::StepUp` with the answer to send (the `423` naming the confirm page, or `enroll-first`) without starting anything. A start, from your route or Keyring's, from a session an impersonation that hasn't ended already started from (a copy of the session from before it) is refused as `impersonating`, and that impersonation ends. Send `Clear-Site-Data: "cache", "storage"` yourself, as Keyring's routes do. `impersonation::refusal(&impersonator, &user)` says why one may not impersonate another, an `ImpersonationRefusal` (`Myself` is the PHP package's `Self`), or `None` when they may.

Someone's name, in the banner and the user's sessions list, is their `mail_address()`'s display name, or the address itself without one, standing in for the PHP package's `name` attribute and username. Your application's own session data carries over as the browser changes hands, both ways, as the PHP package's does: Keyring only forgets its own keys, the password confirmation and the intended URL. Look up roles and "is admin" flags from the signed-in user rather than keeping them in the session.

### Risk Signals

Risk signals look for what makes a sign in or a session suspicious, as [Risk](risk.md) describes. Pick them in `risk.signals`, which starts empty, as an application without the published provider has none. Each is a struct whose fields are its options, with the PHP package's defaults:

```rust
use std::sync::Arc;
use std::time::Duration;
use laravel_keyring::location::HeaderLocator;
use laravel_keyring::risk::signals::{InactiveAccount, NewCountry, NewDevice, RepeatedFactorFailures, SessionFingerprintChanged, SuccessAfterFailures};

laravel::Application::configure()
    .with_config(|config, _| {
        let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
        // NewCountry and ImpossibleTravel need a locator. Only trust these
        // headers when every request comes through Cloudflare.
        keyring.devices.locator = Some(Arc::new(HeaderLocator::cloudflare()));
        keyring.risk.signals = vec![
            Arc::new(SessionFingerprintChanged::default()),
            Arc::new(RepeatedFactorFailures { threshold: 3, ..Default::default() }),
            Arc::new(SuccessAfterFailures::default()),
            Arc::new(NewDevice::default()),
            Arc::new(InactiveAccount { after: Duration::from_secs(180 * 24 * 60 * 60), ..Default::default() }),
            Arc::new(NewCountry::default()),
        ];
    });
```

> [!WARNING]
> Anyone can send the headers `HeaderLocator::cloudflare()` reads. Only use it when every request reaches your application through Cloudflare and the origin can't be reached directly. `CF-IPCountry` is always sent, but the city, region and coordinates only come with Cloudflare's "Add visitor location headers" Managed Transform turned on, so `ImpossibleTravel` finds nothing without it.

Keyring's own response answers by level, as in the PHP package. `risk.respond` replaces it with a function of the `Risk` and the `Checkpoint`:

```rust
use std::time::Duration;
use laravel_keyring::risk::{Action, Checkpoint, Level};

keyring.risk.respond = Some(|risk, at| match (risk.level, at) {
    (Level::Low, _) => Action::allow(),
    (_, Checkpoint::Request) => Action::reauthenticate().notify(),
    (Level::Critical, _) => Action::deny().lock_for(Duration::from_secs(60 * 60)).notify(),
    _ => Action::step_up().notify(),
});
```

A signal of your own implements `laravel_keyring::risk::Signal`. `assess()` gets the `Assessment`, with the request, the user as your type (`assessment.user::<User>()`), the attempt at sign in, the session on a request, and `location()`, and returns a `Finding` or `None`. Its `score` is a `u32`:

```rust
use laravel_keyring::risk::{Assessing, Assessment, Finding, Signal};

#[derive(Debug)]
struct CountryRules {
    blocked: Vec<String>,
}

impl Signal for CountryRules {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let country = assessment.location().await
                .and_then(|location| location.get("country")?.as_str().map(str::to_owned));

            Ok(country.filter(|country| self.blocked.contains(country)).map(|country| {
                Finding::new("country_not_allowed", 90, format!("Signing in from a country that isn't allowed ({country})."))
            }))
        })
    }
}
```

Add it with the others, as `Arc::new(CountryRules { blocked: vec!["XX".into()] })`. A signal runs at sign in unless `checkpoints()` returns `&[Checkpoint::Request]`, which runs it on every signed-in request, so keep those cheap. `laravel_keyring::unlock(&user)` lifts a risk lock and starts the account's sign-in limits over, as `Keyring::unlock($user)`; a password reset does too. `laravel_keyring::unlock_factor(&user, "totp")` is its `unlock($user, $factor)` form, which starts one factor's limits over and leaves the risk lock.

### Policies and the Pipeline

The [policy](policies.md) is `KeyringConfig::policy`, one requirement for everybody. To decide for each user and attempt, as `Keyring::require()` takes a closure, give the provider one. It gets the user as your type and a `laravel_keyring::policy::Attempt`, with `purpose`, `verifications`, `remember`, `risk` (the `Risk` the signals found at sign in, or `None`), `step_up`, `device()` (the browser's `Device`, whose `is_trusted()` is "don't ask again on this device", or `None`, as for one signed out meanwhile) and `is_new_device()`. The closure is synchronous, as the PHP package's is: what it can look at is loaded before it's asked:

```rust
use laravel_keyring::policy::{Attempt, Device};
use laravel_keyring::{KeyringServiceProvider, Requirement};

KeyringServiceProvider::<Users>::new().policy(|user: &User, attempt: &Attempt| {
    if user.is_admin {
        Requirement::aal2().phishing_resistant()
    } else if attempt.device().is_some_and(Device::is_trusted) {
        Requirement::aal1()
    } else if attempt.risk.as_ref().is_some_and(|risk| risk.is_elevated()) {
        Requirement::aal2()
    } else {
        Requirement::aal2().if_enrolled()
    }
})
```

It's asked when the PHP package asks it: after every factor in a sign in, once the proof is right, with what the attempt has proved so far (the challenge page offers what the last answer decided, and doesn't ask again), when a user removes an authenticator (with no device and no risk), and twice for a fresh verification, about this browser and about one nothing is known of, the stricter answer standing. Trusted devices do nothing until it reads them, as in the PHP package. `laravel_keyring::policy::ask(&user, &attempt)` is `Keyring::policy()`.

Change the steps a verification runs through with the provider's `pipeline()`, as `Keyring::pipeline()`. A step implements `laravel_keyring::pipeline::Step`, gets the `Context` (the request, the factor, the attempt as the policy sees it, and the requirement once `DetermineRequirement` has run), and returns `Flow::Next` or `Flow::Fail`, which refuses the verification as a wrong proof would be:

```rust
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};

#[derive(Debug)]
struct RefuseGuestNetwork;

impl Step for RefuseGuestNetwork {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            let guest = context.request.header("x-network") == Some("guest");

            Ok(if guest { Flow::Fail } else { Flow::Next })
        })
    }
}

KeyringServiceProvider::<Users>::new()
    .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseGuestNetwork))
```

`before()`, `after()`, `replace()` and `remove()` take a step's name: Keyring's are constants in `pipeline` (`RESOLVE_DEVICE`, `ASSESS_RISK` and the rest), and yours is its type's own name without its path (`RefuseGuestNetwork`) unless `name()` says otherwise. Every verification runs the steps, a sign in's first factor, each answer on the challenge page and each confirm, so a step that should act once per sign in says so itself. One that replaces `ASSESS_RISK` does what Keyring's does: runs once per sign in, runs the signals on `Assessment::of_step()`, which brings the attempt and the device, carries out the answer with `risk::enforce()`, and sets `risk` and `step_up` on the attempt for the policy, before `DETERMINE_REQUIREMENT` (set after it, `step_up` only counts from the next answer on):

```rust
use laravel_keyring::events::Purpose;
use laravel_keyring::risk::{self, Assessment, Checkpoint};

#[derive(Debug)]
struct StrictRisk;

impl Step for StrictRisk {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if context.attempt.purpose != Purpose::Login || context.attempt.risk.is_some() {
                return Ok(Flow::Next);
            }

            let config = laravel::config().section::<KeyringConfig>().clone();
            let found = risk::assess(&Assessment::of_step(context, &config)).await?;
            let user = context.user::<User>().expect("the application's user").clone();
            let action = risk::enforce::<Users>(&user, &found, Checkpoint::Login).await?;

            context.attempt.step_up = action.step_up || !found.findings.is_empty();
            context.attempt.risk = Some(found);

            Ok(if action.deny { Flow::Fail } else { Flow::Next })
        })
    }
}

KeyringServiceProvider::<Users>::new()
    .pipeline(|steps| steps.replace(pipeline::ASSESS_RISK, StrictRisk))
```

One that replaces `RESOLVE_DEVICE` notes the device with `context.attempt.resolve_device()`, as the PHP package's `Attempt::resolveDevice()`, looking it up with `policy::find_device(request, &user)` or its own way: until a device is resolved, neither the policy nor the `NewDevice` signal calls a browser new. `Context::new()` makes a context to test a step of your own with. Steps of your own run between `VerifyFactor` and `CompleteAttempt`: Keyring's checks before the proof and its sign in after are fixed places in its code, so a step placed before or after them, a mandatory step replaced or removed, or a name that isn't there stops the application booting. `steps.dangerously_replace()` and `dangerously_remove()` change `ENSURE_NOT_RISK_LOCKED` and `DETERMINE_REQUIREMENT` anyway, as the PHP package's do, with a warning at boot, and `pipeline::dangerously_changed_steps()` lists them; `EnsureNotThrottled`, `VerifyFactor` and `CompleteAttempt` can't be changed even so. A step can't answer with a lockout.

### The Two User Types

The PHP package writes a user's type in two places, and the crate has a setting for each:

| Setting | Column | What the PHP package writes | Default |
|---|---|---|---|
| `authenticatable_type` | `keyring_authenticators.authenticatable_type`, `keyring_failure_counts.authenticatable_type`, `keyring_devices.authenticatable_type` | The user model's morph class, such as `App\Models\User`, or its morph map alias | `App\Models\User` |
| `session_user_type` (`KEYRING_SESSION_USER_TYPE`) | `keyring_sessions.user_type` | The connection and table the user's ID is unique in, as `connection:table`, such as `pgsql:users` | `DB_CONNECTION:users`, or `postgres:users` when `DB_CONNECTION` is unset |

When the two share a database, set both to what the PHP side writes. A sign in with authenticators stored under any other `authenticatable_type` fails with a server error that names both types, rather than signing in on the password alone. So an application supports one user type.

### Middleware

In the `web` group, the provider puts `BlockSession` and `EndUnsavedSignIns` just ahead of `StartSession`, and `AuthenticateSession` and `RequirePasswordChange` at the end, unless `sessions.middleware` is off, when adding those two is yours. Keyring's routes are in the `web` group, so they get the session, cookies and CSRF check.

If your application replaces `StartSession` with a session middleware of its own, the provider has nothing to replace, so it doesn't add the first two. Add `BlockSession` and `EndUnsavedSignIns` yourself, in the `web` group, just ahead of your session middleware. `AuthenticateSession` and `RequirePasswordChange` are still added at the end.

`AuthenticateSession` tells a sign in made by laravel-rust's remember cookie from one the application made by the session ID changing as it asks for the user. That only works while it's the first thing in the request to ask for the user, so keep any middleware that loads the user after it.

### Your Own Routes

Routes of your own that need a recent verification use `RequireFreshVerification`. It asks for a verification from the last 15 minutes:

```rust
use laravel::routing::Router;
use laravel_keyring::http::RequireFreshVerification;

fn account(route: &mut Router) {
    route
        .middleware(RequireFreshVerification::<Users>::new())
        .group(|route| {
            route.delete("/account", delete_account);
        });
}

laravel::Application::configure()
    .with_routing(|routing, _| {
        routing.web(account);
    });
```

`delete_account` is your handler. `RequireFreshVerification::<Users>::within(duration)` gives a route a window of its own. A JSON request that's too old gets a `423` naming the confirm page, and any other request is redirected there. Put these routes in the `web` group, after the session has started. Without a session the middleware is a server error, not a way past it.

Routes that need an [assurance level](step-up.md#raising-assurance) use `RequireAssurance`, as `keyring:aal2`: `RequireAssurance::<Users>::aal2()`, or `aal1()` and `aal3()`, with `.device_bound()` for `keyring:aal2,device-bound` and `.phishing_resistant()` for `keyring:aal2,phishing-resistant`. A session short of it is sent to confirm as above, a user without the authenticators for it gets the `403` `enroll-first`, and a guest is turned away as laravel-rust's `Authenticated` turns one away. The confirm asks for the whole level afresh, where the PHP package's builds on what still counts toward it. `aal1()` doesn't take a recovery code alone, where the PHP package's `keyring:aal1` does: a code stands in for a lost factor beside another one.

### A Settings Page

Keyring has no route that lists a user's sign-in methods, as the PHP package hasn't: a settings page reads them on the server. `laravel_keyring::sign_in_methods(&user)` gives what the PHP package's `$user->keyring` gives such a page, as a `SignInMethods` that serializes with camelCase keys:

| Field | |
|---|---|
| `authenticators` | The user's authenticators, the password left out, each as the authenticator routes present one (`factor`, `id`, `name`, `createdAt`, `lastUsedAt`, and `remaining`, `replace`, `hint`, `provider` or `email` where the factor has them), with `isDefault`, and `frozen` when the [freeze](authenticators.md#frozen-sign-in-methods) holds it. |
| `enrollable` | The keys of the factors the user can add, such as `passkey` and `totp`. Recovery codes only once the account has a factor for them to stand in for, as the PHP package's `hasFactorToRecover()`. |
| `password_to_add` | The keys of those that take the current password to add (see [The Password for a First Second Factor](authenticators.md#the-password-for-a-first-second-factor)). |
| `frozen` | The freeze's `reason`, `until` (ISO 8601) and `message`, or `None`. |
| `has_second_factor` | Whether the account has a second factor. Recovery codes and emailed codes don't count. |

```rust
use laravel::auth::Authenticated;
use laravel::inertia::{self, Page, props};

async fn security(user: Authenticated<User>) -> laravel::Result<Page> {
    let methods = laravel_keyring::sign_in_methods(&*user).await?;

    Ok(inertia::render("settings/security", props! { methods => serde_json::to_value(methods)? }))
}
```

The user type implements `ReceivesMail`, as Keyring's does: an emailed code's `hint` masks its address. The page then makes its changes with the `@keyringjs/keyring` helpers. The [starter kit](../rust/starter-kit/README.md) has one.

### Requiring a Second Factor

`RequireEnrollment` is the PHP package's `keyring.enrolled`: it sends a signed-in user who hasn't set up a second factor to `enrollment_url` before they go any further. Append it to the `web` group to require one from everyone, and point `enrollment_url` at your page for adding one:

```rust
use laravel_keyring::KeyringConfig;
use laravel_keyring::http::RequireEnrollment;

laravel::Application::configure()
    .with_config(|config, _| {
        let keyring = config.section_mut::<KeyringConfig>();
        keyring.enrollment_url = Some("/settings/security".to_owned());
    })
    .with_middleware(|middleware, _| {
        middleware.web(|web| {
            web.append(RequireEnrollment::<Users>::new());
        });
    });
```

Your `with_middleware` runs after the provider's, so it lands after `AuthenticateSession`. It also works on a route or a group of your own, as `RequireFreshVerification` does, but unlike it, a request without a session (outside the `web` group) goes straight through rather than failing, so keep it in the `web` group. Give one route one `RequireEnrollment`: a route under two with different requirements sends a user who meets the first but not the second to enroll for the second, and the page saved for them only asks for that one. A `RequireAssurance` on a route under `RequireEnrollment` isn't added to what the page is saved with, as the PHP package's `keyring.enrolled` adds the route's `keyring:aal2`, since laravel-rust doesn't let a middleware see the route's other middleware: a user who enrolls enough for `RequireEnrollment` alone is handed the page, and `RequireAssurance` sends them to enroll again for its own requirement, saving the page with it. `RequireEnrollment::<Users>::requiring(Requirement::aal3())` asks for an attested key that stays on its device, and `Requirement::aal2().device_bound()` for any key that does, as `keyring.enrolled:aal3` and `keyring.enrolled:aal2,device-bound`.

A JSON request gets the `403` `{ "status": "enroll-first", "message", "redirect" }`, with `enrollment_url` as it's set, and a page visit is sent there with the `enroll-first` status, or gets a `403` without one. Recovery codes and email codes don't count. Guests go through, for the route's own `auth`, and so does a browser impersonating someone. So do Keyring's routes for adding a sign-in method, confirming, sessions and devices, email changes, single sign-on and impersonation, signing out, email verification, changing the password and the `enrollment_url` page. Name anything else your enrollment page calls in `enrollment_except`, as paths.

As in the PHP package, the page a browser navigated to is remembered, with what it needed, and once the user adds a sign-in method that meets it, the `authenticator-added` answer carries it as `continue`. See [Carrying On Afterwards](policies.md#carrying-on-afterwards).

Who may add a sign-in method at all is Keyring's rule unless you say otherwise: a user type that derives `MustVerifyEmail` verifies its address first, and with `features.registration` on, adding one without `verify_emails()` and `features.email_verification` is a server error saying what to change. If you prove addresses another way, give the provider `allow_enrollment_when()`, as `Keyring::allowEnrollmentWhen()`:

```rust
KeyringServiceProvider::<Users>::new()
    .allow_enrollment_when(|user: &User| user.approved_at.is_some());
```

An admin without a second factor can still impersonate someone, if your `allow_impersonation_when()` lets them, since starting asks for two factors only as `impersonation.requires_aal2` says and `RequireEnrollment` doesn't stand in front of Keyring's `POST /impersonate/{user}` (a route of your own that calls `impersonate()` is behind it, if it's in a group `RequireEnrollment` is on). If you require a second factor of admins, check it in `allow_impersonation_when()`.

### Events

Keyring's events are in `laravel_keyring::events`. Those about a user are generic over your user type, so a listener names it:

```rust
use laravel::event::Event;
use laravel_keyring::events::Authenticated;

async fn note_sign_in(event: Event<Authenticated<User>>) {
    // event.user, event.attempt.factors(), event.device
}

laravel::Application::configure()
    .with_events(|events, _| {
        events.listen(note_sign_in);
    });
```

They carry plain values where the PHP package's carry models, and never the request: `FactorFailed` has the `username` that was typed instead. The [crate's README](../rust/laravel-keyring/README.md#whats-ported) lists which are dispatched so far.

### Console Commands

The provider registers Keyring's commands with your application's console, under the PHP package's names:

| Command | |
|---|---|
| `keyring:prune` | Deletes old devices, ended email changes, old security log entries, sign-in changes that freeze nothing, ended sessions nothing is left to announce for, and password holds lifted over a year ago. |
| `keyring:sweep` | Ends sessions that timed out with no request to end them, and announces again any ended session whose announcement was lost. |
| `keyring:sign-out {user}` | Signs one user out of every session, by ID or username (`--id` for an ID alone). `--all` signs everyone out, asking first unless `--force`. |
| `keyring:import fortify` | Copies Fortify's two-factor columns, and laravel/passkeys' passkeys, into Keyring's authenticators, with `--dry-run`, `--unconfirmed`, `--fortify-confirm=on\|off` and `--table` (the user provider's table, as `session_user_type` names it, by default). |
| `keyring:install` | Checks `--factor` and `--feature` and prints the `with_config` that turns them on, with what's left to do. With an authenticator app, passkeys or security keys it also sets `enrollment_url` and prints the `with_middleware` that adds `RequireEnrollment`, unless `--optional-second-factor`. |

`keyring:prune` runs every day at `prune_at`, and `keyring:sweep` every `sessions.sweep_every` once it's set, through laravel-rust's scheduler, so run your application's `schedule:run` every minute, or `schedule:work` locally:

```rust
laravel::Application::configure().with_config(|config, _| {
    let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();
    keyring.sessions.sweep_every = Some(std::time::Duration::from_secs(5 * 60));
});
```

`import` can't read Fortify's config, so pass `--fortify-confirm=on` or `off` when some users never confirmed their secret. Passkeys are imported as the PHP package imports them, and one this crate can't check, an Ed25519 key say, is still imported and listed as refused at sign in, with the PHP package's warnings naming `KeyringConfig` where they say `config/keyring.php`. The `passkeys` table is left as it is. `sign-out` warns when the default cache store is `memory`: its locks don't keep the web server's requests out, so use a store every process shares. With `sweep_every` set, every session that ends is announced at least once; without it, one whose listener failed stays unannounced. `install` publishes nothing: the migrations come with the provider, and the config, the provider and the actions are your own code.

## Settings

Keyring's settings are a `KeyringConfig` section, set in `with_config` as above. There's no `config/keyring.php` here, and no setting for a policy closure. Which of Keyring's factors there are comes from `factors`, and further ones from `email_codes`, `webauthn.security_keys`, `webauthn.keys` and the provider's `code_factor()`, `primary_factor()` and `second_factor()`. The crate reads four environment variables of its own: `KEYRING_HOME`, `KEYRING_SESSION_USER_TYPE`, `KEYRING_SESSION_DRIVER` and `KEYRING_WEBAUTHN_RP_ID`. It also reads `APP_URL` and `DB_CONNECTION`.

| Setting | Default | Notes |
|---|---|---|
| `home` (`KEYRING_HOME`) | `/dashboard` | Where a sign in sends the user. |
| `username` | `email` | The field the login form sends the username in. |
| `guard` | `web` | Recorded with each session. |
| `authenticatable_type` | `App\Models\User` | See [The Two User Types](#the-two-user-types). |
| `session_user_type` | `DB_CONNECTION:users` | See [The Two User Types](#the-two-user-types). |
| `timebox` | 500 ms | The least time a refused sign in takes, so the response doesn't reveal whether an account exists. |
| `limits` | As the PHP package | `per_account` 5, `per_ip` 20, `consecutive` 100, `consecutive_elsewhere` 80, `longest_lock` one day, `longest_ip_lock` 15 minutes, `lock_after` off, `login_options` 60, `session_changes` 6, `session_changes_per_user` 30, `remember_names_for` 30 days. |
| `sessions` | 2 hours idle, 30 days absolute | Idle and absolute timeouts, as the PHP package's `sessions` has them. |
| `sessions.levels` | AAL2 1 hour idle and 24 hours absolute, AAL3 15 minutes and 12 hours | Each level's own clock. |
| `sessions.end_on_lapse` | `false` | Whether a session ends once the level it signed in at lapses. |
| `sessions.remember_idle` | 14 days | How long a session that ticked "remember me" may go unused, in place of the idle timeout. |
| `sessions.remember_cookie` | `None` | The name of the cookie that ties "remember me" to its session. `None` gives `remembered_session`, prefixed over HTTPS like the device cookie. |
| `sessions.remember_grace` | 10 seconds | How long after "remember me" brings a session back the browser's other requests sent alongside join it. |
| `sessions.block` | Empty | Routes of your own that take the session lock, as `->block()`: a method and the route's URI as registered, such as `(Method::POST, "/admin/users/{user}/impersonate")`. |
| `sessions.continue_as_guest` | Empty | Paths of your own pages that also serve guests: a `GET` page visit there whose session ended is sent back to the same URL, signed out, with `signed-out` flashed, rather than to log in. A trailing `*` matches the rest, and one that doesn't start with `/` is warned about at boot. The PHP package's option names routes. See [Pages That Also Serve Guests](devices-and-sessions.md#pages-that-also-serve-guests). |
| `policy` | `Requirement::aal2().if_enrolled()` | What signing in asks, as `Keyring::require()` with a requirement. A closure given to the provider's `policy()` takes its place. |
| `authenticator_changes.established_after` | 7 days | How long before a new authenticator raises what's asked, and how long the freeze lasts. `0` turns the freeze off. |
| `authenticator_changes.skip_with_totp` | `false` | Whether an established authenticator app can prove a change to a frozen account. |
| `enrollments` | 15 minutes | How long an enrollment can be confirmed for. |
| `passwords.min_without_mfa` | 15 | The shortest new password `PasswordRules` takes at registration and from a user without a second factor, and the shortest that can stand alone once the last second factor is removed. Under eight stops the application starting. |
| `passwords.min_with_mfa` | 8 | The shortest new password `PasswordRules` takes from a user with a second factor. Under eight stops the application starting. |
| `passwords.max` | 128 | The longest new password `PasswordRules` takes. |
| `passwords.uncompromised`, `refuse_unchecked` | `None`, `false` | Whether `PasswordRules` asks Have I Been Pwned about a new password (`None` asks in production), and whether one it couldn't ask about is refused. |
| `passwords.context` | Empty | Words of your app's own, besides `app.name`, that a new password mustn't be made of. |
| `pending_logins` | 10 minutes | How long a password can wait for its second factor. |
| `factors` | Every one on | Keyring's own factors, as `Keyring::factors()`: `password`, `totp` (`window` 1, `0` or `1` only; `issuer`, the app's name when `None`; `algorithm`, SHA-1), `recovery_codes` (`count` 8) and `passkeys`. `None` or `false` leaves one out. |
| `webauthn.keys` | Empty | More WebAuthn second factors under keys of their own, each a `KeyFactor::new(key, KeyProfile)`, as `WebAuthn::securityKeys()->as()`. |
| `routes`, `prefix`, `domain` | `true`, empty, `None` | Whether the provider registers Keyring's routes (off, call `http::routes()` yourself), and the path and host they're under. Every URL Keyring makes to them follows. A `domain` is a plain host, and a `prefix` a plain path, without `{parameters}`. |
| `sessions.max` | 100 | How many sessions an account has at once. A sign in beyond it ends the one unused longest. `None` for no limit. |
| `sessions.driver` (`KEYRING_SESSION_DRIVER`), `connection`, `table`, `store` | `database`, the default, `keyring_sessions`, the default | Where the session registry keeps sessions: `database` or `cache`, or a driver of your own given to `sessions.extend()`. |
| `sessions.middleware` | `true` | Whether the provider adds `AuthenticateSession` and `RequirePasswordChange` to the `web` group. Off, add them yourself. |
| `email_codes` | `None` | Email codes, off until set: `EmailCodes::as_extra_step()`, with `length` (8, at least 6), `expire_after` (ten minutes at most), `max_guesses` (5) and `mail_using`. |
| `limits.codes`, `codes_per` | 3, ten minutes | How many codes an account is sent for one factor in each of three buckets: sign ins from browsers that never signed in to it, sign ins from browsers that did (a known device, or with devices off the `known_browser` cookie a finished sign in gives), and step-ups and enrollments. Three times this at most. |
| `changes_fresh_for` | 15 minutes | How recent a verification must be to change how the user is signed in on Keyring's routes (sessions, devices, authenticators, the password and the email address). `None` lets those routes through on any signed-in session. It doesn't change `RequireFreshVerification` on your routes. |
| `devices.cookie` | `None` | The device cookie's name. `None` gives `known_device` over plain HTTP, and a `__Host-` or `__Secure-` prefixed name over HTTPS. |
| `devices.cookie_lifetime` | 400 days | |
| `devices.limit` | 50 | Devices per account. A new one takes the place of the one seen longest ago, and that device's sessions are signed out. "Remember me" never makes room. |
| `devices.trust_for` | 30 days | How long "don't ask again on this device" trusts a device. `None` never offers it. Trust does nothing until a [policy closure](#policies-and-the-pipeline) reads it. |
| `devices.report_link_for` | 7 days | How long a "this wasn't me" link works. |
| `devices.keep_revoked_for`, `keep_unseen_for` | 30 days, 365 days | How long `keyring:prune` keeps a signed-out device, and one nobody has signed in from. |
| `devices.locator` | `None` | Works out where a request comes from: an `Arc<dyn LocatesIps>`, such as `HeaderLocator::cloudflare()`. `None` leaves every location unknown. Anyone can send those headers: only use `HeaderLocator` when every request reaches the application through the proxy that sets them, and the origin can't be reached directly. On Cloudflare, `CF-IPCountry` is always sent, but the city, region and coordinates only with the "Add visitor location headers" Managed Transform turned on. |
| `devices.describe_using()` | Keyring's own | Names a browser from its user agent your own way, as `Keyring::describeDevicesUsing()`: a closure given the user agent that returns the name, or `None`. `laravel_keyring::describe_user_agent()` is Keyring's own reading, to fall back on. One that panics is reported and gives no name, and a name is cut to 255 characters. |
| `risk.levels` | 30, 60, 90 | The scores at which risk is medium, high and critical. |
| `risk.recent_change` | 7 days | How recently an email change counts for `RecentlyChangedRecovery`. |
| `risk.signals` | None | The signals that run, as `Keyring::risk()->signals()`. |
| `risk.respond` | `None` | What to do about a risk, as `Keyring::risk()->respond()`. `None` is Keyring's own response. |
| `webauthn.relying_party_id` (`KEYRING_WEBAUTHN_RP_ID`) | `APP_URL`'s host | |
| `webauthn.origins` | `APP_URL`'s origin | An origin that isn't a full URL, or a relying party ID that isn't each origin's host or a parent of it, stops the application booting. |
| `webauthn.timeout` | 60 seconds | |
| `webauthn.login_options_for` | 5 minutes | How long the options for a passkey sign in are kept for the answer. |
| `webauthn.require_user_verification` | `true` | Whether a passkey on the challenge page has to verify the user. Signing in with a passkey alone always asks for it. |
| `webauthn.require_attestation`, `aaguids` | `false`, `None` | Passkeys' attestation and the only models taken, as `requireAttestation()` and `allowOnly()`. |
| `webauthn.security_keys` | `None` | Security keys' `KeyProfile` (`KeyProfile::security_keys()`), with `require_user_verification`, `require_attestation` and `aaguids`. `None` leaves the factor out. |
| `webauthn.attestation_roots` | Empty | The PEM root certificates attestation has to chain to, for every model. |
| `webauthn.trusts` | `None` | Your own `Arc<dyn TrustsAuthenticators>`, the roots each model's attestation may chain to by its AAGUID, in place of `attestation_roots`, as binding `Keyring\Contracts\TrustsAuthenticators`. Return PEM certificates or the bare base64 a metadata statement lists, and none for a model you don't trust. |
| `webauthn.algorithms`, `minimum_rsa_bits` | `ES256`, 2048 | The signatures keys may use. `RS256` is taken when listed. `EdDSA` can't be checked here, so it's left out. |
| `security_log.enabled` | `true` | Whether entries go to `keyring_events`, as `Features::securityLog()`. Off, each is a `tracing` event under `keyring::security_log`. |
| `security_log.context_key` | `trace_id` | Where your application keeps a request's ID in laravel-rust's context. Without one, Keyring makes a UUID per request. |
| `security_log.refusals`, `refusals_per` | 20, one hour | How many entries of one refused kind are written per account or address. |
| `security_log.alerts` | As the PHP package | The entry types a sign in answers as `alerts`. |
| `security_log.unlisted` | Empty | Your own types that `security_log::activity()` leaves out. |
| `security_log.keep_for` | 180 days | How long `keyring:prune` keeps an entry. |
| `sessions.sweep_every` | `None` | How often `keyring:sweep` runs, as `sessions.sweep_every`. `None` or zero leaves it off. Under a minute is a minute, and over 12 hours is 12 hours. |
| `sessions.sweep_limit` | 1000 | How many sessions one sweep ends, and how many it announces again, at most 10,000 of each. |
| `prune_at` | `Some("03:00")` | When `keyring:prune` runs each day, in UTC, as laravel-rust's scheduler reads times. One that isn't `HH:MM` stops the application starting. `None` leaves scheduling it to you. |
| `notifications` | All on but `clone_suspected` | A switch for each security email (`turn_on()` and `turn_off()` by `NoticeKind`, as listing a type or giving it `null` in `Keyring::notifications()`), `mail(kind, ...)` to write one kind's email yourself, as a class of your own for its type, and `mail_using` to write every other notice's. `reset_link()`, `verification_link()`, `already_registered()`, `confirm_email_change()`, `email_change_notice()`, `email_address_in_use()` and `verification_code()` write a flow's email yourself, as [Flow Emails](#flow-emails) says. |
| `limits.notices`, `notices_per` | 5, one hour | How many security emails of one kind an account gets. |
| `support_contact` | `None` | Where to get help, which every security email ends with. |
| `authenticators_url` | `None` | Your page for sign-in methods, for the emails that link to it. |
| `record_ips_using` | `None` | What's kept of a request's address in the log, the emails, the sessions and the devices, as `Keyring::recordIpsUsing()`. `None` keeps the address. Rate limits always use the real one. |
| `features` | All off | `registration`, `reset_passwords`, `email_verification` and `update_passwords`, as [Registration, Resets and Password Changes](#registration-resets-and-password-changes) says, `manage_authenticators`, the `/user/authenticators` routes, `sso`, as [Single Sign-On](#single-sign-on) says, `devices`, as `Features::devices()`, `impersonation`, as [Impersonation](#impersonation) says, and `email_changes`, as [Email Changes](#email-changes) says. |
| `impersonation.lifetime` | One hour | How long an impersonation lasts. It can't be zero. |
| `impersonation.show_in_sessions`, `show_in_activity` | `true`, `true` | Whether the user's sessions list shows the impersonated session, and `security_log::activity()` its start and end. |
| `impersonation.requires_aal2`, `fresh_for` | `true`, 15 minutes | What starting asks, as the PHP package's `impersonation.middleware`. |
| `impersonation.redirect_url`, `return_url` | `None` | Where starting goes, and where going back goes. `None` is `home`. |
| `email_changes` | 24 hours, 7 days, 7 days, `true`, 30 days | `confirmable_for`, `revertable_for`, `established_after`, `sign_out_others` and `keep_ended_for`, as the PHP package's `email_changes`. `keyring:prune` deletes a change that ended longer ago than `keep_ended_for`. |
| `protected` | Empty | Attributes of your own besides the password and the address that only Keyring's flows may change, for `protection::guard()`. |
| `sso.providers` | Empty | The identity providers, in the order the login page lists them. |
| `sso.request_for` | 10 minutes | How long a user sent to a provider has to come back. |
| `sso.cache_for`, `sso.store` | One hour, the default store | How long providers' discovery documents and keys are cached, and where. |
| `email` | `email` | The field registration and resets read the address from. |
| `registration.reveal_taken` | `false` | Say when an address is taken, and sign new users in straight away. |
| `registration.verified_before_sign_in` | `true` | Keep a user whose address isn't verified from signing in, but from the browser that followed their link, as the PHP package does while its registration hides who has an account. Match the PHP side when the two share users. |
| `passwords.expire`, `passwords.throttle` | One hour, one minute | How long a reset link works, and how soon another can be sent, as Laravel's broker. |
| `verification_expire` | One hour | How long a verification link works, as `auth.verification.expire`. |
| `password_change_url` | `None` | Where a held user changes their password: the `redirect` of the `403` `change-password`, as it's set. |
| `enrollment_url` | `None` | Where a user who has to set up another sign-in method first is sent: the `redirect` of the `403` `enroll-first`, as it's set. |
| `enrollment_except` | Empty | Paths of your own a user who still has to enroll may reach past `RequireEnrollment`. A `*` matches anything. The PHP package's option names routes. |
| `pages.enabled` | `true` | Render Keyring's pages for a request that doesn't want JSON. Off, those are a `404`. |
| `pages`, `responses` | Keyring's | `pages.page()`, `pages.render_using()` and `responses.respond_with()`. See [Pages and Redirects](#pages-and-redirects). |
| `password_change_except` | Empty | Paths of your own a held user may still reach. A trailing `*` matches the rest. The PHP package's option names routes. |
| `limits.forms`, `limits.guest_forms`, `limits.pages` | 6, 6, 60 | The `keyring` limiter on the form routes (beginning and confirming an authenticator, a proof's options and removing one, asking for, confirming and undoing an email change, reporting a device and starting an impersonation, among them), a minute, per signed-in user and per address, and `keyring-pages` on the pages emailed links open (an email verification link and a device report's). |

## Routes and JSON

The routes are at the root of the application unless `prefix` or `domain` says otherwise, and answer the JSON the PHP package does:

| Method | Path |
|---|---|
| `GET` | `/login` |
| `POST` | `/login` |
| `POST` | `/logout` |
| `GET` | `/login/passkey/options` |
| `POST` | `/login/passkey` |
| `GET` | `/login/{factor}/options` |
| `POST` | `/login/{factor}` |
| `GET` | `/login/challenge/{factor?}` |
| `POST` | `/login/challenge/{factor}` |
| `POST` | `/login/challenge/{factor}/send` |
| `GET` | `/confirm/{factor?}` |
| `POST` | `/confirm/{factor}` |
| `POST` | `/confirm/{factor}/send` |
| `GET` | `/user/sessions` |
| `DELETE` | `/user/sessions` |
| `DELETE` | `/user/sessions/{session}` |
| `GET`, `DELETE` | `/user/devices` |
| `DELETE` | `/user/devices/{device}` |
| `GET`, `POST` | `/devices/{device}/report` |
| `POST` | `/user/authenticators/{factor}` |
| `POST` | `/user/authenticators/{factor}/confirm` |
| `POST` | `/user/authenticators/{factor}/proof-options` |
| `PATCH` | `/user/authenticators/{authenticator}` |
| `DELETE` | `/user/authenticators/{authenticator}` |
| `GET`, `POST` | `/register` |
| `GET`, `POST` | `/forgot-password` |
| `GET` | `/reset-password/{token}` |
| `POST` | `/reset-password` |
| `PUT` | `/user/password` |
| `GET` | `/email/verify` |
| `GET`, `POST` | `/email/verify/{id}/{hash}` |
| `POST` | `/email/verification-notification` |
| `GET` | `/auth/{provider}/redirect` |
| `GET` | `/auth/{provider}/callback` |
| `GET` | `/confirm/sso/redirect` |
| `POST` | `/impersonate/{user}` |
| `POST`, `DELETE` | `/impersonate` |
| `GET`, `POST`, `DELETE` | `/user/email` |
| `GET` | `/email-changes/{change}/confirm/{token}`, `/email-changes/{change}/revert/{token}` |
| `POST` | `/email-changes/{change}/confirm`, `/email-changes/{change}/revert` |

The eight before single sign-on's three, the five under `/user/authenticators`, the device routes and the email change routes are there while their feature is on. Single sign-on's are there while `features.sso` is on and a provider is configured, and answer `404` for a provider that isn't; linking is `POST /user/authenticators/sso`. The two impersonation routes are there while `features.impersonation` is on.

A JSON client gets the JSON the contract describes. Any other request gets what the PHP package gives it, as [Pages and Redirects](#pages-and-redirects) describes. A signed-in browser at a guest page (`/login`, `/register`, the challenge page and the rest) is redirected to `home` whatever the request accepts. The PHP package puts Laravel's `guest` middleware there, which sends it where `RedirectIfAuthenticated` does: `/`, unless the application calls `redirectUsersTo()`. Set `home` to the same place to match.

### Pages and Redirects

A request wants JSON when it expects JSON and isn't an Inertia visit (`X-Inertia`), as the PHP package's `ChoosesFormat` decides. Any other request:

- For one of Keyring's pages (`login`, `challenge`, `confirm`, `register`, `forgot-password`, `reset-password`, `verify-email`, `email-verification`, `email-change`, `device-report`) gets the Inertia component `auth/{page}` with the page's props, when the request ran laravel-rust's Inertia middleware and the crate's `inertia` feature is on. Otherwise it gets the view of the same name with dots (`auth.login`), given the props as its data, and a `MissingPage` error naming the view and its props when there's none.
- After an action, is redirected where the JSON answer's `redirect` names, or back, with `status` flashed, and any data that came with it (a secret being set up, new recovery codes) flashed encrypted, which `laravel_keyring::http::result(&session, Some("enrollment.secret"))` reads.
- Signing in or verifying the address goes on to `url.intended` when it's on this site, or `home`, for a JSON client's `redirect` too. A session that ended notes the page it was on (or the `Referer`, or the site's root) there, so the next sign in goes back to it. A challenge goes to its page, a step-up to the confirm page and back where it was asked for, signing out to `/`, and a session that ended to `/login` with `signed-out`. A user who has to set up another sign-in method or change their password goes to `enrollment_url` or `password_change_url` with the status, or gets a `403` without one.
- A refusal goes back with its errors on their fields and the input (passwords left out), whatever status a JSON client gets for it, a lockout's `429` included.

```rust
laravel::Application::configure().with_config(|config, _| {
    let keyring = config.section_mut::<laravel_keyring::KeyringConfig>();

    // A component of your own for a page (or a view: `Auth.SignIn`).
    keyring.pages.page("login", "Auth/SignIn");
    // Your own answer for a page, for JSON requests too.
    keyring.pages.render_using("challenge", |_request, props| {
        Ok(laravel::http::IntoResponse::into_response(laravel::view::view("auth.challenge", props)))
    });
    // Your own answer for some of Keyring's responses, `None` for the rest.
    keyring.responses.respond_with(|request, response| match response {
        laravel_keyring::http::KeyringResponse::Logout if !laravel_keyring::http::wants_json(request) => {
            Some(laravel::http::IntoResponse::into_response(laravel::http::Redirect::to("/goodbye")))
        }
        _ => None,
    });
});
```

With every page in a frontend laravel-rust doesn't serve, turn `pages.enabled` off: anything but a JSON request for a page is then a `404`. A page given with `render_using()` still answers.

The `@keyringjs/keyring` package should work with the crate unchanged, since it sends the same requests the suite does (see [`contract/src/browser.ts`](../contract/src/browser.ts)). The suite simulates those requests rather than running the package, so check the package against your application as well.

## Running on More Than One Server

Keyring keeps some state in the application's cache, and every server has to see the same state. That covers the session lock, the locks on each user's sessions and sign-in methods, the sign-in rate limits, the passkey challenges already answered, the single sign-on states already used, the codes a code factor sent and their guesses, the enrollments and freeze proofs already used, risk locks, the session changes and form limiters, the counts that keep the security log's refusals and the security emails to a few an hour, the claim on each impersonation's end, and the scheduler's lock that keeps `keyring:sweep` to one runner. So the cache store must support locks and be shared by every server. A store that lives in one process's memory gives each server its own counts, locks and spent challenges. The contract app uses the `database` store (`CACHE_STORE=database`).

Rate limits on an address go by `Request::ip()`. Behind a load balancer or proxy, list the proxies so the real address is used, or every request shares the proxy's address and one count. In `with_middleware`:

```rust
laravel::Application::configure()
    .with_middleware(|middleware, _| {
        middleware.trust_proxies(["10.0.0.10"]);
    });
```

`trust_proxies` panics on a value that isn't an IP address or network. For a list read from the environment, use `try_trust_proxies`.

## Caveats

- **Permanent locks.** Once a password has failed `consecutive` times in a row, or `lock_after` is reached, it's refused until a password reset, or until `clear_account` is called, from a support tool once the owner has proved who they are, say:

  ```rust
  laravel_keyring::clear_account(&user).await?;
  ```

  It also starts the account's minute counts and locks over. It leaves the limits on addresses, on the names typed and on second factors.
- **A new password signs out every other session.** laravel-rust's guard keeps a fingerprint of the password hash in each session, so a change or a reset signs out every session made before it, whatever `sign_out_others` says, and their records end as `password_changed`. The browser that changed it carries on.
- **Password rules.** `PasswordRules` is a builder, not a list of Laravel rules: `.min()` and `.max()` stand in for adjusting the `Password` rule, and rules of your own go beside it in your action. A password that isn't a string gets `must be a string` (and the confirmation, if it differs) alone, where Laravel's validator also measures it. The user's words are their `mail_address()`'s name and address. Its messages are English, as the rest of the crate's.
- **Taken addresses.** Registration counts an address as taken when your `CreatesNewUsers::taken()` says so, or by default when your provider's `find_for_login()` finds an account with it, when it's held for its previous owner during an email change, and when the insert breaks a unique index. The PHP package also counts a soft-deleted account: answer that in `taken()`, and in `ChangesEmails::taken()` for email changes.
- **Protected attributes.** laravel-rust has no model events, so nothing checks every save of a user as the PHP package's `HasKeyring` does: call `protection::guard()` where you save users. A reserved address is checked where you call `address_reserved()`, by registration and by email changes, rather than on every save.
- **Reserved lookalikes.** A reserved address is found in any spelling a database collation would take for it, as the PHP package folds it, for Latin, Greek and Cyrillic letters (with their extended and phonetic blocks), general punctuation and every format character. A character of another script is kept as it is, where the PHP package transliterates it, so such an address only matches itself. That includes Chinese, Japanese (kana and kanji) and Korean: when the two sides share a database, a reservation one side made for such an address isn't found by the other, so someone could register it there while the owner can still undo their change. If your users have such addresses and both sides take registrations, check reservations on one side only.
- **A change whose address already moved.** When a confirmation finds the account already has the new address (your `update()` wrote it outside Keyring's transaction, and the claim beside it rolled back), it finishes the change, keeping the old address reserved and the undo working, where the PHP package would cancel it.
- **Listeners during an undo.** What an undo removed is announced after its transaction commits, so a listener that fails can't take the undo back, as it would in PHP. Its error still answers the request.
- **Undoing for an account that's gone.** An undo loads the account with your provider's `find()`. A deactivated account it doesn't load gets no address back, and the link answers `email-change-invalid`, where the PHP package puts the address back ready for when the account is restored.
- **Email change emails.** The confirmation, the notice to the current address and the "address in use" email are Keyring's own plain-text and HTML emails, with the PHP package's wording, queued to the address, unless you give your own (see [Flow Emails](#flow-emails)).
- **Remember me.** It's carried on as in the PHP package, but a session an application signs in itself with `Auth::login(..).remember(true)` isn't recorded as remembered, as laravel-rust doesn't say a remember cookie was set, so its remember cookie brings nobody back. Any browser signed out, by Keyring when its session runs out too, gives the user a new remember token (see the next point), so "remember me" stops in their other browsers as well.
- **Signing out one browser.** `Auth::logout` is used, which gives the user a new remember token, so their other remembered browsers are signed out too. Signing out while impersonating is the exception: it leaves every remember token as it is, as in the PHP package.
- **Impersonation.** Who may is given to the provider. `->block()` is `sessions.block`. `impersonate()` asks what Keyring's route's middleware would, and returns its answer as `ImpersonationStart::StepUp`. A start from a session record an impersonation that hasn't ended already parked is refused, and ends that impersonation. `ImpersonationRefusal::Myself` stands for `Self`. Starting asks `impersonation.requires_aal2` and `fresh_for` rather than a list of middleware, and the confirm for AAL2 asks for both factors afresh, where the PHP package builds on what still counts toward it. The claim that only one request ends an impersonation is in the default cache store, not `cache.limiter`'s. A user's password changing while they're impersonated sends the admin back, but laravel-rust's guard takes back the `remember_web` cookie as it does, so the admin keeps their session and `remembered_session` without the cookie that would sign them back in once it runs out. Names are the `mail_address()`'s display name, else the address. Your own session data carries over both ways, as in the PHP package.
- **Pages that also serve guests.** `sessions.continue_as_guest` lists paths, not route names, and the URL a page visit is sent back to keeps its query string in the order it came, where Laravel sorts it.
- **Ending another session.** Its browser is signed out on its next request, but its session data stays in the store until it expires.
- **Pending logins.** They end when the password or the email address changes, as the PHP package's do, reading the address through your `ChangesEmails`, or for a user type that derives `MustVerifyEmail` its `email_for_verification()`. With neither, Keyring can't read the address, and only the password counts.
- **Account emails.** The reset link, the verification link and the "you already have an account" email are Keyring's own plain-text and HTML emails, with the wording of Laravel's `ResetPassword` and `VerifyEmail` and Keyring's `AlreadyRegistered`, unless you give your own (see [Flow Emails](#flow-emails)). There's no Laravel `Registered` or `Verified` event to send them through.
- **Flow emails.** Each is replaced with a closure on `notifications`, such as `notifications.reset_link(|link| ...)`, given what the email says, rather than a notification class or `toMailUsing()`, so it's always an email. There's no `createUrlUsing()`: the closure gets Keyring's link, and the reset token for a page of your own. None can be turned off, where a PHP app's `null` makes the flow refuse with `MissingNotification`: turn the flow off instead. Only the two links carry the user, as in the PHP package. The code's email has two hooks: `notifications.verification_code()` goes before `email_codes.mail_using`.
- **Key algorithms.** ES256, and RS256 when `webauthn.algorithms` lists it. webauthn-rs-core can't verify Ed25519, so EdDSA is never offered, and an Ed25519 key added on the PHP side is refused like a wrong answer.
- **Managing authenticators.** The routes are off until `features.manage_authenticators` turns them on, as in the PHP package's config. An authenticator app is set up with `factors.totp`'s digest and issuer (SHA-1 and the application's name by default) and the user's mail address as the account. Attestation roots are trusted for every model unless `webauthn.trusts` gives each model its own.
- **Requiring a second factor.** `RequireEnrollment` knows Keyring's routes by the handler of the route the request matched, where the PHP package names them, and `enrollment_except` takes paths, where the PHP package's takes route names. The page remembered for `continue` is saved with the middleware's own requirement: a `RequireAssurance` on the same route isn't added to it, as the PHP package adds the route's `keyring:aal2`, because laravel-rust doesn't let a middleware see the route's other middleware, so a user can be sent to enroll a second time for the route's `RequireAssurance`.
- **Locks on users.** Every change to a user's sessions, password or sign-in methods takes one cache lock keyed on the user. The PHP package uses a row lock on the user's model.
- **Pages.** Keyring renders through Inertia only with the crate's `inertia` feature, for a request that ran laravel-rust's Inertia middleware, where the PHP package uses Inertia whenever it's installed. A component that doesn't exist isn't checked for. A refused sign in or step-up is laravel-rust's `InvalidInput` error rather than a `FailedResponse` or `LockoutResponse` to replace: render it your own way with `Errors::render`.
- **Lock timeouts.** A request that waits the full 10 seconds for the session lock gets a `500`, not a `423`.
- **Devices.** They start off, as in the PHP package's config. The locator is an `Arc` in `devices.locator`, not a class the container builds.
- **User IDs.** They're integers. Each application has one user type.
- **Risk.** Signals are values in `risk.signals`, with their options as fields, and `risk.respond` is a plain function that can't capture anything. `risk::enforce()` takes your user provider's type (`enforce::<Users>(&user, &risk, checkpoint)`), and `Assessment::of_step()` (in a pipeline step) or `Assessment::for_user()` (anywhere else) builds the assessment `risk::assess()` takes. Locks are in the default cache store, as there's no `risk.store`. A reason names a duration in its largest whole unit (`15m`), where the PHP package writes the config's text.
- **Policies and the pipeline.** The policy closure goes to the provider, not `Keyring::require()`. Pipeline steps are values, not class names the container builds, and only run between `VerifyFactor` and `CompleteAttempt`. A step can fail a verification but not lock it out, and `dangerously_replace()` and `dangerously_remove()` only take `EnsureNotRiskLocked` and `DetermineRequirement`. The steps don't run for a factor checked inside another request (the password that removes the last second factor), as the PHP package's `FactorCheck` doesn't run them either. `RequireAssurance`'s confirm asks for the level afresh, and its `aal1()` takes no recovery code alone, a tightening of the PHP package's `keyring:aal1`.
- **Security emails.** Each is Keyring's own plain-text and HTML email. One kind's email is replaced with a closure given the notice, `notifications.mail(kind, ...)`, rather than a notification class, so it's always an email, and `notifications.mail_using` replaces every other kind's. The emails a flow needs aren't kinds: each is replaced with a method of its own (see [Flow Emails](#flow-emails)). An email that can't be built, for an address the mailer won't take, is reported and doesn't fail the request.
- **Single sign-on.** Providers are `SsoProvider` values. A driver of your own is an `IdentityProvider` registered with `sso.extend()`, given the provider's `SsoProvider` (with what else it reads in `options`). It keeps an `OAuth2` or an `Oidc` rather than extending `OAuth2Provider` or `OidcProvider`, with default scopes, label and freshness as builder methods, and an `OpenIdConnect` hook is given the discovered issuer or discovery document rather than reading it. A driver built on `Google` or another of Keyring's passes each of its hooks on itself. `checkCallback()`, `authorizationParameters()`, `exchange()`, `tokens()`, `mayFetch()` and `endpointIn()` have no hook, `SignedToken` isn't public (use `oidc::verify()`), and `oidc::userinfo()` has no PHP counterpart and doesn't read a JWT answer. `sso::start()` and `sso::complete()` take the session, and answer `404` for a provider that isn't configured. `sso::start()` refuses `login`, `link` and `confirm` as purposes, and an identity from your driver is given its provider's name and request and refused without an issuer or subject. RSA keys with a public exponent over 33 bits are refused (providers use 65537). A discovery document or key set the PHP side cached in a store both share is fetched again rather than read.
- **The log without the table.** Entries go to `tracing` rather than a log channel, `notice` at `INFO` and `critical` at `ERROR`.
- **Code factors.** A factor is named by its key wherever it's kept, so how your code factor is classified (the categories it proves, one per user or many) goes with its key across the process: two applications in one process can't classify one key differently. Its settings are your application's own. More than 18 digits, or no wrong guesses allowed, stops the application booting, beyond the PHP package's bounds. Beginning an enrollment (`POST /user/authenticators/{factor}`) is under `limits.forms`, where the PHP package doesn't limit it. Yours proves the same categories for every one of its authenticators, where a PHP `categories()` is given the authenticator, and one that proves none stops the application booting. Its own `limits()` replace those of the four per-minute and in-a-row limits it gives, where a PHP `limits()` returns any limits at all. Codes are kept in the default cache store. The email code's email is replaced with `notifications.verification_code()` or `email_codes.mail_using` rather than a `verification_code` notification class, and a user with no address is sent nothing.

For what laravel-rust would need to match the PHP package exactly, see [What laravel-rust Would Need](../rust/laravel-keyring/README.md#what-laravel-rust-would-need).
