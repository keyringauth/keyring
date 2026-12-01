//! A Laravel for Rust application with Inertia, React and Keyring: sign in
//! with a password, a passkey, an authenticator app, a security key,
//! recovery codes or an emailed code, with registration, password resets,
//! email verification and changes, and settings pages for all of it.
//!
//! Keyring serves its own routes and renders its own pages (`auth/login`,
//! `auth/challenge` and the rest, in `resources/js/pages/auth`). This app
//! adds the users, the account actions Keyring calls, the home page, the
//! dashboard and the settings pages, in `routes.rs`.
//!
//! The application is set up here, and `main.rs` runs it, so the tests in
//! `tests/` set up the same one.

pub mod actions;
pub mod inertia;
pub mod routes;
pub mod users;

use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use laravel_keyring::config::{EmailCodes, KeyProfile};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider};

use crate::actions::{ChangeEmail, CreateNewUser, ResetUserPassword, UpdateUserPassword};
use crate::inertia::HandleInertiaRequests;
use crate::users::{User, Users};

/// The application, configured.
pub fn app() -> ApplicationBuilder {
    configure(Application::configure())
}

/// Everything the application sets up, on a builder of its own: the tests
/// start from one `for_testing()`.
pub fn configure(builder: ApplicationBuilder) -> ApplicationBuilder {
    builder
        .with_providers(|providers| {
            // Keyring, with the account actions it calls for registration,
            // password resets and changes, and email changes.
            providers.add(
                KeyringServiceProvider::<Users>::new()
                    .create_users_using(CreateNewUser)
                    .reset_user_passwords_using(ResetUserPassword)
                    .update_user_passwords_using(UpdateUserPassword)
                    .change_emails_using(ChangeEmail)
                    .verify_emails(),
            );
        })
        .with_config(|config, _| {
            let keyring = config.section_mut::<KeyringConfig>();

            keyring.features.registration = true;
            keyring.features.reset_passwords = true;
            keyring.features.email_verification = true;
            keyring.features.update_passwords = true;
            keyring.features.manage_authenticators = true;
            keyring.features.email_changes = true;
            keyring.features.devices = true;

            // Passkeys, authenticator apps and recovery codes are always
            // on. Security keys and emailed codes are opt in, as in the PHP
            // package: remove either line to leave that factor out.
            keyring.webauthn.security_keys = Some(KeyProfile::security_keys());
            keyring.email_codes = Some(EmailCodes::as_extra_step());

            // The settings pages: where the emails about sign-in methods
            // link to, where a user who has to add one first is sent
            // (`enroll-first`), and where a user held until they choose a
            // new password changes it.
            keyring.authenticators_url = Some("/settings/security".to_owned());
            keyring.enrollment_url = Some("/settings/security".to_owned());
            keyring.password_change_url = Some("/settings/password".to_owned());
        })
        .with_services(|app| {
            app.singleton(|_| async { Ok(Users) });
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
            // The verification link's page, which laravel-rust needs marked
            // for a user type that derives `MustVerifyEmail`.
            laravel_keyring::http::verification_page::<User>(auth);
        })
        .with_migrations(laravel::db::migrations!("database/migrations"))
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(HandleInertiaRequests));
            });
        })
        .with_routing(|routing, _| {
            routing.web(routes::web);
        })
}
