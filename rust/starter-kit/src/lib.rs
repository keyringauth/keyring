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
use laravel::config::Section;
use laravel::cookie::EncryptCookies;
use laravel::foundation::ApplicationBuilder;
use laravel_keyring::config::{EmailCodes, KeyProfile};
use laravel_keyring::http::RequireEnrollment;
use laravel_keyring::policy::{Attempt, Device};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, Requirement};

use crate::actions::{ChangeEmail, CreateNewUser, ResetUserPassword, UpdateUserPassword};
use crate::inertia::{HandleAppearance, HandleInertiaRequests, PLAIN_COOKIES};
use crate::users::{User, Users};

/// The starter kit's own settings, read from the environment.
#[derive(Debug, Clone, PartialEq, Eq, Section)]
pub struct StarterKit {
    /// Whether every user has to set up a second factor (a passkey, a
    /// security key or an authenticator app) before they can use the app,
    /// as the PHP package's `keyring.enrolled` middleware asks:
    /// `REQUIRE_SECOND_FACTOR`, on unless it's `false`. Until they have one,
    /// every page sends them to the sign-in methods page.
    #[env("REQUIRE_SECOND_FACTOR", default = true)]
    pub require_second_factor: bool,
    /// Whether users have passwords, Keyring's password factor:
    /// `PASSWORD_SIGN_IN`, on unless it's `false`. Off, nobody signs in with
    /// a password, registration asks for none, and the password settings
    /// page is gone. It needs `email_sign_in` then, for new accounts to sign
    /// in with: the app refuses to start with both off.
    #[env("PASSWORD_SIGN_IN", default = true)]
    pub password_sign_in: bool,
    /// Whether the login page offers a code emailed to the address as a way
    /// in: `EMAIL_SIGN_IN`, off unless it's `true`. Off, emailed codes are
    /// only a second factor.
    #[env("EMAIL_SIGN_IN", default = false)]
    pub email_sign_in: bool,
    /// Whether the login page marks the way this browser last signed in
    /// "Last used": `LAST_LOGIN_METHOD`, off unless it's `true`.
    #[env("LAST_LOGIN_METHOD", default = false)]
    pub last_login_method: bool,
}

impl StarterKit {
    /// Refuse settings the app can't run with: neither passwords nor
    /// emailed sign-in codes leaves a new account no way in.
    pub fn validate(&self) -> laravel::Result<()> {
        if self.password_sign_in || self.email_sign_in {
            return Ok(());
        }

        Err(laravel::Error::msg(
            "PASSWORD_SIGN_IN is false and EMAIL_SIGN_IN isn't true, so a new account would have \
             no way to sign in: set EMAIL_SIGN_IN=true, or leave PASSWORD_SIGN_IN on",
        ))
    }

    /// Change Keyring's settings as the environment asks, after the app has
    /// set them. Email sign-in keeps the rest of the emailed codes'
    /// settings, such as a sign-in link.
    pub fn configure_keyring(&self, keyring: &mut KeyringConfig) {
        keyring.factors.password = self.password_sign_in;
        if self.email_sign_in {
            match &mut keyring.email_codes {
                Some(codes) => codes.sign_in = true,
                None => keyring.email_codes = Some(EmailCodes::as_sign_in()),
            }
        }
        keyring.features.last_login_method = self.last_login_method;
    }
}

/// What signing in asks of a user: Keyring's own default, a second factor
/// from whoever has one, except on a browser they trusted with the
/// challenge page's "don't ask again on this device", where the password or
/// a passkey is enough until the trust runs out (`devices.trust_for`, 30
/// days). Trust does nothing without a policy that reads it. A fresh
/// verification never asks less for it.
pub fn policy(_user: &User, attempt: &Attempt) -> Requirement {
    if attempt.device().is_some_and(Device::is_trusted) {
        return Requirement::aal1();
    }

    Requirement::aal2().if_enrolled()
}

laravel::db::migrations!(fn migrations = "database/migrations");

/// The application, configured.
pub fn app() -> ApplicationBuilder {
    configure(Application::configure())
}

/// Keyring, with the account actions it calls for registration, password
/// resets and changes, and email changes, and the sign-in [`policy`].
pub fn keyring() -> KeyringServiceProvider<Users> {
    KeyringServiceProvider::<Users>::new()
        .create_users_using(CreateNewUser)
        .reset_user_passwords_using(ResetUserPassword)
        .update_user_passwords_using(UpdateUserPassword)
        .change_emails_using(ChangeEmail)
        .verify_emails()
        .policy(policy)
}

/// Everything the application sets up, on a builder of its own: the tests
/// start from one `for_testing()`.
pub fn configure(builder: ApplicationBuilder) -> ApplicationBuilder {
    configure_with(builder, keyring())
}

/// [`configure`], with a Keyring of the caller's own, such as [`keyring`]
/// with `allow_impersonation_when(...)` added.
pub fn configure_with(
    builder: ApplicationBuilder,
    keyring: KeyringServiceProvider<Users>,
) -> ApplicationBuilder {
    builder
        .with_providers(|providers| {
            providers.add(keyring);
        })
        .with_config(|config, env| {
            let settings = StarterKit::from_env(env);
            config.set(settings.clone());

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

            // What the environment changes (see `StarterKit`), after the
            // lines above: it owns `factors.password` (PASSWORD_SIGN_IN),
            // whether emailed codes sign in (EMAIL_SIGN_IN) and
            // `features.last_login_method` (LAST_LOGIN_METHOD), so setting
            // those above is overridden. The emailed codes' other settings,
            // such as `with_link()`, are kept.
            settings.configure_keyring(keyring);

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
        .with_auth(|auth, config| {
            let keyring = config.section::<KeyringConfig>();
            auth.session::<Users>()
                .remember_for(keyring.sessions.absolute);
            // Keyring's login and email verification pages, so Laravel for
            // Rust's `Authenticate` and `RequireVerifiedEmail` middleware
            // send guests to `/login` and unverified users to `/email/verify`.
            laravel_keyring::http::auth_pages::<User>(auth, keyring);
        })
        .with_migrations(migrations())
        .with_middleware(|middleware, config| {
            let require_second_factor = config.section::<StarterKit>().require_second_factor;

            // The appearance and sidebar cookies are written by the browser,
            // so they're left unencrypted, as in the Laravel starter kit, and
            // so is Keyring's last login method cookie, once that's on, for
            // the login page's scripts to read.
            middleware.replace(EncryptCookies::except(
                PLAIN_COOKIES.map(str::to_owned).into_iter().chain(
                    laravel_keyring::last_login_method::unencrypted_cookies(
                        config.section::<KeyringConfig>(),
                    ),
                ),
            ));

            middleware.web(|web| {
                web.append(HandleAppearance);
                web.append(laravel::inertia::middleware(HandleInertiaRequests));

                // A second factor for everyone (OWASP ASVS 5.0.0, 6.3.3): a
                // user without one is sent to `enrollment_url`, the sign-in
                // methods page, and back where they were going once they've
                // added one. Keyring's own routes, signing out, verifying the
                // address and that page are let through.
                if require_second_factor {
                    web.append(RequireEnrollment::<Users>::new());
                }
            });
        })
        .with_routing(|routing, _| {
            routing.web(routes::web);
        })
        .booted(|_| async { laravel::config().section::<StarterKit>().validate() })
}
