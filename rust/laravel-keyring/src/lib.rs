//! Keyring for Laravel for Rust: signing in with a password and other
//! factors, and a registry of where each user is signed in.
//!
//! This is the Rust implementation of the PHP package in the same
//! repository. The two share no code; the HTTP contract suite in
//! `contract/` holds them to the same behaviour.
//!
//! An application adds [`KeyringServiceProvider`] for its user provider,
//! and registers that provider's session guard itself:
//!
//! ```no_run,standalone_crate
//! # #[derive(Clone)] struct User;
//! # impl laravel::auth::Authenticatable for User {
//! #     type Id = i64;
//! #     fn auth_id(&self) -> i64 { 1 }
//! #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
//! #     fn remember_token(&self) -> Option<&str> { None }
//! # }
//! # impl laravel::notification::ReceivesMail for User {
//! #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
//! # }
//! # struct Users;
//! # impl laravel::auth::UserProvider for Users {
//! #     type User = User;
//! #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
//! #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
//! #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
//! #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
//! # }
//! use laravel_keyring::KeyringServiceProvider;
//!
//! laravel::Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(KeyringServiceProvider::<Users>::new());
//!     })
//!     .with_services(|app| {
//!         app.singleton(|_| async { Ok(Users) });
//!     })
//!     .with_auth(|auth, _| {
//!         auth.session::<Users>();
//!     });
//! ```
//!
//! See the crate's README for what's ported so far.

mod account;
pub mod actions;
mod announce;
mod api;
mod assurance;
mod auth_events;
mod changes;
pub mod codes;
pub mod config;
pub mod console;
mod cookies;
mod deletion;
mod devices;
mod email_changes;
mod emails;
mod enrollment;
pub mod events;
mod faked;
pub mod http;
pub mod impersonation;
pub mod last_login_method;
pub mod location;
mod login;
pub mod notifications;
mod passwords;
pub mod pipeline;
pub mod policy;
pub mod primary;
pub mod protection;
mod provider;
pub mod registry;
mod remember;
pub mod risk;
pub mod second;
pub mod security_log;
mod sessions;
pub mod sign_in;
mod signed;
pub mod sso;
mod step_up;
#[cfg(test)]
mod test_support;
#[cfg(feature = "testing")]
pub mod testing;
mod time;
mod timebox;
mod urls;
mod user;
mod verification;

pub use self::actions::{
    AuthorizesEnrollment, AuthorizesImpersonation, AuthorizesSignIn, ChangesEmails,
    CreatesNewUsers, Input, RemembersLastLoginMethod, ResetsUserPasswords, SignsInAfterRegistering,
    UpdatesUserPasswords,
};
pub use self::api::{
    Assurance, KeyringAuthenticator, RegisteredSession, SessionAssurance, Sessions, StepUp,
    UserKeyring, client_ip, describe_device, has_factor, registered_factors,
};
pub use self::changes::{
    SignInMethods, force_remove_all_authenticators, force_remove_authenticator,
    force_remove_authenticators, sign_in_methods,
};
pub use self::codes::Category;
pub use self::config::KeyringConfig;
#[cfg(feature = "testing")]
#[doc(hidden)]
pub use self::config::with_config_override;
pub use self::deletion::{user_deleted, user_soft_deleted};
pub use self::devices::prune as prune_devices;
pub use self::email_changes::{
    address_reserved, cancel_email_changes, email_last_changed_at, pending_email_change,
};
pub use self::emails::link_root;
pub use self::enrollment::allows_enrollment;
pub use self::events::Verification;
#[cfg(feature = "testing")]
pub use self::login::PasskeyRecord;
pub use self::login::RecoveryCodes;
pub use self::login::Requirement;
pub use self::login::clear_account;
pub use self::login::normalize_username;
pub use self::login::requirement::Proved;
pub use self::passwords::rules::PasswordRules;
#[cfg(feature = "testing")]
#[doc(hidden)]
pub use self::passwords::set_password_without_current;
pub use self::passwords::{
    allows_password, cancel_password_change, force_remove_password, force_set_password,
    has_password, password_change_reason, require_password_change, requires_password_change,
};
pub use self::provider::KeyringServiceProvider;
pub use self::registry::SessionEndReason;
pub use self::risk::{unlock, unlock_factor};
pub use self::sessions::describe_user_agent;
pub use self::signed::sign_link;
pub use self::user::IntegerId;
pub use self::verification::{allows_sign_in, signs_in_after_registering};
