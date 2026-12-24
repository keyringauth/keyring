//! The application's own code that Keyring's flows run, as the PHP
//! package's action contracts: creating a user, resetting a password,
//! changing one, and changing the email address. Each validates the form and saves; Keyring does everything
//! around it.
//!
//! Give them to [`KeyringServiceProvider`](crate::KeyringServiceProvider),
//! as the PHP package's `Keyring::createUsersUsing()` and the rest:
//!
//! ```no_run,standalone_crate
//! # use laravel_keyring::{CreatesNewUsers, Input, KeyringServiceProvider};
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
//! struct CreateNewUser;
//!
//! impl CreatesNewUsers<User> for CreateNewUser {
//!     async fn validate(&self, input: Input) -> laravel::Result<Input> {
//!         // Check the name, address and password, and return what create() needs.
//!         Ok(input)
//!     }
//!
//!     async fn create(&self, input: Input) -> laravel::Result<User> {
//!         // Insert the user, with the password hashed.
//!         # let _ = input;
//!         Ok(User)
//!     }
//! }
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(KeyringServiceProvider::<Users>::new().create_users_using(CreateNewUser));
//! });
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::{Authenticatable, MustVerifyEmail, UserProvider};
use serde_json::{Map, Value};

/// A form as the actions get it: the request's JSON fields, with the
/// password fields as Keyring hashes and checks them.
pub type Input = Map<String, Value>;

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// Your registration, as the PHP package's `CreatesNewUsers`.
pub trait CreatesNewUsers<U>: Send + Sync + 'static {
    /// Validate a registration and return what [`create`](Self::create)
    /// needs, failing with Laravel for Rust's `InvalidInput` for a form that
    /// isn't right. Don't check here whether the address is taken: Keyring
    /// does, after this has passed, and by default answers the same way
    /// either way, so nobody can use the form to find out who has an
    /// account. Keyring reads the address from what this returns, under the
    /// `email` field.
    fn validate(&self, input: Input) -> impl Future<Output = laravel::Result<Input>> + Send;

    /// Create the user from what [`validate`](Self::validate) returned,
    /// with their password hashed. Keyring only calls this for an address
    /// nobody has.
    fn create(&self, input: Input) -> impl Future<Output = laravel::Result<U>> + Send;

    /// Whether nobody new can have the address, or `None` to ask the user
    /// provider's `find_for_login`, as by default. Answer for addresses the
    /// provider doesn't find: a soft-deleted account, or one the provider
    /// keeps out of signing in, still holds its address. An address held for
    /// its owner during an email change is Keyring's to check, and it does,
    /// whatever this answers.
    fn taken(&self, email: &str) -> impl Future<Output = laravel::Result<Option<bool>>> + Send {
        let _ = email;
        std::future::ready(Ok(None))
    }
}

/// Your password reset, as the PHP package's `ResetsUserPasswords`.
pub trait ResetsUserPasswords<U>: Send + Sync + 'static {
    /// Validate and save a new password from a reset link, with the user
    /// provider's `update_password`, or fail with `InvalidInput`. Keyring
    /// then signs out every session and lifts the account's sign-in locks.
    fn reset(&self, user: &U, input: Input) -> impl Future<Output = laravel::Result<()>> + Send;
}

/// Your password change, as the PHP package's `UpdatesUserPasswords`.
pub trait UpdatesUserPasswords<U>: Send + Sync + 'static {
    /// Validate and save a new password the signed-in user chose, with the
    /// user provider's `update_password`, or fail with `InvalidInput`.
    /// Keyring has already checked their current password, when they have
    /// one, and afterwards signs out their other sessions (unless they asked
    /// not to).
    fn update(&self, user: &U, input: Input) -> impl Future<Output = laravel::Result<()>> + Send;
}

/// Your email changes, as the PHP package's `ValidatesEmailChanges`, with
/// what the PHP package reads and writes on the model itself: the user's
/// address, and saving a new one. Keyring runs everything around them.
pub trait ChangesEmails<U>: Send + Sync + 'static {
    /// Validate a request to change the address and return the new one,
    /// failing with `InvalidInput` for a form that isn't right. Keyring
    /// confirms it with both addresses before it applies, so don't check
    /// here whether the address is taken: that would tell anyone who asks.
    fn validate(
        &self,
        user: &U,
        input: Input,
    ) -> impl Future<Output = laravel::Result<String>> + Send;

    /// The user's address, as it's stored.
    fn email(&self, user: &U) -> String;

    /// Save `email` as the user's address. `verified` is true when it's a
    /// new address that has just confirmed, which a user type that verifies
    /// its address marks as verified (the PHP package sets
    /// `email_verified_at` when the model has it), and false when an undo
    /// puts the old address back, which leaves verification as it is.
    /// Keyring calls it under its lock on the user, inside
    /// [`protection::changing`](crate::protection), so a
    /// [`protection::guard`](crate::protection::guard) in your save lets it
    /// through.
    ///
    /// It runs inside Keyring's database transaction, which a write joins
    /// when it goes through the default connection from the same task, as
    /// `db::query!` does: write the address that way, so a confirmation that
    /// fails after it takes the address back with it. Don't call
    /// [`cancel_email_changes`](crate::cancel_email_changes) from here: it
    /// takes the lock on the user this runs under, and would wait for it.
    fn update(
        &self,
        user: &U,
        email: &str,
        verified: bool,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Whether another account has the address, or `None` to ask the user
    /// provider's `find_for_login`, as by default. Answer for addresses the
    /// provider doesn't find: a soft-deleted account still holds its
    /// address. Addresses held for someone during their own email change
    /// are Keyring's to check, and it does.
    fn taken(
        &self,
        user: &U,
        email: &str,
    ) -> impl Future<Output = laravel::Result<Option<bool>>> + Send {
        let _ = (user, email);
        std::future::ready(Ok(None))
    }
}

/// Who may sign in as whom, with `features.impersonation`, as the PHP
/// package's `Keyring::allowImpersonationWhen()`: given the impersonator,
/// then the user. Until the application gives one to
/// [`allow_impersonation_when`](crate::KeyringServiceProvider::allow_impersonation_when),
/// nobody may. It's never asked about someone impersonating themselves or a
/// user Keyring doesn't let sign in: those are always refused.
///
/// It's asked again on every request while the impersonation lasts, so
/// decide from its two arguments alone, never from the request's signed-in
/// user, who is the one being impersonated then. One that fails on those
/// requests is reported and counts as a no, ending the impersonation,
/// rather than failing every request the browser makes. Before starting,
/// its error is returned.
///
/// A closure `Fn(&U, &U) -> bool` is one:
///
/// ```no_run
/// # #[derive(Clone)] struct User { admin: bool }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::notification::ReceivesMail for User {
/// #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// KeyringServiceProvider::<Users>::new()
///     .allow_impersonation_when(|impersonator: &User, user: &User| impersonator.admin && !user.admin);
/// ```
///
/// Implement the trait for one that has to look something up.
pub trait AuthorizesImpersonation<U>: Send + Sync + 'static {
    /// Whether `impersonator` may sign in as `user`. Only `Ok(true)` lets
    /// them.
    fn allows(
        &self,
        impersonator: &U,
        user: &U,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;
}

impl<U, F> AuthorizesImpersonation<U> for F
where
    U: Sync,
    F: Fn(&U, &U) -> bool + Send + Sync + 'static,
{
    fn allows(
        &self,
        impersonator: &U,
        user: &U,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self(impersonator, user)))
    }
}

trait ErasedImpersonation<U>: Send + Sync {
    fn allows<'a>(&'a self, impersonator: &'a U, user: &'a U) -> Boxed<'a, bool>;
}

impl<U: Sync + 'static, T: AuthorizesImpersonation<U>> ErasedImpersonation<U> for T {
    fn allows<'a>(&'a self, impersonator: &'a U, user: &'a U) -> Boxed<'a, bool> {
        Box::pin(AuthorizesImpersonation::allows(self, impersonator, user))
    }
}

/// Who may add a sign-in method, as the PHP package's
/// `Keyring::allowEnrollmentWhen()`, in place of Keyring's rule that an
/// application with registration on has its users verify their email
/// first. That rule is there because anyone can register someone else's
/// address, and a sign-in method they add outlives the owner's password
/// reset: only replace it with a check that the account is really its
/// owner's, such as an admin having approved it.
///
/// A closure `Fn(&U) -> bool` is one:
///
/// ```no_run
/// # #[derive(Clone)] struct User { approved: bool }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::notification::ReceivesMail for User {
/// #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// KeyringServiceProvider::<Users>::new()
///     .allow_enrollment_when(|user: &User| user.approved);
/// ```
///
/// Implement the trait for one that has to look something up.
pub trait AuthorizesEnrollment<U>: Send + Sync + 'static {
    /// Whether `user` may add a sign-in method. Only `Ok(true)` lets them.
    fn allows(&self, user: &U) -> impl Future<Output = laravel::Result<bool>> + Send;
}

impl<U, F> AuthorizesEnrollment<U> for F
where
    U: Sync,
    F: Fn(&U) -> bool + Send + Sync + 'static,
{
    fn allows(&self, user: &U) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self(user)))
    }
}

trait ErasedEnrollment<U>: Send + Sync {
    fn allows<'a>(&'a self, user: &'a U) -> Boxed<'a, bool>;
}

impl<U: Sync + 'static, T: AuthorizesEnrollment<U>> ErasedEnrollment<U> for T {
    fn allows<'a>(&'a self, user: &'a U) -> Boxed<'a, bool> {
        Box::pin(AuthorizesEnrollment::allows(self, user))
    }
}

/// Who may be signed in at all, as the PHP package's
/// `Keyring::allowSignInWhen()`: to keep out a banned account, or one nobody
/// has approved yet. Keyring asks wherever a session starts or carries on:
/// every factor that can start a sign in, a sign in waiting for its second
/// factor, "remember me", and each request of a session that's already
/// signed in. Once the answer is no, that request is signed out and every
/// other session of the account ends with it (`not_allowed`). An account
/// that's turned away is answered like one that doesn't exist.
///
/// It's asked on every signed-in request, so answer from the user you're
/// given rather than with a query. A closure `Fn(&U) -> bool` is one:
///
/// ```no_run
/// # #[derive(Clone)] struct User { banned: bool, approved: bool }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::notification::ReceivesMail for User {
/// #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// KeyringServiceProvider::<Users>::new().allow_sign_in_when(|user: &User| !user.banned);
/// ```
///
/// Keyring only learns an account is kept out when one of its sessions
/// makes a request: sign the account out with
/// [`Sessions::sign_out_everywhere()`](crate::Sessions::sign_out_everywhere)
/// when you set the flag.
pub trait AuthorizesSignIn<U>: Send + Sync + 'static {
    /// Whether `user` may be signed in. Only `Ok(true)` lets them.
    fn allows(&self, user: &U) -> impl Future<Output = laravel::Result<bool>> + Send;
}

impl<U, F> AuthorizesSignIn<U> for F
where
    U: Sync,
    F: Fn(&U) -> bool + Send + Sync + 'static,
{
    fn allows(&self, user: &U) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self(user)))
    }
}

trait ErasedSignIn<U>: Send + Sync {
    fn allows<'a>(&'a self, user: &'a U) -> Boxed<'a, bool>;
}

impl<U: Sync + 'static, T: AuthorizesSignIn<U>> ErasedSignIn<U> for T {
    fn allows<'a>(&'a self, user: &'a U) -> Boxed<'a, bool> {
        Box::pin(AuthorizesSignIn::allows(self, user))
    }
}

/// Whether registering signs the new user in, as the PHP package's
/// `Keyring::signInAfterRegistering()`, for an application whose
/// registration says when an address is taken (`registration.reveal_taken`):
/// `false`, or a closure deciding for each user, sends them to the login
/// page instead (with the `registered` status), say until an admin approves
/// them. A user [`AuthorizesSignIn`] turns away is never signed in. Where
/// registration hides who has an account, nobody is signed in by
/// registering whatever this says.
///
/// `true`, `false` and a closure `Fn(&U, &Request) -> bool` are each one:
///
/// ```no_run
/// # #[derive(Clone)] struct User { banned: bool, approved: bool }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::notification::ReceivesMail for User {
/// #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// KeyringServiceProvider::<Users>::new()
///     .sign_in_after_registering(|user: &User, _: &laravel::http::Request| user.approved);
/// ```
pub trait SignsInAfterRegistering<U>: Send + Sync + 'static {
    /// Whether registering signs `user` in. Only `Ok(true)` does.
    fn signs_in(
        &self,
        user: &U,
        request: &laravel::http::Request,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;
}

impl<U: Sync> SignsInAfterRegistering<U> for bool {
    fn signs_in(
        &self,
        _: &U,
        _: &laravel::http::Request,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(*self))
    }
}

impl<U, F> SignsInAfterRegistering<U> for F
where
    U: Sync,
    F: Fn(&U, &laravel::http::Request) -> bool + Send + Sync + 'static,
{
    fn signs_in(
        &self,
        user: &U,
        request: &laravel::http::Request,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self(user, request)))
    }
}

trait ErasedAfterRegistering<U>: Send + Sync {
    fn signs_in<'a>(&'a self, user: &'a U, request: &'a laravel::http::Request) -> Boxed<'a, bool>;
}

impl<U: Sync + 'static, T: SignsInAfterRegistering<U>> ErasedAfterRegistering<U> for T {
    fn signs_in<'a>(&'a self, user: &'a U, request: &'a laravel::http::Request) -> Boxed<'a, bool> {
        Box::pin(SignsInAfterRegistering::signs_in(self, user, request))
    }
}

/// Whether to remember how the browser signed in, with
/// `features.last_login_method`, as the PHP package's
/// `Keyring::rememberLastLoginMethodWhen()`: given the request, the user and
/// the method, such as by asking the application's own consent records.
/// Anything but `Ok(true)` sets no cookie and takes back the one the browser
/// has; an error is reported, and the sign in goes ahead either way. Until
/// the application gives one to
/// [`remember_last_login_method_when`](crate::KeyringServiceProvider::remember_last_login_method_when),
/// every sign in is remembered.
///
/// A closure `Fn(&Request, &U, &str) -> bool` is one:
///
/// ```no_run
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::notification::ReceivesMail for User {
/// #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// KeyringServiceProvider::<Users>::new().remember_last_login_method_when(
///     |request: &laravel::http::Request, _: &User, _: &str| request.cookie("consent").as_deref() == Some("all"),
/// );
/// ```
///
/// A consent cookie the page's scripts set reads as nothing unless it's
/// listed in `EncryptCookies::except`. Implement the trait for one that has
/// to look something up.
pub trait RemembersLastLoginMethod<U>: Send + Sync + 'static {
    /// Whether to remember that `user` signed in with `method`. Only
    /// `Ok(true)` does.
    fn remembers(
        &self,
        request: &laravel::http::Request,
        user: &U,
        method: &str,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;
}

impl<U, F> RemembersLastLoginMethod<U> for F
where
    U: Sync,
    F: Fn(&laravel::http::Request, &U, &str) -> bool + Send + Sync + 'static,
{
    fn remembers(
        &self,
        request: &laravel::http::Request,
        user: &U,
        method: &str,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self(request, user, method)))
    }
}

trait ErasedLastLoginMethod<U>: Send + Sync {
    fn remembers<'a>(
        &'a self,
        request: &'a laravel::http::Request,
        user: &'a U,
        method: &'a str,
    ) -> Boxed<'a, bool>;
}

impl<U: Sync + 'static, T: RemembersLastLoginMethod<U>> ErasedLastLoginMethod<U> for T {
    fn remembers<'a>(
        &'a self,
        request: &'a laravel::http::Request,
        user: &'a U,
        method: &'a str,
    ) -> Boxed<'a, bool> {
        Box::pin(RemembersLastLoginMethod::remembers(
            self, request, user, method,
        ))
    }
}

/// A callback's future that panics, answered as an error: the application's
/// code runs in the middle of a sign in, which mustn't fail over it.
struct Unwinding<'a, T>(Boxed<'a, T>);

impl<T> Future for Unwinding<'_, T> {
    type Output = laravel::Result<T>;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let future = &mut self.0;

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(polled) => polled,
            Err(_) => std::task::Poll::Ready(Err(callback_panicked())),
        }
    }
}

fn callback_panicked() -> laravel::Error {
    laravel::Error::msg(
        "Keyring: the callback given to remember_last_login_method_when() panicked, so this sign in isn't remembered.",
    )
}

trait ErasedCreate<U>: Send + Sync {
    fn validate(&self, input: Input) -> Boxed<'_, Input>;
    fn create(&self, input: Input) -> Boxed<'_, U>;
    fn taken<'a>(&'a self, email: &'a str) -> Boxed<'a, Option<bool>>;
}

impl<U: 'static, T: CreatesNewUsers<U>> ErasedCreate<U> for T {
    fn validate(&self, input: Input) -> Boxed<'_, Input> {
        Box::pin(CreatesNewUsers::validate(self, input))
    }

    fn create(&self, input: Input) -> Boxed<'_, U> {
        Box::pin(CreatesNewUsers::create(self, input))
    }

    fn taken<'a>(&'a self, email: &'a str) -> Boxed<'a, Option<bool>> {
        Box::pin(CreatesNewUsers::taken(self, email))
    }
}

trait ErasedReset<U>: Send + Sync {
    fn reset<'a>(&'a self, user: &'a U, input: Input) -> Boxed<'a, ()>;
}

impl<U: Sync + 'static, T: ResetsUserPasswords<U>> ErasedReset<U> for T {
    fn reset<'a>(&'a self, user: &'a U, input: Input) -> Boxed<'a, ()> {
        Box::pin(ResetsUserPasswords::reset(self, user, input))
    }
}

trait ErasedUpdate<U>: Send + Sync {
    fn update<'a>(&'a self, user: &'a U, input: Input) -> Boxed<'a, ()>;
}

impl<U: Sync + 'static, T: UpdatesUserPasswords<U>> ErasedUpdate<U> for T {
    fn update<'a>(&'a self, user: &'a U, input: Input) -> Boxed<'a, ()> {
        Box::pin(UpdatesUserPasswords::update(self, user, input))
    }
}

trait ErasedEmailChanges<U>: Send + Sync {
    fn validate<'a>(&'a self, user: &'a U, input: Input) -> Boxed<'a, String>;
    fn email(&self, user: &U) -> String;
    fn update<'a>(&'a self, user: &'a U, email: &'a str, verified: bool) -> Boxed<'a, ()>;
    fn taken<'a>(&'a self, user: &'a U, email: &'a str) -> Boxed<'a, Option<bool>>;
}

impl<U: Sync + 'static, T: ChangesEmails<U>> ErasedEmailChanges<U> for T {
    fn validate<'a>(&'a self, user: &'a U, input: Input) -> Boxed<'a, String> {
        Box::pin(ChangesEmails::validate(self, user, input))
    }

    fn email(&self, user: &U) -> String {
        ChangesEmails::email(self, user)
    }

    fn update<'a>(&'a self, user: &'a U, email: &'a str, verified: bool) -> Boxed<'a, ()> {
        Box::pin(ChangesEmails::update(self, user, email, verified))
    }

    fn taken<'a>(&'a self, user: &'a U, email: &'a str) -> Boxed<'a, Option<bool>> {
        Box::pin(ChangesEmails::taken(self, user, email))
    }
}

/// What Keyring knows of a user type that verifies its email address:
/// Laravel for Rust's `MustVerifyEmail`, and its provider's
/// `mark_email_as_verified`.
pub(crate) struct Emails<U> {
    address: fn(&U) -> String,
    verified: fn(&U) -> bool,
    #[allow(clippy::type_complexity)]
    mark: Arc<dyn Fn(U) -> Boxed<'static, ()> + Send + Sync>,
}

impl<U> Clone for Emails<U> {
    fn clone(&self) -> Self {
        Self {
            address: self.address,
            verified: self.verified,
            mark: Arc::clone(&self.mark),
        }
    }
}

impl<U> Emails<U> {
    /// For the users `P` finds, whose type derives `MustVerifyEmail`.
    pub(crate) fn of<P>() -> Self
    where
        P: UserProvider<User = U>,
        U: MustVerifyEmail,
    {
        Self {
            address: |user| user.email_for_verification().to_owned(),
            verified: MustVerifyEmail::has_verified_email,
            mark: Arc::new(|user: U| {
                Box::pin(async move {
                    let users = laravel::container::resolve::<P>().await?;

                    users.mark_email_as_verified(&user).await
                })
            }),
        }
    }

    /// The address verification links go to, and are tied to.
    pub(crate) fn address(&self, user: &U) -> String {
        (self.address)(user)
    }

    pub(crate) fn verified(&self, user: &U) -> bool {
        (self.verified)(user)
    }

    /// Record that the user verified their address, with the provider.
    pub(crate) async fn mark_verified(&self, user: U) -> laravel::Result<()> {
        (self.mark)(user).await
    }
}

/// The application's actions for the users `U`, kept in the container.
pub(crate) struct Actions<U> {
    create: Option<Arc<dyn ErasedCreate<U>>>,
    reset: Option<Arc<dyn ErasedReset<U>>>,
    update: Option<Arc<dyn ErasedUpdate<U>>>,
    emails: Option<Emails<U>>,
    email_changes: Option<Arc<dyn ErasedEmailChanges<U>>>,
    impersonation: Option<Arc<dyn ErasedImpersonation<U>>>,
    enrollment: Option<Arc<dyn ErasedEnrollment<U>>>,
    sign_in: Option<Arc<dyn ErasedSignIn<U>>>,
    after_registering: Option<Arc<dyn ErasedAfterRegistering<U>>>,
    last_login_method: Option<Arc<dyn ErasedLastLoginMethod<U>>>,
}

impl<U> Clone for Actions<U> {
    fn clone(&self) -> Self {
        Self {
            create: self.create.clone(),
            reset: self.reset.clone(),
            update: self.update.clone(),
            emails: self.emails.clone(),
            email_changes: self.email_changes.clone(),
            impersonation: self.impersonation.clone(),
            enrollment: self.enrollment.clone(),
            sign_in: self.sign_in.clone(),
            after_registering: self.after_registering.clone(),
            last_login_method: self.last_login_method.clone(),
        }
    }
}

impl<U> Default for Actions<U> {
    fn default() -> Self {
        Self {
            create: None,
            reset: None,
            update: None,
            emails: None,
            email_changes: None,
            impersonation: None,
            enrollment: None,
            sign_in: None,
            after_registering: None,
            last_login_method: None,
        }
    }
}

impl<U: Authenticatable> Actions<U> {
    pub(crate) fn set_create(&mut self, action: impl CreatesNewUsers<U>) {
        self.create = Some(Arc::new(action));
    }

    pub(crate) fn set_reset(&mut self, action: impl ResetsUserPasswords<U>) {
        self.reset = Some(Arc::new(action));
    }

    pub(crate) fn set_update(&mut self, action: impl UpdatesUserPasswords<U>) {
        self.update = Some(Arc::new(action));
    }

    pub(crate) fn set_emails(&mut self, emails: Emails<U>) {
        self.emails = Some(emails);
    }

    pub(crate) fn set_impersonation(&mut self, gate: impl AuthorizesImpersonation<U>)
    where
        U: Sync,
    {
        self.impersonation = Some(Arc::new(gate));
    }

    /// Whether the application said who may impersonate whom.
    pub(crate) fn has_impersonation_gate(&self) -> bool {
        self.impersonation.is_some()
    }

    /// The application's answer to whether `impersonator` may sign in as
    /// `user`, or `None` when it gave nobody a say.
    pub(crate) async fn allows_impersonation(
        &self,
        impersonator: &U,
        user: &U,
    ) -> Option<laravel::Result<bool>> {
        match &self.impersonation {
            Some(gate) => Some(gate.allows(impersonator, user).await),
            None => None,
        }
    }

    pub(crate) fn set_enrollment(&mut self, gate: impl AuthorizesEnrollment<U>)
    where
        U: Sync,
    {
        self.enrollment = Some(Arc::new(gate));
    }

    /// Whether the user may add a sign-in method, as the PHP package's
    /// `Keyring::allowsEnrollment()`: the application's answer, when it gave
    /// one, or else whether the address is proven. With registration on,
    /// anyone can type any address, so without a way to prove it (a user
    /// type that verifies its email, with `features.email_verification`)
    /// it's an error that says what to change, as the PHP package's
    /// `EmailVerificationRequired::forEnrollment()`.
    pub(crate) async fn allows_enrollment(
        &self,
        user: &U,
        config: &crate::KeyringConfig,
    ) -> laravel::Result<bool>
    where
        U: 'static,
    {
        if let Some(gate) = &self.enrollment {
            return gate.allows(user).await;
        }

        // `verify_emails()` is only there for a user type that derives
        // `MustVerifyEmail`.
        let verifies = self.emails.is_some() && config.features.email_verification;

        if config.features.registration && !verifies {
            return Err(laravel::Error::msg(format!(
                "Keyring: registration is on, so anyone could sign up with someone else's address and add a sign-in method that outlives the owner's password reset. Users must verify their address first: derive MustVerifyEmail on [{}], call verify_emails() on KeyringServiceProvider and turn on features.email_verification. If you prove addresses another way, say who may add one with allow_enrollment_when().",
                std::any::type_name::<U>()
            )));
        }

        Ok(crate::notifications::address_proven(user))
    }

    pub(crate) fn set_sign_in(&mut self, gate: impl AuthorizesSignIn<U>)
    where
        U: Sync,
    {
        self.sign_in = Some(Arc::new(gate));
    }

    /// The application's answer to whether the user may be signed in, as
    /// the PHP package's `allowSignInWhen()` closure: yes without one.
    pub(crate) async fn allows_sign_in(&self, user: &U) -> laravel::Result<bool> {
        match &self.sign_in {
            Some(gate) => gate.allows(user).await,
            None => Ok(true),
        }
    }

    pub(crate) fn set_after_registering(&mut self, when: impl SignsInAfterRegistering<U>)
    where
        U: Sync,
    {
        self.after_registering = Some(Arc::new(when));
    }

    /// The application's answer to whether registering signs the user in:
    /// yes without one, as the PHP package's default `true`.
    pub(crate) async fn signs_in_after_registering(
        &self,
        user: &U,
        request: &laravel::http::Request,
    ) -> laravel::Result<bool> {
        match &self.after_registering {
            Some(when) => when.signs_in(user, request).await,
            None => Ok(true),
        }
    }

    pub(crate) fn set_last_login_method(&mut self, when: impl RemembersLastLoginMethod<U>)
    where
        U: Sync,
    {
        self.last_login_method = Some(Arc::new(when));
    }

    /// The application's answer to whether to remember that the user signed
    /// in with `method`: yes without one, as the PHP package's
    /// `remembersLastLoginMethod()`. One that panics is an error, as the PHP
    /// package's callback that throws is.
    pub(crate) async fn remembers_last_login_method(
        &self,
        request: &laravel::http::Request,
        user: &U,
        method: &str,
    ) -> laravel::Result<bool> {
        match &self.last_login_method {
            // A closure runs as its future is made, the rest as it's polled.
            Some(when) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                when.remembers(request, user, method)
            })) {
                Ok(remembers) => Unwinding(remembers).await,
                Err(_) => Err(callback_panicked()),
            },
            None => Ok(true),
        }
    }

    pub(crate) fn emails(&self) -> Option<&Emails<U>> {
        self.emails.as_ref()
    }

    pub(crate) fn set_email_changes(&mut self, action: impl ChangesEmails<U>)
    where
        U: Sync,
    {
        self.email_changes = Some(Arc::new(action));
    }

    /// The user's address as it's stored: the email changes action's, or
    /// the one the user type verifies, or none that Keyring can read.
    pub(crate) fn address(&self, user: &U) -> Option<String> {
        match (&self.email_changes, &self.emails) {
            (Some(changes), _) => Some(changes.email(user)),
            (None, Some(emails)) => Some(emails.address(user)),
            (None, None) => None,
        }
    }

    pub(crate) async fn validate_email_change(
        &self,
        user: &U,
        input: Input,
    ) -> laravel::Result<String> {
        self.email_changes
            .as_ref()
            .ok_or_else(missing)?
            .validate(user, input)
            .await
    }

    pub(crate) async fn save_email(
        &self,
        user: &U,
        email: &str,
        verified: bool,
    ) -> laravel::Result<()> {
        self.email_changes
            .as_ref()
            .ok_or_else(missing)?
            .update(user, email, verified)
            .await
    }

    /// The email changes action's answer to whether another account has
    /// the address, if it gives one.
    pub(crate) async fn email_taken(&self, user: &U, email: &str) -> laravel::Result<Option<bool>> {
        match &self.email_changes {
            Some(changes) => changes.taken(user, email).await,
            None => Ok(None),
        }
    }

    /// Which of the features that are on have nothing to run, as a message
    /// that says what to add, for the provider to stop the application
    /// booting with.
    pub(crate) fn check(&self, config: &crate::KeyringConfig) -> laravel::Result<()> {
        let features = &config.features;
        let missing = [
            (
                features.registration && self.create.is_none(),
                "registration is on, so give KeyringServiceProvider a `CreatesNewUsers` with `create_users_using()`",
            ),
            (
                features.reset_passwords && self.reset.is_none(),
                "password resets are on, so give KeyringServiceProvider a `ResetsUserPasswords` with `reset_user_passwords_using()`",
            ),
            (
                features.update_passwords && self.update.is_none(),
                "password changes are on, so give KeyringServiceProvider an `UpdatesUserPasswords` with `update_user_passwords_using()`",
            ),
            (
                features.email_changes && self.email_changes.is_none(),
                "email changes are on, so give KeyringServiceProvider a `ChangesEmails` with `change_emails_using()`",
            ),
            (
                features.email_verification && self.emails.is_none(),
                "email verification is on, so derive `MustVerifyEmail` for the user type and call `verify_emails()` on KeyringServiceProvider",
            ),
            // As the PHP package's `EmailVerificationRequired`: anyone could
            // register someone else's address, and a hidden registration
            // only signs new users in once they've verified it.
            (
                config.hides_registered_addresses() && !features.email_verification,
                "registration answers the same whether or not an address has an account, which needs email verification: turn on `features.email_verification`, or `registration.reveal_taken` to say when an address is taken",
            ),
        ];

        match missing.iter().find(|(missing, _)| *missing) {
            Some((_, message)) => Err(laravel::Error::msg(format!("Keyring: {message}"))),
            None => Ok(()),
        }
    }

    pub(crate) async fn validate_registration(&self, input: Input) -> laravel::Result<Input> {
        self.create
            .as_ref()
            .ok_or_else(missing)?
            .validate(input)
            .await
    }

    pub(crate) async fn create(&self, input: Input) -> laravel::Result<U> {
        self.create
            .as_ref()
            .ok_or_else(missing)?
            .create(input)
            .await
    }

    /// The action's answer to whether an address is taken, if it gives one.
    pub(crate) async fn taken(&self, email: &str) -> laravel::Result<Option<bool>> {
        match &self.create {
            Some(create) => create.taken(email).await,
            None => Ok(None),
        }
    }

    pub(crate) async fn reset(&self, user: &U, input: Input) -> laravel::Result<()> {
        self.reset
            .as_ref()
            .ok_or_else(missing)?
            .reset(user, input)
            .await
    }

    pub(crate) async fn update(&self, user: &U, input: Input) -> laravel::Result<()> {
        self.update
            .as_ref()
            .ok_or_else(missing)?
            .update(user, input)
            .await
    }
}

fn missing() -> laravel::Error {
    laravel::Error::msg(
        "Keyring: the action for this feature wasn't given to KeyringServiceProvider",
    )
}

/// How to read a user's address without waiting, for code that can't: the
/// [`Actions::address`] of the users `U`, kept as a config section the
/// provider sets, so it's the application's own.
type ReadAddress<U> = dyn Fn(&U) -> Option<String> + Send + Sync;

pub(crate) struct AddressOf<U>(Arc<ReadAddress<U>>);

impl<U: Authenticatable> AddressOf<U> {
    pub(crate) fn of(actions: Actions<U>) -> Self {
        Self(Arc::new(move |user| actions.address(user)))
    }
}

/// The user's address as it's stored, when Keyring can read it: see
/// [`Actions::address`].
pub(crate) fn address_now<U: Authenticatable>(user: &U) -> Option<String> {
    laravel::config()
        .get::<AddressOf<U>>()
        .and_then(|address| (address.0)(user))
}

/// The actions for the users `U`, as the provider registered them.
pub(crate) async fn of<U: Authenticatable>()
-> laravel::Result<laravel::container::Inject<Actions<U>>> {
    laravel::container::resolve::<Actions<U>>().await
}
