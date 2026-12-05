//! Deciding what a user must prove for each user and attempt, as the PHP
//! package's `Keyring::require()` takes a closure: give
//! [`KeyringServiceProvider::policy`](crate::KeyringServiceProvider::policy)
//! a closure of the user and the [`Attempt`], which returns a
//! [`Requirement`]. Without one, the policy is `KeyringConfig::policy`, one
//! requirement for everybody.
//!
//! ```no_run
//! # #[derive(Clone)] struct User { is_admin: bool }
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
//! use laravel_keyring::{KeyringServiceProvider, Requirement};
//! use laravel_keyring::policy::Attempt;
//!
//! let provider = KeyringServiceProvider::<Users>::new().policy(|user: &User, attempt: &Attempt| {
//!     if user.is_admin {
//!         Requirement::aal2().phishing_resistant()
//!     } else if attempt.device().is_some_and(|device| device.is_trusted()) {
//!         Requirement::aal1()
//!     } else if attempt.risk.as_ref().is_some_and(|risk| risk.is_elevated()) {
//!         Requirement::aal2()
//!     } else {
//!         // An unknown device and risk land here, so keep this the
//!         // strictest answer you want for an attempt Keyring knows nothing
//!         // about.
//!         Requirement::aal2().if_enrolled()
//!     }
//! });
//! # let _ = provider;
//! ```
//!
//! `if_enrolled()` and `no_downgrade()` work the same when a closure returns
//! them. The closure is synchronous, as the PHP package's is: everything it
//! can look at (the device, the risk) is loaded before it's asked, so look
//! up anything else from the user alone. It has to cope with no device and
//! no risk: Keyring also asks it when a user removes an authenticator, to
//! check what's left, and twice for a fresh verification
//! (`RequireFreshVerification`), once about this browser and once about one
//! nothing is known of, where the stricter answer stands, so a trusted
//! device gets no discount. Risk is always `None` there.
//!
//! In a sign in it's asked once per factor proved, after the proof, as the
//! PHP package's `DetermineRequirement` step asks it: the challenge page
//! offers what the last answer decided, and doesn't ask again.

use std::sync::Arc;

use laravel::auth::Authenticatable;
use laravel::http::Request;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::login::Requirement;
use crate::login::authenticators::Authenticator;
use crate::risk::Risk;
use crate::user::IntegerId;

pub use crate::devices::Device;

/// A sign in or step-up as the policy sees it, the PHP package's `Attempt`:
/// what it's for, what it has proved so far, whether "remember me" was
/// ticked, what the risk signals found, and the browser's device.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub purpose: events::Purpose,
    /// What it has proved so far, in order.
    pub verifications: Vec<events::Verification>,
    /// The user ticked "remember me" with the first factor.
    pub remember: bool,
    /// What the risk signals found at sign in, once they've run, or `None`:
    /// always `None` for a step-up, and when the policy is asked outside a
    /// sign in.
    pub risk: Option<Risk>,
    /// Whether risk asked for another factor. The requirement is raised to
    /// a second factor whatever the policy answers.
    pub step_up: bool,
    device: Option<Device>,
    device_id: Option<String>,
    device_resolved: bool,
}

impl Attempt {
    /// An attempt Keyring knows nothing about yet: no device looked for, no
    /// risk, nothing proved. What the policy is asked about outside a sign
    /// in, as the PHP package's `Attempt::start()`.
    pub fn unknown(purpose: events::Purpose) -> Self {
        Self {
            purpose,
            verifications: Vec::new(),
            remember: false,
            risk: None,
            step_up: false,
            device: None,
            device_id: None,
            device_resolved: false,
        }
    }

    /// The user's device for this browser, as the PHP package's
    /// `Attempt::device()`: `None` for a browser the account hasn't signed
    /// in from, before the device was looked for, or once the device has
    /// been signed out or forgotten. `Device::is_trusted()` says whether the
    /// user ticked "don't ask again on this device" and the trust hasn't run
    /// out.
    pub fn device(&self) -> Option<&Device> {
        self.device.as_ref()
    }

    /// The ID of the device the browser was found to be, which stays when
    /// the device itself is signed out or forgotten meanwhile.
    pub fn device_id(&self) -> Option<&str> {
        self.device_id.as_deref()
    }

    /// Whether the browser is one the account hasn't signed in from, as
    /// the PHP package's `Attempt::isNewDevice()`: only once the device was
    /// looked for and none was found.
    pub fn is_new_device(&self) -> bool {
        self.device_resolved && self.device_id.is_none()
    }

    /// Whether the browser's device has been looked for.
    pub fn device_resolved(&self) -> bool {
        self.device_resolved
    }

    /// Note the browser's device once it's been looked for, `None` for a
    /// new one, as the PHP package's `Attempt::resolveDevice()`: for a step
    /// that replaces [`RESOLVE_DEVICE`](crate::pipeline::RESOLVE_DEVICE),
    /// with [`find_device`] or a lookup of its own.
    pub fn resolve_device(&mut self, device: Option<Device>) {
        self.device_id = device.as_ref().map(|device| device.id.clone());
        self.device = device;
        self.device_resolved = true;
    }

    /// The attempt a stored sign in or confirm is, with its device loaded
    /// again, so trust taken away meanwhile counts at once, as the PHP
    /// package's `Attempt::device()` loads it each time it's asked. Only the
    /// owner's device that hasn't been signed out is shown; the ID stays
    /// either way, so the browser isn't taken for a new one.
    pub(crate) async fn of_stored(
        attempt: &crate::login::attempts::Attempt,
        account: &Account,
        config: &KeyringConfig,
    ) -> laravel::Result<Self> {
        let mut seen = Self {
            purpose: attempt.purpose.into(),
            verifications: attempt
                .verifications
                .iter()
                .map(events::Verification::from)
                .collect(),
            remember: attempt.remember,
            risk: attempt
                .risk
                .as_ref()
                .map(|findings| Risk::new(findings.clone(), &config.risk.levels)),
            step_up: attempt.step_up,
            device: None,
            device_id: None,
            device_resolved: false,
        };

        if attempt.device_resolved {
            seen.device_resolved = true;
            seen.device_id.clone_from(&attempt.device);
            seen.device = match &attempt.device {
                Some(id) => crate::devices::owned(account, id).await?,
                None => None,
            };
        }

        Ok(seen)
    }

    /// A sign in from this browser as one would find it, with nothing
    /// proved: what a fresh verification asks the policy about, beside an
    /// [`unknown`](Self::unknown) one.
    pub(crate) async fn here(
        request: &Request,
        account: &Account,
        config: &KeyringConfig,
    ) -> laravel::Result<Self> {
        let mut here = Self::unknown(events::Purpose::Login);
        here.resolve_device(device_of(request, account, config).await?);

        Ok(here)
    }
}

/// The user's device for the browser that sent `request`, as the PHP
/// package's `DeviceManager::find()`: `None` for one they haven't signed in
/// from, or with `features.devices` off. What the `ResolveDevice` step
/// notes, for a step that replaces it.
///
/// # Errors
///
/// When the user's ID isn't an integer Keyring can store, or the database
/// fails.
pub async fn find_device<U>(request: &Request, user: &U) -> laravel::Result<Option<Device>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let account = Account::of(user, &config)?;

    device_of(request, &account, &config).await
}

pub(crate) async fn device_of(
    request: &Request,
    account: &Account,
    config: &KeyringConfig,
) -> laravel::Result<Option<Device>> {
    if !config.features.devices {
        return Ok(None);
    }

    let token = crate::devices::token(request, config);

    match crate::devices::find(token.as_deref(), account).await? {
        Some(id) => crate::devices::owned(account, &id).await,
        None => Ok(None),
    }
}

/// The application's policy closure for the users `U`, kept as a config
/// section the provider sets, as the actions' address is.
type Decide<U> = dyn Fn(&U, &Attempt) -> Requirement + Send + Sync;

pub(crate) struct Policy<U>(pub(crate) Arc<Decide<U>>);

/// What the policy asks of this user and attempt, before what they've
/// enrolled is considered, as the PHP package's `Keyring::policy()`: the
/// closure given to
/// [`KeyringServiceProvider::policy`](crate::KeyringServiceProvider::policy),
/// or `KeyringConfig::policy` without one.
pub fn ask<U: Authenticatable>(user: &U, attempt: &Attempt) -> Requirement {
    let decide = laravel::config()
        .get::<Policy<U>>()
        .map(|policy| Arc::clone(&policy.0));

    match decide {
        Some(decide) => decide(user, attempt),
        None => laravel::config().section::<KeyringConfig>().policy.clone(),
    }
}

/// What this user must prove to complete the attempt, as the PHP package's
/// `Keyring::requirementFor()`: what the policy says ([`ask`]), with
/// `if_enrolled()` and `no_downgrade()` applied to the user's
/// authenticators as they are now. `no_downgrade()` only asks for a key
/// once the account has had one long enough to be established. With
/// `reachable`, a policy the user can't fully meet is limited to what they
/// can, as if it said `if_enrolled()`: for a check such as proving who they
/// are before adding the very key a policy asks for.
///
/// What risk asked for at sign in isn't added: a sign in raises the
/// requirement to a second factor on top of this.
///
/// # Errors
///
/// When the user's ID isn't an integer Keyring can store, or the database
/// fails.
pub async fn requirement_for<U>(
    user: &U,
    attempt: &Attempt,
    reachable: bool,
) -> laravel::Result<Requirement>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let authenticators = crate::login::authenticators::load(
        &config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await?;

    Ok(Requirement::requirement_for(
        &ask(user, attempt),
        &authenticators,
        &config,
        reachable,
    ))
}

/// What signing in asks of a user once a factor was just proved, with what
/// the steps after it found, as the PHP package's `DetermineRequirement`:
/// the policy asked, with the account's authenticators as they are now.
pub(crate) fn sign_in<U: Authenticatable>(
    user: &U,
    seen: &Attempt,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> Requirement {
    let asked = ask(user, seen);

    Requirement::sign_in_with(authenticators, config, &asked, seen.step_up)
}

/// What a fresh verification asks of the signed-in user, as the PHP
/// package's `StepUp::freshRequirement()`: the policy asked about this
/// browser and about one nothing is known of, the stricter standing, and at
/// least the strongest the account can give.
pub(crate) async fn fresh<U>(
    user: &U,
    request: &Request,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> laravel::Result<Requirement>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let here = Attempt::here(request, &Account::of(user, config)?, config).await?;
    let unknown = Attempt::unknown(events::Purpose::Login);

    Ok(Requirement::fresh_with(
        authenticators,
        config,
        &[ask(user, &here), ask(user, &unknown)],
    ))
}

/// [`fresh`], and with a level, that level's requirement as well, as the
/// PHP package's `StepUp::freshRequirement($request, $level)`.
pub(crate) async fn fresh_at_level<U>(
    user: &U,
    request: &Request,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
    level: Option<u8>,
) -> laravel::Result<Requirement>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let here = Attempt::here(request, &Account::of(user, config)?, config).await?;
    let unknown = Attempt::unknown(events::Purpose::Login);

    Ok(Requirement::fresh_at_level(
        authenticators,
        config,
        &[ask(user, &here), ask(user, &unknown)],
        level,
    ))
}
