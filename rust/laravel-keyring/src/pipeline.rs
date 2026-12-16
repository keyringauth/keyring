//! The steps a verification runs through, as the PHP package's
//! `Keyring::pipeline()` and `Keyring\Pipeline\Steps`. Every verification,
//! a sign in's first factor (a password, a passkey alone or a single
//! sign-on link), an answer on the challenge page and a confirm, runs these
//! in order:
//!
//! | Step | Does |
//! |---|---|
//! | [`ENSURE_NOT_THROTTLED`] | Checks the factor's rate limits and locks out repeated failures. |
//! | [`VERIFY_FACTOR`] | Identifies the user for a first factor and checks the proof. A failure stops it. |
//! | [`RESOLVE_DEVICE`] | Notes the browser's device, for the policy and the risk signals. |
//! | [`ENSURE_NOT_RISK_LOCKED`] | Refuses a user under a risk lock. Skipped for a confirm. |
//! | [`ASSESS_RISK`] | Runs the risk signals once per sign in. Skipped for a confirm. |
//! | [`DETERMINE_REQUIREMENT`] | Asks the [policy](crate::policy) what the user must prove. |
//! | [`COMPLETE_ATTEMPT`] | Signs the user in, or confirms them, once the requirement is met, or keeps the attempt for the challenge page. |
//!
//! An application adds steps of its own with
//! [`KeyringServiceProvider::pipeline`](crate::KeyringServiceProvider::pipeline),
//! and may replace or remove [`RESOLVE_DEVICE`] and [`ASSESS_RISK`]. The
//! others are what Keyring's guarantees rest on: `replace()` or `remove()`
//! on one stops the application booting.
//!
//! To take out [`ENSURE_NOT_RISK_LOCKED`] or [`DETERMINE_REQUIREMENT`]
//! anyway, as the PHP package's `dangerouslyReplace()` and
//! `dangerouslyRemove()` do, use [`Steps::dangerously_replace`] or
//! [`Steps::dangerously_remove`]. What the step checked is then up to the
//! application: Keyring logs a warning as it boots, and
//! [`dangerously_changed_steps`] lists the step, for a test to acknowledge.
//! A replacement for the risk lock looks with
//! [`risk::is_locked`](crate::risk::is_locked) and marks that it did
//! ([`Context::risk_lock_checked`]); one for the requirement sets
//! [`Context::requirement`], from
//! [`policy::requirement_for`](crate::policy::requirement_for) say. A sign
//! in whose replacement sets none is asked of the policy as Keyring asks
//! it.
//!
//! [`ENSURE_NOT_THROTTLED`], [`VERIFY_FACTOR`] and [`COMPLETE_ATTEMPT`] can't
//! be taken out even dangerously here: they're fixed places in Keyring's own
//! code around the steps, not steps (see [`Steps::dangerously_replace`]).
//!
//! Before a verification completes the attempt, signing the user in or
//! confirming them, Keyring checks that the risk lock was looked at for
//! it, unless its step was dangerously changed. If not, as when a step of
//! the application's own took back the mark, it logs an error, dispatches
//! [`VerificationRefused`](crate::events::VerificationRefused) (a
//! `verification_refused` entry in the security log) and refuses it as a
//! wrong proof, as the PHP package's `CompleteAttempt` does. One that
//! leaves the attempt short of its requirement goes on to the challenge
//! page unchecked, as in the PHP package: the steps run again for every
//! answer there, so the answer that completes it is checked then.
//!
//! ```no_run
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
//! use laravel_keyring::events::Purpose;
//! use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
//!
//! /// Sign ins from the guest network are refused, as a wrong password is.
//! #[derive(Debug)]
//! struct RefuseGuestNetwork;
//!
//! impl Step for RefuseGuestNetwork {
//!     fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
//!         Box::pin(async move {
//!             let guest = context.request.header("x-network") == Some("guest");
//!
//!             Ok(if context.attempt.purpose == Purpose::Login && guest {
//!                 Flow::Fail
//!             } else {
//!                 Flow::Next
//!             })
//!         })
//!     }
//! }
//!
//! let provider = KeyringServiceProvider::<Users>::new()
//!     .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, RefuseGuestNetwork));
//! # let _ = provider;
//! ```
//!
//! A step of the application's own runs between [`VERIFY_FACTOR`] and
//! [`COMPLETE_ATTEMPT`], once the proof is right: Keyring's checks before
//! the proof and its sign in after are fixed places in its own code here,
//! not steps Laravel for Rust could run in any order. Failing it answers as a
//! wrong proof would, and counts toward the rate limits as one does,
//! without saying the factor failed (`FactorFailed`): it was right.
//!
//! Every verification runs the steps: a sign in's first factor, then each
//! answer on the challenge page, and each answer on the confirm page. A step
//! that should only act once per sign in says so itself, as Keyring's own
//! `AssessRisk` does. One that replaces it runs the signals with
//! [`risk::assess`](crate::risk::assess) on [`Assessment::of_step`], carries
//! out the answer with [`risk::enforce`](crate::risk::enforce), and sets the
//! attempt's `risk` and `step_up`. It goes before
//! [`DETERMINE_REQUIREMENT`], where it is by default: after it, `step_up`
//! only counts from the next answer on.
//!
//! ```no_run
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
//! use laravel_keyring::events::Purpose;
//! use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
//! use laravel_keyring::risk::{self, Assessment, Checkpoint};
//! use laravel_keyring::{KeyringConfig, KeyringServiceProvider};
//!
//! /// Keyring's own risk step, with a second factor asked for anything the
//! /// signals found.
//! #[derive(Debug)]
//! struct StrictRisk;
//!
//! impl Step for StrictRisk {
//!     fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
//!         Box::pin(async move {
//!             // Once per sign in, as `AssessRisk`: never on a confirm, and
//!             // not again on the challenge page.
//!             if context.attempt.purpose != Purpose::Login || context.attempt.risk.is_some() {
//!                 return Ok(Flow::Next);
//!             }
//!
//!             let config = laravel::config().section::<KeyringConfig>().clone();
//!             let found = risk::assess(&Assessment::of_step(context, &config)).await?;
//!             let user = context.user::<User>().expect("the application's user").clone();
//!             let action = risk::enforce::<Users>(&user, &found, Checkpoint::Login).await?;
//!
//!             context.attempt.step_up = action.step_up || !found.findings.is_empty();
//!             context.attempt.risk = Some(found);
//!
//!             Ok(if action.deny { Flow::Fail } else { Flow::Next })
//!         })
//!     }
//! }
//!
//! let provider = KeyringServiceProvider::<Users>::new()
//!     .pipeline(|steps| steps.replace(pipeline::ASSESS_RISK, StrictRisk));
//! # let _ = provider;
//! ```
//!
//! A step that replaces [`RESOLVE_DEVICE`] notes the device with
//! [`Attempt::resolve_device`] (and [`find_device`](crate::policy::find_device)
//! for Keyring's own lookup), as the risk signals and the policy only call a
//! browser new once it has been looked for. Without one, no browser is new.
//!
//! [`Context::new`] makes a context to test a step with.

use std::any::Any;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::http::Request;
use laravel::session::Session;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::login::Requirement;
use crate::login::authenticators::Authenticator;
use crate::policy::Attempt;
use crate::risk::{self, Assessment, Checkpoint};
use crate::user::IntegerId;

/// Checks the factor's rate limits. Mandatory.
pub const ENSURE_NOT_THROTTLED: &str = "EnsureNotThrottled";
/// Checks the proof. Mandatory.
pub const VERIFY_FACTOR: &str = "VerifyFactor";
/// Notes the browser's device.
pub const RESOLVE_DEVICE: &str = "ResolveDevice";
/// Refuses a user under a risk lock. Mandatory.
pub const ENSURE_NOT_RISK_LOCKED: &str = "EnsureNotRiskLocked";
/// Runs the risk signals once per sign in.
pub const ASSESS_RISK: &str = "AssessRisk";
/// Asks the policy what the user must prove. Mandatory.
pub const DETERMINE_REQUIREMENT: &str = "DetermineRequirement";
/// Signs the user in or confirms them. Mandatory.
pub const COMPLETE_ATTEMPT: &str = "CompleteAttempt";

/// The security checks that `replace()` and `remove()` refuse to touch, as
/// the PHP package's `Steps::MANDATORY`.
const MANDATORY: [&str; 5] = [
    ENSURE_NOT_THROTTLED,
    VERIFY_FACTOR,
    ENSURE_NOT_RISK_LOCKED,
    DETERMINE_REQUIREMENT,
    COMPLETE_ATTEMPT,
];

/// The mandatory checks that are fixed places in Keyring's own code rather
/// than steps it runs, so not even `dangerously_replace()` and
/// `dangerously_remove()` can take them out, each with why.
const FIXED: [(&str, &str); 3] = [
    (
        ENSURE_NOT_THROTTLED,
        "its rate limits are asked before the proof is checked and settled by how the \
        verification went, around everything after it, which a step that runs once and \
        answers can't do",
    ),
    (
        VERIFY_FACTOR,
        "it identifies the user and checks the proof, before there's anyone for a step to \
        run for",
    ),
    (
        COMPLETE_ATTEMPT,
        "it signs the user in or confirms them, with Keyring's own session, remember me and \
        device handling",
    ),
];

/// What a step says about the verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Carry on to the next step.
    Next,
    /// Refuse it, as a wrong proof is refused (the PHP package's
    /// `$context->fail()`): the generic error, counted toward the rate
    /// limits like a wrong proof.
    Fail,
}

/// What [`Step::handle`] returns.
pub type Handling<'a> = Pin<Box<dyn Future<Output = laravel::Result<Flow>> + Send + 'a>>;

/// A step of the application's own, as a PHP pipeline step's `handle()`.
pub trait Step: Debug + Send + Sync + 'static {
    /// Look at the verification, and change it if need be: its
    /// [`Context::attempt`] is what the policy is asked about after it, so a
    /// step that runs its own risk check sets the attempt's `risk` and
    /// `step_up` there, before [`DETERMINE_REQUIREMENT`]: set after it, they
    /// only count from the next answer on. An error fails the verification
    /// with it.
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a>;

    /// Its name, which `before()`, `after()`, `replace()` and `remove()`
    /// find it by: its type's own name without its path, as the PHP
    /// package names a step by its class (`RefuseGuestNetwork`), unless it
    /// says otherwise.
    fn name(&self) -> &str {
        short_name(std::any::type_name::<Self>())
    }
}

/// A type's name without its path or its parameters.
fn short_name(full: &'static str) -> &'static str {
    let bare = full.split('<').next().unwrap_or(full);

    bare.rsplit("::").next().unwrap_or(bare)
}

/// What travels through the steps, as the PHP package's `Context`: the
/// request, the factor that was just proved, the attempt as the policy sees
/// it, and the requirement once [`DETERMINE_REQUIREMENT`] has asked for it.
pub struct Context<'a> {
    pub request: &'a Request,
    /// The key of the factor that was just proved, such as `password`.
    pub factor: String,
    /// Whether the factor also identified the user: a sign in's first.
    pub identifying: bool,
    /// The attempt, with what was just proved among its verifications.
    pub attempt: Attempt,
    /// What the user must prove, once [`DETERMINE_REQUIREMENT`] has run: a
    /// sign in's from the policy, a confirm's what it was started with.
    pub requirement: Option<Requirement>,
    /// Whether the risk lock was looked at for this verification, as the
    /// PHP package's `Context::$riskLockChecked`: [`ENSURE_NOT_RISK_LOCKED`]
    /// sets it, and so does a step that dangerously replaces it. A
    /// verification that gets through the steps without it is refused (see
    /// [`VerificationRefused`](crate::events::VerificationRefused)), unless
    /// that step was dangerously changed.
    pub risk_lock_checked: bool,
    user: &'a (dyn Any + Send + Sync),
    pub(crate) account: Account,
    /// The attempt as the risk signals see it, from when the steps began.
    pub(crate) seen: events::Attempt,
    /// Set by [`Context::lockout`]: `Some(retry_after)` stops the pipeline
    /// and answers `429` without counting a failure.
    locked_out: Option<Option<u64>>,
}

impl Debug for Context<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("factor", &self.factor)
            .field("identifying", &self.identifying)
            .field("attempt", &self.attempt)
            .field("requirement", &self.requirement)
            .field("risk_lock_checked", &self.risk_lock_checked)
            .finish_non_exhaustive()
    }
}

impl<'a> Context<'a> {
    /// The context a verification of `factor` (its key, such as `totp`)
    /// carries through the steps: Keyring makes it, and an application
    /// makes one to test a step of its own. `identifying` is whether the
    /// factor also identified the user, as a sign in's first does.
    ///
    /// # Errors
    ///
    /// When the user's ID isn't an integer Keyring can store.
    pub fn new<U>(
        request: &'a Request,
        factor: &str,
        identifying: bool,
        attempt: Attempt,
        user: &'a U,
    ) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let config = laravel::config().section::<KeyringConfig>().clone();
        let seen = events::Attempt {
            purpose: attempt.purpose,
            verifications: attempt.verifications.clone(),
        };

        Ok(Self {
            request,
            factor: factor.to_owned(),
            identifying,
            attempt,
            requirement: None,
            risk_lock_checked: false,
            user,
            account: Account::of(user, &config)?,
            seen,
            locked_out: None,
        })
    }

    /// Lock the verification out, answering `429` as a rate limit does (the
    /// PHP package's `$context->lockout()`): `Some(wait)` says how long until
    /// another attempt is allowed (rounded up to whole seconds, at least one,
    /// or locked until reset or re-setup when past `limits.longest_lock`),
    /// and `None` locks it out without a wait time (waiting won't lift it).
    ///
    /// Stops the pipeline after this step returns, whether it returns the
    /// [`Flow`] this gives back or [`Flow::Next`]: the attempt isn't counted
    /// as a failure (`FactorFailed` and `AccountLocked` don't fire), and
    /// [`Lockout`](crate::events::Lockout) is dispatched (logging `locked_out`
    /// in the security log).
    ///
    /// # Security
    ///
    /// Custom pipeline steps in this crate run after [`VERIFY_FACTOR`], once
    /// the proof has already succeeded. Calling `lockout()` therefore answers
    /// `429` for a valid proof while a wrong proof answers `422`, letting a
    /// caller distinguish the two. Only use `lockout()` when that signal is
    /// acceptable (for example, on already-authenticated confirm or challenge
    /// steps, or checks where credential confirmation is expected); return
    /// [`Flow::Fail`] to refuse quietly like a wrong proof.
    pub fn lockout(&mut self, retry_after: Option<Duration>) -> Flow {
        self.locked_out = Some(retry_after.map(retry_after_seconds));
        Flow::Fail
    }

    /// Whether a step locked this verification out, and how many seconds it
    /// asked the caller to wait (`Some(None)` when waiting won't lift it).
    pub fn locked_out(&self) -> Option<Option<u64>> {
        self.locked_out
    }

    /// The user as the risk signals and `Assessment` hold them.
    pub(crate) fn any_user(&self) -> &'a (dyn Any + Send + Sync) {
        self.user
    }

    /// The user, as the application's own type: `None` for another type.
    pub fn user<U: 'static>(&self) -> Option<&U> {
        self.user.downcast_ref()
    }
}

#[derive(Clone)]
enum Entry {
    Builtin(&'static str),
    Custom(Arc<dyn Step>),
}

impl Entry {
    fn name(&self) -> &str {
        match self {
            Self::Builtin(name) => name,
            Self::Custom(step) => step.name(),
        }
    }
}

impl Debug for Entry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// The ordered steps, as the PHP package's `Steps`: change them in the
/// closure given to
/// [`KeyringServiceProvider::pipeline`](crate::KeyringServiceProvider::pipeline).
/// A change Keyring refuses, naming a step that isn't there, touching a
/// mandatory one without `dangerously`, or putting one of the application's
/// own outside the steps it can run in, stops the application booting with
/// the reason.
#[derive(Debug, Clone)]
pub struct Steps {
    steps: Vec<Entry>,
    refused: Vec<String>,
    dangerously_changed: Vec<String>,
}

impl Default for Steps {
    fn default() -> Self {
        Self::defaults()
    }
}

impl Steps {
    /// Keyring's own steps, in order.
    pub fn defaults() -> Self {
        Self {
            steps: [
                ENSURE_NOT_THROTTLED,
                VERIFY_FACTOR,
                RESOLVE_DEVICE,
                ENSURE_NOT_RISK_LOCKED,
                ASSESS_RISK,
                DETERMINE_REQUIREMENT,
                COMPLETE_ATTEMPT,
            ]
            .into_iter()
            .map(Entry::Builtin)
            .collect(),
            refused: Vec::new(),
            dangerously_changed: Vec::new(),
        }
    }

    /// Put `step` just before the step named `existing`.
    #[must_use]
    pub fn before(self, existing: &str, step: impl Step) -> Self {
        self.insert(existing, 0, step)
    }

    /// Put `step` just after the step named `existing`.
    #[must_use]
    pub fn after(self, existing: &str, step: impl Step) -> Self {
        self.insert(existing, 1, step)
    }

    /// Put `step` in place of the step named `existing`, which mustn't be
    /// mandatory.
    #[must_use]
    pub fn replace(mut self, existing: &str, step: impl Step) -> Self {
        let Some(index) = self.index_of(existing) else {
            return self;
        };

        if self.refuse_mandatory(existing) {
            return self;
        }

        self.steps[index] = Entry::Custom(Arc::new(step));
        self.check_placed(index);
        self
    }

    /// Take out the step named `existing`, which mustn't be mandatory.
    #[must_use]
    pub fn remove(mut self, existing: &str) -> Self {
        let Some(index) = self.index_of(existing) else {
            return self;
        };

        if self.refuse_mandatory(existing) {
            return self;
        }

        self.steps.remove(index);
        self
    }

    /// Put `step` in place of the step named `existing` even if it's
    /// mandatory, giving up the check it performs, as the PHP package's
    /// `dangerouslyReplace()`. Keyring logs a warning as it boots, and
    /// [`dangerously_changed_steps`] lists `existing` for a test to
    /// acknowledge. What it checked is then up to `step`: see the
    /// [module](self) for what one that replaces [`ENSURE_NOT_RISK_LOCKED`]
    /// or [`DETERMINE_REQUIREMENT`] does.
    ///
    /// [`ENSURE_NOT_THROTTLED`], [`VERIFY_FACTOR`] and [`COMPLETE_ATTEMPT`]
    /// are refused even here, which stops the application booting: they
    /// aren't steps Keyring runs in order but fixed places in its own code
    /// around them. The rate limits are asked before the proof and settled
    /// by how everything after it went, the proof is what finds the user a
    /// step runs for, and completing signs the user in with Keyring's own
    /// session handling, where a [`Step`] runs once, after the proof, and
    /// answers.
    #[must_use]
    pub fn dangerously_replace(mut self, existing: &str, step: impl Step) -> Self {
        let Some(index) = self.index_of(existing) else {
            return self;
        };

        if self.refuse_fixed(existing) {
            return self;
        }

        self.steps[index] = Entry::Custom(Arc::new(step));
        self.dangerously_changed.push(existing.to_owned());
        self.check_placed(index);
        self
    }

    /// Take out the step named `existing` even if it's mandatory, giving up
    /// the check it performs, as the PHP package's `dangerouslyRemove()`.
    /// As [`dangerously_replace`](Self::dangerously_replace), and refused
    /// for the same steps.
    #[must_use]
    pub fn dangerously_remove(mut self, existing: &str) -> Self {
        let Some(index) = self.index_of(existing) else {
            return self;
        };

        if self.refuse_fixed(existing) {
            return self;
        }

        self.steps.remove(index);
        self.dangerously_changed.push(existing.to_owned());
        self
    }

    /// The steps' names, in order, as the PHP package's `Keyring::steps()`.
    pub fn names(&self) -> Vec<&str> {
        self.steps.iter().map(Entry::name).collect()
    }

    /// The steps taken out with
    /// [`dangerously_replace`](Self::dangerously_replace) or
    /// [`dangerously_remove`](Self::dangerously_remove), in the order they
    /// were, as the PHP package's `Steps::dangerouslyChanged()`.
    pub fn dangerously_changed(&self) -> Vec<&str> {
        self.dangerously_changed
            .iter()
            .map(String::as_str)
            .collect()
    }

    /// The changes refused, each with why: the application doesn't boot
    /// while there are any.
    pub(crate) fn refused(&self) -> &[String] {
        &self.refused
    }

    fn insert(mut self, existing: &str, offset: usize, step: impl Step) -> Self {
        let Some(index) = self.index_of(existing) else {
            return self;
        };

        self.steps
            .insert(index + offset, Entry::Custom(Arc::new(step)));
        self.check_placed(index + offset);
        self
    }

    fn index_of(&mut self, step: &str) -> Option<usize> {
        let index = self.steps.iter().position(|entry| entry.name() == step);

        if index.is_none() {
            self.refused
                .push(format!("Step [{step}] is not in the pipeline."));
        }

        index
    }

    fn refuse_mandatory(&mut self, step: &str) -> bool {
        if !MANDATORY.contains(&step) {
            return false;
        }

        self.refused.push(match fixed(step) {
            Some(why) => format!(
                "Step [{step}] is mandatory: without it a security check stops running. \
                It can't be replaced or removed here, even dangerously: {why}."
            ),
            None => format!(
                "Step [{step}] is mandatory: without it a security check stops running. \
                Use dangerously_replace() or dangerously_remove() if you really mean to give \
                that check up."
            ),
        });

        true
    }

    /// Refuse a dangerous change to a check that's fixed in Keyring's code.
    fn refuse_fixed(&mut self, step: &str) -> bool {
        let Some(why) = fixed(step) else {
            return false;
        };

        self.refused.push(format!(
            "Step [{step}] can't be dangerously replaced or removed here: {why}."
        ));

        true
    }

    /// A step of the application's own only runs once the proof is right
    /// and before the attempt completes: anywhere else, Keyring's own code
    /// would never reach it, so it's refused rather than skipped.
    fn check_placed(&mut self, index: usize) {
        let position = |name: &str| self.steps.iter().position(|entry| entry.name() == name);
        let (Some(verify), Some(complete)) = (position(VERIFY_FACTOR), position(COMPLETE_ATTEMPT))
        else {
            return;
        };

        if index <= verify || index >= complete {
            let name = self.steps[index].name().to_owned();
            self.refused.push(format!(
                "Step [{name}] can't run before {VERIFY_FACTOR} or after {COMPLETE_ATTEMPT}: \
                the application's own steps run between them."
            ));
        }
    }

    /// The steps that run once the proof is right, before the attempt
    /// completes.
    fn between(&self) -> &[Entry] {
        let verify = self
            .steps
            .iter()
            .position(|entry| entry.name() == VERIFY_FACTOR)
            .map_or(0, |index| index + 1);
        let complete = self
            .steps
            .iter()
            .position(|entry| entry.name() == COMPLETE_ATTEMPT)
            .unwrap_or(self.steps.len());

        self.steps.get(verify..complete).unwrap_or_default()
    }
}

/// Why a mandatory check can't be taken out even dangerously, for one
/// that's a fixed place in Keyring's code.
fn fixed(step: &str) -> Option<&'static str> {
    FIXED
        .iter()
        .find(|(name, _)| *name == step)
        .map(|(_, why)| *why)
}

/// The pipeline as the application changed it, kept as a config section
/// the provider sets.
pub(crate) struct Pipeline(pub(crate) Steps);

fn steps() -> Steps {
    laravel::config()
        .get::<Pipeline>()
        .map_or_else(Steps::defaults, |pipeline| pipeline.0.clone())
}

/// The steps' names, in order, as the PHP package's `Keyring::steps()`.
pub fn names() -> Vec<String> {
    steps().names().into_iter().map(str::to_owned).collect()
}

/// The steps the application took out with [`Steps::dangerously_replace`]
/// or [`Steps::dangerously_remove`], as the PHP package's
/// `Keyring::dangerouslyChangedSteps()`.
/// [`KeyringConformance`](crate::testing::KeyringConformance) fails until
/// each is acknowledged with `acknowledge_dangerous_steps()`, as the PHP
/// package's does until it's listed in `keyringAcknowledgedDangerousSteps()`.
pub fn dangerously_changed_steps() -> Vec<String> {
    steps()
        .dangerously_changed()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Log a warning for each step the application dangerously changed, as
/// the PHP package's `Keyring::pipeline()` does: once, as Keyring boots.
pub(crate) fn warn_dangerously_changed(steps: &Steps) {
    let mut warned: Vec<&str> = Vec::new();

    for step in steps.dangerously_changed() {
        if warned.contains(&step) {
            continue;
        }

        tracing::warn!(
            target: "keyring",
            "Keyring's [{step}] pipeline step was dangerously removed or replaced, so the security check it performs is off."
        );
        warned.push(step);
    }
}

/// Round a lockout wait duration up to whole seconds, at least one.
fn retry_after_seconds(wait: Duration) -> u64 {
    let seconds = wait
        .as_secs()
        .saturating_add(u64::from(wait.subsec_nanos() > 0));
    seconds.max(1)
}

/// How running the steps between a right proof and completing the attempt went.
pub(crate) enum Outcome<'a> {
    Passed(Box<Context<'a>>),
    Failed,
    LockedOut(Option<u64>),
}

/// Run the steps between a right proof and completing the attempt, in
/// order. [`Outcome::Failed`] refuses as a wrong proof without saying the
/// factor failed (`FactorFailed`): it was right. [`Outcome::LockedOut`]
/// locks the attempt out (`429`, `Lockout` event, `locked_out` log entry)
/// without counting it as a failure.
///
/// `authenticators` are the user's as they are now, which the requirement
/// is decided from; `stored` is the requirement a confirm was started with,
/// which it keeps.
pub(crate) async fn run<'a, U>(
    mut context: Context<'a>,
    user: &U,
    authenticators: &[Authenticator],
    stored: Option<&Requirement>,
    config: &KeyringConfig,
    session: Option<&Session>,
) -> laravel::Result<Outcome<'a>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let login = context.attempt.purpose == events::Purpose::Login;
    let steps = steps();
    // What was proved, as the caller goes by it whatever a step does to
    // the context's copy.
    let proved = context.attempt.verifications.clone();

    for entry in steps.between() {
        let flow = match entry {
            Entry::Builtin(RESOLVE_DEVICE) => {
                // As the PHP package's `ResolveDevice`: once per attempt,
                // and none without devices.
                if !context.attempt.device_resolved() {
                    let device =
                        crate::policy::device_of(context.request, &context.account, config).await?;
                    context.attempt.resolve_device(device);
                }

                Flow::Next
            }
            Entry::Builtin(ENSURE_NOT_RISK_LOCKED) => {
                context.risk_lock_checked = true;

                if login && risk::locked(&context.account).await? {
                    Flow::Fail
                } else {
                    Flow::Next
                }
            }
            Entry::Builtin(ASSESS_RISK) => {
                if login && context.attempt.risk.is_none() {
                    assess_risk(&mut context, user, config, session).await?
                } else {
                    Flow::Next
                }
            }
            Entry::Builtin(DETERMINE_REQUIREMENT) => {
                context.requirement = Some(match stored {
                    Some(requirement) if !login => requirement.clone(),
                    _ => crate::policy::sign_in(user, &context.attempt, authenticators, config),
                });

                Flow::Next
            }
            Entry::Builtin(_) => Flow::Next,
            Entry::Custom(step) => step.handle(&mut context).await?,
        };

        if let Some(retry_after) = context.locked_out {
            return Ok(Outcome::LockedOut(retry_after));
        }

        if flow == Flow::Fail {
            return Ok(Outcome::Failed);
        }
    }

    // Only an attempt this completes meets the final gate, as the PHP
    // package's `CompleteAttempt` saves one that isn't for the challenge
    // page first. Whether it does is decided as the caller then decides
    // it, from what was proved and the requirement it goes by: for a sign
    // in the step's, else the one it was started with, else the policy's;
    // for a confirm the one it was started with.
    let requirement = if login {
        context.requirement.clone().or_else(|| stored.cloned())
    } else {
        stored.cloned().or_else(|| context.requirement.clone())
    }
    .unwrap_or_else(|| crate::policy::sign_in(user, &context.attempt, authenticators, config));
    let skipped = if requirement.is_met_by(&proved) {
        skipped_checks(&context, &steps)
    } else {
        Vec::new()
    };

    if !skipped.is_empty() {
        tracing::error!(
            target: "keyring",
            "Keyring refused to complete a verification because these steps did not run before it: {}",
            skipped.join(", ")
        );
        events::dispatch(events::VerificationRefused {
            user: user.clone(),
            attempt: events::Attempt {
                purpose: context.attempt.purpose,
                verifications: context.attempt.verifications.clone(),
            },
            factor: context.factor.clone(),
            skipped,
        })
        .await?;

        return Ok(Outcome::Failed);
    }

    Ok(Outcome::Passed(Box::new(context)))
}

/// The final gate, as the PHP package's `CompleteAttempt::skippedChecks()`:
/// however the steps were arranged, the checks they make must have been
/// made for this verification, unless their step was dangerously changed.
///
/// The PHP package's also checks that the rate limits were asked and the
/// proof was checked. Here both are fixed places in Keyring's code before
/// the steps run at all, so they always were by now.
fn skipped_checks(context: &Context<'_>, steps: &Steps) -> Vec<String> {
    let given_up = steps.dangerously_changed();
    let mut skipped = Vec::new();

    if !context.risk_lock_checked && !given_up.contains(&ENSURE_NOT_RISK_LOCKED) {
        skipped.push(ENSURE_NOT_RISK_LOCKED.to_owned());
    }

    skipped
}

/// The `AssessRisk` step, as the PHP package's: the signals run once per
/// sign in, and their answer is carried out. One that denies it fails the
/// step.
///
/// Its work is on the heap: inside a sign in's own future, the signals'
/// would make that too large for a thread's stack.
async fn assess_risk<U: Authenticatable>(
    context: &mut Context<'_>,
    user: &U,
    config: &KeyringConfig,
    session: Option<&Session>,
) -> laravel::Result<Flow> {
    Box::pin(async move {
        let found = risk::assess(&Assessment::of_step(context, config)).await?;
        let action =
            risk::enforce_for(user, &context.account, &found, Checkpoint::Login, session).await?;

        context.attempt.risk = Some(found);
        context.attempt.step_up = action.step_up;

        Ok(if action.deny { Flow::Fail } else { Flow::Next })
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Mine;

    impl Step for Mine {
        fn handle<'a>(&'a self, _: &'a mut Context<'_>) -> Handling<'a> {
            Box::pin(async { Ok(Flow::Next) })
        }

        fn name(&self) -> &str {
            "Mine"
        }
    }

    #[test]
    fn the_defaults_are_the_php_packages_steps_in_order() {
        assert_eq!(
            Steps::defaults().names(),
            [
                ENSURE_NOT_THROTTLED,
                VERIFY_FACTOR,
                RESOLVE_DEVICE,
                ENSURE_NOT_RISK_LOCKED,
                ASSESS_RISK,
                DETERMINE_REQUIREMENT,
                COMPLETE_ATTEMPT,
            ]
        );
    }

    #[test]
    fn steps_go_before_after_and_in_place_of_others() {
        let steps = Steps::defaults()
            .after(RESOLVE_DEVICE, Mine)
            .replace(ASSESS_RISK, Mine)
            .remove(RESOLVE_DEVICE);

        assert!(steps.refused().is_empty());
        assert_eq!(
            steps.names(),
            [
                ENSURE_NOT_THROTTLED,
                VERIFY_FACTOR,
                "Mine",
                ENSURE_NOT_RISK_LOCKED,
                "Mine",
                DETERMINE_REQUIREMENT,
                COMPLETE_ATTEMPT,
            ]
        );
        assert_eq!(steps.between().len(), 4);
    }

    #[test]
    fn a_step_names_its_type_unless_it_says_otherwise() {
        #[derive(Debug)]
        struct Unnamed;

        impl Step for Unnamed {
            fn handle<'a>(&'a self, _: &'a mut Context<'_>) -> Handling<'a> {
                Box::pin(async { Ok(Flow::Next) })
            }
        }

        assert!(Unnamed.name().ends_with("Unnamed"));
    }

    #[test]
    fn mandatory_steps_are_never_replaced_or_removed() {
        for step in MANDATORY {
            let replaced = Steps::defaults().replace(step, Mine);
            assert_eq!(replaced.refused().len(), 1, "{step}");
            assert_eq!(replaced.names(), Steps::defaults().names());

            let removed = Steps::defaults().remove(step);
            assert_eq!(removed.refused().len(), 1, "{step}");
            assert_eq!(removed.names(), Steps::defaults().names());
        }
    }

    #[test]
    fn the_mandatory_steps_that_are_steps_can_be_dangerously_replaced_or_removed() {
        let steps = Steps::defaults()
            .dangerously_replace(ENSURE_NOT_RISK_LOCKED, Mine)
            .dangerously_remove(DETERMINE_REQUIREMENT);

        assert!(steps.refused().is_empty(), "{:?}", steps.refused());
        assert_eq!(
            steps.names(),
            [
                ENSURE_NOT_THROTTLED,
                VERIFY_FACTOR,
                RESOLVE_DEVICE,
                "Mine",
                ASSESS_RISK,
                COMPLETE_ATTEMPT,
            ]
        );
        assert_eq!(
            steps.dangerously_changed(),
            [ENSURE_NOT_RISK_LOCKED, DETERMINE_REQUIREMENT]
        );
    }

    #[test]
    fn a_step_that_isnt_mandatory_is_listed_when_dangerously_changed() {
        let steps = Steps::defaults().dangerously_remove(ASSESS_RISK);

        assert!(steps.refused().is_empty());
        assert_eq!(steps.dangerously_changed(), [ASSESS_RISK]);
        assert!(
            Steps::defaults()
                .remove(ASSESS_RISK)
                .dangerously_changed()
                .is_empty()
        );
    }

    #[test]
    fn the_checks_fixed_in_keyrings_code_are_refused_even_dangerously() {
        for (step, _) in FIXED {
            for steps in [
                Steps::defaults().dangerously_replace(step, Mine),
                Steps::defaults().dangerously_remove(step),
            ] {
                assert_eq!(steps.refused().len(), 1, "{step}: {:?}", steps.refused());
                assert!(steps.refused()[0].contains("can't be dangerously"));
                assert_eq!(steps.names(), Steps::defaults().names());
                assert!(steps.dangerously_changed().is_empty());
            }
        }
    }

    #[test]
    fn replacing_a_mandatory_step_says_whether_it_can_be_given_up_dangerously() {
        assert!(
            Steps::defaults().remove(ENSURE_NOT_RISK_LOCKED).refused()[0]
                .contains("Use dangerously_replace() or dangerously_remove()")
        );
        assert!(
            Steps::defaults().remove(ENSURE_NOT_THROTTLED).refused()[0]
                .contains("even dangerously")
        );
    }

    #[test]
    fn a_dangerous_change_to_a_step_that_isnt_there_is_refused() {
        let steps = Steps::defaults().dangerously_remove("Nowhere");

        assert_eq!(steps.refused(), ["Step [Nowhere] is not in the pipeline."]);
        assert!(steps.dangerously_changed().is_empty());
    }

    #[test]
    fn a_step_that_isnt_there_is_refused() {
        let steps = Steps::defaults().after("Nowhere", Mine);

        assert_eq!(steps.refused(), ["Step [Nowhere] is not in the pipeline."]);
    }

    #[test]
    fn steps_of_the_applications_own_only_run_between_the_proof_and_completing() {
        assert!(
            !Steps::defaults()
                .before(VERIFY_FACTOR, Mine)
                .refused()
                .is_empty()
        );
        assert!(
            !Steps::defaults()
                .before(ENSURE_NOT_THROTTLED, Mine)
                .refused()
                .is_empty()
        );
        assert!(
            !Steps::defaults()
                .after(COMPLETE_ATTEMPT, Mine)
                .refused()
                .is_empty()
        );
        assert!(
            Steps::defaults()
                .after(VERIFY_FACTOR, Mine)
                .refused()
                .is_empty()
        );
        assert!(
            Steps::defaults()
                .before(COMPLETE_ATTEMPT, Mine)
                .refused()
                .is_empty()
        );
    }
}
