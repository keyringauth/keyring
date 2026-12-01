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
//! others are what Keyring's guarantees rest on, and a change to one of
//! them stops the application booting.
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
//! not steps laravel-rust could run in any order. Failing it answers as a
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
    user: &'a (dyn Any + Send + Sync),
    pub(crate) account: Account,
    /// The attempt as the risk signals see it, from when the steps began.
    pub(crate) seen: events::Attempt,
}

impl Debug for Context<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("factor", &self.factor)
            .field("identifying", &self.identifying)
            .field("attempt", &self.attempt)
            .field("requirement", &self.requirement)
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
            user,
            account: Account::of(user, &config)?,
            seen,
        })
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
/// mandatory one, or putting one of the application's own outside the
/// steps it can run in, stops the application booting with the reason.
#[derive(Debug, Clone)]
pub struct Steps {
    steps: Vec<Entry>,
    refused: Vec<String>,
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

    /// The steps' names, in order, as the PHP package's `Keyring::steps()`.
    pub fn names(&self) -> Vec<&str> {
        self.steps.iter().map(Entry::name).collect()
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
        let mandatory = MANDATORY.contains(&step);

        if mandatory {
            self.refused.push(format!(
                "Step [{step}] is mandatory: without it a security check stops running. \
                It can't be replaced or removed here (the PHP package's dangerouslyReplace() \
                and dangerouslyRemove() aren't ported)."
            ));
        }

        mandatory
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

/// Run the steps between a right proof and completing the attempt, in
/// order. `None` when one failed it, which the caller answers as a wrong
/// proof, without saying the factor failed (`FactorFailed`): it was right.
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
) -> laravel::Result<Option<Context<'a>>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let login = context.attempt.purpose == events::Purpose::Login;

    for entry in steps().between() {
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

        if flow == Flow::Fail {
            return Ok(None);
        }
    }

    Ok(Some(context))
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
