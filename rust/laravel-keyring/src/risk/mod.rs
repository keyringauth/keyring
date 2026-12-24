//! Risk signals, as the PHP package's `Keyring\Risk`: things that make a
//! sign in or a session look suspicious, such as a new device, a new
//! country, or a session cookie turning up in another browser. Each signal
//! that fires adds a score, the scores add up to at most 100, and the total
//! is a [`Level`]. Keyring answers each level (see [`default_response`]),
//! or the application does with `risk.respond`.
//!
//! An application picks its signals in `risk.signals`, which starts empty,
//! as the PHP package's `RiskEngine` does until `Keyring::risk()->signals()`:
//!
//! ```no_run
//! use std::sync::Arc;
//! use laravel_keyring::risk::signals::{InactiveAccount, NewDevice, RepeatedFactorFailures, SessionFingerprintChanged, SuccessAfterFailures};
//!
//! laravel::Application::configure().with_config(|config, _| {
//!     config.section_mut::<laravel_keyring::KeyringConfig>().risk.signals = vec![
//!         Arc::new(SessionFingerprintChanged::default()),
//!         Arc::new(RepeatedFactorFailures::default()),
//!         Arc::new(SuccessAfterFailures::default()),
//!         Arc::new(NewDevice::default()),
//!         Arc::new(InactiveAccount::default()),
//!     ];
//! });
//! ```
//!
//! A signal of the application's own implements [`Signal`].

mod locks;
pub mod signals;

use std::any::Any;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::Request;
use laravel::session::Session;
use serde::{Deserialize, Serialize};

pub(crate) use self::locks::{lift, lock, locked};
use crate::account::Account;
use crate::config::{KeyringConfig, RiskLevels};
use crate::events;
use crate::location::Location;
use crate::sessions::EndReason;
use crate::user::IntegerId;

/// Where risk is assessed, as the PHP package's `Checkpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Checkpoint {
    /// While signing in, once the first factor is right: every signal that
    /// lists it can run.
    Login,
    /// On every signed-in request: only cheap signals.
    Request,
}

impl Checkpoint {
    /// Its name, as the PHP package's values and the security log have it.
    pub fn key(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Request => "request",
        }
    }
}

/// How much the findings add up to, as the PHP package's `Level`, by the
/// thresholds in `risk.levels`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    /// The level a score reaches.
    pub fn for_score(score: u32, levels: &RiskLevels) -> Self {
        if score >= levels.critical {
            Self::Critical
        } else if score >= levels.high {
            Self::High
        } else if score >= levels.medium {
            Self::Medium
        } else {
            Self::Low
        }
    }
}

/// What one signal noticed, and how much it matters (0 to 100), as the PHP
/// package's `Finding`. `signal` is what [`Risk::has`] looks for, and
/// `reason` goes in the `suspicious_activity` email and the security log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub signal: String,
    pub score: u32,
    pub reason: String,
}

impl Finding {
    pub fn new(signal: impl Into<String>, score: u32, reason: impl Into<String>) -> Self {
        Self {
            signal: signal.into(),
            score,
            reason: reason.into(),
        }
    }
}

/// The findings of one assessment, as the PHP package's `Risk`: their
/// scores add up, to at most 100, to a level.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Risk {
    pub score: u32,
    pub level: Level,
    pub findings: Vec<Finding>,
}

impl Risk {
    /// The risk of these findings, at these thresholds.
    pub fn new(findings: Vec<Finding>, levels: &RiskLevels) -> Self {
        let score = findings
            .iter()
            .fold(0_u32, |total, finding| total.saturating_add(finding.score))
            .min(100);

        Self {
            score,
            level: Level::for_score(score, levels),
            findings,
        }
    }

    /// Whether a signal found something, by its finding's name.
    pub fn has(&self, signal: &str) -> bool {
        self.findings.iter().any(|finding| finding.signal == signal)
    }

    /// Each finding's reason.
    pub fn reasons(&self) -> Vec<String> {
        self.findings
            .iter()
            .map(|finding| finding.reason.clone())
            .collect()
    }

    /// Whether it's above [`Level::Low`].
    pub fn is_elevated(&self) -> bool {
        self.level != Level::Low
    }
}

/// What to do about a risk, as the PHP package's `Action`. Build one from a
/// constructor and chain extras:
///
/// ```
/// use std::time::Duration;
/// use laravel_keyring::risk::Action;
///
/// Action::step_up().notify();
/// Action::deny().revoke_all_sessions().lock_for(Duration::from_secs(60 * 60)).notify();
/// Action::step_up().require_password_change();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Action {
    pub step_up: bool,
    pub reauthenticate: bool,
    pub deny: bool,
    pub revoke_sessions: bool,
    pub lock_seconds: Option<u64>,
    pub notify: bool,
    pub change_password: bool,
}

impl Action {
    pub fn allow() -> Self {
        Self::default()
    }

    /// At sign in, ask for another factor when the user has one. On a
    /// signed-in request, ask for a fresh verification before anything
    /// sensitive.
    pub fn step_up() -> Self {
        Self {
            step_up: true,
            ..Self::default()
        }
    }

    /// On a signed-in request, sign the session out.
    pub fn reauthenticate() -> Self {
        Self {
            reauthenticate: true,
            ..Self::default()
        }
    }

    /// Refuse the sign in (with the usual generic error) or end the session.
    pub fn deny() -> Self {
        Self {
            deny: true,
            reauthenticate: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn revoke_all_sessions(self) -> Self {
        Self {
            revoke_sessions: true,
            ..self
        }
    }

    #[must_use]
    pub fn without_revoking_sessions(self) -> Self {
        Self {
            revoke_sessions: false,
            ..self
        }
    }

    #[must_use]
    pub fn lock_for(self, duration: Duration) -> Self {
        Self {
            lock_seconds: Some(duration.as_secs()),
            ..self
        }
    }

    #[must_use]
    pub fn notify(self) -> Self {
        Self {
            notify: true,
            ..self
        }
    }

    /// Hold the user until they choose a new password: for a signal that
    /// says theirs is known to someone else, like
    /// [`BreachedPassword`](signals::BreachedPassword). They can still sign
    /// in, and are kept to `password_change_url` until it's done.
    #[must_use]
    pub fn require_password_change(self) -> Self {
        Self {
            change_password: true,
            ..self
        }
    }

    pub fn does_something(&self) -> bool {
        self.step_up
            || self.reauthenticate
            || self.deny
            || self.revoke_sessions
            || self.lock_seconds.is_some()
            || self.notify
            || self.change_password
    }

    /// A short name for logs: the strongest part of the action.
    pub fn name(&self) -> &'static str {
        if self.deny {
            "denied"
        } else if self.reauthenticate {
            "reauthenticate"
        } else if self.lock_seconds.is_some() {
            "locked"
        } else if self.change_password {
            "password_change"
        } else if self.step_up {
            "step_up"
        } else if self.revoke_sessions {
            "revoked_sessions"
        } else if self.notify {
            "notified"
        } else {
            "allowed"
        }
    }
}

/// What signals get to look at, as the PHP package's `Assessment`.
pub struct Assessment<'a> {
    pub checkpoint: Checkpoint,
    pub request: &'a Request,
    /// The user's ID, and their type as `authenticatable_type` names it.
    pub user_id: i64,
    pub user_type: &'a str,
    /// At sign in: what it's for and what it has proved so far.
    pub attempt: Option<&'a events::Attempt>,
    /// At sign in: the user's device for this browser, by its ID, once it's
    /// been looked for (see [`resolve_device`](Self::resolve_device)), or `None`
    /// for one the account hasn't signed in from.
    pub device: Option<&'a str>,
    /// On a signed-in request: the session's record.
    pub session: Option<&'a events::RegisteredSession>,
    user: &'a (dyn Any + Send + Sync),
    pub(crate) account: std::borrow::Cow<'a, Account>,
    pub(crate) config: &'a KeyringConfig,
    device_resolved: bool,
}

impl Debug for Assessment<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Assessment")
            .field("checkpoint", &self.checkpoint)
            .field("user_id", &self.user_id)
            .field("user_type", &self.user_type)
            .field("attempt", &self.attempt)
            .field("device", &self.device)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl<'a> Assessment<'a> {
    pub(crate) fn new<U: Authenticatable>(
        checkpoint: Checkpoint,
        request: &'a Request,
        user: &'a U,
        account: &'a Account,
        config: &'a KeyringConfig,
    ) -> Self {
        Self {
            checkpoint,
            request,
            user_id: account.id,
            user_type: &config.authenticatable_type,
            attempt: None,
            device: None,
            session: None,
            user,
            account: std::borrow::Cow::Borrowed(account),
            config,
            device_resolved: false,
        }
    }

    /// What the signals get to look at for `user` at `checkpoint`, as the
    /// PHP package's `new Assessment($checkpoint, $request, $user)`: for
    /// running the signals yourself with [`assess`] outside a sign in, on a
    /// request of your own say, where `session` can be set. Inside a
    /// [pipeline step](crate::pipeline), use [`of_step`](Self::of_step),
    /// which brings the attempt and the device.
    ///
    /// # Errors
    ///
    /// When the user's ID isn't an integer Keyring can store.
    pub fn for_user<U>(
        checkpoint: Checkpoint,
        request: &'a Request,
        user: &'a U,
        config: &'a KeyringConfig,
    ) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let account = Account::of(user, config)?;

        Ok(Self {
            checkpoint,
            request,
            user_id: account.id,
            user_type: &config.authenticatable_type,
            attempt: None,
            device: None,
            session: None,
            user,
            account: std::borrow::Cow::Owned(account),
            config,
            device_resolved: false,
        })
    }

    /// What the signals get to look at at sign in, from a pipeline step's
    /// context: the request, the user, the attempt and the browser's device
    /// as `ResolveDevice` (or the step that replaced it) left them, as the
    /// PHP package's `AssessRisk` builds its assessment. For a step that
    /// replaces [`ASSESS_RISK`](crate::pipeline::ASSESS_RISK).
    pub fn of_step(context: &'a crate::pipeline::Context<'a>, config: &'a KeyringConfig) -> Self {
        let account = &context.account;

        Self {
            checkpoint: Checkpoint::Login,
            request: context.request,
            user_id: account.id,
            user_type: &config.authenticatable_type,
            attempt: Some(&context.seen),
            device: context.attempt.device_id(),
            session: None,
            user: context.any_user(),
            account: std::borrow::Cow::Borrowed(account),
            config,
            device_resolved: context.attempt.device_resolved(),
        }
    }

    /// Note the browser's device once it's been looked for, `None` for a
    /// new one, as the PHP package's `Attempt::resolveDevice()`:
    /// [`is_new_device`](Self::is_new_device) goes by it.
    pub fn resolve_device(&mut self, device: Option<&'a str>) {
        self.device = device;
        self.device_resolved = true;
    }

    /// The user, as the application's own type: `None` for another type.
    pub fn user<U: 'static>(&self) -> Option<&U> {
        self.user.downcast_ref()
    }

    /// Whether the sign in comes from a browser the account hasn't signed
    /// in from, as the PHP package's `Attempt::isNewDevice()`: only once the
    /// device was looked for ([`resolve_device`](Self::resolve_device)) and
    /// none was found, so a pipeline without `ResolveDevice` never calls a
    /// browser new. Never on a signed-in request.
    pub fn is_new_device(&self) -> bool {
        self.attempt.is_some() && self.device_resolved && self.device.is_none()
    }
    /// Where the request seems to come from, when `devices.locator` is set.
    pub async fn location(&self) -> Option<Location> {
        crate::location::of(self.request, self.config).await
    }
}

/// What [`Signal::assess`] returns.
pub type Assessing<'a> =
    Pin<Box<dyn Future<Output = laravel::Result<Option<Finding>>> + Send + 'a>>;

/// One thing that might make a sign in or a session suspicious, as the PHP
/// package's `Signal`. Small and focused; findings add up into a level.
///
/// ```
/// use laravel_keyring::risk::{Assessing, Assessment, Finding, Signal};
///
/// /// Signing in from a network the application doesn't trust.
/// #[derive(Debug)]
/// struct UntrustedNetwork;
///
/// impl Signal for UntrustedNetwork {
///     fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
///         Box::pin(async move {
///             let untrusted = assessment.request.header("x-network") == Some("guest");
///
///             Ok(untrusted.then(|| Finding::new("untrusted_network", 30, "Signing in from the guest network.")))
///         })
///     }
/// }
/// ```
pub trait Signal: Debug + Send + Sync + 'static {
    /// What it finds, or `None` when nothing's wrong. An error fails the
    /// sign in, or the request, with it.
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a>;

    /// Where it runs: at sign in unless it says otherwise. Signals that run
    /// at [`Checkpoint::Request`] run on every signed-in request, so they
    /// must be cheap.
    fn checkpoints(&self) -> &'static [Checkpoint] {
        &[Checkpoint::Login]
    }
}

/// The signals that run at a checkpoint, as the PHP package's
/// `RiskEngine::signalsFor()`: those in `risk.signals` whose
/// `checkpoints()` list it, in their order.
pub fn signals_for(config: &KeyringConfig, checkpoint: Checkpoint) -> Vec<Arc<dyn Signal>> {
    config
        .risk
        .signals
        .iter()
        .filter(|signal| signal.checkpoints().contains(&checkpoint))
        .cloned()
        .collect()
}

/// Run the checkpoint's signals, one after another, as the PHP package's
/// `RiskEngine::assess()`. A signal's error is returned. Keyring runs them
/// itself at sign in (the `AssessRisk` [pipeline step](crate::pipeline))
/// and on every signed-in request; this is for running them elsewhere, as
/// in a step of your own, with [`enforce`] after.
///
/// # Errors
///
/// When a signal fails.
pub async fn assess(assessment: &Assessment<'_>) -> laravel::Result<Risk> {
    let mut findings = Vec::new();

    for signal in signals_for(assessment.config, assessment.checkpoint) {
        if let Some(finding) = signal.assess(assessment).await? {
            findings.push(finding);
        }
    }

    Ok(Risk::new(findings, &assessment.config.risk.levels))
}

/// What to do about a risk: the application's `risk.respond`, or Keyring's
/// own [`default_response`]. A sign in hasn't proved who's behind it, so
/// it never revokes anything: otherwise someone with only the password
/// could sign the owner out as often as they liked.
pub fn decide(config: &KeyringConfig, risk: &Risk, checkpoint: Checkpoint) -> Action {
    let action = match config.risk.respond {
        Some(respond) => respond(risk, checkpoint),
        None => default_response(risk),
    };

    if checkpoint == Checkpoint::Login {
        action.without_revoking_sessions()
    } else {
        action
    }
}

/// Keyring's own answer, as the PHP package's `defaultResponse()`: by
/// level, with some findings answered whatever they scored.
///
/// A sign in that follows several failures, or a long quiet period, is told
/// to the owner: OWASP ASVS 5.0.0 (6.3.5) names both, and on its own each
/// only reaches the level that asks for a second factor. So is one from an
/// address where many other accounts have failed.
///
/// A password found in a breach is held for a new one, as NIST SP
/// 800-63B-4 (Sec. 3.1.1.2) has a password changed when there's evidence
/// it's compromised.
pub fn default_response(risk: &Risk) -> Action {
    let action = match risk.level {
        Level::Low => Action::allow(),
        Level::Medium => Action::step_up(),
        Level::High => Action::step_up().notify(),
        Level::Critical => Action::deny().revoke_all_sessions().notify(),
    };

    let action = if risk.has(signals::SuccessAfterFailures::FINDING)
        || risk.has(signals::InactiveAccount::FINDING)
        || risk.has(signals::CredentialStuffing::FINDING)
    {
        action.notify()
    } else {
        action
    };

    if risk.has(signals::BreachedPassword::FINDING) {
        action.require_password_change()
    } else {
        action
    }
}

/// Decide what to do about the risk and carry out the parts that don't
/// depend on where it was assessed, as the PHP package's
/// `RiskEngine::enforce()`: announce it ([`RiskAssessed`](events::RiskAssessed)),
/// sign out everywhere (never at sign in), lock, and hold the user for a new
/// password. Denying, stepping up and signing the session out are the
/// caller's, by the [`Action`] it returns: in a [pipeline step](crate::pipeline),
/// fail the step for `deny`, and set the attempt's `step_up` for `step_up`.
///
/// # Errors
///
/// When the database, the cache or a listener fails.
pub async fn enforce<P>(
    user: &P::User,
    risk: &Risk,
    checkpoint: Checkpoint,
) -> laravel::Result<Action>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let account = Account::of(user, &config)?;

    enforce_on::<P>(user, &account, risk, checkpoint, None).await
}

/// What [`enforce_on`] returns, boxed for [`Enforcer`].
pub(crate) type Enforcing<'a> = Pin<Box<dyn Future<Output = laravel::Result<Action>> + Send + 'a>>;

type EnforceFn<U> =
    for<'a> fn(&'a U, &'a Account, &'a Risk, Checkpoint, Option<&'a Session>) -> Enforcing<'a>;

/// [`enforce_on`] for the users `U`, as the provider of `P` sets it, so a
/// step that only knows the user's type can still sign them out
/// everywhere, which takes their provider.
pub(crate) struct Enforcer<U>(EnforceFn<U>);

impl<U: Authenticatable> Enforcer<U> {
    pub(crate) fn of<P>() -> Self
    where
        P: UserProvider<User = U>,
        U::Id: IntegerId,
    {
        Self(enforce_boxed::<P>)
    }
}

fn enforce_boxed<'a, P>(
    user: &'a P::User,
    account: &'a Account,
    risk: &'a Risk,
    checkpoint: Checkpoint,
    session: Option<&'a Session>,
) -> Enforcing<'a>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(enforce_on::<P>(user, account, risk, checkpoint, session))
}

/// [`enforce_on`] for a user of the type the provider was given.
pub(crate) async fn enforce_for<U: Authenticatable>(
    user: &U,
    account: &Account,
    risk: &Risk,
    checkpoint: Checkpoint,
    session: Option<&Session>,
) -> laravel::Result<Action> {
    let enforce = laravel::config()
        .get::<Enforcer<U>>()
        .map(|enforcer| enforcer.0)
        .ok_or_else(|| {
            laravel::Error::msg("Keyring: the risk responder for this user type wasn't set up")
        })?;

    enforce(user, account, risk, checkpoint, session).await
}

/// [`enforce`], with the session a password hold is noted in.
pub(crate) async fn enforce_on<P>(
    user: &P::User,
    account: &Account,
    risk: &Risk,
    checkpoint: Checkpoint,
    session: Option<&Session>,
) -> laravel::Result<Action>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let action = decide(&config, risk, checkpoint);

    if action.does_something() {
        events::dispatch(events::RiskAssessed {
            user: user.clone(),
            risk: risk.clone(),
            action,
            checkpoint,
        })
        .await?;
    }

    if action.revoke_sessions {
        // Every session, a new remember token and no trusted devices, as
        // the PHP package's `signOutEverywhere()`.
        let users = laravel::container::resolve::<P>().await?;
        crate::http::sign_out_everywhere(
            &*users,
            user,
            account,
            None,
            EndReason::Risk,
            crate::login::unix_now(),
        )
        .await?;
    }

    if let Some(seconds) = action.lock_seconds {
        // Like revoking sessions, a sign in may not cost the owner their
        // trusted devices: the lock already refuses every sign in.
        if checkpoint != Checkpoint::Login {
            crate::devices::distrust(account, None).await?;
        }

        lock(account, seconds).await?;
    }

    // Evidence about the password holds whoever has it, the owner included,
    // so this is safe to act on from a sign in too.
    if action.change_password {
        let reason = risk
            .findings
            .iter()
            .map(|finding| finding.signal.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let reason = (!reason.is_empty()).then_some(reason);

        crate::passwords::holds::place(user, account, reason.as_deref(), session).await?;
    }

    Ok(action)
}

/// Whether the user is under a risk lock, as the PHP package's
/// `RiskLocks::locked()`: what
/// [`ENSURE_NOT_RISK_LOCKED`](crate::pipeline::ENSURE_NOT_RISK_LOCKED)
/// refuses a sign in for, and what a step that dangerously replaces it
/// looks at.
///
/// # Errors
///
/// When the user's ID isn't an integer Keyring can store, or the cache
/// fails.
pub async fn is_locked<U>(user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    locked(&Account::of(user, &config)?).await
}

/// Let a user who's been locked out try again without resetting their
/// password, from a support tool say, as the PHP package's
/// `Keyring::unlock($user)`: lifts their risk lock, and clears the limits
/// on the factors that can start a sign in, as a completed password reset
/// does ([`clear_account`](crate::clear_account)). Check who's asking
/// first: nothing here does.
///
/// # Errors
///
/// When the cache or the database fails.
pub async fn unlock<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    lift(&Account::of(user, &config)?).await?;
    crate::login::clear_account(user).await
}

/// Let a user try one factor again, as the PHP package's
/// `Keyring::unlock($user, $factor)`: its limits start over, so a second
/// factor refused for too many failures in a row works again, which nothing
/// else short of removing it brings back. A factor that can start a sign in
/// shares its limits with the others that can, so they're all cleared, as
/// [`clear_account`](crate::clear_account) clears them. The risk lock stays.
/// Check who's asking first: nothing here does, and for a second factor
/// that's the only thing between whoever has the password and another round
/// of guesses.
///
/// # Errors
///
/// When the application has no factor with that key, or the cache or the
/// database fails.
pub async fn unlock_factor<U>(user: &U, factor: &str) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let factor = crate::login::Factor::from_key(factor);

    if !config.registers(&factor) {
        return Err(laravel::Error::msg(format!(
            "Keyring has no [{factor}] factor to unlock."
        )));
    }

    crate::login::throttle::clear_factor(user, &factor).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn levels() -> RiskLevels {
        RiskLevels::default()
    }

    fn finding(signal: &str, score: u32) -> Finding {
        Finding::new(signal, score, format!("{signal} found"))
    }

    #[test]
    fn scores_add_up_to_a_level_and_stop_at_100() {
        assert_eq!(Risk::new(vec![], &levels()).level, Level::Low);
        assert_eq!(
            Risk::new(vec![finding("a", 29)], &levels()).level,
            Level::Low
        );
        assert_eq!(
            Risk::new(vec![finding("a", 15), finding("b", 15)], &levels()).level,
            Level::Medium
        );
        assert_eq!(
            Risk::new(vec![finding("a", 60)], &levels()).level,
            Level::High
        );

        let risk = Risk::new(vec![finding("a", 60), finding("b", 60)], &levels());

        assert_eq!((risk.score, risk.level), (100, Level::Critical));
        assert!(risk.has("b") && !risk.has("c"));
        assert_eq!(risk.reasons(), ["a found", "b found"]);
    }

    #[test]
    fn keyrings_own_response_goes_by_level() {
        let respond = |score| default_response(&Risk::new(vec![finding("x", score)], &levels()));

        assert_eq!(respond(0), Action::allow());
        assert_eq!(respond(30), Action::step_up());
        assert_eq!(respond(60), Action::step_up().notify());
        assert_eq!(respond(90), Action::deny().revoke_all_sessions().notify());
    }

    #[test]
    fn some_findings_are_told_or_held_at_any_level() {
        for told in [
            "success_after_failures",
            "inactive_account",
            "credential_stuffing",
        ] {
            let action = default_response(&Risk::new(vec![finding(told, 1)], &levels()));

            assert_eq!(action, Action::allow().notify(), "{told}");
        }

        let breached = default_response(&Risk::new(
            vec![finding("breached_password", 40)],
            &levels(),
        ));

        assert_eq!(breached, Action::step_up().require_password_change());
    }

    #[test]
    fn a_sign_in_never_revokes_sessions() {
        let config = KeyringConfig {
            risk: crate::config::RiskSettings {
                respond: Some(|_, _| Action::step_up().revoke_all_sessions()),
                ..KeyringConfig::default().risk
            },
            ..KeyringConfig::default()
        };
        let risk = Risk::new(vec![], &levels());

        assert!(!decide(&config, &risk, Checkpoint::Login).revoke_sessions);
        assert!(decide(&config, &risk, Checkpoint::Request).revoke_sessions);
    }

    #[test]
    fn an_action_is_named_by_its_strongest_part() {
        assert_eq!(Action::deny().notify().name(), "denied");
        assert_eq!(Action::reauthenticate().name(), "reauthenticate");
        assert_eq!(
            Action::step_up()
                .lock_for(Duration::from_secs(60))
                .require_password_change()
                .name(),
            "locked"
        );
        assert_eq!(
            Action::step_up().require_password_change().name(),
            "password_change"
        );
        assert_eq!(Action::step_up().notify().name(), "step_up");
        assert_eq!(
            Action::allow().revoke_all_sessions().name(),
            "revoked_sessions"
        );
        assert_eq!(Action::allow().notify().name(), "notified");
        assert_eq!(Action::allow().name(), "allowed");
        assert!(!Action::allow().does_something());
    }
}
