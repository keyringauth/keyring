//! What an attempt has to prove before it's complete, as the PHP package's
//! `Requirement` has it: how many kinds of factor, whether one of them has
//! to be something the user has, and whether it has to be a key that can't
//! be phished, can't leave its device, or that its maker vouched for. A
//! passkey that verified the user is two kinds at once.
//!
//! One requirement serves both attempts: a sign in, which the policy
//! decides after each factor proved ([`Requirement::sign_in_with`], given
//! what [`crate::policy::ask`] answered), and a confirm (step-up), which
//! asks for the strongest the account can give
//! ([`Requirement::fresh_with`], given what the policy answered about this
//! browser and about one nothing is known of), or the level
//! `RequireAssurance` asks for.
//!
//! "Factors" counts kinds of authentication factor; "steps" counts every
//! kind, so an emailed code, which isn't a factor, can still be asked for
//! without being taken for one.
//!
//! A fresh verification only counts what can say the user proved it
//! recently ([`Requirement::freshly_proved`]): not a sign in through an
//! identity provider that couldn't say when.
//!
//! The builder is public, as the PHP package's `Requirement` is: an
//! application builds its policy from it, and checks what was proved
//! against one ([`Requirement::is_met_by`]). Not ported: categories of the
//! application's own. Nothing ported needs them.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use super::attempts::Purpose;
use super::authenticators::Authenticator;
use super::factor::{Category, Factor, Proof, categories_in};
use super::keyring;
use crate::api::Assurance;
use crate::config::KeyringConfig;
use crate::events::Verification;

/// What a user must prove, the PHP package's `Requirement`: the sign-in
/// policy `KeyringConfig::policy` holds, built from a level with what to
/// ask on top of it.
///
/// ```
/// use laravel_keyring::Requirement;
///
/// // The default: AAL2 as far as the user's authenticators can give it.
/// let policy = Requirement::aal2().if_enrolled();
///
/// // Users with an established passkey or security key have to use one,
/// // or a recovery code once it's lost.
/// let strict = Requirement::aal2().if_enrolled().no_downgrade(&["recovery"]);
/// # let _ = (policy, strict);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requirement {
    /// How many kinds of factor: 1, 2 or 3.
    pub(crate) factors: u8,
    /// How many kinds of anything, steps that aren't factors among them,
    /// one of them a factor: what asks a user with a password and an
    /// emailed code for both. 0 asks for nothing beyond `factors`.
    #[serde(default)]
    pub(crate) steps: u8,
    /// Whether one of them has to be something the user has.
    pub(crate) possession: bool,
    /// Other kinds that have to be among them, as the PHP package's
    /// `including()` asks: something the user knows or is, or a step to an
    /// address. Something the user has is `possession`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) categories: Vec<Category>,
    /// Whether a recovery code counts, standing in for something the user
    /// has. Never toward a confirm of one factor: a code spent there might
    /// not get the user where they were going.
    #[serde(default = "yes")]
    pub(crate) accepts_recovery_codes: bool,
    /// Whether one of them has to be a WebAuthn key.
    #[serde(default)]
    pub(crate) phishing_resistant: bool,
    /// Whether one of them has to be a key that can't leave its device.
    #[serde(default)]
    pub(crate) device_bound: bool,
    /// Whether one of them has to be a device-bound key whose maker vouched
    /// for it, and of what the user holds only that key's proof counts:
    /// AAL3.
    #[serde(default)]
    pub(crate) attested_key: bool,
    /// Whether it asks only as much as the user's authenticators can give.
    #[serde(default)]
    pub(crate) if_enrolled: bool,
    /// Whether a user with an established key has to use one.
    #[serde(default)]
    pub(crate) no_downgrade: bool,
    /// The factors `no_downgrade` still takes in place of a key.
    #[serde(default)]
    pub(crate) downgrade_exceptions: Vec<String>,
    /// The factors taken in place of the key this asks for: recovery codes,
    /// for someone whose key is lost.
    #[serde(default)]
    pub(crate) phishing_resistance_exceptions: Vec<String>,
    /// Whether only what can say the user proved it recently counts, as the
    /// PHP package's `freshlyProved()`: not a sign in through an identity
    /// provider that couldn't say when ([`Proof::UNKNOWN`]).
    #[serde(default)]
    pub(crate) fresh: bool,
}

fn yes() -> bool {
    true
}

impl Requirement {
    fn of(factors: u8, possession: bool) -> Self {
        Self {
            factors,
            steps: 0,
            possession,
            categories: Vec::new(),
            accepts_recovery_codes: true,
            phishing_resistant: false,
            device_bound: false,
            attested_key: false,
            if_enrolled: false,
            no_downgrade: false,
            downgrade_exceptions: Vec::new(),
            phishing_resistance_exceptions: Vec::new(),
            fresh: false,
        }
    }

    /// The same, counting only what can say the user proved it recently, as
    /// the PHP package's `freshlyProved()`: not a sign in through an
    /// identity provider that couldn't say when. For a fresh verification,
    /// so the confirm page doesn't offer what could never meet it.
    #[must_use]
    pub fn freshly_proved(self) -> Self {
        Self {
            fresh: true,
            ..self
        }
    }

    /// One factor, of any kind: the PHP package's `Requirement::aal1()`.
    pub fn aal1() -> Self {
        Self::of(1, false)
    }

    /// Two kinds of factor, one of them something the user has, as the PHP
    /// package's `Requirement::aal2()`. A passkey that verified the user is
    /// both at once.
    pub fn aal2() -> Self {
        Self::of(2, true)
    }

    /// AAL2 with a key that can't leave its device and that its maker
    /// vouched for when it was added, as the PHP package's
    /// `Requirement::aal3()`. Of what the user holds, only that key counts.
    pub fn aal3() -> Self {
        Self::aal2().attested_key()
    }

    /// That many kinds of factor, of any kind, and at least one, as the PHP
    /// package's `Requirement::factors()`. `factors(2)` asks for less than
    /// [`aal2`](Self::aal2), since it needs nothing the user has.
    pub fn factors(count: u8) -> Self {
        Self::of(count.max(1), false)
    }

    /// The requirement of an assurance level, as the PHP package's
    /// `Requirement::for()`: [`aal1`](Self::aal1) for
    /// [`Assurance::None`] and [`Assurance::Aal1`], and so on. Given a
    /// number, 0 and 1 are AAL1 and 3 or more AAL3.
    pub fn for_level(level: impl Into<Assurance>) -> Self {
        match level.into() {
            Assurance::None | Assurance::Aal1 => Self::aal1(),
            Assurance::Aal2 => Self::aal2(),
            Assurance::Aal3 => Self::aal3(),
        }
    }

    /// The requirement middleware parameters name, as the PHP package's
    /// `Requirement::named()`: a level, such as `aal2`, and what to ask on
    /// top of it, `phishing-resistant` or `device-bound`, as
    /// `keyring:aal2,device-bound` names it. Names are matched without
    /// case.
    ///
    /// # Errors
    ///
    /// For a level or a name it doesn't know, as the PHP package throws an
    /// `InvalidArgumentException`.
    pub fn named(level: &str, also: &[&str]) -> laravel::Result<Self> {
        also.iter().try_fold(
            Self::for_level(Assurance::from_name(level)?),
            |requirement, name| match name.to_ascii_lowercase().as_str() {
                "phishing-resistant" => Ok(requirement.phishing_resistant()),
                "device-bound" => Ok(requirement.device_bound()),
                _ => Err(laravel::Error::msg(format!(
                    "Unknown requirement [{name}]."
                ))),
            },
        )
    }

    /// That many kinds of anything, one of them an authentication factor,
    /// as the PHP package's `Requirement::steps()`. A step that isn't one,
    /// like an emailed code, counts here and nowhere else, so the session it
    /// starts can still be AAL1: `Requirement::steps(2)` asks a user with a
    /// password and an emailed code for both, where `aal2()` would turn them
    /// away.
    pub fn steps(count: u8) -> Self {
        Self {
            steps: count.max(1),
            ..Self::aal1()
        }
    }

    /// One factor, of any kind, and no recovery code: what visiting the
    /// confirm page without being sent there asks, as the PHP package's
    /// `ChallengeController::confirming()`.
    pub(crate) fn aal1_without_recovery_codes() -> Self {
        Self::aal1().without_recovery_codes()
    }

    /// Something the user has among what's proved.
    #[must_use]
    pub fn including_possession(self) -> Self {
        Self {
            possession: true,
            ..self
        }
    }

    /// These kinds among what's proved, as the PHP package's `including()`:
    /// `Requirement::aal2().including(&[Category::Knowledge])` asks for
    /// something the user knows beside something they have.
    #[must_use]
    pub fn including(self, categories: &[Category]) -> Self {
        categories
            .iter()
            .fold(self, |mut requirement, category| match category {
                Category::Possession => requirement.including_possession(),
                other => {
                    if !requirement.categories.contains(other) {
                        requirement.categories.push(*other);
                    }

                    requirement
                }
            })
    }

    /// A passkey or security key among what's proved.
    #[must_use]
    pub fn phishing_resistant(self) -> Self {
        Self {
            phishing_resistant: true,
            ..self
        }
    }

    /// A key that can't leave its device: a security key, or a passkey that
    /// doesn't sync. That's the key's own report.
    #[must_use]
    pub fn device_bound(self) -> Self {
        Self {
            phishing_resistant: true,
            device_bound: true,
            ..self
        }
    }

    /// A device-bound key added with a verified attestation, counting only
    /// what can't be copied off a device: that key's own proof, and factors
    /// that aren't something the user holds, like the password.
    #[must_use]
    pub fn attested_key(self) -> Self {
        Self {
            attested_key: true,
            ..self.device_bound()
        }
    }

    /// Users with an established passkey or security key must use one,
    /// except for the factors named, such as `recovery`: the way back in
    /// when the key is lost. The PHP package's `noDowngrade()`.
    #[must_use]
    pub fn no_downgrade(self, except: &[&str]) -> Self {
        Self {
            no_downgrade: true,
            downgrade_exceptions: except.iter().map(|factor| (*factor).to_owned()).collect(),
            ..self
        }
    }

    /// Ask only as much as the user's authenticators can give, so a user
    /// with nothing beyond a password signs in with that.
    #[must_use]
    pub fn if_enrolled(self) -> Self {
        Self {
            if_enrolled: true,
            ..self
        }
    }

    /// `no_downgrade` applied, for a user who has an established key, as
    /// the PHP package's `withoutDowngrades()`: a key is asked for, and the
    /// factors `no_downgrade` named are taken in its place.
    #[must_use]
    pub fn without_downgrades(self) -> Self {
        Self {
            phishing_resistant: true,
            phishing_resistance_exceptions: self.downgrade_exceptions.clone(),
            ..self
        }
    }

    /// Take these factors, by key, in place of the key this asks for, as
    /// the PHP package's `acceptingInstead()`: recovery codes, for someone
    /// whose key is lost.
    #[must_use]
    pub fn accepting_instead<I>(self, factors: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        Self {
            phishing_resistance_exceptions: factors.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// The same, refusing recovery codes, as the PHP package's
    /// `withoutRecoveryCodes()`: for a confirm that doesn't know what the
    /// user was doing, where a code spent might not get them there.
    #[must_use]
    pub fn without_recovery_codes(self) -> Self {
        Self {
            accepts_recovery_codes: false,
            ..self
        }
    }

    /// What signing in asks of the user under the fixed policy,
    /// `KeyringConfig::policy`, for the tests of what it asks.
    #[cfg(test)]
    pub(crate) fn sign_in(authenticators: &[Authenticator], config: &KeyringConfig) -> Self {
        Self::sign_in_with(authenticators, config, &config.policy, false)
    }

    /// What signing in asks of the user, given what the policy answered for
    /// them and this attempt ([`crate::policy::ask`]), as the PHP package's
    /// `KeyringManager::requirementFor()` applies it. The default policy,
    /// AAL2 `if_enrolled`, asks AAL2 as far as their authenticators can give
    /// it, so a user with nothing beyond a password signs in with that. With
    /// `step_up`, risk asked for more: a second factor when the user has
    /// one, or else an emailed code where the application sends codes as a
    /// step (a code that signs in is never asked for there), as the PHP
    /// package's `DetermineRequirement` raises it.
    ///
    /// The PHP package asks it again on every answer
    /// (`DetermineRequirement`), so a factor added or taken off during a
    /// sign in counts from the next answer on, in the pipeline's
    /// `DETERMINE_REQUIREMENT` step.
    pub(crate) fn sign_in_with(
        authenticators: &[Authenticator],
        config: &KeyringConfig,
        policy: &Self,
        step_up: bool,
    ) -> Self {
        // A factor Keyring can't check proves nothing it can count, so it
        // would limit the requirement to the password. Whatever it is, the
        // user enrolled it to be asked for, so it fails closed instead. Sign
        // in refuses such an account before it gets here anyway, as the PHP
        // package's `DetermineRequirement` does.
        if authenticators
            .iter()
            .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
        {
            return Self::aal2();
        }

        let requirement = Self::requirement_for(policy, authenticators, config, false);

        if step_up {
            requirement.at_least(&keyring::reachable(authenticators, Self::aal2(), config))
        } else {
            requirement
        }
    }

    /// The policy for this user, as the PHP package's `requirementFor()`:
    /// with `reachable`, limited to what they can meet as if it said
    /// `if_enrolled`. `no_downgrade` only asks for a key once the account
    /// has an established one.
    pub(crate) fn requirement_for(
        policy: &Self,
        authenticators: &[Authenticator],
        config: &KeyringConfig,
        reachable: bool,
    ) -> Self {
        let mut requirement = policy.clone();

        if reachable {
            requirement.if_enrolled = true;
        }

        if requirement.no_downgrade
            && !requirement.phishing_resistant
            && keyring::can_meet(
                &keyring::established(authenticators, config),
                &Self::aal1().phishing_resistant(),
                config,
            )
        {
            requirement = requirement.without_downgrades();
        }

        if requirement.if_enrolled {
            keyring::reachable(authenticators, requirement, config)
        } else {
            requirement
        }
    }

    /// What a fresh verification asks of the user under the fixed policy,
    /// `KeyringConfig::policy`, for the tests of what it asks.
    #[cfg(test)]
    pub(crate) fn fresh(authenticators: &[Authenticator], config: &KeyringConfig) -> Self {
        Self::fresh_with(authenticators, config, std::slice::from_ref(&config.policy))
    }

    /// What a fresh verification asks of the user, as the PHP package's
    /// `StepUp::freshRequirement()`: the strongest combination the account
    /// can give, at least what signing in would ask, and something they have
    /// whenever they have one. A recovery code only counts beside another
    /// factor. Only what a confirm can prove recently counts: not a link at
    /// an identity provider whose sign ins are never fresh.
    ///
    /// `policies` are what the policy answered: about this browser as a
    /// sign in would find it, and about one nothing is known of. The
    /// strictest stands, so a policy that asks more of a new device is heard
    /// here, and one that asks less of a trusted device gets no discount.
    pub(crate) fn fresh_with(
        authenticators: &[Authenticator],
        config: &KeyringConfig,
        policies: &[Self],
    ) -> Self {
        Self::fresh_at_level(authenticators, config, policies, None)
    }

    /// [`fresh_with`](Self::fresh_with), and with a level, that level's
    /// requirement as well, as the PHP package's
    /// `StepUp::freshRequirement($request, $level)`: a recovery code is
    /// then taken beside another factor as the level alone would take it.
    pub(crate) fn fresh_at_level(
        authenticators: &[Authenticator],
        config: &KeyringConfig,
        policies: &[Self],
        level: Option<u8>,
    ) -> Self {
        let keyring =
            keyring::freshly_provable(&keyring::without_fallbacks(authenticators), config);
        let policy = policies
            .iter()
            .map(|policy| Self::requirement_for(policy, authenticators, config, true))
            .reduce(|strictest, policy| strictest.at_least(&policy))
            .unwrap_or_else(|| Self::requirement_for(&config.policy, authenticators, config, true));

        // Together they must still be something the account can prove, or
        // it could never add anything again.
        let mut requirement = keyring::reachable(
            &keyring,
            policy.at_least(&Self::strongest(&keyring, &policy, config)),
            config,
        );

        if keyring.iter().any(|authenticator| {
            keyring::would_prove(authenticator, config)
                .categories()
                .contains(&Category::Possession)
        }) {
            requirement = requirement.at_least(&Self::aal1().including_possession());
        }

        if let Some(level) = level {
            requirement = requirement.at_least(&Self::for_level(level));
        }

        let requirement = requirement.freshly_proved();

        if requirement.factors < 2 {
            requirement.without_recovery_codes()
        } else {
            requirement
        }
    }

    /// The most the account's established authenticators can prove
    /// together, as the PHP package's `StepUp::strongest()`: an attested
    /// key that can't leave its device, then any key that can't, with a
    /// recovery code taken in a lost key's place unless the policy takes
    /// none, and otherwise AAL2 as far as the account can give it. Only
    /// established keys count, or one added from a stolen session would be
    /// the one thing the owner had to prove to remove it.
    fn strongest(keyring: &[Authenticator], policy: &Self, config: &KeyringConfig) -> Self {
        let established = keyring::established(keyring, config);
        let instead = if policy.no_downgrade {
            policy.downgrade_exceptions.clone()
        } else {
            vec![Factor::Recovery.key().to_owned()]
        };

        [Self::aal3(), Self::aal2().device_bound()]
            .into_iter()
            .find(|candidate| keyring::can_meet(&established, candidate, config))
            .map_or_else(
                || keyring::reachable(keyring, Self::aal2(), config),
                |strongest| strongest.accepting_instead(instead),
            )
    }

    /// What's left of it for a user who can't meet all of it, as the PHP
    /// package's `limitedTo()`: the kinds of factor, phishing resistance and
    /// keys they can give, and as many factors as they can, never one while
    /// they have a second. Short of two factors, a step that isn't one (an
    /// emailed code) is asked for beside the one they have: the application
    /// chose to offer it, and it's all there is. An emailed code that signs
    /// in stands in for a password, never for a factor of another kind the
    /// user has. An attested key is only asked for when they can also give
    /// the factor that counts beside it.
    ///
    /// `provable` is everything the user could prove.
    #[must_use]
    pub fn limited_to<V: Proved>(&self, provable: &[V]) -> Self {
        self.limited_to_proofs(&V::proofs(provable))
    }

    fn limited_to_proofs(&self, provable: &[Proof]) -> Self {
        // A fresh one never counts what can't be recent, toward a key it
        // asks for or anything else. What signs in without being a factor
        // (an emailed code that signs in) is never planned for: it stands
        // in for the one factor the user signs in with, and asks nothing
        // more of anyone.
        let signs_in = provable
            .iter()
            .any(|proof| proof.signs_in && (!self.fresh || !proof.never_recent()));
        let planned: Vec<Proof> = provable
            .iter()
            .filter(|proof| !proof.signs_in && (!self.fresh || !proof.never_recent()))
            .cloned()
            .collect();
        let provable = planned.as_slice();

        let limited = Self {
            phishing_resistant: self.phishing_resistant
                && provable.iter().any(|proof| proof.phishing_resistant),
            device_bound: self.device_bound
                && provable
                    .iter()
                    .any(|proof| proof.phishing_resistant && proof.device_bound),
            attested_key: self.attested_key && Self::aal3().is_met_by(provable),
            ..self.clone()
        };

        let categories = categories_in(&limited.counted(provable));
        let most = usize::from(self.factors.max(2));
        let factors = authenticating(&categories).clamp(1, most);
        let steps = usize::from(self.steps.max(self.factors).max(2)).min(categories.len());

        let mut possession = self.possession && categories.contains(&Category::Possession);
        let mut kept: Vec<Category> = self
            .categories
            .iter()
            .filter(|category| categories.contains(category))
            .copied()
            .collect();

        // It stands in only for a password, which the inbox could reset. A
        // user whose one factor is something else (an authenticator app)
        // gives that factor beside it.
        if signs_in && factors == 1 && !categories.contains(&Category::Knowledge) {
            for category in categories
                .iter()
                .filter(|category| category.authenticates())
            {
                if *category == Category::Possession {
                    possession = true;
                } else if !kept.contains(category) {
                    kept.push(*category);
                }
            }
        }

        Self {
            factors: u8::try_from(factors).unwrap_or(2),
            steps: if steps > factors {
                u8::try_from(steps).unwrap_or(u8::MAX)
            } else {
                0
            },
            possession,
            categories: kept,
            ..limited
        }
    }

    /// Whether what's been proved meets it, as the PHP package's
    /// `isMetBy()`: [`Verification`]s, such as what
    /// [`SessionAssurance::counting_toward`](crate::SessionAssurance::counting_toward)
    /// gives.
    pub fn is_met_by<V: Proved>(&self, proved: &[V]) -> bool {
        self.met_by(&V::proofs(proved))
    }

    fn met_by(&self, proved: &[Proof]) -> bool {
        let counted = self.counted(proved);
        let categories = categories_in(&counted);

        self.factors_in(&counted, &categories) >= usize::from(self.factors)
            && categories.len() >= usize::from(self.steps)
            && (!self.possession || categories.contains(&Category::Possession))
            && self
                .categories
                .iter()
                .all(|category| categories.contains(category))
            && (!self.phishing_resistant || self.has_phishing_resistant(&counted))
            && (!self.device_bound || self.has_device_bound_key(&counted))
    }

    /// Whether proving `next` would bring what's been proved closer to
    /// meeting it, as the PHP package's `Requirement::wouldProgress()`: the
    /// key it still asks for, a kind of factor not proved yet, which the
    /// requirement still has room for, or a step of any kind once the
    /// factors still to come won't cover the steps it asks.
    pub fn would_progress<V: Proved>(&self, proved: &[V], next: &V) -> bool {
        self.would_progress_proofs(&V::proofs(proved), &next.proof())
    }

    fn would_progress_proofs(&self, proved: &[Proof], next: &Proof) -> bool {
        let next = std::slice::from_ref(next);

        if self.counted(next).is_empty() {
            return false;
        }

        // A sign in that isn't a factor helps only where it would be the
        // one factor asked for.
        if next[0].signs_in && !self.met_by(proved) && self.met_by(&[proved, next].concat()) {
            return true;
        }

        let counted = self.counted(proved);
        let verified = categories_in(&counted);
        let new: Vec<Category> = next[0]
            .categories()
            .iter()
            .copied()
            .filter(|category| !verified.contains(category))
            .collect();

        if self.device_bound && !self.has_device_bound_key(&counted) {
            return self.has_device_bound_key(next);
        }

        if self.phishing_resistant && !self.has_phishing_resistant(&counted) {
            return self.has_phishing_resistant(next);
        }

        if new.is_empty() {
            return false;
        }

        if self.possession
            && !verified.contains(&Category::Possession)
            && new.contains(&Category::Possession)
        {
            return true;
        }

        if self
            .categories
            .iter()
            .any(|category| !verified.contains(category) && new.contains(category))
        {
            return true;
        }

        // Only a factor that leaves room for whatever kind is still missing.
        let proved = authenticating(&verified);
        let after = proved + authenticating(&new);
        let missing = usize::from(
            self.possession
                && !verified.contains(&Category::Possession)
                && !new.contains(&Category::Possession),
        ) + self
            .categories
            .iter()
            .filter(|category| {
                category.authenticates() && !verified.contains(category) && !new.contains(category)
            })
            .count();
        let factors = usize::from(self.factors);

        if after > proved && proved < factors && missing <= factors.saturating_sub(after) {
            return true;
        }

        // A step of any kind helps once the factors still to come won't
        // cover the steps asked for.
        verified.len() + factors.saturating_sub(proved) < usize::from(self.steps)
    }

    /// The stricter of two requirements, as the PHP package's `atLeast()`.
    /// Whether it asks only what the user can give stays this one's.
    #[must_use]
    pub fn at_least(&self, other: &Self) -> Self {
        let both = |one: &[String], two: &[String]| -> Vec<String> {
            one.iter()
                .filter(|factor| two.contains(factor))
                .cloned()
                .collect()
        };

        Self {
            factors: self.factors.max(other.factors),
            steps: self.steps.max(other.steps),
            possession: self.possession || other.possession,
            categories: self
                .categories
                .iter()
                .chain(
                    other
                        .categories
                        .iter()
                        .filter(|category| !self.categories.contains(category)),
                )
                .copied()
                .collect(),
            phishing_resistant: self.phishing_resistant || other.phishing_resistant,
            device_bound: self.device_bound || other.device_bound,
            attested_key: self.attested_key || other.attested_key,
            no_downgrade: self.no_downgrade || other.no_downgrade,
            downgrade_exceptions: match (self.no_downgrade, other.no_downgrade) {
                (true, true) => both(&self.downgrade_exceptions, &other.downgrade_exceptions),
                (true, false) => self.downgrade_exceptions.clone(),
                _ => other.downgrade_exceptions.clone(),
            },
            phishing_resistance_exceptions: match (
                self.phishing_resistant,
                other.phishing_resistant,
            ) {
                (true, true) => both(
                    &self.phishing_resistance_exceptions,
                    &other.phishing_resistance_exceptions,
                ),
                (true, false) => self.phishing_resistance_exceptions.clone(),
                _ => other.phishing_resistance_exceptions.clone(),
            },
            accepts_recovery_codes: self.accepts_recovery_codes && other.accepts_recovery_codes,
            if_enrolled: self.if_enrolled,
            fresh: self.fresh || other.fresh,
        }
    }

    /// The proofs it counts: all of them, or all but recovery codes, for an
    /// attested key, only that key's and what the user doesn't hold, and
    /// for a fresh one, only those that can say when they were proved.
    /// How many factors the proofs prove, as the PHP package's
    /// `factorsIn()`: their authenticating categories, or, when they prove
    /// none and one factor is all that's asked, one for a proof that signs
    /// in without being a factor (`Proof::signs_in`). NIST doesn't take an
    /// emailed code as an authenticator, so beside a factor it adds
    /// nothing, and alone it's AAL1, standing in for the password the inbox
    /// could reset.
    fn factors_in(&self, counted: &[Proof], categories: &[Category]) -> usize {
        let factors = authenticating(categories);

        if factors == 0 && self.factors == 1 && counted.iter().any(|proof| proof.signs_in) {
            1
        } else {
            factors
        }
    }

    fn counted(&self, proved: &[Proof]) -> Vec<Proof> {
        proved
            .iter()
            .filter(|proof| self.accepts_recovery_codes || proof.factor != Factor::Recovery)
            .filter(|proof| !self.fresh || !proof.never_recent())
            .filter(|proof| {
                !self.attested_key
                    || is_attested_key(proof)
                    || self.stands_in(proof)
                    || !proof.categories().contains(&Category::Possession)
            })
            .cloned()
            .collect()
    }

    /// Whether a proof is of a factor taken in place of the key asked for.
    fn stands_in(&self, proof: &Proof) -> bool {
        !proof.categories().is_empty()
            && self
                .phishing_resistance_exceptions
                .iter()
                .any(|factor| factor == proof.factor.key())
    }

    fn has_device_bound_key(&self, proved: &[Proof]) -> bool {
        proved
            .iter()
            .any(|proof| (proof.phishing_resistant && proof.device_bound) || self.stands_in(proof))
    }

    fn has_phishing_resistant(&self, proved: &[Proof]) -> bool {
        proved
            .iter()
            .any(|proof| proof.phishing_resistant || self.stands_in(proof))
    }

    /// The authenticators that would bring an attempt closer to meeting it,
    /// in the order they're offered, as the PHP package's
    /// `UserKeyring::usefulFor()`: not one already proved, one the page for
    /// `purpose` can ask for ([`answers`]), and a set of recovery codes only
    /// when spending a code could finish it.
    pub(crate) fn options<'a>(
        &self,
        proved: &[Proof],
        authenticators: &'a [Authenticator],
        config: &KeyringConfig,
        purpose: Purpose,
    ) -> Vec<&'a Authenticator> {
        let used = |authenticator: &Authenticator| {
            proved.iter().any(|proof| {
                proof.authenticator.as_deref().unwrap_or(proof.factor.key()) == authenticator.id
            })
        };

        authenticators
            .iter()
            .filter(|authenticator| !used(authenticator))
            .filter(|authenticator| {
                answers(authenticator, purpose, config) && authenticator.usable()
            })
            .filter(|authenticator| {
                self.would_progress(proved, &keyring::would_prove(authenticator, config))
            })
            .filter(|authenticator| {
                authenticator.factor != Factor::Recovery
                    || self.code_could_finish(
                        proved,
                        authenticator,
                        authenticators,
                        config,
                        purpose,
                    )
            })
            .collect()
    }

    /// Whether spending a recovery code could finish it: a code stands in
    /// for something the user has, so what's left must not need another
    /// one, or it would be spent and the user still stuck.
    fn code_could_finish(
        &self,
        proved: &[Proof],
        set: &Authenticator,
        authenticators: &[Authenticator],
        config: &KeyringConfig,
        purpose: Purpose,
    ) -> bool {
        let mut all = proved.to_vec();
        all.push(keyring::would_prove(set, config));
        all.extend(
            askable(authenticators, config, purpose)
                .into_iter()
                .filter(|proof| !proof.categories().contains(&Category::Possession)),
        );

        self.accepts_recovery_codes && self.is_met_by(&all)
    }

    /// Whether a confirm could meet it, with everything the confirm page can
    /// ask for: without that, the user would prove what they can and still
    /// be stuck, as the PHP package's `UserKeyring::canConfirm()` says.
    pub(crate) fn can_confirm(
        &self,
        authenticators: &[Authenticator],
        config: &KeyringConfig,
    ) -> bool {
        self.can_confirm_with(authenticators, &[], config)
    }

    /// Whether a confirm that builds on `proved` could meet it, with
    /// everything the confirm page can ask for.
    pub(crate) fn can_confirm_with(
        &self,
        authenticators: &[Authenticator],
        proved: &[Proof],
        config: &KeyringConfig,
    ) -> bool {
        let mut combined = proved.to_vec();
        combined.extend(askable(authenticators, config, Purpose::Confirm));

        self.is_met_by(&combined)
    }
}

/// Whether the page for `purpose` can ask for the authenticator, as the PHP
/// package's `UserKeyring::answers()`: anything but a factor whose proof is
/// who it identified, like an identity provider. A confirm can still send
/// the user back to the provider of a single sign-on link, while that
/// provider is configured.
pub(crate) fn answers(
    authenticator: &Authenticator,
    purpose: Purpose,
    config: &KeyringConfig,
) -> bool {
    authenticator.factor.answers_challenges()
        || (purpose == Purpose::Confirm
            && authenticator.factor == Factor::Sso
            && crate::sso::enabled(config)
            && crate::sso::freshness_of(config, authenticator.link_provider()).is_some())
}

/// How many of the kinds are authentication factors, which are the ones
/// `factors` counts.
fn authenticating(categories: &[Category]) -> usize {
    categories
        .iter()
        .filter(|category| category.authenticates())
        .count()
}

/// A key that can't leave its device, whose maker vouched for it.
fn is_attested_key(proof: &Proof) -> bool {
    proof.phishing_resistant && proof.device_bound && proof.attested
}

/// What the page for `purpose` could ask for: what each authenticator it
/// can check would prove.
fn askable(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
    purpose: Purpose,
) -> Vec<Proof> {
    authenticators
        .iter()
        .filter(|authenticator| answers(authenticator, purpose, config) && authenticator.usable())
        .map(|authenticator| keyring::would_prove(authenticator, config))
        .collect()
}

/// What a [`Requirement`] checks: a [`Verification`], as the PHP package's
/// `isMetBy()` takes them, and Keyring's own proofs. Sealed: nothing else
/// can say what it proved.
pub trait Proved: sealed::Sealed + Sized {
    #[doc(hidden)]
    fn proof(&self) -> Cow<'_, Proof>;

    #[doc(hidden)]
    fn proofs(proved: &[Self]) -> Cow<'_, [Proof]>;
}

impl Proved for Proof {
    fn proof(&self) -> Cow<'_, Proof> {
        Cow::Borrowed(self)
    }

    fn proofs(proved: &[Self]) -> Cow<'_, [Proof]> {
        Cow::Borrowed(proved)
    }
}

impl Proved for Verification {
    fn proof(&self) -> Cow<'_, Proof> {
        Cow::Owned(Verification::proof(self))
    }

    fn proofs(proved: &[Self]) -> Cow<'_, [Proof]> {
        Cow::Owned(proved.iter().map(Verification::proof).collect())
    }
}

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::Proof {}
    impl Sealed for super::Verification {}
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;
    use crate::login::assurance;

    fn authenticator(id: &str, factor: Factor) -> Authenticator {
        Authenticator {
            id: id.into(),
            factor,
            name: id.into(),
            is_default: false,
            secret: Some(r#"["a"]"#.into()),
            meta: Map::new(),
            credential_id: None,
            transports: Vec::new(),
            created_at: None,
            last_used_at: None,
            attestation: None,
        }
    }

    fn password() -> Authenticator {
        authenticator("password", Factor::Password)
    }

    fn ids(options: &[&Authenticator]) -> Vec<String> {
        options.iter().map(|option| option.id.clone()).collect()
    }

    /// What a sign in that proved `proved` asks for next, for a user with a
    /// password and an authenticator of each of `enrolled`, each named after
    /// its factor: `None` once it's proved enough. Recovery codes are offered
    /// beside a factor, never asked for in its place.
    fn next_factor(proved: &[Proof], enrolled: &[Factor]) -> Option<Factor> {
        let config = KeyringConfig::default();
        let mut keyring: Vec<Authenticator> = enrolled
            .iter()
            .map(|factor| authenticator(factor.key(), factor.clone()))
            .collect();
        keyring.push(password());
        let requirement = Requirement::sign_in(&keyring, &config);

        if requirement.is_met_by(proved) {
            return None;
        }

        requirement
            .options(proved, &keyring, &config, Purpose::Login)
            .into_iter()
            .find(|option| option.factor != Factor::Recovery)
            .map(|option| option.factor.clone())
    }

    fn proved_password() -> Vec<Proof> {
        vec![Proof::new(Factor::Password)]
    }

    #[test]
    fn a_password_is_enough_for_a_user_without_a_second_factor() {
        assert_eq!(next_factor(&proved_password(), &[]), None);
    }

    #[test]
    fn recovery_codes_alone_ask_for_nothing_more() {
        assert_eq!(next_factor(&proved_password(), &[Factor::Recovery]), None);
    }

    #[test]
    fn a_user_with_an_authenticator_app_is_asked_for_a_code_after_their_password() {
        assert_eq!(
            next_factor(&proved_password(), &[Factor::Recovery, Factor::Totp]),
            Some(Factor::Totp)
        );
    }

    #[test]
    fn the_users_default_comes_first() {
        assert_eq!(
            next_factor(&proved_password(), &[Factor::Passkey, Factor::Totp]),
            Some(Factor::Passkey)
        );
    }

    #[test]
    fn two_proofs_are_enough() {
        let proved = [Proof::new(Factor::Password), Proof::new(Factor::Totp)];

        assert_eq!(next_factor(&proved, &[Factor::Totp, Factor::Passkey]), None);
    }

    #[test]
    fn a_passkey_that_verified_the_user_counts_as_two() {
        let proved = [Proof {
            user_verified: true,
            ..Proof::new(Factor::Passkey)
        }];

        assert_eq!(next_factor(&proved, &[Factor::Passkey, Factor::Totp]), None);
    }

    #[test]
    fn a_passkey_that_didnt_verify_the_user_counts_as_one_kind_of_factor() {
        let proved = [Proof::new(Factor::Passkey)];

        // An authenticator app is something the user has too, so it doesn't
        // help: the password does.
        assert_eq!(
            next_factor(&proved, &[Factor::Passkey, Factor::Totp]),
            Some(Factor::Password)
        );
    }

    #[test]
    fn two_proofs_of_one_kind_arent_enough() {
        let proved = [Proof::new(Factor::Passkey), Proof::new(Factor::Totp)];

        assert_eq!(
            next_factor(&proved, &[Factor::Passkey, Factor::Totp]),
            Some(Factor::Password)
        );
        assert_eq!(
            next_factor(
                &[proved[0].clone(), Proof::new(Factor::Password)],
                &[Factor::Passkey, Factor::Totp]
            ),
            None
        );
    }

    #[test]
    fn a_passkey_alone_that_didnt_verify_the_user_still_needs_the_password() {
        let proved = [Proof::new(Factor::Passkey)];

        assert_eq!(
            next_factor(&proved, &[Factor::Passkey]),
            Some(Factor::Password)
        );
    }

    #[test]
    fn a_factor_this_crate_doesnt_know_still_asks_for_a_second() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("phone", Factor::from_key("sms")), password()];
        let requirement = Requirement::sign_in(&keyring, &config);

        // Nothing can be offered for it, so the sign in can't finish.
        assert_eq!(requirement, Requirement::aal2());
        assert!(!requirement.is_met_by(&proved_password()));
        assert!(
            requirement
                .options(&proved_password(), &keyring, &config, Purpose::Login)
                .is_empty()
        );
    }

    #[test]
    fn a_sign_in_and_a_confirm_ask_the_same_of_an_account_with_two_factors() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("app", Factor::Totp), password()];

        assert_eq!(
            Requirement::sign_in(&keyring, &config),
            Requirement::aal2().if_enrolled()
        );
        assert_eq!(
            Requirement::fresh(&keyring, &config),
            (Requirement::aal2().if_enrolled()).freshly_proved()
        );
    }

    #[test]
    fn a_fresh_verification_takes_the_strictest_of_what_the_policy_answered() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("app", Factor::Totp), password()];

        // A trusted browser may be asked the password alone at sign in, but
        // one nothing is known of is asked both: the confirm asks both.
        let requirement = Requirement::fresh_with(
            &keyring,
            &config,
            &[Requirement::aal1(), Requirement::aal2()],
        );

        assert!(!requirement.is_met_by(&proved_password()));
        assert_eq!(
            requirement,
            Requirement::fresh_with(&keyring, &config, &[Requirement::aal2()])
        );
    }

    #[test]
    fn a_sign_in_with_risk_stepping_up_asks_for_the_second_factor_whatever_the_policy_says() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("app", Factor::Totp), password()];

        let asked = Requirement::sign_in_with(&keyring, &config, &Requirement::aal1(), false);
        assert!(asked.is_met_by(&proved_password()));

        let stepped = Requirement::sign_in_with(&keyring, &config, &Requirement::aal1(), true);
        assert!(!stepped.is_met_by(&proved_password()));
    }

    #[test]
    fn a_password_alone_is_asked_for_alone() {
        let config = KeyringConfig::default();
        let requirement = Requirement::fresh(&[password()], &config);

        assert_eq!(
            requirement,
            Requirement::aal1_without_recovery_codes()
                .if_enrolled()
                .freshly_proved()
        );
        assert_eq!(
            ids(&requirement.options(&[], &[password()], &config, Purpose::Login)),
            ["password"]
        );
    }

    #[test]
    fn a_password_and_an_authenticator_app_are_both_asked_for() {
        let config = KeyringConfig::default();
        let keyring = [
            authenticator("app", Factor::Totp),
            password(),
            authenticator("codes", Factor::Recovery),
        ];
        let requirement = Requirement::fresh(&keyring, &config);

        assert_eq!(requirement.factors, 2);
        assert!(requirement.possession && requirement.accepts_recovery_codes);
        assert_eq!(
            ids(&requirement.options(&[], &keyring, &config, Purpose::Login)),
            ["app", "password", "codes"]
        );

        let app = [Proof::by(Factor::Totp, "app")];
        assert!(!requirement.is_met_by(&app));
        // The code stands in for the app, so it's no help after it.
        assert_eq!(
            ids(&requirement.options(&app, &keyring, &config, Purpose::Login)),
            ["password"]
        );

        let both = [Proof::by(Factor::Totp, "app"), Proof::new(Factor::Password)];
        assert!(requirement.is_met_by(&both));
    }

    #[test]
    fn a_passkey_that_verified_the_user_is_both_factors() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("key", Factor::Passkey), password()];
        let requirement = Requirement::fresh(&keyring, &config);
        let key = Proof {
            user_verified: true,
            ..Proof::by(Factor::Passkey, "key")
        };

        assert!(requirement.is_met_by(&[key]));
        assert!(!requirement.is_met_by(&[Proof::by(Factor::Passkey, "key")]));
    }

    #[test]
    fn a_recovery_code_never_counts_alone() {
        let config = KeyringConfig::default();
        let keyring = [password(), authenticator("codes", Factor::Recovery)];
        let requirement = Requirement::fresh(&keyring, &config);

        assert_eq!(
            requirement,
            Requirement::aal1_without_recovery_codes()
                .if_enrolled()
                .freshly_proved()
        );
        assert!(!requirement.is_met_by(&[Proof::by(Factor::Recovery, "codes")]));
        assert_eq!(
            ids(&requirement.options(&[], &keyring, &config, Purpose::Login)),
            ["password"]
        );
    }

    #[test]
    fn a_recovery_code_isnt_offered_where_it_couldnt_finish() {
        let config = KeyringConfig::default();
        // No password: after a code, the passkey is still needed.
        let keyring = [
            authenticator("key", Factor::Passkey),
            authenticator("codes", Factor::Recovery),
        ];
        let requirement = Requirement::fresh(&keyring, &config);

        assert_eq!(
            ids(&requirement.options(&[], &keyring, &config, Purpose::Login)),
            ["key"]
        );
    }

    #[test]
    fn a_confirm_that_could_never_finish_is_known_beforehand() {
        let config = KeyringConfig::default();
        let requirement = Requirement::aal2();

        assert!(!requirement.can_confirm(&[password()], &config));
        assert!(
            requirement.can_confirm(&[password(), authenticator("app", Factor::Totp)], &config)
        );
    }

    // Emailed codes: a step, never a factor.

    #[test]
    fn a_password_and_an_emailed_code_are_both_asked_for() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("inbox", Factor::EmailCode), password()];
        let requirement = Requirement::sign_in(&keyring, &config);

        assert_eq!((requirement.factors, requirement.steps), (1, 2));
        assert_eq!(
            next_factor(&proved_password(), &[Factor::EmailCode]),
            Some(Factor::EmailCode)
        );

        let both = [
            Proof::new(Factor::Password),
            Proof::by(Factor::EmailCode, "inbox"),
        ];
        assert!(requirement.is_met_by(&both));
        // And the session is still AAL1.
        assert_eq!(assurance(&both), 1);
    }

    #[test]
    fn an_emailed_code_isnt_asked_for_beside_a_second_factor() {
        assert_eq!(
            next_factor(&proved_password(), &[Factor::Totp, Factor::EmailCode]),
            Some(Factor::Totp)
        );

        let config = KeyringConfig::default();
        let keyring = [
            authenticator("app", Factor::Totp),
            authenticator("inbox", Factor::EmailCode),
            password(),
        ];
        let requirement = Requirement::sign_in(&keyring, &config);

        assert_eq!(
            ids(&requirement.options(&proved_password(), &keyring, &config, Purpose::Login)),
            ["app"]
        );
        // Nor does it stand in for one.
        assert!(!requirement.is_met_by(&[
            Proof::new(Factor::Password),
            Proof::by(Factor::EmailCode, "inbox")
        ]));
    }

    #[test]
    fn aal2_turns_away_a_password_and_an_emailed_code_and_two_steps_dont() {
        let both = [
            Proof::new(Factor::Password),
            Proof::by(Factor::EmailCode, "inbox"),
        ];

        assert!(!Requirement::aal2().is_met_by(&both));
        assert!(Requirement::steps(2).is_met_by(&both));
        // Two steps still need a factor among them.
        assert!(!Requirement::steps(1).is_met_by(&[Proof::by(Factor::EmailCode, "inbox")]));
        assert!(!Requirement::steps(2).is_met_by(&[Proof::new(Factor::Password)]));
    }

    #[test]
    fn a_step_up_asks_a_password_and_an_emailed_code_for_both() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("inbox", Factor::EmailCode), password()];
        let requirement = Requirement::fresh(&keyring, &config);

        assert!(!requirement.is_met_by(&proved_password()));
        assert!(requirement.is_met_by(&[
            Proof::new(Factor::Password),
            Proof::by(Factor::EmailCode, "inbox")
        ]));
    }

    // Keys, and what a step-up asks of an account that has them.

    /// An application for the clock alone: whether an authenticator is
    /// established goes by `laravel::now()`.
    fn clock() -> laravel::Application {
        laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
    }

    /// A key that can't leave its device, added long ago.
    fn bound_key(id: &str, factor: Factor) -> Authenticator {
        let mut key = authenticator(id, factor);
        key.meta
            .insert("backup_eligible".into(), serde_json::Value::Bool(false));
        key
    }

    /// The authenticator, added just now.
    fn new(mut authenticator: Authenticator) -> Authenticator {
        authenticator.created_at = Some(crate::login::unix_now());
        authenticator
    }

    #[laravel::test(app = clock)]
    async fn an_established_key_that_cant_leave_its_device_is_asked_for(
        _app: laravel::Application,
    ) {
        let config = KeyringConfig::default();
        let keyring = [
            bound_key("key", Factor::Passkey),
            authenticator("app", Factor::Totp),
            password(),
            authenticator("codes", Factor::Recovery),
        ];
        let requirement = Requirement::fresh(&keyring, &config);

        assert!(requirement.device_bound && requirement.phishing_resistant);
        // The password and the app aren't enough, but a recovery code stands
        // in for a lost key.
        let app = Proof::by(Factor::Totp, "app");
        assert!(!requirement.is_met_by(&[Proof::new(Factor::Password), app.clone()]));
        assert!(requirement.is_met_by(&[
            Proof::new(Factor::Password),
            Proof::by(Factor::Recovery, "codes")
        ]));
        assert_eq!(
            ids(&requirement.options(
                &[Proof::new(Factor::Password)],
                &keyring,
                &config,
                Purpose::Login
            )),
            ["key", "codes"]
        );
    }

    #[laravel::test(app = clock)]
    async fn a_new_key_doesnt_raise_what_a_step_up_asks(_app: laravel::Application) {
        let config = KeyringConfig::default();
        let keyring = [
            new(bound_key("key", Factor::Passkey)),
            authenticator("app", Factor::Totp),
            password(),
        ];
        let requirement = Requirement::fresh(&keyring, &config);

        // Whoever added it from a stolen session can't make it the one thing
        // the owner has to prove.
        assert!(!requirement.phishing_resistant && !requirement.device_bound);
        assert!(
            requirement.is_met_by(&[Proof::new(Factor::Password), Proof::by(Factor::Totp, "app")])
        );
    }

    #[test]
    fn a_synced_passkey_isnt_asked_for_as_one_that_cant_leave_its_device() {
        let config = KeyringConfig::default();
        let mut synced = authenticator("key", Factor::Passkey);
        synced
            .meta
            .insert("backup_eligible".into(), serde_json::Value::Bool(true));
        let keyring = [synced, authenticator("app", Factor::Totp), password()];
        let requirement = Requirement::fresh(&keyring, &config);

        assert!(!requirement.device_bound && !requirement.phishing_resistant);
    }

    #[test]
    fn an_attested_key_is_asked_for_as_aal3() {
        let mut config = KeyringConfig::default();
        config.webauthn.security_keys = Some(crate::config::KeyProfile {
            require_attestation: true,
            ..crate::config::KeyProfile::security_keys()
        });
        let mut key = bound_key("key", Factor::SecurityKey);
        key.attestation = Some("basic".into());
        let keyring = [key, password()];
        let requirement = Requirement::fresh(&keyring, &config);

        assert!(requirement.attested_key);

        let attested = Proof {
            device_bound: true,
            attested: true,
            ..Proof::by(Factor::SecurityKey, "key")
        };
        assert!(requirement.is_met_by(&[Proof::new(Factor::Password), attested.clone()]));
        assert_eq!(assurance(&[Proof::new(Factor::Password), attested]), 3);
        // The same key without its attestation is AAL2 at most.
        let unattested = Proof {
            device_bound: true,
            ..Proof::by(Factor::SecurityKey, "key")
        };
        assert!(!requirement.is_met_by(&[Proof::new(Factor::Password), unattested.clone()]));
        assert_eq!(assurance(&[Proof::new(Factor::Password), unattested]), 2);
    }

    #[laravel::test(app = clock)]
    async fn no_downgrade_asks_a_user_with_an_established_key_for_it(_app: laravel::Application) {
        let config = KeyringConfig {
            policy: Requirement::aal2()
                .if_enrolled()
                .no_downgrade(&["recovery"]),
            ..KeyringConfig::default()
        };
        let keyring = [
            authenticator("key", Factor::Passkey),
            authenticator("app", Factor::Totp),
            password(),
            authenticator("codes", Factor::Recovery),
        ];
        let requirement = Requirement::sign_in(&keyring, &config);
        let password_proved = [Proof::new(Factor::Password)];

        assert!(requirement.phishing_resistant);
        // The app isn't offered: it's a downgrade. The recovery code is the
        // exception.
        assert_eq!(
            ids(&requirement.options(&password_proved, &keyring, &config, Purpose::Login)),
            ["key", "codes"]
        );

        // A key added from a stolen session doesn't make it ask.
        let keyring = [
            new(authenticator("key", Factor::Passkey)),
            authenticator("app", Factor::Totp),
            password(),
        ];
        let requirement = Requirement::sign_in(&keyring, &config);

        assert!(!requirement.phishing_resistant);
        assert!(
            requirement.is_met_by(&[Proof::new(Factor::Password), Proof::by(Factor::Totp, "app")])
        );
    }

    #[laravel::test(app = clock)]
    async fn a_new_factor_on_an_account_with_a_password_is_asked_for(_app: laravel::Application) {
        let config = KeyringConfig::default();
        // Adding it took the password, so it's the owner's.
        let keyring = [new(authenticator("app", Factor::Totp)), password()];

        assert_eq!(Requirement::sign_in(&keyring, &config).factors, 2);
    }

    #[laravel::test(app = clock)]
    async fn a_new_factor_saved_without_the_password_isnt_asked_for_yet(
        _app: laravel::Application,
    ) {
        let config = KeyringConfig::default();
        let mut app = new(authenticator("app", Factor::Totp));
        app.meta.insert(
            super::keyring::ADDED_WITHOUT_PASSWORD.into(),
            serde_json::Value::Bool(true),
        );

        assert_eq!(
            Requirement::sign_in(&[app.clone(), password()], &config).factors,
            1
        );

        // Nor on an account with no password, where nothing vouches for it.
        let keyring = [
            authenticator("key", Factor::Passkey),
            new(authenticator("app", Factor::Totp)),
        ];
        let requirement = Requirement::sign_in(&keyring, &config);
        assert!(requirement.is_met_by(&[Proof {
            user_verified: true,
            ..Proof::by(Factor::Passkey, "key")
        }]));
    }

    #[test]
    fn a_fresh_requirement_ignores_a_proof_that_cant_say_when() {
        let link = Proof {
            at: 1_700_000_000,
            authenticated_at: Some(Proof::UNKNOWN),
            ..Proof::by(Factor::Sso, "link")
        };

        assert!(Requirement::aal1().is_met_by(std::slice::from_ref(&link)));
        assert!(!Requirement::aal1().freshly_proved().is_met_by(&[link]));
    }

    #[test]
    fn a_step_up_leaves_out_a_link_that_can_never_be_fresh() {
        let config = KeyringConfig::default();
        // No password, a link whose provider isn't configured (so never
        // fresh) and an authenticator app.
        let keyring = [
            authenticator("link", Factor::Sso),
            authenticator("app", Factor::Totp),
        ];

        let requirement = Requirement::fresh(&keyring, &config);

        // The link would make two factors, which a confirm could never
        // prove recently: the app alone is asked for.
        assert_eq!(requirement.factors, 1);
        assert!(requirement.possession && requirement.fresh);
        assert!(requirement.is_met_by(&[Proof::by(Factor::Totp, "app")]));
        assert_eq!(
            ids(&requirement.options(&[], &keyring, &config, Purpose::Confirm)),
            ["app"]
        );
    }
}
