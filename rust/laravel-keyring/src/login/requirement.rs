//! What an attempt has to prove before it's complete, as the PHP package's
//! `Requirement` has it, for the factors ported so far: how many kinds of
//! factor, and whether one of them has to be something the user has. A
//! passkey that verified the user is two kinds at once.
//!
//! One requirement serves both attempts: a sign in, which the default policy
//! decides ([`Requirement::sign_in`]), and a confirm (step-up), which asks
//! for the strongest the account can give ([`Requirement::fresh`]).
//!
//! Not ported: phishing resistance, keys that can't leave their device,
//! attested keys (AAL3), `noDowngrade()`, steps that aren't factors, and a
//! policy of the application's own. Nothing ported asks for them yet.

use serde::{Deserialize, Serialize};

use super::attempts::Purpose;
use super::authenticators::Authenticator;
use super::factor::{Category, Factor, Proof, categories_in};
use crate::config::KeyringConfig;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Requirement {
    /// How many kinds of factor: 1, or 2.
    pub factors: u8,
    /// Whether one of them has to be something the user has.
    pub possession: bool,
    /// Whether a recovery code counts, standing in for something the user
    /// has. Never toward a requirement of one factor: a code spent there
    /// might not get the user where they were going.
    pub accepts_recovery_codes: bool,
    /// Whether only what can say the user proved it recently counts, as the
    /// PHP package's `freshlyProved()`: not a sign in through an identity
    /// provider that couldn't say when ([`Proof::UNKNOWN`]). For a fresh
    /// verification, so the confirm page doesn't offer what could never
    /// meet it.
    #[serde(default)]
    pub fresh: bool,
}

impl Requirement {
    /// Two kinds of factor, one of them something the user has, as the PHP
    /// package's `Requirement::aal2()`. A passkey that verified the user is
    /// both at once.
    pub fn aal2() -> Self {
        Self {
            factors: 2,
            possession: true,
            accepts_recovery_codes: true,
            fresh: false,
        }
    }

    /// One factor, of any kind, and no recovery code: what visiting the
    /// confirm page without being sent there asks, as the PHP package's
    /// `ChallengeController::confirming()`.
    pub fn aal1_without_recovery_codes() -> Self {
        Self {
            factors: 1,
            possession: false,
            accepts_recovery_codes: false,
            fresh: false,
        }
    }

    /// The same, counting only what was proved recently, as the PHP
    /// package's `freshlyProved()`.
    #[must_use]
    pub fn freshly_proved(self) -> Self {
        Self {
            fresh: true,
            ..self
        }
    }

    /// The same, refusing recovery codes, as the PHP package's
    /// `withoutRecoveryCodes()`.
    #[must_use]
    pub fn without_recovery_codes(self) -> Self {
        Self {
            accepts_recovery_codes: false,
            ..self
        }
    }

    /// What signing in asks of the user under the default policy, the PHP
    /// package's `Requirement::aal2()->ifEnrolled()` as
    /// `KeyringManager::requirementFor()` applies it: AAL2 as far as their
    /// authenticators can give it, so a user with nothing beyond a password
    /// signs in with that. A recovery code counts in place of something the
    /// user has.
    ///
    /// The PHP package asks it again on every answer
    /// (`DetermineRequirement`), so a factor added or taken off during a
    /// sign in counts from the next answer on: see
    /// [`Attempt::determine_requirement`](super::attempts::Attempt::determine_requirement).
    pub fn sign_in(authenticators: &[Authenticator], config: &KeyringConfig) -> Self {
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

        Self::aal2().reachable(authenticators, config, false)
    }

    /// What a fresh verification asks of the user, as the PHP package's
    /// `StepUp::freshRequirement()` works it out under the default policy:
    /// the strongest the account can give, AAL2 when it has a second factor,
    /// always with something they have when they have one. A recovery code
    /// only counts beside another factor. Only what a confirm can prove
    /// recently counts: not a link at an identity provider whose sign ins
    /// are never fresh.
    pub fn fresh(authenticators: &[Authenticator], config: &KeyringConfig) -> Self {
        let requirement = Self::aal2()
            .reachable(authenticators, config, true)
            .freshly_proved();

        if requirement.factors < 2 {
            requirement.without_recovery_codes()
        } else {
            requirement
        }
    }

    /// The requirement as far as the authenticators can meet it: all of it
    /// when they can, otherwise as many kinds of factor as they prove, and
    /// something the user has only when they have it, as the PHP package's
    /// `UserKeyring::reachable()` and `Requirement::limitedTo()`.
    fn reachable(
        self,
        authenticators: &[Authenticator],
        config: &KeyringConfig,
        freshly: bool,
    ) -> Self {
        // Recovery codes stand in for a lost factor, they're never counted
        // on to say what the account can prove, or a user with nothing else
        // beyond one factor would spend a code every time. For a fresh
        // verification, nor is what can never be proved recently.
        let provable: Vec<Proof> = authenticators
            .iter()
            .filter(|authenticator| authenticator.factor != Factor::Recovery)
            .map(|authenticator| would_prove(authenticator, config))
            .filter(|proof| !freshly || proof.proved_at_if_known().is_some())
            .collect();

        if self.is_met_by(&provable) {
            return self;
        }

        let categories = categories_in(&self.counted(&provable));
        let most = usize::from(self.factors.max(2));

        Self {
            factors: u8::try_from(categories.len().clamp(1, most)).unwrap_or(2),
            possession: self.possession && categories.contains(&Category::Possession),
            ..self
        }
    }

    /// Whether what's been proved meets it.
    pub fn is_met_by(&self, proved: &[Proof]) -> bool {
        let categories = categories_in(&self.counted(proved));

        categories.len() >= usize::from(self.factors)
            && (!self.possession || categories.contains(&Category::Possession))
    }

    /// Whether proving `next` would bring what's been proved closer to
    /// meeting it, as the PHP package's `Requirement::wouldProgress()`: a
    /// kind of factor not proved yet, which the requirement still has room
    /// for.
    pub fn would_progress(&self, proved: &[Proof], next: &Proof) -> bool {
        if self.counted(std::slice::from_ref(next)).is_empty() {
            return false;
        }

        let verified = categories_in(&self.counted(proved));
        let new: Vec<Category> = next
            .categories()
            .iter()
            .copied()
            .filter(|category| !verified.contains(category))
            .collect();

        if new.is_empty() {
            return false;
        }

        if self.possession
            && !verified.contains(&Category::Possession)
            && new.contains(&Category::Possession)
        {
            return true;
        }

        // Only a factor that leaves room for whatever kind is still missing.
        let after = verified.len() + new.len();
        let missing = usize::from(
            self.possession
                && !verified.contains(&Category::Possession)
                && !new.contains(&Category::Possession),
        );
        let factors = usize::from(self.factors);

        verified.len() < factors && missing <= factors.saturating_sub(after)
    }

    /// The proofs it counts: all of them, or all but recovery codes, and
    /// for a fresh one, only those that can say when they were proved.
    fn counted(&self, proved: &[Proof]) -> Vec<Proof> {
        proved
            .iter()
            .filter(|proof| self.accepts_recovery_codes || proof.factor != Factor::Recovery)
            .filter(|proof| !self.fresh || proof.proved_at_if_known().is_some())
            .cloned()
            .collect()
    }

    /// The authenticators that would bring an attempt closer to meeting it,
    /// in the order they're offered, as the PHP package's
    /// `UserKeyring::usefulFor()`: not one already proved, one the page for
    /// `purpose` can ask for ([`answers`]), and a set of recovery codes only
    /// when spending a code could finish it.
    pub fn options<'a>(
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
                self.would_progress(proved, &would_prove(authenticator, config))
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
        all.push(would_prove(set, config));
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
    pub fn can_confirm(&self, authenticators: &[Authenticator], config: &KeyringConfig) -> bool {
        self.is_met_by(&askable(authenticators, config, Purpose::Confirm))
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
        .map(|authenticator| would_prove(authenticator, config))
        .collect()
}

/// What verifying the authenticator would prove, now. A passkey is
/// something the user is as well when the factor asks every passkey to
/// verify the user, or the key did when it was added, as the PHP package's
/// `WebAuthn::categories()` says. A single sign-on link whose provider's
/// sign ins are never fresh, or that isn't configured, proves it at
/// [`Proof::UNKNOWN`], as the PHP package's `SingleSignOn::wouldProve()`:
/// it counts toward a level, never a fresh verification.
pub(crate) fn would_prove(authenticator: &Authenticator, config: &KeyringConfig) -> Proof {
    let user_verified = authenticator.factor == Factor::Passkey
        && (config.webauthn.require_user_verification
            || authenticator
                .meta
                .get("user_verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false));

    let never_fresh = authenticator.factor == Factor::Sso
        && matches!(
            crate::sso::freshness_of(config, authenticator.link_provider()),
            None | Some(crate::sso::SsoFreshness::Never)
        );

    // What it would prove is only asked whether it can say when, so it's
    // stamped by the system clock, which needs no application.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });

    Proof {
        user_verified,
        at: now,
        authenticated_at: never_fresh.then_some(Proof::UNKNOWN),
        ..Proof::new(authenticator.factor.clone())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;

    /// A proof as it's recorded: stamped with when it was checked.
    fn stamped(proof: Proof) -> Proof {
        Proof {
            at: 1_700_000_000,
            ..proof
        }
    }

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

        assert_eq!(Requirement::sign_in(&keyring, &config), Requirement::aal2());
        assert_eq!(
            Requirement::fresh(&keyring, &config),
            Requirement::aal2().freshly_proved()
        );
    }

    #[test]
    fn a_password_alone_is_asked_for_alone() {
        let config = KeyringConfig::default();
        let requirement = Requirement::fresh(&[password()], &config);

        assert_eq!(
            requirement,
            Requirement::aal1_without_recovery_codes().freshly_proved()
        );
        assert_eq!(
            ids(&requirement.options(&[], &[password()], &config, Purpose::Confirm)),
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
            ids(&requirement.options(&[], &keyring, &config, Purpose::Confirm)),
            ["app", "password", "codes"]
        );

        let app = [stamped(Proof::by(Factor::Totp, "app"))];
        assert!(!requirement.is_met_by(&app));
        // The code stands in for the app, so it's no help after it.
        assert_eq!(
            ids(&requirement.options(&app, &keyring, &config, Purpose::Confirm)),
            ["password"]
        );

        let both = [
            stamped(Proof::by(Factor::Totp, "app")),
            stamped(Proof::new(Factor::Password)),
        ];
        assert!(requirement.is_met_by(&both));
    }

    #[test]
    fn a_passkey_that_verified_the_user_is_both_factors() {
        let config = KeyringConfig::default();
        let keyring = [authenticator("key", Factor::Passkey), password()];
        let requirement = Requirement::fresh(&keyring, &config);
        let key = stamped(Proof {
            user_verified: true,
            ..Proof::by(Factor::Passkey, "key")
        });

        assert!(requirement.is_met_by(&[key]));
        assert!(!requirement.is_met_by(&[stamped(Proof::by(Factor::Passkey, "key"))]));
    }

    #[test]
    fn a_recovery_code_never_counts_alone() {
        let config = KeyringConfig::default();
        let keyring = [password(), authenticator("codes", Factor::Recovery)];
        let requirement = Requirement::fresh(&keyring, &config);

        assert_eq!(
            requirement,
            Requirement::aal1_without_recovery_codes().freshly_proved()
        );
        assert!(!requirement.is_met_by(&[stamped(Proof::by(Factor::Recovery, "codes"))]));
        assert_eq!(
            ids(&requirement.options(&[], &keyring, &config, Purpose::Confirm)),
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
            ids(&requirement.options(&[], &keyring, &config, Purpose::Confirm)),
            ["key"]
        );
    }

    #[test]
    fn a_confirm_that_could_never_finish_is_known_beforehand() {
        let config = KeyringConfig::default();
        let requirement = Requirement {
            factors: 2,
            possession: true,
            accepts_recovery_codes: true,
            fresh: false,
        };

        assert!(!requirement.can_confirm(&[password()], &config));
        assert!(
            requirement.can_confirm(&[password(), authenticator("app", Factor::Totp)], &config)
        );
    }
}
