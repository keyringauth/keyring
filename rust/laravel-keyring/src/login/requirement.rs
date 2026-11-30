//! What a confirm (step-up) asks for, as the PHP package's `Requirement`
//! has it, for the factors ported so far: how many kinds of factor, and
//! whether one of them has to be something the user has. A passkey that
//! verified the user is two kinds at once.
//!
//! Not ported: phishing resistance, keys that can't leave their device,
//! attested keys (AAL3), `noDowngrade()` and steps that aren't factors.
//! Nothing ported asks for them yet.

use serde::{Deserialize, Serialize};

use super::authenticators::Authenticator;
use super::factor::{Category, Factor, Proof};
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
}

impl Requirement {
    /// One factor, of any kind, and no recovery code: what visiting the
    /// confirm page without being sent there asks, as the PHP package's
    /// `ChallengeController::confirming()`.
    pub fn aal1_without_recovery_codes() -> Self {
        Self {
            factors: 1,
            possession: false,
            accepts_recovery_codes: false,
        }
    }

    /// What a fresh verification asks of the user, as the PHP package's
    /// `StepUp::freshRequirement()` works it out under the default policy:
    /// the strongest the account can give, AAL2 when it has a second factor,
    /// always with something they have when they have one. A recovery code
    /// only counts beside another factor.
    pub fn fresh(authenticators: &[Authenticator], config: &KeyringConfig) -> Self {
        // Recovery codes stand in for a lost factor, they're never counted
        // on to say what the account can prove.
        let provable: Vec<Proof> = authenticators
            .iter()
            .filter(|authenticator| authenticator.factor != Factor::Recovery)
            .map(|authenticator| would_prove(authenticator, config))
            .collect();
        let categories = categories_in(&provable);
        let factors = u8::try_from(categories.len().clamp(1, 2)).unwrap_or(2);

        Self {
            factors,
            possession: categories.contains(&Category::Possession),
            accepts_recovery_codes: factors >= 2,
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

    /// The proofs it counts: all of them, or all but recovery codes.
    fn counted(&self, proved: &[Proof]) -> Vec<Proof> {
        proved
            .iter()
            .filter(|proof| self.accepts_recovery_codes || proof.factor != Factor::Recovery)
            .cloned()
            .collect()
    }

    /// The authenticators that would bring an attempt closer to meeting it,
    /// in the order they're offered, as the PHP package's
    /// `UserKeyring::usefulFor()`: not one already proved, one the confirm
    /// page can check, and a set of recovery codes only when spending a code
    /// could finish it.
    pub fn options<'a>(
        &self,
        proved: &[Proof],
        authenticators: &'a [Authenticator],
        config: &KeyringConfig,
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
                authenticator.factor.answers_challenges() && authenticator.usable()
            })
            .filter(|authenticator| {
                self.would_progress(proved, &would_prove(authenticator, config))
            })
            .filter(|authenticator| {
                authenticator.factor != Factor::Recovery
                    || self.code_could_finish(proved, authenticator, authenticators, config)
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
    ) -> bool {
        let mut all = proved.to_vec();
        all.push(would_prove(set, config));
        all.extend(
            askable(authenticators, config)
                .into_iter()
                .filter(|proof| !proof.categories().contains(&Category::Possession)),
        );

        self.accepts_recovery_codes && self.is_met_by(&all)
    }

    /// Whether a confirm could meet it, with everything the confirm page can
    /// ask for: without that, the user would prove what they can and still
    /// be stuck, as the PHP package's `UserKeyring::canConfirm()` says.
    pub fn can_confirm(&self, authenticators: &[Authenticator], config: &KeyringConfig) -> bool {
        self.is_met_by(&askable(authenticators, config))
    }
}

/// What the confirm page could ask for: what each authenticator it can
/// check would prove.
fn askable(authenticators: &[Authenticator], config: &KeyringConfig) -> Vec<Proof> {
    authenticators
        .iter()
        .filter(|authenticator| authenticator.factor.answers_challenges() && authenticator.usable())
        .map(|authenticator| would_prove(authenticator, config))
        .collect()
}

/// What verifying the authenticator would prove. A passkey is something the
/// user is as well when the factor asks every passkey to verify the user,
/// or the key did when it was added, as the PHP package's
/// `WebAuthn::categories()` says.
pub(crate) fn would_prove(authenticator: &Authenticator, config: &KeyringConfig) -> Proof {
    let user_verified = authenticator.factor == Factor::Passkey
        && (config.webauthn.require_user_verification
            || authenticator
                .meta
                .get("user_verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false));

    Proof {
        user_verified,
        ..Proof::new(authenticator.factor.clone())
    }
}

fn categories_in(proved: &[Proof]) -> Vec<Category> {
    let mut categories = Vec::new();

    for category in proved.iter().flat_map(Proof::categories) {
        if !categories.contains(category) {
            categories.push(*category);
        }
    }

    categories
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;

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

    #[test]
    fn a_password_alone_is_asked_for_alone() {
        let config = KeyringConfig::default();
        let requirement = Requirement::fresh(&[password()], &config);

        assert_eq!(requirement, Requirement::aal1_without_recovery_codes());
        assert_eq!(
            ids(&requirement.options(&[], &[password()], &config)),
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
            ids(&requirement.options(&[], &keyring, &config)),
            ["app", "password", "codes"]
        );

        let app = [Proof::by(Factor::Totp, "app")];
        assert!(!requirement.is_met_by(&app));
        // The code stands in for the app, so it's no help after it.
        assert_eq!(
            ids(&requirement.options(&app, &keyring, &config)),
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

        assert_eq!(requirement, Requirement::aal1_without_recovery_codes());
        assert!(!requirement.is_met_by(&[Proof::by(Factor::Recovery, "codes")]));
        assert_eq!(
            ids(&requirement.options(&[], &keyring, &config)),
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

        assert_eq!(ids(&requirement.options(&[], &keyring, &config)), ["key"]);
    }

    #[test]
    fn a_confirm_that_could_never_finish_is_known_beforehand() {
        let config = KeyringConfig::default();
        let requirement = Requirement {
            factors: 2,
            possession: true,
            accepts_recovery_codes: true,
        };

        assert!(!requirement.can_confirm(&[password()], &config));
        assert!(
            requirement.can_confirm(&[password(), authenticator("app", Factor::Totp)], &config)
        );
    }
}
