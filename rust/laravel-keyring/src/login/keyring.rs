//! What a user's authenticators can prove together, as the PHP package's
//! `UserKeyring` works it out: which are established, whether there's a
//! second factor, and what a policy can ask of them.

use serde_json::Value;

use super::authenticators::Authenticator;
use super::factor::{Factor, Proof};
use super::requirement::Requirement;
use crate::config::KeyringConfig;

/// In a factor's `meta`: it was saved without the password checked for it,
/// so a copy of a session could have added it, and an `if_enrolled` policy
/// never asks for it before it's established. The PHP package's
/// `AuthenticatorChanges::ADDED_WITHOUT_PASSWORD`.
pub(crate) const ADDED_WITHOUT_PASSWORD: &str = "added_without_password";

/// What verifying the authenticator would prove, as its factor says now. A
/// key is something the user is as well when its factor asks every key to
/// verify the user, or the key did when it was added, as the PHP package's
/// `WebAuthn::categories()` says. It can't leave its device when it said it
/// isn't eligible for backup, and its maker vouched for it when its factor
/// asks for attestation and it was added with one.
pub(crate) fn would_prove(authenticator: &Authenticator, config: &KeyringConfig) -> Proof {
    let factor = &authenticator.factor;
    let profile = config.webauthn.profile(factor);
    let meta = |key: &str| authenticator.meta.get(key).and_then(Value::as_bool);

    let user_verified = factor.is_key()
        && (profile
            .as_ref()
            .is_some_and(|profile| profile.require_user_verification)
            || meta("user_verified") == Some(true));

    // A single sign-on link whose provider's sign ins are never fresh, or
    // that isn't configured, proves it at `Proof::UNKNOWN`, as the PHP
    // package's `SingleSignOn::wouldProve()`: toward a level, never a fresh
    // verification.
    let never_fresh = *factor == Factor::Sso
        && matches!(
            crate::sso::freshness_of(config, authenticator.link_provider()),
            None | Some(crate::sso::SsoFreshness::Never)
        );

    Proof {
        user_verified,
        authenticated_at: never_fresh.then_some(Proof::UNKNOWN),
        device_bound: (factor.is_key() && meta("backup_eligible") == Some(false))
            || factor.device_bound(),
        attested: factor.is_key()
            && profile
                .as_ref()
                .is_some_and(|profile| profile.require_attestation)
            && authenticator
                .attestation
                .as_deref()
                .is_some_and(|attestation| !attestation.is_empty()),
        ..Proof::new(factor.clone())
    }
}

/// What verifying it just proved, as the PHP package's `Verification::of()`
/// makes one: what its factor says, except what a key's answer showed this
/// time, whether it verified the user and whether it may sync.
pub(crate) fn verified(
    authenticator: &Authenticator,
    asserted: Option<super::passkeys::Asserted>,
    config: &KeyringConfig,
) -> Proof {
    let proof = Proof {
        authenticator: (!authenticator.is_virtual()).then(|| authenticator.id.clone()),
        ..would_prove(authenticator, config)
    };

    match asserted {
        Some(asserted) => Proof {
            user_verified: asserted.user_verified,
            device_bound: !asserted.backup_eligible,
            ..proof
        },
        None => proof,
    }
}

/// What it would prove as far as the account can count on it yet: one that
/// isn't established is a factor and nothing more, never phishing
/// resistant, device bound or attested.
fn provable_now(authenticator: &Authenticator, config: &KeyringConfig) -> Proof {
    let proof = would_prove(authenticator, config);

    if is_established(authenticator, config) {
        return proof;
    }

    Proof {
        phishing_resistant: false,
        device_bound: false,
        attested: false,
        ..proof
    }
}

/// Whether it's a stored factor, rather than recovery codes, the password,
/// or a step like an emailed code.
pub(crate) fn is_factor(authenticator: &Authenticator) -> bool {
    !authenticator.is_virtual()
        && authenticator.factor != Factor::Recovery
        && Proof::new(authenticator.factor.clone()).authenticates()
}

/// Whether the account has had it long enough to count on it, as the PHP
/// package's `UserKeyring::isEstablished()`: `established_after` since it
/// was added. Only factors, steps to an address of their own
/// ([`Factor::brings_its_own_address`]), recovery codes and the password can
/// be anything else, and the password only when it's a first one set from a
/// session. An emailed code always is.
pub(crate) fn is_established(authenticator: &Authenticator, config: &KeyringConfig) -> bool {
    if !is_factor(authenticator)
        && !matches!(
            authenticator.factor,
            Factor::Recovery | Factor::Password | Factor::Other(_)
        )
        && !authenticator.factor.brings_its_own_address()
    {
        return true;
    }

    let after =
        i64::try_from(config.authenticator_changes.established_after.as_secs()).unwrap_or(i64::MAX);

    authenticator
        .created_at
        .is_none_or(|created_at| created_at <= super::unix_now().saturating_sub(after))
}

/// The authenticators the account has had long enough to count on.
pub(crate) fn established(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| is_established(authenticator, config))
        .cloned()
        .collect()
}

/// The authenticators that can be proved recently, as the PHP package's
/// `UserKeyring::freshlyProvable()`: not a single sign-on link whose sign
/// ins are never fresh.
pub(crate) fn freshly_provable(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| !would_prove(authenticator, config).never_recent())
        .cloned()
        .collect()
}

/// The authenticators without recovery codes: a way back in, not a factor
/// to rely on.
pub(crate) fn without_fallbacks(authenticators: &[Authenticator]) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| authenticator.factor != Factor::Recovery)
        .cloned()
        .collect()
}

/// Whether they could, together, meet the requirement.
pub(crate) fn can_meet(
    authenticators: &[Authenticator],
    requirement: &Requirement,
    config: &KeyringConfig,
) -> bool {
    let provable: Vec<Proof> = authenticators
        .iter()
        .filter(|authenticator| authenticator.usable())
        .map(|authenticator| would_prove(authenticator, config))
        .collect();

    requirement.is_met_by(&provable)
}

/// Whether the user has a real second factor: recovery codes aren't one to
/// rely on.
pub(crate) fn has_second_factor(authenticators: &[Authenticator], config: &KeyringConfig) -> bool {
    can_meet(
        &without_fallbacks(authenticators),
        &Requirement::aal2(),
        config,
    )
}

/// Whether the user has a factor recovery codes can stand in for. An
/// emailed code isn't: the inbox it goes to is how the account is
/// recovered anyway.
pub(crate) fn has_factor_to_recover(authenticators: &[Authenticator]) -> bool {
    authenticators
        .iter()
        .any(|authenticator| is_factor(authenticator) && authenticator.factor.answers_challenges())
}

/// Whether recovery codes should stay: a registered factor they can stand in
/// for, or an unregistered factor row that another app sharing the database
/// may still count on, matching Go's `mayBeFactor`.
pub(crate) fn has_factor_to_recover_or_unknown(authenticators: &[Authenticator]) -> bool {
    has_factor_to_recover(authenticators)
        || authenticators
            .iter()
            .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
}

/// Whether the user has recovery codes left.
pub(crate) fn has_recovery_codes(authenticators: &[Authenticator]) -> bool {
    authenticators
        .iter()
        .any(|authenticator| authenticator.factor == Factor::Recovery && authenticator.usable())
}

/// Whether anything can start a sign in on its own.
pub(crate) fn can_sign_in(authenticators: &[Authenticator]) -> bool {
    authenticators
        .iter()
        .any(|authenticator| authenticator.factor.starts_sign_in())
}

/// Whether adding a factor takes the password, typed for it: the account
/// has an established one and no established second factor.
pub(crate) fn adds_factors_with_password(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> bool {
    let established = established(authenticators, config);

    established
        .iter()
        .any(|authenticator| authenticator.factor == Factor::Password)
        && !has_second_factor(&established, config)
}

/// The requirement as far as the user's authenticators can meet it, as the
/// PHP package's `UserKeyring::reachable()`: all of it when they can, else
/// the strongest version they can give. Recovery codes aren't counted on.
///
/// Only established authenticators decide how much that is, or a key added
/// from a stolen session would raise what's asked and shut the owner out. A
/// new one still counts toward meeting it when it's used. The exception is
/// an account whose new factors took its password to add: there a new
/// factor is asked for, as a factor and nothing more, unless it was saved
/// without the password ([`ADDED_WITHOUT_PASSWORD`]).
pub(crate) fn reachable(
    authenticators: &[Authenticator],
    requirement: Requirement,
    config: &KeyringConfig,
) -> Requirement {
    let keyring = without_fallbacks(authenticators);
    let vouched = adds_factors_with_password(&keyring, config);

    let provable: Vec<Proof> = keyring
        .iter()
        .filter(|authenticator| authenticator.usable())
        .filter(|authenticator| {
            is_established(authenticator, config)
                || (vouched
                    && authenticator.meta.get(ADDED_WITHOUT_PASSWORD) != Some(&Value::Bool(true)))
        })
        .map(|authenticator| provable_now(authenticator, config))
        .collect();

    // What signs in without being a factor (an emailed code that signs in)
    // doesn't count toward meeting all of it, as `limited_to` never plans
    // for it either. Counted here, `steps(2)` would ask a user with only a
    // password for the code and the password, while `steps(3)` took either.
    let factors: Vec<Proof> = provable
        .iter()
        .filter(|proof| !proof.signs_in)
        .cloned()
        .collect();

    if requirement.is_met_by(&factors) {
        requirement
    } else {
        requirement.limited_to(&provable)
    }
}
