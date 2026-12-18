//! What a user's authenticators can prove together, as the PHP package's
//! `UserKeyring` works it out: which are established, what the account counts
//! on, whether there's a second factor, and what a policy can ask of them.

use serde_json::Value;

use super::attempts::Purpose;
use super::authenticators::Authenticator;
use super::factor::{Categories, Category, Factor, Proof};
use super::requirement::{self, Requirement};
use crate::config::KeyringConfig;

/// In a factor's `meta`: it was saved without the password checked for it,
/// so a copy of a session could have added it, and an `if_enrolled` policy
/// never asks for it before it's established. The PHP package's
/// `AuthenticatorChanges::ADDED_WITHOUT_PASSWORD`.
pub(crate) const ADDED_WITHOUT_PASSWORD: &str = "added_without_password";

/// Whether an authenticator is of a factor registered in this application
/// (PHP's `UserKeyring::all()` excludes unregistered factors, keeping them
/// only in `stored()`).
pub(crate) fn is_registered(authenticator: &Authenticator) -> bool {
    !matches!(authenticator.factor, Factor::Other(_))
}

/// Whether two authenticators represent the same one, as the PHP package's
/// `UserKeyring::isSame()`: virtual authenticators match by factor, stored
/// ones by ID.
pub(crate) fn is_same(one: &Authenticator, other: &Authenticator) -> bool {
    if one.is_virtual() || other.is_virtual() {
        one.is_virtual() && other.is_virtual() && one.factor == other.factor
    } else {
        one.id == other.id
    }
}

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
    // that isn't configured or can't be built, proves it at `Proof::UNKNOWN`,
    // as the PHP package's `SingleSignOn::wouldProve()`. Without a buildable
    // provider it proves no categories either (`SingleSignOn::categories()`).
    let provider_freshness = (*factor == Factor::Sso)
        .then(|| {
            crate::sso::freshness_of(
                config,
                crate::sso::provider_name_of(config, authenticator).as_deref(),
            )
        })
        .flatten();
    let never_fresh = *factor == Factor::Sso
        && matches!(
            provider_freshness,
            None | Some(crate::sso::SsoFreshness::Never)
        );
    let empty_categories = (*factor == Factor::Sso && provider_freshness.is_none())
        || (*factor == Factor::Recovery && !authenticator.usable());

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
        recorded: empty_categories.then(Categories::default),
        signs_in: *factor == Factor::EmailCode && crate::config::EmailCodes::signs_in(config),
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
        recorded: None,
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
fn provable_now(authenticator: &Authenticator, config: &KeyringConfig, at: Option<i64>) -> Proof {
    let proof = would_prove(authenticator, config);

    if is_established_at(authenticator, config, at) {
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

/// Whether the account has had it long enough to count on it at `at` (or now
/// when `None`), as the PHP package's `UserKeyring::isEstablished()`:
/// `established_after` since it was added.
pub(crate) fn is_established_at(
    authenticator: &Authenticator,
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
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

    authenticator.created_at.is_none_or(|created_at| {
        created_at <= at.unwrap_or_else(super::unix_now).saturating_sub(after)
    })
}

/// Whether the account has had it long enough to count on it now.
pub(crate) fn is_established(authenticator: &Authenticator, config: &KeyringConfig) -> bool {
    is_established_at(authenticator, config, None)
}

/// The authenticators the account has had long enough to count on at `at`.
pub(crate) fn established_at(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
    at: Option<i64>,
) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| is_registered(authenticator))
        .filter(|authenticator| is_established_at(authenticator, config, at))
        .cloned()
        .collect()
}

/// The authenticators the account has had long enough to count on now.
pub(crate) fn established(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> Vec<Authenticator> {
    established_at(authenticators, config, None)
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
        .filter(|authenticator| is_registered(authenticator))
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

/// The authenticators without recovery codes that aren't established yet, as
/// the PHP package's `UserKeyring::withoutNewRecoveryCodes()`.
pub(crate) fn without_new_recovery_codes(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
    at: Option<i64>,
) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| {
            authenticator.factor != Factor::Recovery || is_established_at(authenticator, config, at)
        })
        .cloned()
        .collect()
}

/// The authenticators without the given ones.
pub(crate) fn without(
    authenticators: &[Authenticator],
    excluded: &[Authenticator],
) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| !excluded.iter().any(|gone| is_same(authenticator, gone)))
        .cloned()
        .collect()
}

/// Whether this authenticator can start a sign in on its own right now, as
/// the PHP package's `UserKeyring::startsSignIn()`.
pub(crate) fn starts_sign_in(authenticator: &Authenticator, config: &KeyringConfig) -> bool {
    authenticator.factor.starts_sign_in()
        && (authenticator.factor != Factor::Sso || crate::sso::has_provider(config, authenticator))
}

/// Whether this authenticator counts as a way in for the account, as the PHP
/// package's `UserKeyring::isWayIn()`: either it starts a sign in now, or
/// it's an SSO link whose provider may still be configured (even if it can't
/// be built right now or is a Microsoft domain tenant).
pub(crate) fn is_way_in(authenticator: &Authenticator, config: &KeyringConfig) -> bool {
    starts_sign_in(authenticator, config)
        || (authenticator.factor == Factor::Sso
            && crate::sso::may_have_provider(config, authenticator))
}

/// Whether anything can start a sign in on its own right now, as the PHP
/// package's `UserKeyring::canSignIn()`.
pub(crate) fn can_sign_in(authenticators: &[Authenticator], config: &KeyringConfig) -> bool {
    authenticators
        .iter()
        .filter(|authenticator| is_registered(authenticator))
        .any(|authenticator| starts_sign_in(authenticator, config))
}

/// Whether anything in `authenticators` is a way in (`is_way_in`), as the
/// PHP package's `UserKeyring::hasWayIn()`.
pub(crate) fn has_way_in(authenticators: &[Authenticator], config: &KeyringConfig) -> bool {
    authenticators
        .iter()
        .filter(|authenticator| is_registered(authenticator))
        .any(|authenticator| is_way_in(authenticator, config))
}

/// Whether they could, together, meet the requirement.
pub(crate) fn can_meet(
    authenticators: &[Authenticator],
    requirement: &Requirement,
    config: &KeyringConfig,
) -> bool {
    let provable: Vec<Proof> = authenticators
        .iter()
        .filter(|authenticator| is_registered(authenticator) && authenticator.usable())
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

/// Whether adding a factor takes the password, typed for it, at `at`: the
/// account has an established one and no established second factor.
pub(crate) fn adds_factors_with_password_at(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    let established = established_at(authenticators, config, at);

    established
        .iter()
        .any(|authenticator| authenticator.factor == Factor::Password)
        && !has_second_factor(&established, config)
}

/// Whether adding a factor takes the password, typed for it, now.
pub(crate) fn adds_factors_with_password(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> bool {
    adds_factors_with_password_at(authenticators, config, None)
}

/// Whether an authenticator counts on its own at `at`, without falling back
/// to what a young account began with, as the PHP package's
/// `UserKeyring::countsByItself()`: recovery codes, anything established, or
/// anything added with the password typed while that was all that guarded
/// the account.
pub(crate) fn counts_by_itself_at(
    authenticator: &Authenticator,
    all: &[Authenticator],
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    authenticator.factor == Factor::Recovery
        || is_established_at(authenticator, config, at)
        || (authenticator.meta.get(ADDED_WITHOUT_PASSWORD) != Some(&Value::Bool(true))
            && adds_factors_with_password_at(all, config, at))
}

fn only_counts_by_itself(
    all: &[Authenticator],
    config: &KeyringConfig,
    at: Option<i64>,
) -> Vec<Authenticator> {
    all.iter()
        .filter(|authenticator| is_registered(authenticator))
        .filter(|authenticator| counts_by_itself_at(authenticator, all, config, at))
        .cloned()
        .collect()
}

/// Only what the account counts on at `at`, as the PHP package's
/// `UserKeyring::counted()`.
pub(crate) fn counted_at(
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
    at: Option<i64>,
) -> Vec<Authenticator> {
    let counted = only_counts_by_itself(all, config, at);

    if has_way_in(&counted, config) {
        return counted;
    }

    let is_first = |authenticator: &Authenticator| {
        authenticator
            .created_at
            .is_some_and(|created| changed_at.is_none_or(|lost| created >= lost))
    };

    let first: Vec<&Authenticator> = all
        .iter()
        .filter(|authenticator| {
            is_registered(authenticator)
                && is_first(authenticator)
                && is_way_in(authenticator, config)
        })
        .collect();
    let began = first.iter().filter_map(|a| a.created_at).min();
    let is_password = began.is_some_and(|began| {
        first
            .iter()
            .any(|a| a.factor == Factor::Password && a.created_at == Some(began))
    });

    all.iter()
        .filter(|authenticator| is_registered(authenticator))
        .filter(|authenticator| {
            counts_by_itself_at(authenticator, all, config, at)
                || authenticator.created_at.is_none()
                || began.is_some_and(|began| {
                    is_first(authenticator)
                        && authenticator.created_at.is_some_and(|created| {
                            created < began
                                || (created == began
                                    && (!is_password || authenticator.factor == Factor::Password))
                        })
                })
        })
        .cloned()
        .collect()
}

/// Only what the account counts on now.
pub(crate) fn counted(
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
) -> Vec<Authenticator> {
    counted_at(all, changed_at, config, None)
}

/// Whether the account counts on `authenticator` at `at`, as the PHP
/// package's `UserKeyring::counts()`.
pub(crate) fn counts_at(
    authenticator: &Authenticator,
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    counted_at(all, changed_at, config, at)
        .iter()
        .any(|one| is_same(one, authenticator))
}

/// Whether the account counts on `authenticator` now.
pub(crate) fn counts(
    authenticator: &Authenticator,
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
) -> bool {
    counts_at(authenticator, all, changed_at, config, None)
}

/// Whether losing `authenticator` is a destructive change that is refused
/// while the account is frozen, as the PHP package's `UserKeyring::countsOn()`.
pub(crate) fn counts_on_at(
    authenticator: &Authenticator,
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    let is_guarded = if authenticator.factor == Factor::Sso {
        is_way_in(authenticator, config)
    } else if authenticator.factor.brings_its_own_address() {
        true
    } else {
        would_prove(authenticator, config).authenticates()
    };

    is_guarded
        && (is_established_at(authenticator, config, at)
            || (!has_way_in(&established_at(all, config, at), config)
                && counts_at(authenticator, all, changed_at, config, at)))
}

/// Whether losing `authenticator` is a destructive change now.
pub(crate) fn counts_on(
    authenticator: &Authenticator,
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
) -> bool {
    counts_on_at(authenticator, all, changed_at, config, None)
}

/// Whether the account's only way in is what it began with, and that stays
/// when `excluded` go, as the PHP package's
/// `UserKeyring::restsOnWhatItBeganWith()`.
pub(crate) fn rests_on_what_it_began_with_at(
    all: &[Authenticator],
    changed_at: Option<i64>,
    excluded: &[Authenticator],
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    !has_way_in(&only_counts_by_itself(all, config, at), config)
        && counted_at(all, changed_at, config, at)
            .iter()
            .any(|authenticator| {
                is_way_in(authenticator, config)
                    && !excluded.iter().any(|gone| is_same(gone, authenticator))
            })
}

/// Whether the account rests on what it began with now.
pub(crate) fn rests_on_what_it_began_with(
    all: &[Authenticator],
    changed_at: Option<i64>,
    excluded: &[Authenticator],
    config: &KeyringConfig,
) -> bool {
    rests_on_what_it_began_with_at(all, changed_at, excluded, config, None)
}

/// Whether changing or removing the password takes typing the current one,
/// as the PHP package's `UserKeyring::takesCurrentPassword()`.
pub(crate) fn takes_current_password_at(
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    counted_at(all, changed_at, config, at)
        .iter()
        .any(|authenticator| authenticator.factor == Factor::Password)
}

/// Whether changing or removing the password takes typing the current one now.
pub(crate) fn takes_current_password(
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
) -> bool {
    takes_current_password_at(all, changed_at, config, None)
}

/// Everything the user has (a possession factor), recovery codes excluded,
/// as the PHP package's `UserKeyring::possessions()`.
pub(crate) fn possessions(
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> Vec<Authenticator> {
    without_fallbacks(authenticators)
        .into_iter()
        .filter(|authenticator| {
            is_registered(authenticator)
                && would_prove(authenticator, config)
                    .categories()
                    .contains(&Category::Possession)
        })
        .collect()
}

/// The keyring without possessions the page for `purpose` can't ask for, as
/// the PHP package's `UserKeyring::withPossessionsToAnswer()`.
pub(crate) fn with_possessions_to_answer(
    authenticators: &[Authenticator],
    purpose: Purpose,
    config: &KeyringConfig,
) -> Vec<Authenticator> {
    authenticators
        .iter()
        .filter(|authenticator| {
            requirement::answers(authenticator, purpose, config)
                || !would_prove(authenticator, config)
                    .categories()
                    .contains(&Category::Possession)
        })
        .cloned()
        .collect()
}

/// Whether a change leaving `left` would leave signing in or possession on
/// something new that doesn't count on its own, as the PHP package's
/// `UserKeyring::wouldRestOnNew()`.
pub(crate) fn would_rest_on_new_at(
    all: &[Authenticator],
    left: &[Authenticator],
    changed_at: Option<i64>,
    replaced: bool,
    config: &KeyringConfig,
    at: Option<i64>,
) -> bool {
    let counted = counted_at(all, changed_at, config, at);
    let stays = only_counts_by_itself(left, config, at);

    (can_sign_in(&counted, config)
        && !can_sign_in(&stays, config)
        && (replaced || can_sign_in(left, config)))
        || (!possessions(&counted, config).is_empty()
            && possessions(&stays, config).is_empty()
            && (replaced || !possessions(left, config).is_empty()))
}

/// Whether a change leaving `left` would rest on something new now.
pub(crate) fn would_rest_on_new(
    all: &[Authenticator],
    left: &[Authenticator],
    changed_at: Option<i64>,
    replaced: bool,
    config: &KeyringConfig,
) -> bool {
    would_rest_on_new_at(all, left, changed_at, replaced, config, None)
}

/// Stored authenticators that a password reset takes off along with SSO
/// links, as the PHP package's `UserKeyring::goesWithReset($ago)`: new
/// factors (and new unregistered factors) added within `established_after +
/// ago`, plus recovery codes if no factor to recover would remain.
pub(crate) fn goes_with_reset_at(
    stored: &[Authenticator],
    config: &KeyringConfig,
    ago: i64,
    at: i64,
) -> Vec<Authenticator> {
    let settles =
        i64::try_from(config.authenticator_changes.established_after.as_secs()).unwrap_or(i64::MAX);

    if settles == 0 {
        return Vec::new();
    }

    let (known, unknown): (Vec<Authenticator>, Vec<Authenticator>) =
        stored.iter().cloned().partition(is_registered);
    let then = at.saturating_sub(ago);
    let has_older = !possessions(&established_at(&known, config, Some(then)), config).is_empty();

    let stays = |authenticator: &Authenticator| {
        authenticator.factor == Factor::Sso
            || is_established_at(authenticator, config, Some(then))
            || (has_older && !is_way_in(authenticator, config))
    };

    let left: Vec<Authenticator> = known
        .iter()
        .filter(|authenticator| stays(authenticator))
        .cloned()
        .collect();

    let mut gone: Vec<Authenticator> = known
        .into_iter()
        .filter(|authenticator| {
            !stays(authenticator)
                || (authenticator.factor == Factor::Recovery && !has_factor_to_recover(&left))
        })
        .collect();

    let cutoff = at.saturating_sub(settles.saturating_add(ago));
    gone.extend(unknown.into_iter().filter(|authenticator| {
        authenticator
            .created_at
            .is_some_and(|created| created > cutoff)
    }));

    gone
}

/// Stored authenticators that a password reset takes off now.
pub(crate) fn goes_with_reset(
    stored: &[Authenticator],
    config: &KeyringConfig,
    ago: i64,
) -> Vec<Authenticator> {
    goes_with_reset_at(stored, config, ago, super::unix_now())
}

/// What a younger account began with as of `at`, so undoing an email change
/// started at `at` spares it, as the PHP package's `UserKeyring::beganWith()`.
pub(crate) fn began_with(
    all: &[Authenticator],
    changed_at: Option<i64>,
    config: &KeyringConfig,
    at: i64,
) -> Vec<Authenticator> {
    let then_auths: Vec<Authenticator> = all
        .iter()
        .filter(|authenticator| {
            is_registered(authenticator)
                && (authenticator.is_virtual()
                    || authenticator
                        .created_at
                        .is_some_and(|created| created <= at))
        })
        .cloned()
        .collect();

    if has_way_in(&established_at(&then_auths, config, Some(at)), config)
        || changed_at.is_some_and(|lost| lost >= at)
    {
        return Vec::new();
    }

    counted_at(&then_auths, changed_at, config, Some(at))
        .into_iter()
        .filter(|authenticator| !authenticator.is_virtual())
        .collect()
}

/// The proofs in `proved` that are of an authenticator in `allowed` — or of
/// `stored` when the proof is of replaced recovery codes
/// (`Proof::of_replaced_codes`), as the PHP package's
/// `UserKeyring::verificationsOf()`.
pub(crate) fn verifications_of(
    allowed: &[Authenticator],
    stored: &[Authenticator],
    proved: &[Proof],
) -> Vec<Proof> {
    proved
        .iter()
        .filter(|proof| {
            let pool = if proof.of_replaced_codes {
                stored
            } else {
                allowed
            };

            pool.iter().any(|authenticator| proof.is_of(authenticator))
        })
        .cloned()
        .collect()
}

/// The requirement as far as the user's authenticators can meet it at `at`,
/// as the PHP package's `UserKeyring::reachable()`.
pub(crate) fn reachable_at(
    authenticators: &[Authenticator],
    requirement: Requirement,
    config: &KeyringConfig,
    at: Option<i64>,
) -> Requirement {
    let keyring = without_fallbacks(authenticators);

    let provable: Vec<Proof> = keyring
        .iter()
        .filter(|authenticator| is_registered(authenticator) && authenticator.usable())
        .filter(|authenticator| counts_by_itself_at(authenticator, &keyring, config, at))
        .map(|authenticator| provable_now(authenticator, config, at))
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

/// The requirement as far as the user's authenticators can meet it now.
pub(crate) fn reachable(
    authenticators: &[Authenticator],
    requirement: Requirement,
    config: &KeyringConfig,
) -> Requirement {
    reachable_at(authenticators, requirement, config, None)
}
