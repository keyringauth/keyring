//! The ways a user proves who they are, and the policy that says when
//! they've proved enough.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A factor, by the key the PHP package and the routes use for it, such as
/// `totp` in `/login/challenge/totp`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum Factor {
    Password,
    Totp,
    Recovery,
    Passkey,
    /// A factor this crate doesn't know yet, kept by its key so a row
    /// written by another implementation isn't lost.
    Other(String),
}

impl Factor {
    pub fn key(&self) -> &str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Recovery => "recovery",
            Self::Passkey => "passkey",
            Self::Other(key) => key,
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key {
            "password" => Self::Password,
            "totp" => Self::Totp,
            "recovery" => Self::Recovery,
            "passkey" => Self::Passkey,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Whether this factor can start a sign in on its own, rather than only
    /// coming second. Its rate limits are then the account's sign-in limits:
    /// `lock_after` holds it, and a password reset clears it.
    pub fn starts_sign_in(&self) -> bool {
        matches!(self, Self::Password | Self::Passkey)
    }

    /// Whether the challenge step can check this factor's proof. Passkeys
    /// come with the next slice, and a factor this crate doesn't know never
    /// can, so neither is offered on the challenge page.
    pub fn answers_challenges(&self) -> bool {
        matches!(self, Self::Password | Self::Totp | Self::Recovery)
    }

    /// Whether this factor sends a code before it's asked for one, as an
    /// emailed code does. None that's ported yet.
    pub fn sends_codes(&self) -> bool {
        false
    }

    /// The order factors are offered in, highest first, after the user's
    /// default: the PHP package's `priority()` for each.
    pub fn priority(&self) -> i32 {
        match self {
            Self::Passkey => 100,
            Self::Totp => 60,
            Self::Password => 40,
            Self::Recovery => 0,
            Self::Other(_) => 50,
        }
    }

    /// The form field a refusal of this factor's proof is reported on.
    pub fn error_key(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "credential",
            _ => "code",
        }
    }

    /// The longest proof the field takes, as the PHP package's rules have
    /// it: anything longer is a validation error, never checked.
    pub fn max_input(&self) -> usize {
        match self {
            Self::Totp => 16,
            _ => 64,
        }
    }

    /// Whether having this factor means the user must prove a second one to
    /// sign in. Recovery codes don't: they stand in for a lost second
    /// factor, they aren't one the policy asks for. A factor this crate
    /// doesn't know does, so an unknown authenticator fails closed.
    fn asks_for_a_second(&self) -> bool {
        !matches!(self, Self::Password | Self::Recovery)
    }
}

impl From<String> for Factor {
    fn from(key: String) -> Self {
        Self::from_key(&key)
    }
}

impl From<Factor> for String {
    fn from(factor: Factor) -> Self {
        factor.key().to_owned()
    }
}

impl fmt::Display for Factor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.key())
    }
}

/// One factor a sign in has proved so far.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub factor: Factor,
    /// The authenticator that proved it, by its row's ID, or `None` for a
    /// factor with no row of its own, like the password.
    pub authenticator: Option<String>,
    /// Whether the authenticator verified the user itself, as a passkey
    /// does with a PIN or biometric.
    pub user_verified: bool,
}

impl Proof {
    pub fn new(factor: Factor) -> Self {
        Self {
            factor,
            authenticator: None,
            user_verified: false,
        }
    }

    /// A proof by one of the user's stored authenticators.
    pub fn by(factor: Factor, authenticator: impl Into<String>) -> Self {
        Self {
            authenticator: Some(authenticator.into()),
            ..Self::new(factor)
        }
    }

    /// What this proof counts for: a passkey that verified the user is
    /// something the user has and something they are or know, so two.
    fn strength(&self) -> usize {
        if self.factor == Factor::Passkey && self.user_verified {
            2
        } else {
            1
        }
    }
}

/// The default policy: a second factor once the user has one, where a
/// passkey that verified the user counts as two.
///
/// `enrolled` is the user's confirmed factors in the order to offer them,
/// their default first. Returns the factor to ask for next, or `None` once
/// the user has proved enough to sign in.
pub fn next_factor(proved: &[Proof], enrolled: &[Factor]) -> Option<Factor> {
    if proved.iter().map(Proof::strength).sum::<usize>() >= 2 {
        return None;
    }

    if !enrolled.iter().any(Factor::asks_for_a_second) {
        return None;
    }

    let unproved = |factor: &&Factor| !proved.iter().any(|proof| &proof.factor == *factor);

    // With every second factor proved and still one short, as after a
    // passkey that didn't verify the user, the password is what's left.
    enrolled
        .iter()
        .filter(|factor| factor.asks_for_a_second())
        .find(unproved)
        .or_else(|| Some(&Factor::Password).filter(unproved))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password() -> Vec<Proof> {
        vec![Proof::new(Factor::Password)]
    }

    #[test]
    fn a_password_is_enough_for_a_user_without_a_second_factor() {
        assert_eq!(next_factor(&password(), &[]), None);
    }

    #[test]
    fn recovery_codes_alone_ask_for_nothing_more() {
        assert_eq!(next_factor(&password(), &[Factor::Recovery]), None);
    }

    #[test]
    fn a_user_with_an_authenticator_app_is_asked_for_a_code_after_their_password() {
        assert_eq!(
            next_factor(&password(), &[Factor::Recovery, Factor::Totp]),
            Some(Factor::Totp)
        );
    }

    #[test]
    fn the_users_default_comes_first() {
        assert_eq!(
            next_factor(&password(), &[Factor::Passkey, Factor::Totp]),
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
    fn a_passkey_that_didnt_verify_the_user_counts_as_one() {
        let proved = [Proof::new(Factor::Passkey)];

        assert_eq!(
            next_factor(&proved, &[Factor::Passkey, Factor::Totp]),
            Some(Factor::Totp)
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
        let enrolled = [Factor::from_key("sms")];

        assert_eq!(
            next_factor(&password(), &enrolled),
            Some(Factor::Other("sms".into()))
        );
    }

    #[test]
    fn keys_round_trip() {
        for key in ["password", "totp", "recovery", "passkey", "sms"] {
            assert_eq!(Factor::from_key(key).key(), key);
        }
    }
}
