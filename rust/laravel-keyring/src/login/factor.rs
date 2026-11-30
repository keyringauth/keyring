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

    /// Whether the challenge step can check this factor's proof. A factor
    /// this crate doesn't know never can, so it's never offered on the
    /// challenge page.
    pub fn answers_challenges(&self) -> bool {
        !matches!(self, Self::Other(_))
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
    /// it: anything longer is a validation error, never checked. The
    /// password has no limit, as its rule is only `required|string`.
    pub fn max_input(&self) -> Option<usize> {
        match self {
            Self::Totp => Some(16),
            Self::Password => None,
            _ => Some(64),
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
    /// When Keyring checked it, in seconds: what a fresh verification goes
    /// by, as the PHP package's `Verification::$at`. 0 until it's stamped
    /// with [`Proof::proved_now`].
    #[serde(default)]
    pub at: i64,
}

impl Proof {
    pub fn new(factor: Factor) -> Self {
        Self {
            factor,
            authenticator: None,
            user_verified: false,
            at: 0,
        }
    }

    /// The proof, stamped as proved at this moment.
    pub fn proved_now(self) -> Self {
        Self {
            at: super::unix_now(),
            ..self
        }
    }

    /// A proof by one of the user's stored authenticators.
    pub fn by(factor: Factor, authenticator: impl Into<String>) -> Self {
        Self {
            authenticator: Some(authenticator.into()),
            ..Self::new(factor)
        }
    }
}

/// The kinds of factor NIST SP 800-63B-4 tells apart, as the PHP package's
/// `Category` has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Category {
    Knowledge,
    Possession,
    Inherence,
}

impl Category {
    /// Its name, as the PHP package stores it.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Knowledge => "knowledge",
            Self::Possession => "possession",
            Self::Inherence => "inherence",
        }
    }
}

impl Proof {
    /// What kinds of factor it proved, as each of the PHP package's factors
    /// says in `categories()`: a passkey only counts as something the user
    /// is when it verified them this time.
    pub(crate) fn categories(&self) -> &'static [Category] {
        match self.factor {
            Factor::Password => &[Category::Knowledge],
            Factor::Totp | Factor::Recovery => &[Category::Possession],
            Factor::Passkey if self.user_verified => &[Category::Possession, Category::Inherence],
            Factor::Passkey => &[Category::Possession],
            Factor::Other(_) => &[],
        }
    }
}

/// The assurance level a sign in that proved these reaches, as the PHP
/// package's `Assurance::of()` works it out: AAL2 for two kinds of factor,
/// one of them something the user has (a passkey that verified the user is
/// both at once), and AAL1 for anything less that proved something.
///
/// Never AAL3: that takes a key whose attestation was checked when it was
/// added, and enrollment isn't ported, so no key here was.
pub fn assurance(proved: &[Proof]) -> u8 {
    let proves = |category: Category| {
        proved
            .iter()
            .any(|proof| proof.categories().contains(&category))
    };
    let kinds = [
        Category::Knowledge,
        Category::Possession,
        Category::Inherence,
    ]
    .into_iter()
    .filter(|category| proves(*category))
    .count();

    match kinds {
        0 => 0,
        _ if kinds >= 2 && proves(Category::Possession) => 2,
        _ => 1,
    }
}

/// The kinds of factor these proofs cover, each once.
pub(crate) fn categories_in(proved: &[Proof]) -> Vec<Category> {
    let mut categories = Vec::new();

    for category in proved.iter().flat_map(Proof::categories) {
        if !categories.contains(category) {
            categories.push(*category);
        }
    }

    categories
}

/// The default policy, as the PHP package's `Requirement::aal2()` with
/// `ifEnrolled()`: a second factor once the user has one. Two kinds of
/// factor, one of them something the user has, so a passkey that verified
/// the user is enough alone, and two proofs of one kind (a passkey that
/// didn't verify the user and an authenticator app) aren't.
///
/// `enrolled` is the user's confirmed factors in the order to offer them,
/// their default first. Returns the factor to ask for next, or `None` once
/// the user has proved enough to sign in.
pub fn next_factor(proved: &[Proof], enrolled: &[Factor]) -> Option<Factor> {
    let verified = categories_in(proved);

    if verified.len() >= 2 && verified.contains(&Category::Possession) {
        return None;
    }

    if !enrolled.iter().any(Factor::asks_for_a_second) {
        return None;
    }

    let unproved = |factor: &&Factor| !proved.iter().any(|proof| &proof.factor == *factor);
    // One that would bring a kind not proved yet. A factor this crate
    // doesn't know proves none, and is asked for all the same.
    let progresses = |factor: &&Factor| {
        let would = Proof::new((*factor).clone());
        would.categories().is_empty()
            || would
                .categories()
                .iter()
                .any(|category| !verified.contains(category))
    };

    // With every second factor that would help proved, as after a passkey
    // that didn't verify the user, the password is what's left.
    enrolled
        .iter()
        .filter(|factor| factor.asks_for_a_second())
        .filter(unproved)
        .find(progresses)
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
        let enrolled = [Factor::from_key("sms")];

        assert_eq!(
            next_factor(&password(), &enrolled),
            Some(Factor::Other("sms".into()))
        );
    }

    fn passkey(user_verified: bool) -> Proof {
        Proof {
            user_verified,
            ..Proof::by(Factor::Passkey, "key")
        }
    }

    #[test]
    fn a_password_alone_is_aal1() {
        assert_eq!(assurance(&password()), 1);
    }

    #[test]
    fn a_password_and_something_the_user_has_is_aal2() {
        let mut proved = password();
        proved.push(Proof::by(Factor::Totp, "app"));
        assert_eq!(assurance(&proved), 2);

        let mut proved = password();
        proved.push(passkey(false));
        assert_eq!(assurance(&proved), 2);
    }

    #[test]
    fn a_passkey_that_verified_the_user_is_aal2_on_its_own() {
        assert_eq!(assurance(&[passkey(true)]), 2);
    }

    #[test]
    fn a_passkey_that_didnt_verify_the_user_is_aal1_on_its_own() {
        assert_eq!(assurance(&[passkey(false)]), 1);
    }

    #[test]
    fn two_things_the_user_has_are_still_aal1() {
        let proved = [
            Proof::by(Factor::Totp, "app"),
            Proof::by(Factor::Recovery, "codes"),
        ];

        assert_eq!(assurance(&proved), 1);
    }

    #[test]
    fn nothing_proved_is_no_level() {
        assert_eq!(assurance(&[]), 0);
        assert_eq!(assurance(&[Proof::new(Factor::from_key("sms"))]), 0);
    }

    #[test]
    fn keys_round_trip() {
        for key in ["password", "totp", "recovery", "passkey", "sms"] {
            assert_eq!(Factor::from_key(key).key(), key);
        }
    }
}
