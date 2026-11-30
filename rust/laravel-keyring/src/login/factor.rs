//! The ways a user proves who they are, and what each proof counts as. What
//! they have to prove is the [`Requirement`](super::requirement::Requirement).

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

#[cfg(test)]
mod tests {
    use super::*;

    fn password() -> Vec<Proof> {
        vec![Proof::new(Factor::Password)]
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
