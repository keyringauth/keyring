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
    /// Security keys, the PHP package's `WebAuthn::securityKeys()`: a
    /// second factor only, registered when `webauthn.security_keys` is set.
    SecurityKey,
    /// Another WebAuthn factor under a key of its own: a second-factor
    /// security key in [`webauthn.keys`](crate::config::WebAuthn::keys) (as
    /// `WebAuthn::securityKeys()->as('backup-key')`), or a standalone passkey
    /// factor in [`webauthn.passkeys`](crate::config::WebAuthn::passkeys) (as
    /// `WebAuthn::passkeys()->as('work-passkey')`).
    Key(String),
    /// A code emailed to the user's address, the PHP package's
    /// `EmailCode`: a step at sign in, never a factor, registered when
    /// `email_codes` is set, or a sign in of its own, AAL1 alone and never a
    /// factor, with
    /// [`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in).
    EmailCode,
    /// A code factor of the application's own, such as a text message,
    /// given to the provider with
    /// [`code_factor`](crate::KeyringServiceProvider::code_factor): the PHP
    /// package's `CodeFactor` subclasses.
    Code(String),
    /// A first factor of the application's own, such as a partner's
    /// callback, given to the provider with
    /// [`primary_factor`](crate::KeyringServiceProvider::primary_factor): the
    /// PHP package's `PrimaryFactor` classes of the application's own.
    Primary(String),
    /// A second factor of the application's own, such as a hardware token,
    /// given to the provider with
    /// [`second_factor`](crate::KeyringServiceProvider::second_factor): the
    /// PHP package's `Factor` classes of the application's own that only
    /// come second.
    Second(String),
    /// An account at an identity provider the user linked: single sign-on.
    Sso,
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
            Self::SecurityKey => "security-key",
            Self::EmailCode => "email-code",
            Self::Sso => "sso",
            Self::Code(key)
            | Self::Primary(key)
            | Self::Second(key)
            | Self::Key(key)
            | Self::Other(key) => key,
        }
    }

    /// The factor with this key: one of the crate's, a code factor an
    /// application registered, or one this crate doesn't know.
    pub fn from_key(key: &str) -> Self {
        match key {
            "password" => Self::Password,
            "totp" => Self::Totp,
            "recovery" => Self::Recovery,
            "passkey" => Self::Passkey,
            "security-key" => Self::SecurityKey,
            "email-code" => Self::EmailCode,
            "sso" => Self::Sso,
            other if crate::codes::is_registered(other) => Self::Code(other.to_owned()),
            other if crate::primary::is_registered(other) => Self::Primary(other.to_owned()),
            other if super::key_factors::is_registered(other) => Self::Key(other.to_owned()),
            other if crate::second::is_registered(other) => Self::Second(other.to_owned()),
            other => Self::Other(other.to_owned()),
        }
    }

    /// Whether it sends a code, an emailed code or one of the
    /// application's own, as the PHP package's `CodeFactor` does.
    pub fn is_code(&self) -> bool {
        matches!(self, Self::EmailCode | Self::Code(_))
    }

    /// Whether this factor can start a sign in on its own, rather than only
    /// coming second. Its rate limits are then the account's sign-in limits:
    /// `lock_after` holds it, and a password reset clears it.
    pub fn starts_sign_in(&self) -> bool {
        match self {
            Self::Password | Self::Passkey | Self::Sso | Self::Primary(_) => true,
            Self::Key(key) => super::key_factors::is_passkey(key),
            // While the codes sign in on their own.
            Self::EmailCode => crate::config::EmailCodes::signs_in_now(),
            _ => false,
        }
    }

    /// Whether this factor is a discoverable passkey factor (`passkey` or one
    /// of `webauthn.passkeys`).
    pub(crate) fn is_passkey(&self) -> bool {
        match self {
            Self::Passkey => true,
            Self::Key(key) => super::key_factors::is_passkey(key),
            _ => false,
        }
    }

    /// Whether the challenge step can check this factor's proof. A factor
    /// this crate doesn't know never can, so it's never offered on the
    /// challenge page. Nor is single sign-on, whose proof only comes with
    /// the provider's callback, though a confirm can send the user back to
    /// a link's provider. A first factor of the application's own does
    /// when it says so.
    pub fn answers_challenges(&self) -> bool {
        match self {
            Self::Other(_) | Self::Sso => false,
            Self::Primary(key) => {
                crate::primary::traits(key).is_some_and(|traits| traits.answers_challenges)
            }
            _ => true,
        }
    }

    /// Whether its proofs are bound to the site's origin: a WebAuthn key,
    /// or a first factor of the application's own that says so.
    pub(crate) fn phishing_resistant(&self) -> bool {
        match self.own_traits() {
            Some(traits) => traits.phishing_resistant,
            None => self.is_key(),
        }
    }

    /// What a factor of the application's own that isn't a code factor
    /// said of itself, if it's one that's registered.
    fn own_traits(&self) -> Option<crate::primary::Traits> {
        match self {
            Self::Primary(key) => crate::primary::traits(key),
            Self::Second(key) => crate::second::traits(key),
            _ => None,
        }
    }

    /// Whether a first factor of the application's own said its secret
    /// can't leave its device. A key says so of itself, as it's added.
    pub(crate) fn device_bound(&self) -> bool {
        self.own_traits().is_some_and(|traits| traits.device_bound)
    }

    /// Whether it's a WebAuthn key, a passkey or a security key: answered
    /// with a credential, bound to the site it was made for, and so phishing
    /// resistant, as the PHP package's `WebAuthn::phishingResistant()` says.
    pub fn is_key(&self) -> bool {
        matches!(self, Self::Passkey | Self::SecurityKey | Self::Key(_))
    }

    /// Whether a user may have more than one, as the PHP package's
    /// `multiple()`: confirming a new set of recovery codes, or a new
    /// emailed code, replaces the old, since every copy would go to the
    /// same address.
    pub fn multiple(&self) -> bool {
        match self {
            Self::Recovery | Self::EmailCode => false,
            Self::Code(key) => crate::codes::traits(key).is_none_or(|traits| traits.multiple),
            Self::Primary(_) | Self::Second(_) => {
                self.own_traits().is_none_or(|traits| traits.multiple)
            }
            _ => true,
        }
    }

    /// Whether it's a step to an address of its own, rather than to the
    /// account's own address as an emailed code is: an application's code
    /// factor [`sent_to_an_address`](crate::codes::CodeFactor::sent_to_an_address),
    /// such as a text message to a number given as it was added, as the
    /// PHP package's `AddressStep::bringsItsOwnAddress()`. Whoever adds one
    /// chooses where its codes go, so it's guarded as a factor is, though it
    /// never counts as one: adding it takes the password where adding a
    /// factor would, and it isn't asked for until it's established.
    pub(crate) fn brings_its_own_address(&self) -> bool {
        *self != Self::EmailCode
            && Proof::new(self.clone())
                .categories()
                .contains(&Category::Address)
    }

    /// Whether this factor sends a code when the user asks for one, as the
    /// PHP package's `SendsCodes`.
    pub fn sends_codes(&self) -> bool {
        self.is_code()
    }

    /// The order factors are offered in, highest first, after the user's
    /// default: the PHP package's `priority()` for each.
    pub fn priority(&self) -> i32 {
        match self {
            Self::Passkey => 100,
            Self::Key(key) if super::key_factors::is_passkey(key) => 100,
            Self::SecurityKey | Self::Key(_) => 90,
            Self::Totp => 60,
            Self::Password => 40,
            Self::EmailCode | Self::Code(_) | Self::Sso => 30,
            Self::Recovery => 0,
            Self::Primary(_) | Self::Second(_) => {
                self.own_traits().map_or(50, |traits| traits.priority)
            }
            Self::Other(_) => 50,
        }
    }

    /// The form field a refusal of this factor's proof is reported on.
    /// Single sign-on's is the username, the login page's own field: see
    /// [`Factor::field`].
    pub fn error_key(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey | Self::SecurityKey | Self::Key(_) => "credential",
            Self::Primary(_) | Self::Second(_) => {
                self.own_traits().map_or("code", |traits| traits.error_key)
            }
            _ => "code",
        }
    }

    /// The field a refusal of this factor's proof is reported on, with the
    /// username's name for single sign-on, as the PHP package's
    /// `SingleSignOn::errorKey()`.
    pub(crate) fn field<'a>(&self, username: &'a str) -> &'a str {
        match self {
            Self::Sso => username,
            other => other.error_key(),
        }
    }

    /// The longest proof the field takes, as the PHP package's rules have
    /// it: anything longer is a validation error, never checked. The
    /// password has no limit, as its rule is only `required|string`.
    pub fn max_input(&self) -> Option<usize> {
        match self {
            Self::Totp => Some(16),
            Self::EmailCode | Self::Code(_) => Some(32),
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
    /// Whether it can't be phished: a WebAuthn key, whose answer the
    /// browser binds to the site.
    #[serde(default)]
    pub phishing_resistant: bool,
    /// Whether the key can't leave its device: it said it isn't eligible
    /// for backup, as the PHP package's `WebAuthn::deviceBound()` reads it.
    #[serde(default)]
    pub device_bound: bool,
    /// Whether the key's maker vouched for it when it was added: its
    /// attestation chained to a root the application trusts, and its factor
    /// still asks for that.
    #[serde(default)]
    pub attested: bool,
    /// When the user really proved it, for a factor that hears of one
    /// earlier than `at`: an identity provider's `auth_time`, as the PHP
    /// package's `Verification::$authenticatedAt`. `Some(0)`
    /// ([`Proof::UNKNOWN`]) when the factor should have heard and didn't,
    /// so it never counts as recent. `None` when it's `at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_at: Option<i64>,
    /// What an identity provider said, with `amr` and `acr`, about how the
    /// user signed in there: its claim, kept for an application that
    /// reports it on, which counts toward nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_acr: Option<String>,
    /// What it proved as it was recorded, for a proof read back from a
    /// verification: counted in place of what its factor says now, as the
    /// PHP package's `Requirement` goes by `Verification::$categories`. So
    /// an application changing its own factor's categories doesn't grade
    /// again what sessions already proved. `None` for a proof made now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recorded: Option<Categories>,
    /// Whether it signs in without being a factor: an emailed code while
    /// the codes sign in
    /// ([`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in)),
    /// as the PHP package's `Verification::$signsIn`. Its category is
    /// `Address`, so it counts toward no factor, and a requirement for one
    /// factor of any kind takes it as that one: it stands in for the
    /// password the inbox could reset, and for nothing more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signs_in: bool,
    /// Whether this recovery code proof came from an established set that
    /// this session has since replaced with a new one, as the PHP package's
    /// `Verification::$ofReplacedCodes`. Kept for [`Proof::REPLACED_FOR`]
    /// seconds so the owner can finish taking off a lost phone right after
    /// generating new recovery codes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub of_replaced_codes: bool,
}

impl Proof {
    /// The `authenticated_at` of a proof whose factor should have heard
    /// when the user proved it and didn't, as the PHP package's
    /// `Verification::UNKNOWN`.
    pub const UNKNOWN: i64 = 0;

    /// How long a proof of a replaced recovery-code set keeps counting in
    /// the session that replaced it, in seconds, as the PHP package's
    /// `Verification::REPLACED_FOR`.
    pub const REPLACED_FOR: i64 = 900;

    pub fn new(factor: Factor) -> Self {
        let factor_signs_in =
            factor == Factor::EmailCode && crate::config::EmailCodes::signs_in_now();

        Self {
            phishing_resistant: factor.phishing_resistant(),
            device_bound: factor.device_bound(),
            factor,
            authenticator: None,
            user_verified: false,
            at: 0,
            attested: false,
            authenticated_at: None,
            provider_amr: Vec::new(),
            provider_acr: None,
            recorded: None,
            signs_in: factor_signs_in,
            of_replaced_codes: false,
        }
    }

    /// Whether this proof is of `authenticator`: by its ID, or by its factor
    /// for one that names none, as the PHP package's `Verification::isOf()`.
    pub(crate) fn is_of(&self, authenticator: &super::authenticators::Authenticator) -> bool {
        match self.authenticator.as_deref() {
            None => self.factor == authenticator.factor,
            Some(id) => id == authenticator.id,
        }
    }

    /// When the user last proved it: `authenticated_at`, unless that's
    /// later than when it was checked. [`Proof::UNKNOWN`] when that's
    /// unknown. A fresh verification goes by this.
    pub fn proved_at(&self) -> i64 {
        self.at.min(self.authenticated_at.unwrap_or(self.at))
    }

    /// Whether its factor couldn't say when the user proved it
    /// ([`Proof::UNKNOWN`]), so it never counts as recent: a sign in at an
    /// identity provider that didn't say, or whose sign ins never count.
    pub fn never_recent(&self) -> bool {
        self.authenticated_at == Some(Self::UNKNOWN)
    }

    /// [`Proof::proved_at`], or `None` when it's unknown.
    pub fn proved_at_if_known(&self) -> Option<i64> {
        Some(self.proved_at()).filter(|at| *at != Self::UNKNOWN)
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
/// `Category` has them, and the one kind of step that isn't a factor. A
/// [code factor](crate::codes::CodeFactor::categories) of the
/// application's own says which it proves.
///
/// AAL2 and AAL3 need `Possession` among what was proved (NIST SP
/// 800-63B-4, Sec. 2.2.1), and a biometric only counts with the
/// authenticator it unlocks: report `Inherence` only beside `Possession`,
/// for a check a device the user holds made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Knowledge,
    Possession,
    Inherence,
    /// Something sent to an address of theirs, like a code by email. Whoever
    /// can read the address answers it, which a password to the mailbox is
    /// enough for, so NIST doesn't take it as an authenticator (Sec.
    /// 3.1.3.1): an application can ask for it as a step, and it never
    /// counts toward a level.
    Address,
}

impl Category {
    /// Every one, in the order a set of them is listed in.
    const ALL: [Self; 4] = [
        Self::Knowledge,
        Self::Possession,
        Self::Inherence,
        Self::Address,
    ];

    /// Its name, as the PHP package stores it.
    pub fn key(self) -> &'static str {
        match self {
            Self::Knowledge => "knowledge",
            Self::Possession => "possession",
            Self::Inherence => "inherence",
            Self::Address => "address",
        }
    }

    /// Whether it's an authentication factor, which counts toward an
    /// assurance level, rather than a step an application chose to ask for,
    /// as the PHP package's `Category::authenticates()`.
    pub fn authenticates(self) -> bool {
        self != Self::Address
    }

    /// Its bit in a [`Categories`] set.
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A set of [`Category`], as a code factor of the application's own
/// proves them: kept as bits, so the set a key was registered with can be
/// compared and read anywhere in the process. Stored as the list of their
/// names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(from = "Vec<Category>", into = "Vec<Category>")]
pub(crate) struct Categories(u8);

impl From<Vec<Category>> for Categories {
    fn from(categories: Vec<Category>) -> Self {
        Self::of(categories)
    }
}

impl From<Categories> for Vec<Category> {
    fn from(categories: Categories) -> Self {
        categories.as_slice().to_vec()
    }
}

impl Categories {
    pub(crate) fn of(categories: impl IntoIterator<Item = Category>) -> Self {
        Self(
            categories
                .into_iter()
                .fold(0, |bits, category| bits | category.bit()),
        )
    }

    /// The set the names say, as a verification records them: a name it
    /// doesn't know counts for nothing.
    pub(crate) fn named<S: AsRef<str>>(names: &[S]) -> Self {
        Self::of(names.iter().filter_map(|name| {
            Category::ALL
                .into_iter()
                .find(|category| category.key() == name.as_ref())
        }))
    }

    /// The set, in [`Category::ALL`]'s order, as `Proof::categories()`
    /// gives it: every set there can be is made once, for the process.
    pub(crate) fn as_slice(self) -> &'static [Category] {
        static SETS: std::sync::LazyLock<Vec<Vec<Category>>> = std::sync::LazyLock::new(|| {
            (0..1u8 << Category::ALL.len())
                .map(|bits| {
                    Category::ALL
                        .into_iter()
                        .filter(|category| bits & category.bit() != 0)
                        .collect()
                })
                .collect()
        });

        &SETS[usize::from(self.0)]
    }
}

impl Proof {
    /// What kinds of factor it proved, as each of the PHP package's factors
    /// says in `categories()`: a passkey only counts as something the user
    /// is when it verified them this time. A proof read back from a
    /// verification goes by what was [recorded](Self::recorded).
    pub(crate) fn categories(&self) -> &'static [Category] {
        if let Some(recorded) = self.recorded {
            return recorded.as_slice();
        }

        match &self.factor {
            Factor::Password => &[Category::Knowledge],
            Factor::Totp | Factor::Recovery => &[Category::Possession],
            Factor::Passkey | Factor::SecurityKey | Factor::Key(_) if self.user_verified => {
                &[Category::Possession, Category::Inherence]
            }
            Factor::Passkey | Factor::SecurityKey | Factor::Key(_) => &[Category::Possession],
            // It stands in for the password, so it's the same kind of proof.
            Factor::Sso => &[Category::Knowledge],
            // Proof that the inbox can be read, not of something the user
            // has, even when it signs in on its own (see `signs_in`).
            Factor::EmailCode => &[Category::Address],
            // Something the user has, as the PHP package's `CodeFactor`
            // says, unless the factor said otherwise, such as that its codes
            // go to an address.
            Factor::Code(key) => match crate::codes::traits(key) {
                Some(traits) => traits.categories.as_slice(),
                None => &[],
            },
            // What the application's own first or second factor said it
            // proves.
            Factor::Primary(_) | Factor::Second(_) => match self.factor.own_traits() {
                Some(traits) => traits.categories.as_slice(),
                None => &[],
            },
            Factor::Other(_) => &[],
        }
    }

    /// Whether it proved an authentication factor, rather than only a step
    /// like an emailed code, or nothing at all.
    pub(crate) fn authenticates(&self) -> bool {
        self.categories()
            .iter()
            .any(|category| category.authenticates())
    }
}

/// The assurance level a sign in that proved these reaches, as the PHP
/// package's `Assurance::of()` works it out, by the same requirements a
/// step-up asks: AAL3 for a key that can't leave its device, whose maker
/// vouched for it, beside its own user verification or a password; AAL2 for
/// two kinds of factor, one of them something the user has (a passkey that
/// verified the user is both at once); and AAL1 for anything less that
/// proved something.
pub fn assurance(proved: &[Proof]) -> u8 {
    [3, 2, 1]
        .into_iter()
        .find(|level| super::Requirement::for_level(*level).is_met_by(proved))
        .unwrap_or(0)
}

/// The kinds of factor these proofs cover, each once, steps that aren't
/// factors among them.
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
    fn an_emailed_code_is_a_step_and_never_a_factor() {
        let mut proved = password();
        proved.push(Proof::by(Factor::EmailCode, "inbox"));

        assert_eq!(assurance(&proved), 1);
        assert_eq!(assurance(&[Proof::by(Factor::EmailCode, "inbox")]), 0);
        assert!(!Proof::by(Factor::EmailCode, "inbox").authenticates());
        assert_eq!(Factor::EmailCode.priority(), 30);
        assert!(!Factor::EmailCode.multiple());
        assert!(Factor::EmailCode.sends_codes());
        assert_eq!(Factor::EmailCode.max_input(), Some(32));
    }

    #[test]
    fn keys_round_trip() {
        for key in [
            "password",
            "totp",
            "recovery",
            "passkey",
            "security-key",
            "email-code",
            "sso",
            "sms",
        ] {
            assert_eq!(Factor::from_key(key).key(), key);
        }
    }

    #[test]
    fn a_set_of_categories_is_listed_in_one_order_whatever_its_given_in() {
        let set = Categories::of([Category::Inherence, Category::Possession]);

        assert_eq!(set.as_slice(), &[Category::Possession, Category::Inherence]);
        assert_eq!(
            set,
            Categories::of([Category::Possession, Category::Inherence])
        );
        assert!(Categories::default().as_slice().is_empty());
        assert_eq!(Categories::of(Category::ALL).as_slice(), &Category::ALL[..]);
    }
}
