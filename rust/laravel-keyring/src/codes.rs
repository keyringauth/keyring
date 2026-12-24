//! Factors that send the user a one-time code when they ask for one: an
//! emailed code, and the application's own, such as a text message, as the
//! PHP package's `CodeFactor`, `EmailCode`, `SendsCodes` and `SentCodes`
//! have them. The rules are the same for every one: random codes, a short
//! expiry, single use, a limited number of wrong guesses, a resend that
//! replaces the old code, and codes stored only as keyed hashes and never
//! logged.
//!
//! What a code factor sent is kept on the server, in the cache the rate
//! limits use, never in the session: where the browser holds the session, it
//! could send back an earlier copy, and a code kept there would come back
//! unused, with its guesses, after a newer one had replaced it. There's one
//! code per owner, whichever copy of the session asks. An owner is a pending
//! sign in or step-up (by the attempt's ID, which every copy of the session
//! shares), or a user's enrollment of the factor.
//!
//! The keys and values are the PHP package's: `keyring:sent:{sha1}` holds
//! the code as JSON (`{"hash", "expires_at", "for"}`), `keyring:spent:{sha1}`
//! marks one used, and `keyring:guesses:{sha1}` counts the wrong guesses as
//! Laravel's rate limiter does.
//!
//! An application adds a code factor of its own by giving the provider a
//! [`CodeFactor`] with something that [`SendsCodes`]:
//!
//! ```no_run,standalone_crate
//! # #[derive(Clone)] struct User;
//! # impl laravel::auth::Authenticatable for User {
//! #     type Id = i64;
//! #     fn auth_id(&self) -> i64 { 1 }
//! #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
//! #     fn remember_token(&self) -> Option<&str> { None }
//! # }
//! # impl laravel::notification::ReceivesMail for User {
//! #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
//! # }
//! # struct Users;
//! # impl laravel::auth::UserProvider for Users {
//! #     type User = User;
//! #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
//! #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
//! #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
//! #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
//! # }
//! use laravel_keyring::codes::{CodeFactor, Input, NewAuthenticator, Recipient, SendsCodes};
//! use laravel_keyring::KeyringServiceProvider;
//!
//! struct TextMessage;
//!
//! impl SendsCodes<User> for TextMessage {
//!     async fn deliver(&self, _user: &User, to: &Recipient, code: &str) -> laravel::Result<()> {
//!         let number = to.secret.as_deref().unwrap_or_default();
//!         laravel::sms::to(number).send(format!("Your sign-in code is {code}")).await?;
//!
//!         Ok(())
//!     }
//!
//!     async fn new_authenticator(&self, _user: &User, input: &Input) -> laravel::Result<NewAuthenticator> {
//!         // Validate the number, then keep it in the (encrypted) secret.
//!         let phone = input.get("phone").and_then(|phone| phone.as_str()).unwrap_or_default();
//!
//!         Ok(NewAuthenticator { secret: Some(phone.to_owned()), ..NewAuthenticator::default() })
//!     }
//! }
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(
//!         KeyringServiceProvider::<Users>::new()
//!             .code_factor(CodeFactor::new("sms", "Text message", TextMessage).length(6)),
//!     );
//! });
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};
use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::cache;
use laravel::crypt::Encrypter;
use laravel::notification::ReceivesMail;
use laravel::validation::InvalidInput;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

use crate::account::Account;
use crate::config::KeyringConfig;
pub use crate::login::factor::Category;
use crate::login::throttle::rate;
use crate::login::{Categories, Factor, Refusal, normalise_code, unix_now};
use crate::sessions::keyed_hash;
use crate::user::IntegerId;

/// A form's fields, as a code factor's [`SendsCodes::new_authenticator`]
/// gets them.
pub type Input = Map<String, Value>;

/// The fewest digits a code may have: about 20 bits, the least OWASP ASVS
/// 5.0.0 (6.5.4) accepts, as the PHP package's `CodeFactor::MIN_LENGTH`.
pub const MIN_LENGTH: u32 = 6;

/// The longest a code may last: the ten minutes OWASP ASVS 5.0.0 (6.5.5)
/// allows, as the PHP package's `CodeFactor::MAX_TTL`.
pub const MAX_TTL: Duration = Duration::from_secs(600);

/// The purpose the codes' keyed hashes are made for, as the PHP package's
/// `KeyedHash::ONE_TIME_CODES`.
const PURPOSE: &str = "one-time-codes";

/// What the user is told when an enrollment ran out of guesses.
pub(crate) const ENROLLMENT_TOO_MANY: &str =
    "Too many wrong codes. Please try again in 15 minutes.";

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// Sends the codes of a code factor of the application's own, as the PHP
/// package's `CodeFactor::deliver()` and `newAuthenticator()`.
pub trait SendsCodes<U>: Send + Sync + 'static {
    /// Send the code to the user, through the authenticator it's for: by
    /// text message to the number in its secret, say. Never log the code.
    /// An error fails the request, and the code that was kept stays the
    /// one to type.
    fn deliver(
        &self,
        user: &U,
        to: &Recipient,
        code: &str,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Send a code for a sign in or step-up, as the PHP package's
    /// `deliverFor()`. Override it to send something that needs the
    /// attempt, such as a link to it. By default, [`deliver`](Self::deliver).
    fn deliver_for(
        &self,
        user: &U,
        attempt: &Attempt,
        to: &Recipient,
        code: &str,
    ) -> impl Future<Output = laravel::Result<()>> + Send {
        let _ = attempt;

        self.deliver(user, to, code)
    }

    /// The authenticator a new enrollment will create, from the form that
    /// began it: collect a phone number or similar into `secret`
    /// (encrypted as it's stored) or `meta`, and validate it here, failing
    /// with Laravel for Rust's `InvalidInput`. Keyring doesn't validate it. By
    /// default, one with the name the user gave or the factor's default.
    fn new_authenticator(
        &self,
        user: &U,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<NewAuthenticator>> + Send {
        let _ = (user, input);

        std::future::ready(Ok(NewAuthenticator::default()))
    }
}

/// The sign in or step-up a code is sent for, as the PHP package's
/// `Attempt` is given to `deliverFor()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attempt {
    /// 40 random characters, which every copy of the session that holds it
    /// shares.
    pub id: String,
    /// Whether it's a sign in or a step-up.
    pub purpose: crate::events::Purpose,
    /// When it ends, in seconds since the epoch.
    pub expires_at: i64,
}

impl Attempt {
    /// Build the context for a code sent during sign-in or confirmation.
    pub fn new(id: impl Into<String>, purpose: crate::events::Purpose, expires_at: i64) -> Self {
        Self {
            id: id.into(),
            purpose,
            expires_at,
        }
    }
}

impl From<&crate::login::attempts::Attempt> for Attempt {
    fn from(attempt: &crate::login::attempts::Attempt) -> Self {
        Self::new(&attempt.id, attempt.purpose.into(), attempt.expires_at)
    }
}

/// Where a code is going: the authenticator it's for, as its factor's
/// [`SendsCodes::deliver`] gets it.
#[derive(Clone)]
#[non_exhaustive]
pub struct Recipient {
    /// The authenticator's ID, or `None` while it's being added.
    pub id: Option<String>,
    pub name: String,
    /// Its secret, decrypted, such as the phone number the enrollment
    /// collected.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    /// Whether the code confirms adding it as a sign-in method.
    pub enrolling: bool,
    /// How long the code is good for.
    pub expires_in: Duration,
}

impl Recipient {
    /// Build a code recipient. An enrollment has no authenticator ID yet.
    pub fn new(
        id: Option<String>,
        name: impl Into<String>,
        secret: Option<String>,
        meta: Map<String, Value>,
        expires_in: Duration,
    ) -> Self {
        Self {
            enrolling: id.is_none(),
            id,
            name: name.into(),
            secret,
            meta,
            expires_in,
        }
    }
}

// By hand, so the secret and meta, which may hold a phone number, never
// reach a log through `{:?}`.
impl std::fmt::Debug for Recipient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Recipient")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("meta", &"[redacted]")
            .field("enrolling", &self.enrolling)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// What a new authenticator of a code factor, or of another
/// [factor of the application's own](crate::second::Enrolls), is saved
/// with, once its enrollment is confirmed.
#[derive(Clone, Default)]
pub struct NewAuthenticator {
    /// Its name, or `None` for the one the user gave, else the factor's
    /// default.
    pub name: Option<String>,
    /// Kept encrypted, as an authenticator's secret is.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    /// What finds the row again, such as a token's serial number, kept in
    /// plain text in `credential_id`: unique across every authenticator, up
    /// to 512 characters.
    pub credential_id: Option<String>,
}

// By hand, so the secret and meta never reach a log through `{:?}`.
impl std::fmt::Debug for NewAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewAuthenticator")
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("meta", &"[redacted]")
            .field("credential_id", &self.credential_id)
            .finish()
    }
}

/// How a code factor makes its codes and what they prove, the emailed one's
/// from `email_codes` and an application's from its [`CodeFactor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    pub key: String,
    pub default_name: String,
    /// Digits in each code.
    pub length: u32,
    /// How long a code stays good.
    pub ttl: Duration,
    /// Wrong guesses allowed per sign in or enrollment, however many codes
    /// it sends.
    pub max_guesses: u32,
    /// What it proves: something the user has unless it says otherwise, or
    /// for codes that go to an address a password alone can read,
    /// `Category::Address`, which isn't a factor.
    pub categories: Categories,
    /// Its own rate limits on answers, in place of `limits`' for it.
    pub limits: Option<FactorLimits>,
    /// Whether a user may have more than one.
    pub multiple: bool,
}

impl Settings {
    pub(crate) fn ttl_seconds(&self) -> i64 {
        i64::try_from(self.ttl.as_secs()).unwrap_or(i64::MAX)
    }

    /// Refuse a code too short to resist guessing, or one that outlives its
    /// ten minutes, as the PHP package's `ensureCodesAreSafe()`: checked as
    /// the application boots, not quietly at someone's sign in.
    fn ensure_safe(&self) -> laravel::Result<()> {
        if self.length < MIN_LENGTH {
            return Err(laravel::Error::msg(format!(
                "The [{}] factor sends {} digit codes. Keyring refuses codes shorter than {MIN_LENGTH} \
                 digits: fewer are too easy to guess (OWASP ASVS 5.0.0, 6.5.4).",
                self.key, self.length
            )));
        }

        // More digits than a u64 holds can't be made.
        if self.length > 18 {
            return Err(laravel::Error::msg(format!(
                "The [{}] factor sends {} digit codes. Keyring makes codes of at most 18 digits.",
                self.key, self.length
            )));
        }

        if self.ttl.as_secs() < 1 || self.ttl > MAX_TTL {
            return Err(laravel::Error::msg(format!(
                "The [{}] factor keeps its codes for {} seconds. Keyring refuses a code that lasts \
                 longer than {} seconds, or no time at all: a sent code has ten minutes at most \
                 (OWASP ASVS 5.0.0, 6.5.5).",
                self.key,
                self.ttl.as_secs(),
                MAX_TTL.as_secs()
            )));
        }

        if self.max_guesses < 1 {
            return Err(laravel::Error::msg(format!(
                "The [{}] factor allows no wrong guesses, so no code could ever be typed.",
                self.key
            )));
        }

        // An answer that proves nothing would still be a step a policy
        // could count.
        if self.categories == Categories::default() {
            return Err(laravel::Error::msg(format!(
                "The [{}] factor proves no category. Give it at least one, such as \
                 Category::Possession for a code sent to a device the user holds.",
                self.key
            )));
        }

        // Every answer would go uncounted for the account.
        if self
            .limits
            .is_some_and(|limits| limits.per_account == Limit::Off)
        {
            return Err(laravel::Error::msg(format!(
                "The [{}] factor turns its per_account limit off. Give it a number, or leave it \
                 to the config's.",
                self.key
            )));
        }

        Ok(())
    }
}

/// A code factor of the application's own, given to the provider with
/// [`code_factor`](crate::KeyringServiceProvider::code_factor), as the PHP
/// package's `CodeFactor` subclasses. Eight digits, good for ten minutes and
/// five wrong guesses, something the user has, and any number per user,
/// unless it says otherwise. Six digits is the fewest and ten minutes the
/// longest Keyring takes: anything outside those stops the application
/// booting.
pub struct CodeFactor<U> {
    pub(crate) settings: Settings,
    pub(crate) sender: Arc<dyn ErasedSender<U>>,
}

impl<U> Clone for CodeFactor<U> {
    fn clone(&self) -> Self {
        Self {
            settings: self.settings.clone(),
            sender: Arc::clone(&self.sender),
        }
    }
}

impl<U> std::fmt::Debug for CodeFactor<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodeFactor")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<U: Sync + 'static> CodeFactor<U> {
    /// A factor under `key`, as the routes name it (`/login/challenge/sms`),
    /// whose new authenticators are called `default_name` unless the user
    /// names them, and whose codes `sender` sends. The key is the factor's
    /// across the process: lowercase letters, digits and dashes, and none
    /// of the crate's own.
    pub fn new(
        key: impl Into<String>,
        default_name: impl Into<String>,
        sender: impl SendsCodes<U>,
    ) -> Self {
        Self {
            settings: Settings {
                key: key.into(),
                default_name: default_name.into(),
                length: 8,
                ttl: MAX_TTL,
                max_guesses: 5,
                categories: Categories::of([Category::Possession]),
                limits: None,
                multiple: true,
            },
            sender: Arc::new(sender),
        }
    }

    /// Digits in each code, six or more.
    #[must_use]
    pub fn length(mut self, digits: u32) -> Self {
        self.settings.length = digits;
        self
    }

    /// How long a code stays good, ten minutes at most.
    #[must_use]
    pub fn expire_after(mut self, after: Duration) -> Self {
        self.settings.ttl = after;
        self
    }

    /// Wrong guesses allowed per sign in, step-up or enrollment.
    #[must_use]
    pub fn max_guesses(mut self, guesses: u32) -> Self {
        self.settings.max_guesses = guesses;
        self
    }

    /// Its codes go to an address a password alone can read, as an email
    /// does: it proves `address` rather than something the user has, so
    /// it's a step at sign in and never a factor, as the PHP package's
    /// `categories()` returning `[Category::Address]`. Unlike an emailed
    /// code, it goes wherever whoever added it said, so it's guarded as a
    /// factor is: adding it takes the password where a first second factor
    /// would, and one added without it isn't asked for until it's
    /// established.
    #[must_use]
    pub fn sent_to_an_address(self) -> Self {
        self.categories([Category::Address])
    }

    /// What its answers prove, in place of something the user has
    /// (`[Category::Possession]`), as a PHP `CodeFactor` subclass's own
    /// `categories()`. With [`Category::Address`] among them, it's a step to
    /// an address of its own, as [`sent_to_an_address`](Self::sent_to_an_address)
    /// says. Something the user is only counts beside something they have,
    /// for a check a device they hold made, as [`Category`] says. One that
    /// proves nothing at all stops the application booting.
    #[must_use]
    pub fn categories(mut self, categories: impl IntoIterator<Item = Category>) -> Self {
        self.settings.categories = Categories::of(categories);
        self
    }

    /// Rate limits of its own on the answers to it, in place of `limits`'
    /// `per_ip`, `per_account`, `consecutive` and `consecutive_elsewhere`
    /// where it gives one, as a PHP `CodeFactor` subclass's own `limits()`:
    /// a factor whose codes cost money to send may want fewer, say. Those it
    /// leaves as [`Limit::Inherit`] are the config's. They count under its
    /// own key, as every factor's do. Limits on sending (`limits.codes`) and
    /// on wrong guesses (`max_guesses`) are apart from these.
    #[must_use]
    pub fn limits(mut self, limits: FactorLimits) -> Self {
        self.settings.limits = Some(limits);
        self
    }

    /// A user has at most one, and adding another replaces it, as the PHP
    /// package's `multiple()` returning `false`.
    #[must_use]
    pub fn one_per_user(mut self) -> Self {
        self.settings.multiple = false;
        self
    }
}

pub(crate) trait ErasedSender<U>: Send + Sync {
    fn deliver<'a>(&'a self, user: &'a U, to: &'a Recipient, code: &'a str) -> Boxed<'a, ()>;
    fn deliver_for<'a>(
        &'a self,
        user: &'a U,
        attempt: &'a Attempt,
        to: &'a Recipient,
        code: &'a str,
    ) -> Boxed<'a, ()>;
    fn new_authenticator<'a>(
        &'a self,
        user: &'a U,
        input: &'a Input,
    ) -> Boxed<'a, NewAuthenticator>;
}

impl<U: Sync + 'static, T: SendsCodes<U>> ErasedSender<U> for T {
    fn deliver<'a>(&'a self, user: &'a U, to: &'a Recipient, code: &'a str) -> Boxed<'a, ()> {
        Box::pin(SendsCodes::deliver(self, user, to, code))
    }

    fn deliver_for<'a>(
        &'a self,
        user: &'a U,
        attempt: &'a Attempt,
        to: &'a Recipient,
        code: &'a str,
    ) -> Boxed<'a, ()> {
        Box::pin(SendsCodes::deliver_for(self, user, attempt, to, code))
    }

    fn new_authenticator<'a>(
        &'a self,
        user: &'a U,
        input: &'a Input,
    ) -> Boxed<'a, NewAuthenticator> {
        Box::pin(SendsCodes::new_authenticator(self, user, input))
    }
}

/// The application's code factors for the users `U`, as the provider was
/// given them.
pub(crate) struct CodeFactors<U>(pub(crate) Arc<Vec<CodeFactor<U>>>);

impl<U> Clone for CodeFactors<U> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// What a code factor's key says about it wherever it's read, a session's
/// proofs among them, where only the key is kept: what it proves, and
/// whether a user may have more than one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Traits {
    pub categories: Categories,
    pub multiple: bool,
}

impl Settings {
    fn traits(&self) -> Traits {
        Traits {
            categories: self.categories,
            multiple: self.multiple,
        }
    }
}

/// One of a code factor's own [`FactorLimits`]: the config's, a number of
/// its own, or none at all, which has to be asked for by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Limit {
    /// The [`Limits`](crate::config::Limits) field of the same name, as
    /// every other factor has it.
    #[default]
    Inherit,
    /// This many.
    At(u32),
    /// No limit at all. `per_account` can't be off, which stops the
    /// application booting.
    Off,
}

impl Limit {
    fn over(self, inherited: Option<u32>) -> Option<u32> {
        match self {
            Self::Inherit => inherited,
            Self::At(limit) => Some(limit),
            Self::Off => None,
        }
    }
}

/// A code factor's own rate limits on the answers to it, for
/// [`CodeFactor::limits`]: each in place of the [`Limits`](crate::config::Limits)
/// field of the same name, for this factor, and the config's where it's
/// left as [`Limit::Inherit`].
///
/// ```
/// use laravel_keyring::codes::{FactorLimits, Limit};
///
/// // Three answers a minute for an account, the config's for the rest.
/// let limits = FactorLimits {
///     per_account: Limit::At(3),
///     ..FactorLimits::default()
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FactorLimits {
    /// Answers a minute from one IP address.
    pub per_ip: Limit,
    /// Answers a minute for one account. It can't be [`Limit::Off`].
    pub per_account: Limit,
    /// Wrong answers in a row on one authenticator, however slowly they
    /// come, after which it's refused until it's set up again.
    pub consecutive: Limit,
    /// How many of those browsers the account hasn't signed in from may
    /// make.
    pub consecutive_elsewhere: Limit,
}

/// The rate limits a factor's answers count under: a code factor's own,
/// where it has them, over `limits`' fields of the same names.
pub(crate) fn limits_for<'a>(
    factor: &Factor,
    config: &'a KeyringConfig,
) -> std::borrow::Cow<'a, crate::config::Limits> {
    let own = match factor {
        Factor::Code(key) => config
            .code_factors
            .iter()
            .find(|settings| &settings.key == key)
            .and_then(|settings| settings.limits),
        _ => None,
    };

    match own {
        Some(own) => {
            let limits = &config.limits;

            std::borrow::Cow::Owned(crate::config::Limits {
                per_ip: own.per_ip.over(limits.per_ip),
                // Refused as the application boots when it's off.
                per_account: own
                    .per_account
                    .over(Some(limits.per_account))
                    .unwrap_or(limits.per_account),
                consecutive: own.consecutive.over(limits.consecutive),
                consecutive_elsewhere: own.consecutive_elsewhere.over(limits.consecutive_elsewhere),
                ..limits.clone()
            })
        }
        None => std::borrow::Cow::Borrowed(&config.limits),
    }
}

/// How each application code factor's key is classified, for the whole
/// process: what [`Factor::from_key`] reads to know `sms` from a factor it
/// doesn't know, since a factor is named by its key alone wherever it's
/// kept. Which factors an application has, and their settings, are its
/// own, in its config.
static CLASSIFIED: LazyLock<RwLock<BTreeMap<String, Traits>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Whether a code factor with this key is registered in the process.
pub(crate) fn is_registered(key: &str) -> bool {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(key)
}

/// How the code factor with this key is classified, if one is registered.
pub(crate) fn traits(key: &str) -> Option<Traits> {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(key)
        .copied()
}

/// Refuse a key a route can't name, or that's one of Keyring's own, and
/// codes that aren't safe.
fn validate(settings: &Settings) -> laravel::Result<()> {
    let key = settings.key.as_str();

    if key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(laravel::Error::msg(format!(
            "A code factor's key is lowercase letters, digits and dashes, as a route names it, \
             which [{key}] isn't."
        )));
    }

    if !matches!(Factor::from_key(key), Factor::Code(_) | Factor::Other(_)) || key == "challenge" {
        return Err(laravel::Error::msg(format!(
            "The code factor [{key}] has the key of one of Keyring's own factors or routes. Give \
             it a key of its own."
        )));
    }

    settings.ensure_safe()
}

/// Classify the application's code factor for the process, once it's
/// checked: one that isn't safe, or whose key another registered with
/// other traits, is refused and left out, and [`check_settings`] stops the
/// application booting with the reason.
pub(crate) fn register(settings: &Settings) -> laravel::Result<()> {
    validate(settings)?;

    let mut classified = CLASSIFIED.write().unwrap_or_else(PoisonError::into_inner);
    let traits = *classified
        .entry(settings.key.clone())
        .or_insert_with(|| settings.traits());

    if traits == settings.traits() {
        Ok(())
    } else {
        Err(laravel::Error::msg(format!(
            "The code factor [{}] is registered twice in this process, proving different \
             categories, or as one per user and as many. A code factor's key is the process's, \
             so give each its own.",
            settings.key
        )))
    }
}

/// Check every code factor's settings as the application boots: emailed
/// codes' in the config, and each of the application's own, as
/// [`register`] took it, given to the provider once.
pub(crate) fn check_settings<U>(
    config: &KeyringConfig,
    factors: &[CodeFactor<U>],
) -> laravel::Result<()> {
    if let Some(settings) = settings(&Factor::EmailCode, config) {
        settings.ensure_safe()?;
    }

    for factor in factors {
        let settings = &factor.settings;

        // The reason it was left out, or one another took the key for.
        register(settings)?;

        if factors
            .iter()
            .filter(|other| other.settings.key == settings.key)
            .count()
            > 1
        {
            return Err(laravel::Error::msg(format!(
                "The code factor [{}] was given to the provider twice.",
                settings.key
            )));
        }
    }

    Ok(())
}

/// The settings of a code factor this application has, or `None` for any
/// other factor, an application code factor of another in the process
/// among them.
pub(crate) fn settings(factor: &Factor, config: &KeyringConfig) -> Option<Settings> {
    match factor {
        Factor::EmailCode => config.email_codes.as_ref().map(|email| Settings {
            key: Factor::EmailCode.key().to_owned(),
            default_name: "Email".to_owned(),
            length: email.length,
            ttl: email.expire_after,
            max_guesses: email.max_guesses,
            categories: Categories::of([Category::Address]),
            limits: None,
            multiple: false,
        }),
        Factor::Code(key) => config
            .code_factors
            .iter()
            .find(|settings| &settings.key == key)
            .cloned(),
        _ => None,
    }
}

/// How a code factor's codes go out: by email, or through the
/// application's sender.
pub(crate) enum Sender<U> {
    Email,
    App(Arc<dyn ErasedSender<U>>),
}

/// The sender of a code factor this application has, found before anything
/// is counted or kept, or a `404` for any other factor.
pub(crate) async fn sender<U: 'static>(
    factor: &Factor,
    config: &KeyringConfig,
) -> laravel::Result<Sender<U>> {
    match factor {
        Factor::EmailCode if config.email_codes.is_some() => Ok(Sender::Email),
        Factor::Code(key) if config.registers(factor) => {
            let factors = laravel::container::resolve::<CodeFactors<U>>().await?;

            factors
                .0
                .iter()
                .find(|registered| &registered.settings.key == key)
                .map(|registered| Sender::App(Arc::clone(&registered.sender)))
                .ok_or_else(|| laravel::abort(404))
        }
        _ => Err(laravel::abort(404)),
    }
}

/// A code as it's kept: its keyed hash, when it expires, and what it was
/// sent for (an authenticator's ID, or an enrollment's reference), as the
/// PHP package's `CodeFactor::issue()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Issued {
    hash: String,
    expires_at: i64,
    #[serde(rename = "for", default)]
    sent_for: Option<String>,
}

impl Issued {
    fn seconds_left(&self) -> u64 {
        u64::try_from(self.expires_at.saturating_sub(unix_now()))
            .unwrap_or(0)
            .max(1)
    }
}

/// What the server remembers of the codes a code factor sends, as the PHP
/// package's `SentCodes`: in the cache the rate limits use.
mod store {
    use super::{Duration, Issued, cache, rate, unix_now};

    /// Short and of one length, whatever the owner: some stores cap a key's
    /// length.
    fn key(kind: &str, owner: &str) -> String {
        format!("keyring:{kind}:{}", super::sha1(owner))
    }

    /// The code waiting to be typed, unless it has expired.
    pub(super) async fn current(owner: &str) -> laravel::Result<Option<Issued>> {
        let stored = cache::get::<String>(&key("sent", owner)).await?;
        let issued = stored.and_then(|stored| serde_json::from_str::<Issued>(&stored).ok());

        Ok(issued.filter(|issued| issued.expires_at >= unix_now()))
    }

    /// Remember a newly sent code in place of the last one, which stops
    /// working. A second longer than the code lasts, so it's the code's own
    /// expiry that ends it.
    pub(super) async fn replace(owner: &str, issued: &Issued) -> laravel::Result<()> {
        cache::put(
            &key("sent", owner),
            serde_json::to_string(issued)?,
            Duration::from_secs(issued.seconds_left() + 1),
        )
        .await
    }

    pub(super) async fn forget(owner: &str) -> laravel::Result<()> {
        cache::forget(&key("sent", owner)).await?;

        Ok(())
    }

    /// Use the code up. Only one request is told it may: `add` writes when
    /// nothing is there yet, so of two that arrive with the same code
    /// together, one finds it already used.
    pub(super) async fn spend(owner: &str, issued: &Issued) -> laravel::Result<bool> {
        let spent = cache::add(
            &key(
                "spent",
                &format!("{owner}|{}|{}", issued.hash, issued.expires_at),
            ),
            true,
            Duration::from_secs(issued.seconds_left() + 1),
        )
        .await?;

        forget(owner).await?;

        Ok(spent)
    }

    /// The wrong guesses made so far, across every code sent for the owner.
    pub(super) async fn guesses(owner: &str) -> laravel::Result<u64> {
        rate::attempts(&key("guesses", owner)).await
    }

    /// Count a wrong guess, remembered for the given seconds from the first
    /// one. Returns the count.
    pub(super) async fn guessed(owner: &str, seconds: i64) -> laravel::Result<u64> {
        let seconds = u64::try_from(seconds).unwrap_or(0).max(1);

        rate::hit(&key("guesses", owner), Duration::from_secs(seconds)).await
    }
}

fn sha1(value: &str) -> String {
    hex::encode(Sha1::digest(value.as_bytes()))
}

/// Where a pending sign in or step-up keeps its code and its guesses: by
/// the attempt's ID, which every copy of the session that holds it shares.
pub(crate) fn attempt_owner(factor: &Factor, attempt: &str) -> String {
    format!("attempt|{}|{attempt}", factor.key())
}

/// Where a user's enrollment of the factor keeps its code and its guesses:
/// by user (`type:id`), so starting again, in this session or an earlier
/// copy of it, finds the same count and replaces the same code.
pub(crate) fn enrollment_owner(factor: &Factor, user: &str) -> String {
    format!("enrollment|{}|{user}", factor.key())
}

/// A random code of `length` digits, zeros kept at the front.
fn generate(length: u32) -> laravel::Result<String> {
    let ceiling = 10_u64.pow(length);
    // The largest multiple of the ceiling a u64 holds, so every code is as
    // likely as any other.
    let zone = u64::MAX - (u64::MAX % ceiling);

    loop {
        let mut bytes = [0_u8; 8];
        getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;
        let value = u64::from_le_bytes(bytes);

        if value < zone {
            let width = usize::try_from(length).unwrap_or(8);

            return Ok(format!("{:0width$}", value % ceiling));
        }
    }
}

/// The code's keyed hash, made with the current application key, as the
/// PHP package's `CodeFactor::hash()`: the factor's key and the code.
fn hash(encrypter: &Encrypter, factor: &str, code: &str) -> laravel::Result<String> {
    let key = encrypter
        .keys()
        .next()
        .ok_or_else(|| laravel::Error::msg("the application has no key"))?;

    Ok(keyed_hash(key, PURPOSE, &format!("{factor}|{code}")))
}

fn issue(
    encrypter: &Encrypter,
    settings: &Settings,
    code: &str,
    sent_for: &str,
) -> laravel::Result<Issued> {
    Ok(Issued {
        hash: hash(encrypter, &settings.key, code)?,
        expires_at: unix_now().saturating_add(settings.ttl_seconds()),
        sent_for: Some(sent_for.to_owned()),
    })
}

/// Check a guess at the code sent for the owner, as the PHP package's
/// `CodeFactor::check()`: whether it's right, and the wrong guesses so far.
/// A right one is used up here, on the server, so it can't be typed a
/// second time whatever the session says. One that has run out of guesses
/// is dropped.
///
/// The guesses are counted apart from the code, because the count has to
/// outlive it: a code can expire or be replaced, and the count carries on
/// for `seconds` from the first wrong guess.
async fn check(
    owner: &str,
    sent: Option<&Issued>,
    code: &str,
    seconds: i64,
    settings: &Settings,
    encrypter: &Encrypter,
) -> laravel::Result<(bool, u64)> {
    let max = u64::from(settings.max_guesses);
    let guesses = store::guesses(owner).await?;

    let Some(sent) = sent.filter(|_| guesses < max) else {
        return Ok((false, guesses));
    };

    let guess = hash(encrypter, &settings.key, &normalise_code(code))?;

    if bool::from(sent.hash.as_bytes().ct_eq(guess.as_bytes())) {
        return Ok((store::spend(owner, sent).await?, guesses));
    }

    let guesses = store::guessed(owner, seconds).await?;

    if guesses >= max {
        store::forget(owner).await?;
    }

    Ok((false, guesses))
}

/// Which of an account's three buckets of codes a send counts in, as the
/// PHP package's `Throttle::sending()` picks one, so the account is sent at
/// most three times `limits.codes` in each period however many browsers
/// ask: signed-in requests (`signed_in`: step-ups and enrollments) share
/// `|signed-in`, whichever browser they come from; sign ins from a browser
/// that can show it finished a sign in to the account since its browsers
/// were last forgotten share `|known`; and every other sign in shares the
/// account's own. The proof is a known device, or with devices off, the
/// cookie a finished sign in gave the browser
/// ([`devices::signed_in_before`](crate::devices::signed_in_before)).
/// Someone who knows the password but can't read the inbox has neither, so
/// their sign ins can't use up the owner's codes. It's one `|known` bucket
/// rather than one for each browser: whoever can sign in can make as many
/// devices as they like.
pub(crate) async fn send_bucket(
    request: &laravel::http::Request,
    config: &KeyringConfig,
    account: &Account,
    signed_in: bool,
) -> laravel::Result<&'static str> {
    if signed_in {
        return Ok("|signed-in");
    }

    let known = if config.features.devices {
        crate::login::known_browser(
            crate::devices::token(request, config).as_deref(),
            Some(account),
        )
        .await?
    } else {
        let since = crate::login::throttle::known_since(&account.key()).await?;

        crate::devices::signed_in_before(request, account, since)
    };

    Ok(if known { "|known" } else { "" })
}

/// Count a code about to be sent, and refuse it when its bucket
/// ([`send_bucket`]) has been sent `limits.codes` for the factor in
/// `limits.codes_per`, as the PHP package's `Throttle::sending()`: a `429`
/// on `code`. Counted per account, not per sign in, so starting again
/// doesn't buy more.
pub(crate) async fn sending(
    factor: &Factor,
    account: &Account,
    bucket: &str,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let key = format!(
        "keyring-send:{}",
        sha1(&format!("{}|{}{bucket}", factor.key(), account.key()))
    );

    // Counted first, and refused past the limit, so two requests at once
    // can't both find room for the last code.
    let sent = rate::hit(&key, config.limits.codes_per).await?;

    if sent > u64::from(config.limits.codes) {
        let wait = rate::available_in(&key).await?;
        return Err(crate::http::refused(
            "code",
            &Refusal::Throttled(Duration::from_secs(wait)),
        ));
    }

    Ok(())
}

/// Count an email sign-in's code about to be sent to the address typed, and
/// refuse it when that address has been sent `limits.codes` in
/// `limits.codes_per`, as the PHP package's `Throttle::sendingSignIn()`: a `429`
/// on `field`. Keyed on the address rather than the account, so whether it
/// has one doesn't show, in [`send_bucket`]'s buckets: browsers that signed
/// in to the account it found (`|known`), and everyone else
/// ([`sign_in_key`]).
pub(crate) async fn sending_to(
    address: &str,
    bucket: &str,
    field: &str,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let key = format!(
        "keyring-send:{}",
        sha1(&sign_in_key(Factor::EmailCode.key(), address, bucket))
    );
    let sent = rate::hit(&key, config.limits.codes_per).await?;

    if sent > u64::from(config.limits.codes) {
        let wait = rate::available_in(&key).await?;
        return Err(crate::http::refused(
            field,
            &Refusal::Throttled(Duration::from_secs(wait)),
        ));
    }

    Ok(())
}

/// Make and keep a code for an email sign-in, under its pending ID, as
/// [`send`] keeps one for a pending login, for the virtual authenticator
/// every user has. `None`, keeping nothing, once its guesses are used up.
pub(crate) async fn issue_for_sign_in(
    sign_in: &str,
    settings: &Settings,
    encrypter: &Encrypter,
) -> laravel::Result<Option<String>> {
    let owner = attempt_owner(&Factor::EmailCode, sign_in);

    if store::guesses(&owner).await? >= u64::from(settings.max_guesses) {
        return Ok(None);
    }

    let code = generate(settings.length)?;
    store::replace(
        &owner,
        &issue(encrypter, settings, &code, Factor::EmailCode.key())?,
    )
    .await?;

    Ok(Some(code))
}

/// Email an email sign-in's code, with its link when `email_codes` sends
/// one.
pub(crate) async fn mail_for_sign_in<U>(
    user: &U,
    code: &str,
    url: Option<String>,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
{
    let Some(settings) = settings(&Factor::EmailCode, config) else {
        return Ok(());
    };

    mail(user, &settings, code, (false, true), url, config).await
}

/// The key an email sign-in's codes, or guesses, are counted under for the
/// address typed, as the PHP package's `Throttle::signInBucket()`: the
/// known browsers' (`bucket` of `|known`) under `{factor}|sign-in-known|`,
/// and everyone else's under `{factor}|sign-in|`. The bucket comes before
/// the address: after it, an address typed with the same ending, such as
/// `victim@example.com|known`, would share the known browsers' count.
fn sign_in_key(factor: &str, address: &str, bucket: &str) -> String {
    let kind = if bucket == "|known" {
        "sign-in-known"
    } else {
        "sign-in"
    };

    format!("{factor}|{kind}|{address}")
}

/// Count an email sign-in's code against the account it would go to, in
/// the same buckets as [`sending_to`], as the PHP package's
/// `Throttle::sendingSignIn()`: several ways of typing an address may find
/// one account. `true` once it's over `limits.codes`, when nothing is to be
/// sent, quietly.
pub(crate) async fn sending_to_account(
    account: &Account,
    bucket: &str,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let key = format!(
        "keyring-send:{}",
        sha1(&format!(
            "{}|sign-in-account|{}{bucket}",
            Factor::EmailCode.key(),
            account.key()
        ))
    );

    Ok(rate::hit(&key, config.limits.codes_per).await? > u64::from(config.limits.codes))
}

/// Count a guess at an email sign-in's code, and say whether the address it
/// was asked for, or the account that address found, has had too many: as
/// many as the codes it may be sent in `limits.codes_per` could take
/// (`max_guesses` each), as the PHP package's `Throttle::guessingSignIn()`.
/// Counted whether or not there's an account, and answered as running out
/// of guesses, so it says nothing about which. Without it, each of several
/// ways of typing an address that find one account would bring its own
/// codes' guesses. Browsers that signed in to the account count apart
/// (`bucket`, as for sending), so guessing elsewhere can't lock the owner
/// out.
pub(crate) async fn guessing_sign_in(
    address: &str,
    account: Option<&Account>,
    bucket: &str,
    max_guesses: u32,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let cap = u64::from(config.limits.codes) * u64::from(max_guesses);
    let factor = Factor::EmailCode.key();
    let mut keys = vec![format!(
        "keyring-guess:{}",
        sha1(&sign_in_key(factor, address, bucket))
    )];

    if let Some(account) = account {
        keys.push(format!(
            "keyring-guess:{}",
            sha1(&format!(
                "{factor}|sign-in-account|{}{bucket}",
                account.key()
            ))
        ));
    }

    let mut over = false;

    for key in keys {
        over |= rate::hit(&key, config.limits.codes_per).await? > cap;
    }

    Ok(over)
}

/// Whether a code is on record for a pending sign in, unexpired.
pub(crate) async fn has_code(factor: &Factor, attempt: &str) -> laravel::Result<bool> {
    Ok(store::current(&attempt_owner(factor, attempt))
        .await?
        .is_some())
}

/// The wrong guesses made at the codes sent for a pending sign in.
pub(crate) async fn guesses(factor: &Factor, attempt: &str) -> laravel::Result<u64> {
    store::guesses(&attempt_owner(factor, attempt)).await
}

/// Count a wrong guess at a pending sign in's codes, for `seconds`, as a
/// guess at a code that was sent would be: for one nobody was sent, so it
/// runs out of guesses as one that was would. Forgets the code once the
/// guesses are used up.
pub(crate) async fn guessed(
    factor: &Factor,
    attempt: &str,
    seconds: i64,
    settings: &Settings,
) -> laravel::Result<()> {
    let owner = attempt_owner(factor, attempt);

    if store::guessed(&owner, seconds).await? >= u64::from(settings.max_guesses) {
        store::forget(&owner).await?;
    }

    Ok(())
}

/// What the challenge page gets for a code factor, as the PHP package's
/// `CodeFactor::challenge()`: how many digits, whether a code was sent for
/// the attempt, and until when it's good.
pub(crate) async fn challenge(
    factor: &Factor,
    attempt: &str,
    settings: &Settings,
) -> laravel::Result<Value> {
    let issued = store::current(&attempt_owner(factor, attempt)).await?;

    Ok(json!({
        "length": settings.length,
        "sent": issued.is_some(),
        "expiresAt": issued.and_then(|issued| crate::http::iso8601(issued.expires_at)),
    }))
}

/// The authenticator a code is going to, as [`SendsCodes::deliver`] sees it.
pub(crate) struct Target<'a> {
    pub id: Option<&'a str>,
    pub name: &'a str,
    pub secret: Option<&'a str>,
    pub meta: &'a Map<String, Value>,
}

impl Target<'_> {
    /// The authenticator as its factor's sender sees it.
    fn recipient(&self, settings: &Settings) -> Recipient {
        Recipient::new(
            self.id.map(str::to_owned),
            self.name,
            self.secret.map(str::to_owned),
            self.meta.clone(),
            settings.ttl,
        )
    }
}

/// Email the code to the user's address, in the application's email or
/// Keyring's, with the sign-in link when there's one.
async fn mail<U>(
    user: &U,
    settings: &Settings,
    code: &str,
    (enrolling, signing_in): (bool, bool),
    url: Option<String>,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail + 'static,
{
    // As the PHP package's mail channel: a user with no address is sent
    // nothing.
    let Some(address) = user.mail_address() else {
        return Ok(());
    };

    let code = crate::notifications::VerificationCode {
        code: code.to_owned(),
        minutes: settings.ttl.as_secs() / 60,
        enrolling,
        signing_in,
        without_password: !crate::passwords::has_password(user),
        contact: config.support_contact.clone(),
        url,
        greeting: config
            .notifications
            .greeting(crate::notifications::Notifiable::User(user)),
    };
    let message = config.notifications.verification_code_message(
        &code,
        config
            .email_codes
            .as_ref()
            .and_then(|email| email.mail_using),
    );

    laravel::mail::to(address).send(message).await?;

    Ok(())
}

/// Send a code for the attempt to the authenticator, as the PHP package's
/// `CodeFactor::send()`, replacing any it sent before. Returns `false`,
/// sending nothing, when the attempt is out of guesses: another code would
/// be one nobody could use.
///
/// An emailed code for a sign in carries its link, when `email_codes` sends
/// one, as the PHP package's `EmailCode::deliverFor()`. Any other factor's
/// goes through its sender's `deliver_for()`.
pub(crate) async fn send<U>(
    user: &U,
    sender: &Sender<U>,
    attempt: &crate::login::attempts::Attempt,
    authenticator: &crate::login::authenticators::Authenticator,
    settings: &Settings,
    config: &KeyringConfig,
    encrypter: &Encrypter,
) -> laravel::Result<bool>
where
    U: Authenticatable + ReceivesMail,
{
    let factor = &authenticator.factor;
    let owner = attempt_owner(factor, &attempt.id);

    if store::guesses(&owner).await? >= u64::from(settings.max_guesses) {
        return Ok(false);
    }

    let code = generate(settings.length)?;
    store::replace(
        &owner,
        &issue(encrypter, settings, &code, &authenticator.id)?,
    )
    .await?;

    let target = Target {
        id: Some(&authenticator.id),
        name: &authenticator.name,
        secret: authenticator.secret.as_deref(),
        meta: &authenticator.meta,
    };

    match sender {
        Sender::Email => {
            let url = (crate::config::EmailCodes::sends_links(config)
                && attempt.purpose == crate::login::Purpose::Login)
                .then(|| link_for(&attempt.id, attempt.expires_at, &code, encrypter))
                .transpose()?;

            mail(user, settings, &code, (false, false), url, config).await?;
        }
        Sender::App(sender) => {
            sender
                .deliver_for(
                    user,
                    &Attempt::from(attempt),
                    &target.recipient(settings),
                    &code,
                )
                .await?;
        }
    }

    Ok(true)
}

/// Marks a sealed link, so nothing else Keyring encrypts can pass for one,
/// as the PHP package's `EmailCode::LINK`.
const LINK: &str = "keyring-sign-in-link";

/// The sign-in link's page, as the PHP package names its route
/// `keyring.login.link`.
pub(crate) const LINK_PATH: &str = "/login/challenge/email-code/link";

/// The code, sealed with `APP_KEY` to the attempt it was sent for (a
/// pending login's, or an email sign-in's) and when that ends, in a link to
/// the page that opens it, as the PHP package's `EmailCode::linkFor()`.
/// Nothing about it is kept on the server: the code's own record says
/// whether it still works.
pub(crate) fn link_for(
    attempt: &str,
    expires_at: i64,
    code: &str,
    encrypter: &Encrypter,
) -> laravel::Result<String> {
    let sealed = serde_json::to_string(&json!([LINK, attempt, code, expires_at]))?;
    let token = encrypter
        .encrypt_string(&sealed)
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &token)
        .finish();

    Ok(crate::emails::link(&format!(
        "{}?{query}",
        crate::urls::path(LINK_PATH)
    )))
}

/// What a sign-in link holds, as the PHP package's `EmailCode::openLink()`
/// reads it: the attempt it was sent for, its code while the link can still
/// sign in, and until when it can.
#[derive(Clone)]
pub(crate) struct Link {
    pub attempt: String,
    /// `None` once the link can't sign in: the code was used (typed or
    /// through the link), replaced, ran out of guesses or expired, or the
    /// sign in did.
    pub code: Option<String>,
    pub expires_at: Option<i64>,
}

/// Open a sign-in link's token, or `None` for one Keyring didn't seal.
pub(crate) async fn open_link(
    token: &str,
    settings: &Settings,
    encrypter: &Encrypter,
) -> laravel::Result<Option<Link>> {
    let Ok(sealed) = encrypter.decrypt_string(token) else {
        return Ok(None);
    };
    let sealed = serde_json::from_str::<Value>(&sealed).unwrap_or_default();

    let (Some(LINK), Some(attempt), Some(code), Some(attempt_expires_at)) = (
        sealed.get(0).and_then(Value::as_str),
        sealed.get(1).and_then(Value::as_str),
        sealed.get(2).and_then(Value::as_str),
        sealed.get(3).and_then(Value::as_i64),
    ) else {
        return Ok(None);
    };

    let sent = store::current(&attempt_owner(&Factor::EmailCode, attempt)).await?;
    let guess = hash(encrypter, &settings.key, code)?;
    let works = sent.as_ref().filter(|sent| {
        attempt_expires_at >= unix_now() && bool::from(sent.hash.as_bytes().ct_eq(guess.as_bytes()))
    });

    Ok(Some(Link {
        attempt: attempt.to_owned(),
        code: works.map(|_| code.to_owned()),
        expires_at: works.map(|sent| sent.expires_at.min(attempt_expires_at)),
    }))
}

/// Check a code typed for the attempt, as the PHP package's
/// `CodeFactor::verify()`: whether it's right, and whether the attempt is
/// now out of guesses. A code only proves the authenticator it was sent to,
/// and a guess aimed at another one leaves it be. The count lasts as long
/// as the attempt can.
pub(crate) async fn verify(
    attempt: &str,
    attempt_expires_at: i64,
    authenticator: &crate::login::authenticators::Authenticator,
    code: &str,
    settings: &Settings,
    encrypter: &Encrypter,
) -> laravel::Result<(bool, bool)> {
    let owner = attempt_owner(&authenticator.factor, attempt);
    let sent = store::current(&owner).await?;
    let ours = sent
        .as_ref()
        .filter(|sent| sent.sent_for.as_deref() == Some(authenticator.id.as_str()));

    let (valid, guesses) = check(
        &owner,
        ours,
        code,
        attempt_expires_at.saturating_sub(unix_now()),
        settings,
        encrypter,
    )
    .await?;

    Ok((valid, guesses >= u64::from(settings.max_guesses)))
}

/// The enrollment's refusal once it has run out of guesses.
fn too_many_enrollment_guesses() -> laravel::Error {
    crate::http::refusal_because(
        crate::http::RefusalReason::TooManyCodes,
        422,
        InvalidInput::new().with("code", ENROLLMENT_TOO_MANY),
    )
}

/// Begin enrolling a code factor, as the PHP package's
/// `CodeFactor::beginEnrollment()`: send a code to the new authenticator,
/// and keep what it will be saved with until the code comes back. Starting
/// again keeps the count, or a new code would mean new guesses.
pub(crate) async fn begin_enrollment<U>(
    factor: &Factor,
    user: &U,
    input: &Input,
    config: &KeyringConfig,
    encrypter: &Encrypter,
) -> laravel::Result<crate::enrollment::Begun>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let settings = settings(factor, config).ok_or_else(|| laravel::abort(404))?;
    let sender = sender::<U>(factor, config).await?;
    let owner = enrollment_owner(factor, &crate::enrollment::owner(user, config)?);

    if store::guesses(&owner).await? >= u64::from(settings.max_guesses) {
        return Err(too_many_enrollment_guesses());
    }

    let new = match &sender {
        Sender::App(sender) => sender.new_authenticator(user, input).await?,
        Sender::Email => NewAuthenticator::default(),
    };
    let name = new
        .name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| crate::enrollment::name_from(input, &settings.default_name));

    let code = generate(settings.length)?;
    let reference = laravel::str::random(40);

    store::replace(&owner, &issue(encrypter, &settings, &code, &reference)?).await?;

    match &sender {
        Sender::Email => mail(user, &settings, &code, (true, false), None, config).await?,
        Sender::App(sender) => {
            let target = Target {
                id: None,
                name: &name,
                secret: new.secret.as_deref(),
                meta: &new.meta,
            };

            sender
                .deliver(user, &target.recipient(&settings), &code)
                .await?;
        }
    }

    let mut state = Map::new();
    state.insert("reference".into(), json!(reference));
    state.insert("name".into(), json!(name));
    state.insert("secret".into(), json!(new.secret));
    state.insert("meta".into(), Value::Object(new.meta));
    state.insert("credential_id".into(), json!(new.credential_id));

    Ok(crate::enrollment::Begun {
        props: json!({ "length": settings.length, "sent": true }),
        state,
    })
}

/// Check the code that confirms an enrollment, as the PHP package's
/// `CodeFactor::confirmEnrollment()`: the authenticator to save, `None` for
/// a wrong code, or the refusal once the enrollment is out of guesses. A
/// code only confirms the enrollment it was sent for: the name and what to
/// save are this session's, and may be from one begun before the one the
/// code went out for.
pub(crate) async fn confirm_enrollment(
    factor: &Factor,
    enrollment: &crate::enrollment::Enrollment,
    input: &Input,
    authenticators: &[crate::login::authenticators::Authenticator],
    config: &KeyringConfig,
    encrypter: &Encrypter,
) -> laravel::Result<Option<crate::changes::Adding>> {
    let settings = settings(factor, config).ok_or_else(|| laravel::abort(404))?;
    let owner = enrollment_owner(factor, &enrollment.user);
    let sent = store::current(&owner).await?;
    let reference = enrollment.state_str("reference");
    let ours = sent
        .as_ref()
        .filter(|sent| reference.is_some() && sent.sent_for.as_deref() == reference);
    let code = input
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let (valid, guesses) = check(
        &owner,
        ours,
        code,
        i64::try_from(config.enrollments.as_secs()).unwrap_or(i64::MAX),
        &settings,
        encrypter,
    )
    .await?;

    if !valid {
        if guesses >= u64::from(settings.max_guesses) {
            return Err(too_many_enrollment_guesses());
        }

        return Ok(None);
    }

    let meta = match enrollment.state.get("meta") {
        Some(Value::Object(meta)) => meta.clone(),
        _ => Map::new(),
    };
    let credential_id = enrollment.state_str("credential_id");

    if crate::enrollment::credential_taken(credential_id, factor, authenticators).await? {
        return Ok(None);
    }

    Ok(Some(crate::changes::Adding {
        secret: enrollment.state_str("secret").map(str::to_owned),
        meta,
        credential_id: credential_id.map(str::to_owned),
        ..crate::changes::Adding::new(
            factor.clone(),
            crate::enrollment::name_from(
                input,
                enrollment
                    .state_str("name")
                    .unwrap_or(settings.default_name.as_str()),
            ),
        )
    }))
}

/// An address as the emailed code's authenticator hints at it, as the PHP
/// package's `MailText::maskAddress()`: its first character, then the
/// domain, such as `t•••@example.com`.
pub(crate) fn mask_address(email: &str) -> String {
    let (name, domain) = email.split_once('@').unwrap_or((email, ""));
    let first: String = name.chars().take(1).collect();

    format!("{first}•••@{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The PHP package's keys, so the ports share counts in one cache, with
    // the known browsers' bucket before the address, where no typed address
    // can spell it.
    #[test]
    fn an_email_sign_ins_buckets_come_before_the_address_typed() {
        assert_eq!(
            sign_in_key("email-code", "taylor@example.test", "|known"),
            "email-code|sign-in-known|taylor@example.test"
        );
        assert_eq!(
            sign_in_key("email-code", "taylor@example.test", ""),
            "email-code|sign-in|taylor@example.test"
        );
        assert_eq!(
            sign_in_key("email-code", "taylor@example.test|known", ""),
            "email-code|sign-in|taylor@example.test|known"
        );
    }

    #[test]
    fn codes_have_their_length_with_zeros_kept() {
        for length in [6, 8, 10, 18] {
            let code = generate(length).unwrap();

            assert_eq!(code.len(), usize::try_from(length).unwrap());
            assert!(code.bytes().all(|byte| byte.is_ascii_digit()), "{code}");
        }
    }

    #[test]
    fn codes_are_the_php_packages_keyed_hash_of_the_factor_and_the_code() {
        let encrypter = Encrypter::new(
            "0123456789abcdef0123456789abcdef",
            laravel::crypt::Cipher::Aes256Cbc,
        )
        .unwrap();
        let key = encrypter.keys().next().unwrap().to_vec();

        assert_eq!(
            hash(&encrypter, "email-code", "12345678").unwrap(),
            keyed_hash(&key, "one-time-codes", "email-code|12345678")
        );
    }

    #[test]
    fn an_address_is_masked_to_its_first_character_and_domain() {
        assert_eq!(mask_address("taylor@example.com"), "t•••@example.com");
        assert_eq!(mask_address("élan@example.com"), "é•••@example.com");
        assert_eq!(mask_address("nobody"), "n•••@");
    }

    #[test]
    fn codes_too_short_or_too_long_lived_are_refused() {
        let settings = Settings {
            key: "sms".into(),
            default_name: "Text message".into(),
            length: 8,
            ttl: MAX_TTL,
            max_guesses: 5,
            categories: Categories::of([Category::Possession]),
            limits: None,
            multiple: true,
        };

        assert!(settings.ensure_safe().is_ok());
        assert!(
            Settings {
                length: 5,
                ..settings.clone()
            }
            .ensure_safe()
            .is_err()
        );
        assert!(
            Settings {
                ttl: Duration::from_secs(601),
                ..settings.clone()
            }
            .ensure_safe()
            .is_err()
        );
        assert!(
            Settings {
                ttl: Duration::ZERO,
                ..settings
            }
            .ensure_safe()
            .is_err()
        );
    }

    fn clock() -> laravel::Application {
        laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
    }

    #[laravel::test(app = clock)]
    async fn sends_at_once_get_exactly_the_limit(_app: laravel::Application) {
        let config = KeyringConfig::default();
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };
        let send = || sending(&Factor::EmailCode, &account, "", &config);

        let sent = tokio::join!(send(), send(), send(), send(), send(), send());
        let sent = [sent.0, sent.1, sent.2, sent.3, sent.4, sent.5];

        assert_eq!(
            sent.iter().filter(|sent| sent.is_ok()).count(),
            usize::try_from(config.limits.codes).unwrap()
        );
        assert!(
            sent.iter()
                .filter_map(|sent| sent.as_ref().err())
                .all(|error| error.status() == 429)
        );
    }

    #[test]
    fn a_refused_factor_is_never_known_by_its_key() {
        let settings = Settings {
            key: "unit-refused".into(),
            default_name: "Phone".into(),
            length: 4,
            ttl: MAX_TTL,
            max_guesses: 5,
            categories: Categories::of([Category::Possession]),
            limits: None,
            multiple: true,
        };

        assert!(register(&settings).is_err());
        assert!(!is_registered("unit-refused"));
        assert!(matches!(Factor::from_key("unit-refused"), Factor::Other(_)));

        let settings = Settings {
            key: "unit-taken".into(),
            length: 8,
            ..settings
        };

        assert!(register(&settings).is_ok());
        assert!(matches!(Factor::from_key("unit-taken"), Factor::Code(_)));
        // The same key as an address is refused, and the first stays.
        assert!(
            register(&Settings {
                categories: Categories::of([Category::Address]),
                ..settings
            })
            .is_err()
        );
        assert_eq!(
            traits("unit-taken"),
            Some(Traits {
                categories: Categories::of([Category::Possession]),
                multiple: true
            })
        );
    }

    #[test]
    fn a_factor_that_proves_possession_and_an_address_is_both() {
        let settings = Settings {
            key: "unit-mixed".into(),
            default_name: "Phone".into(),
            length: 8,
            ttl: MAX_TTL,
            max_guesses: 5,
            categories: Categories::of([Category::Address, Category::Possession]),
            limits: None,
            multiple: true,
        };
        assert!(register(&settings).is_ok());

        let factor = Factor::from_key("unit-mixed");
        let proof = crate::login::Proof::by(factor.clone(), "phone");

        // Its codes go where whoever added it said, so it's guarded as a
        // step to an address of its own is.
        assert!(factor.brings_its_own_address());
        // And it's something the user has: a password beside it is AAL2.
        assert!(proof.authenticates());
        assert_eq!(
            crate::login::assurance(&[crate::login::Proof::new(Factor::Password), proof]),
            2
        );
    }

    #[test]
    fn a_code_factors_own_limits_are_over_the_configs() {
        let mut config = KeyringConfig::default();
        config.code_factors.push(Settings {
            key: "unit-limited".into(),
            default_name: "Phone".into(),
            length: 8,
            ttl: MAX_TTL,
            max_guesses: 5,
            categories: Categories::of([Category::Possession]),
            limits: Some(FactorLimits {
                per_account: Limit::At(2),
                consecutive_elsewhere: Limit::Off,
                ..FactorLimits::default()
            }),
            multiple: true,
        });

        let own = limits_for(&Factor::Code("unit-limited".into()), &config);
        assert_eq!(own.per_account, 2);
        assert_eq!(own.consecutive_elsewhere, None);
        // Left to the config's.
        assert_eq!(own.per_ip, config.limits.per_ip);
        assert_eq!(own.consecutive, config.limits.consecutive);

        // Every other factor keeps the config's.
        let others = limits_for(&Factor::Totp, &config);
        assert_eq!(others.per_account, config.limits.per_account);
        assert_eq!(
            others.consecutive_elsewhere,
            config.limits.consecutive_elsewhere
        );
    }

    #[test]
    fn the_stored_code_is_the_php_packages_json() {
        let issued = Issued {
            hash: "abc".into(),
            expires_at: 1_764_583_200,
            sent_for: Some("01j".into()),
        };

        assert_eq!(
            serde_json::to_string(&issued).unwrap(),
            r#"{"hash":"abc","expires_at":1764583200,"for":"01j"}"#
        );
    }
}
