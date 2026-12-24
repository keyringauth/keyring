//! First factors of the application's own: a factor that starts a sign in
//! by finding the user itself, as the PHP package's `PrimaryFactor` (and
//! `DiscoverableFactor`) classes registered with `Keyring::factors()`. A
//! partner service's callback, say, whose signed token names the account.
//!
//! An application gives the provider a [`PrimaryFactor`] with something
//! that [`IdentifiesUsers`]. Its key then signs in at `POST /login/{key}`,
//! and with [`sign_in::attempt()`](crate::sign_in::attempt) and
//! [`SignInWith::Factor`](crate::sign_in::SignInWith::Factor) from a route
//! of the application's own, as the PHP package's `Keyring::attempt()`.
//! Either way it runs what the password and passkeys run: the rate limits,
//! the pipeline with the application's own steps, risk and the policy,
//! which may still ask for a second factor on the challenge page. It
//! dispatches the same events, so the security log and the security emails
//! have it too.
//!
//! Users add their own with [`PrimaryFactor::enrollable`], given something
//! that [`Enrolls`](crate::second::Enrolls), as a second factor of the
//! application's own takes it: see [`second`](crate::second).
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
//! # async fn redeem(_token: &str) -> laravel::Result<Option<User>> { Ok(None) }
//! use laravel::http::Request;
//! use laravel_keyring::KeyringServiceProvider;
//! use laravel_keyring::primary::{Authenticator, Category, Identified, IdentifiesUsers, Input, PrimaryFactor};
//!
//! /// Signs in whoever a partner's one-time token names.
//! struct Partner;
//!
//! impl IdentifiesUsers<User> for Partner {
//!     async fn identify(&self, _request: &Request, input: &Input) -> laravel::Result<Option<Identified<User>>> {
//!         let token = input.get("token").and_then(|token| token.as_str()).unwrap_or_default();
//!
//!         // Takes as long whether or not the token names anyone.
//!         Ok(redeem(token).await?.map(Identified::new))
//!     }
//!
//!     // The proof is who `identify()` found.
//!     async fn verify(&self, _user: &User, _authenticator: &Authenticator, _request: &Request, _input: &Input) -> laravel::Result<bool> {
//!         Ok(true)
//!     }
//! }
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(
//!         KeyringServiceProvider::<Users>::new().primary_factor(
//!             PrimaryFactor::new("partner", "Partner", Partner)
//!                 .categories([Category::Knowledge])
//!                 .identified_by(["token"]),
//!         ),
//!     );
//! });
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use laravel::http::Request;
use serde_json::{Map, Value};

pub use crate::login::factor::Category;
use crate::login::{Categories, Factor};

/// A request's fields, as a primary factor gets them: the JSON body, or the
/// form.
pub type Input = Map<String, Value>;

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// What a first factor of the application's own does, as the PHP package's
/// `PrimaryFactor` and `DiscoverableFactor` methods: find who the request
/// is for, check their proof, and for one that signs in without a username,
/// give the browser what it needs to start.
pub trait IdentifiesUsers<U>: Send + Sync + 'static {
    /// Check the fields a sign in sent are there and well formed, failing
    /// with Laravel for Rust's `InvalidInput`, as the PHP package's
    /// `identificationRules()` and `rules()` are checked. Keyring calls it
    /// before anything else, the rate limits included, so a missing field
    /// gets the same answer whether or not the account is refused without
    /// saying so. Nothing by default. A test that decides the factor's
    /// checks (`testing::fake`, with the `testing` feature) skips it, as
    /// the PHP package's fake skips the rules.
    fn validate(
        &self,
        request: &Request,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<()>> + Send {
        let _ = (request, input);

        std::future::ready(Ok(()))
    }

    /// Who the request is for, from what it sent, as the PHP package's
    /// `identify()`: `None` when it names nobody. Fields that are missing
    /// or malformed are for [`validate`](Self::validate), which runs first:
    /// a refusal from here may come after a rate limit has answered for it.
    ///
    /// Take the same time whether or not someone is found, so the answer
    /// doesn't say which accounts exist. Keyring turns away a user the
    /// application doesn't let sign in (or one whose address isn't verified
    /// yet, where registration hides who has an account), as if nobody was
    /// found, after calling [`stall`](Self::stall).
    fn identify(
        &self,
        request: &Request,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<Option<Identified<U>>>> + Send;

    /// Check the proof in the request, for the authenticator it's aimed at,
    /// as the PHP package's `verify()`. At sign in it's called straight after
    /// [`identify`](Self::identify) found the user, and for a factor that
    /// [`answers_challenges`](PrimaryFactor::answers_challenges), on the
    /// challenge and confirm pages too, where nothing was identified. A
    /// factor whose proof is who `identify()` found, such as a partner's
    /// token, returns `true` here.
    ///
    /// Anything single use has to be used up here, so two requests with
    /// the same proof can't both pass.
    fn verify(
        &self,
        user: &U,
        authenticator: &Authenticator,
        request: &Request,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// What the browser needs to start a sign in without a username, under
    /// `options` at `GET /login/{key}/options`, as the PHP package's
    /// `DiscoverableFactor::loginOptions()`. Keep what checking the answer
    /// needs in the session (`request.session()`). `None`, the default, for
    /// a factor that isn't discoverable: the route answers `404`.
    fn login_options(
        &self,
        request: &Request,
    ) -> impl Future<Output = laravel::Result<Option<Value>>> + Send {
        let _ = request;

        std::future::ready(Ok(None))
    }

    /// Spend the time [`verify`](Self::verify) would, as the PHP package's
    /// `stall()`: called in its place when Keyring turns away whoever
    /// [`identify`](Self::identify) found without looking at their proof,
    /// or a rate limit refuses without saying so. Nothing by default, which
    /// is right when checking a proof costs next to nothing. Keyring's
    /// timebox evens out the rest.
    fn stall(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// Who a [`IdentifiesUsers::identify`] found, and the authenticator the
/// request is aimed at: one with no row of its own, as the PHP package's
/// `Authenticator::virtual()`, unless it names one of the user's rows of
/// the factor.
#[derive(Debug, Clone)]
pub struct Identified<U> {
    pub user: U,
    /// The ID of one of the user's confirmed rows in
    /// `keyring_authenticators` of this factor, or `None` for none. A row
    /// that isn't theirs, isn't of this factor, or isn't confirmed is
    /// answered as nobody found.
    pub authenticator: Option<String>,
}

impl<U> Identified<U> {
    /// The user, with no row of the factor's own: the factor's
    /// [`default_name`](PrimaryFactor::new) names it.
    pub fn new(user: U) -> Self {
        Self {
            user,
            authenticator: None,
        }
    }

    /// The user, by one of their rows of the factor.
    pub fn by(user: U, authenticator: impl Into<String>) -> Self {
        Self {
            user,
            authenticator: Some(authenticator.into()),
        }
    }
}

/// The authenticator a proof is checked against, as
/// [`IdentifiesUsers::verify`] gets it.
#[derive(Clone)]
pub struct Authenticator {
    /// Its row's ID, or `None` for one with no row of its own.
    pub id: Option<String>,
    pub name: String,
    /// Its secret, decrypted, for a row that has one.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    /// The row's `credential_id`, if it has one.
    pub credential_id: Option<String>,
}

// By hand, so the secret never reaches a log through `{:?}`.
impl std::fmt::Debug for Authenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authenticator")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("meta", &"[redacted]")
            .field("credential_id", &self.credential_id)
            .finish()
    }
}

/// What [`Authenticator::consume`] hands its callback and writes back: the
/// parts of a row that something single use is kept in.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stored {
    /// Its secret, decrypted. Encrypted again as it's written.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
}

// By hand, so the secret never reaches a log through `{:?}`.
impl std::fmt::Debug for Stored {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Stored")
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("meta", &"[redacted]")
            .finish()
    }
}

impl Authenticator {
    /// Use up something single use on it, such as a code, as the PHP
    /// package's `Factor::consume()` does under a row lock: `spend` gets the
    /// row's secret and meta as they stand now, and returns them as they're
    /// to be stored, or `None` when the proof can't be used. `true` once
    /// it's spent, and the row is marked used. Two requests with the same
    /// proof can't both pass. `false` for one with no row of its own.
    pub async fn consume(
        &self,
        spend: impl FnOnce(Stored) -> Option<Stored> + Send,
    ) -> laravel::Result<bool> {
        let Some(id) = &self.id else {
            return Ok(false);
        };

        crate::login::authenticators::consume_row(id.clone(), |stored| {
            let crate::login::authenticators::Stored {
                secret,
                meta,
                public_key,
                sign_count,
            } = stored;
            let spent = spend(Stored { secret, meta })?;

            Some(crate::login::authenticators::Stored {
                secret: spent.secret,
                meta: spent.meta,
                public_key,
                sign_count,
            })
        })
        .await
    }
}

impl From<&crate::login::authenticators::Authenticator> for Authenticator {
    fn from(authenticator: &crate::login::authenticators::Authenticator) -> Self {
        Self {
            id: (!authenticator.is_virtual()).then(|| authenticator.id.clone()),
            name: authenticator.name.clone(),
            secret: authenticator.secret.clone(),
            meta: authenticator.meta.clone(),
            credential_id: authenticator.credential_id.clone(),
        }
    }
}

/// What a primary factor of the application's own is, as its key says
/// wherever it's read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    pub key: String,
    pub default_name: String,
    pub traits: Traits,
    /// The fields that name the user, the first of which refusals are
    /// reported on, as the PHP package's `identificationRules()` keys.
    pub identified_by: Vec<String>,
}

impl Settings {
    /// The field a refusal of a sign in is reported on, as the PHP
    /// package's `Context::errorKey()`: the first field that names the
    /// user, or the factor's own.
    pub(crate) fn field(&self) -> &str {
        self.identified_by
            .first()
            .map_or(self.traits.error_key, String::as_str)
    }

    /// Whether the user is named by the username, whose limits are then
    /// the name's and its account's, as the PHP package's
    /// `Throttle::identifiesByUsername()`.
    pub(crate) fn identifies_by(&self, username: &str) -> bool {
        self.identified_by.iter().any(|field| field == username)
    }
}

/// What a factor of the application's own says about it wherever only the
/// key is kept, a session's proofs among them: a primary factor's, or a
/// [second factor](crate::second)'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Traits {
    pub categories: Categories,
    pub answers_challenges: bool,
    pub phishing_resistant: bool,
    pub device_bound: bool,
    pub priority: i32,
    /// Kept for the process, so a factor's `error_key()` can be read as
    /// the crate's own are.
    pub error_key: &'static str,
    /// Whether users add their own, through its
    /// [`Enrolls`](crate::second::Enrolls).
    pub enrollable: bool,
    /// Whether a user may have more than one.
    pub multiple: bool,
}

impl Default for Traits {
    fn default() -> Self {
        Self {
            categories: Categories::of([Category::Possession]),
            answers_challenges: false,
            phishing_resistant: false,
            device_bound: false,
            priority: 50,
            error_key: "code",
            enrollable: false,
            multiple: true,
        }
    }
}

/// A first factor of the application's own, given to the provider with
/// [`primary_factor`](crate::KeyringServiceProvider::primary_factor), as
/// the PHP package's `PrimaryFactor` classes. It proves something the user
/// has, isn't phishing resistant, can't answer a challenge, has priority
/// 50 and reports refusals on `code`, unless it says otherwise.
pub struct PrimaryFactor<U> {
    pub(crate) settings: Settings,
    pub(crate) factor: Arc<dyn ErasedFactor<U>>,
    pub(crate) enrolls: Option<Arc<dyn crate::second::ErasedEnrolls<U>>>,
}

impl<U> Clone for PrimaryFactor<U> {
    fn clone(&self) -> Self {
        Self {
            settings: self.settings.clone(),
            factor: Arc::clone(&self.factor),
            enrolls: self.enrolls.clone(),
        }
    }
}

impl<U> std::fmt::Debug for PrimaryFactor<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrimaryFactor")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<U: Sync + 'static> PrimaryFactor<U> {
    /// A factor under `key`, as the routes name it (`/login/partner`),
    /// whose authenticators with no row of their own are called
    /// `default_name`, and that `factor` checks. The key is the factor's
    /// across the process: lowercase letters, digits and dashes, and none
    /// of the crate's own or a code factor's.
    pub fn new(
        key: impl Into<String>,
        default_name: impl Into<String>,
        factor: impl IdentifiesUsers<U>,
    ) -> Self {
        Self {
            settings: Settings {
                key: key.into(),
                default_name: default_name.into(),
                traits: Traits::default(),
                identified_by: Vec::new(),
            },
            factor: Arc::new(factor),
            enrolls: None,
        }
    }

    /// Users add their own, as the PHP package's `Enrollable`, at
    /// `POST /user/authenticators/{key}` and its `/confirm`, through
    /// `enrolls`: see [`second`](crate::second).
    #[must_use]
    pub fn enrollable(mut self, enrolls: impl crate::second::Enrolls<U>) -> Self {
        self.settings.traits.enrollable = true;
        self.enrolls = Some(Arc::new(enrolls));
        self
    }

    /// A user has at most one, and adding another replaces it, as the PHP
    /// package's `multiple()` returning `false`.
    #[must_use]
    pub fn one_per_user(mut self) -> Self {
        self.settings.traits.multiple = false;
        self
    }

    /// What its proofs prove, as the PHP package's `categories()`. Something
    /// the user is only counts beside something they have, as [`Category`]
    /// says. One that proves nothing stops the application booting.
    #[must_use]
    pub fn categories(mut self, categories: impl IntoIterator<Item = Category>) -> Self {
        self.settings.traits.categories = Categories::of(categories);
        self
    }

    /// Its proofs are bound to the site's origin, as a WebAuthn key's are:
    /// the PHP package's `phishingResistant()`.
    #[must_use]
    pub fn phishing_resistant(mut self) -> Self {
        self.settings.traits.phishing_resistant = true;
        self
    }

    /// Its secret can't leave the device it's on: the PHP package's
    /// `deviceBound()`.
    #[must_use]
    pub fn device_bound(mut self) -> Self {
        self.settings.traits.device_bound = true;
        self
    }

    /// [`IdentifiesUsers::verify`] checks a proof of its own, so the user's
    /// rows of this factor can also be offered, and answered, on the
    /// challenge and confirm pages, as the PHP package's
    /// `answersChallenges()` returning `true`. Leave it off for a factor
    /// whose proof is who `identify()` found, as single sign-on's is: that
    /// factor only ever starts a sign in.
    #[must_use]
    pub fn answers_challenges(mut self) -> Self {
        self.settings.traits.answers_challenges = true;
        self
    }

    /// Where it's offered among the user's factors, highest first, as the
    /// PHP package's `priority()`: 50 unless it says otherwise.
    #[must_use]
    pub fn priority(mut self, priority: i32) -> Self {
        self.settings.traits.priority = priority;
        self
    }

    /// The field a wrong answer on the challenge page is reported on, as
    /// the PHP package's `errorKey()`: `code` unless it says otherwise.
    #[must_use]
    pub fn error_key(mut self, field: &str) -> Self {
        self.settings.traits.error_key = leak(field);
        self
    }

    /// The fields that name the user, as the PHP package's
    /// `identificationRules()` keys: a refused sign in is reported on the
    /// first, or on [`error_key`](Self::error_key) when there are none.
    /// Among them, the username field (`KeyringConfig::username`) puts the
    /// sign in under the name's and its account's limits, as the password's
    /// are, rather than the address's alone.
    #[must_use]
    pub fn identified_by<S: Into<String>>(mut self, fields: impl IntoIterator<Item = S>) -> Self {
        self.settings.identified_by = fields.into_iter().map(Into::into).collect();
        self
    }
}

/// A field name, kept for the process. Each distinct one is kept once.
pub(crate) fn leak(field: &str) -> &'static str {
    static FIELDS: LazyLock<RwLock<BTreeMap<String, &'static str>>> =
        LazyLock::new(|| RwLock::new(BTreeMap::new()));

    let mut fields = FIELDS.write().unwrap_or_else(PoisonError::into_inner);

    fields
        .entry(field.to_owned())
        .or_insert_with(|| Box::leak(field.to_owned().into_boxed_str()))
}

pub(crate) trait ErasedFactor<U>: Send + Sync {
    fn validate<'a>(&'a self, request: &'a Request, input: &'a Input) -> Boxed<'a, ()>;
    fn identify<'a>(
        &'a self,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, Option<Identified<U>>>;
    fn verify<'a>(
        &'a self,
        user: &'a U,
        authenticator: &'a Authenticator,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, bool>;
    fn login_options<'a>(&'a self, request: &'a Request) -> Boxed<'a, Option<Value>>;
    fn stall(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

impl<U: Sync + 'static, T: IdentifiesUsers<U>> ErasedFactor<U> for T {
    fn validate<'a>(&'a self, request: &'a Request, input: &'a Input) -> Boxed<'a, ()> {
        Box::pin(IdentifiesUsers::validate(self, request, input))
    }

    fn identify<'a>(
        &'a self,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, Option<Identified<U>>> {
        Box::pin(IdentifiesUsers::identify(self, request, input))
    }

    fn verify<'a>(
        &'a self,
        user: &'a U,
        authenticator: &'a Authenticator,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, bool> {
        Box::pin(IdentifiesUsers::verify(
            self,
            user,
            authenticator,
            request,
            input,
        ))
    }

    fn login_options<'a>(&'a self, request: &'a Request) -> Boxed<'a, Option<Value>> {
        Box::pin(IdentifiesUsers::login_options(self, request))
    }

    fn stall(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(IdentifiesUsers::stall(self))
    }
}

/// The application's primary factors for the users `U`, as the provider was
/// given them.
pub(crate) struct PrimaryFactors<U>(pub(crate) Arc<Vec<PrimaryFactor<U>>>);

impl<U> Clone for PrimaryFactors<U> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<U> PrimaryFactors<U> {
    pub(crate) fn find(&self, key: &str) -> Option<&PrimaryFactor<U>> {
        self.0.iter().find(|factor| factor.settings.key == key)
    }
}

/// The application's primary factor with this key for the users `U`, if
/// it has one.
pub(crate) async fn find<U: 'static>(key: &str) -> laravel::Result<Option<PrimaryFactor<U>>> {
    let config = crate::http::config();

    if !config.registers(&Factor::from_key(key)) || !is_registered(key) {
        return Ok(None);
    }

    let factors = laravel::container::resolve::<PrimaryFactors<U>>().await?;

    Ok(factors.find(key).cloned())
}

/// How each application primary factor's key is classified, for the whole
/// process: what [`Factor::from_key`] reads to tell `partner` from a factor
/// it doesn't know, as the code factors' keys are.
static CLASSIFIED: LazyLock<RwLock<BTreeMap<String, Traits>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Whether a primary factor with this key is registered in the process.
pub(crate) fn is_registered(key: &str) -> bool {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(key)
}

/// How the primary factor with this key is classified, if one is
/// registered.
pub(crate) fn traits(key: &str) -> Option<Traits> {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(key)
        .copied()
}

/// The keys of every primary factor registered in the process, whose
/// failures in a row a password reset clears, as the account's sign-in
/// limits.
pub(crate) fn keys() -> Vec<String> {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .keys()
        .cloned()
        .collect()
}

/// Refuse a key a route can't name, or that's one of Keyring's own or
/// another factor's (`free` says which classifications of the key are its
/// own or nobody's), and a factor that proves nothing.
pub(crate) fn validate(settings: &Settings, free: impl Fn(&Factor) -> bool) -> laravel::Result<()> {
    let key = settings.key.as_str();

    if key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(laravel::Error::msg(format!(
            "A primary factor's key is lowercase letters, digits and dashes, as a route names it, \
             which [{key}] isn't."
        )));
    }

    if !free(&Factor::from_key(key)) || key == "challenge" {
        return Err(laravel::Error::msg(format!(
            "The factor [{key}] has the key of one of Keyring's own factors or routes, or of \
             another factor of the application's. Give it a key of its own."
        )));
    }

    if settings.traits.categories == Categories::default() {
        return Err(laravel::Error::msg(format!(
            "The [{key}] factor proves no category. Give it at least one, such as \
             Category::Possession."
        )));
    }

    Ok(())
}

/// Classify the application's primary factor for the process, once it's
/// checked: one that's refused, or whose key another registered with other
/// traits, is left out, and [`check_settings`] stops the application
/// booting with the reason.
pub(crate) fn register(settings: &Settings) -> laravel::Result<()> {
    validate(settings, |factor| {
        matches!(factor, Factor::Primary(_) | Factor::Other(_))
    })?;

    let mut classified = CLASSIFIED.write().unwrap_or_else(PoisonError::into_inner);
    let traits = *classified
        .entry(settings.key.clone())
        .or_insert(settings.traits);

    if traits == settings.traits {
        Ok(())
    } else {
        Err(laravel::Error::msg(format!(
            "The primary factor [{}] is registered twice in this process, differently. A \
             primary factor's key is the process's, so give each its own.",
            settings.key
        )))
    }
}

/// Check every primary factor as the application boots, as [`register`]
/// took it, given to the provider once.
pub(crate) fn check_settings<U>(factors: &[PrimaryFactor<U>]) -> laravel::Result<()> {
    for factor in factors {
        let settings = &factor.settings;

        register(settings)?;

        if factors
            .iter()
            .filter(|other| other.settings.key == settings.key)
            .count()
            > 1
        {
            return Err(laravel::Error::msg(format!(
                "The primary factor [{}] was given to the provider twice.",
                settings.key
            )));
        }
    }

    Ok(())
}

/// Register a primary factor's classification directly for DB-free unit tests.
#[cfg(test)]
pub(crate) fn register_traits_for_test(key: &str, traits: Traits) {
    CLASSIFIED
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.to_owned(), traits);
}
