//! Second factors of the application's own that aren't code factors, as
//! the PHP package's `Factor` classes of the application's own registered
//! with `Keyring::factors()`: a hardware token whose codes a server of the
//! application's checks, say. And adding them, as its `Enrollable`, for
//! these and for [first factors](crate::primary) of the application's own.
//!
//! An application gives the provider a [`SecondFactor`] with something that
//! [`ChecksProofs`]. It's then offered, and answered, on the challenge and
//! confirm pages (`POST /login/challenge/{key}` and `POST /confirm/{key}`),
//! inside the rate limits and the timebox, as Keyring's own second factors
//! are, and counts toward the policy and the assurance levels as its
//! categories say. Its authenticators are rows of `keyring_authenticators`
//! under its key, listed with the rest.
//!
//! With [`enrollable`](SecondFactor::enrollable), given something that
//! [`Enrolls`], users add their own at `POST /user/authenticators/{key}` and
//! its `/confirm`, under the same rules as any other factor: the password
//! where adding a factor takes it, the freeze, the recovery codes that come
//! with a first factor. A [`PrimaryFactor`](crate::primary::PrimaryFactor)
//! takes one the same way.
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
//! # async fn token_server_accepts(_serial: &str, _code: &str) -> bool { false }
//! use laravel::http::Request;
//! use laravel_keyring::KeyringServiceProvider;
//! use laravel_keyring::second::{
//!     Authenticator, ChecksProofs, Enrollment, Enrolls, Input, NewAuthenticator, SecondFactor,
//! };
//! use serde_json::{Map, Value, json};
//!
//! /// A hardware token, by its serial number.
//! struct HardwareToken;
//!
//! impl ChecksProofs<User> for HardwareToken {
//!     async fn verify(&self, _user: &User, token: &Authenticator, _request: &Request, input: &Input) -> laravel::Result<bool> {
//!         let code = input.get("code").and_then(Value::as_str).unwrap_or_default().to_owned();
//!         let serial = token.secret.clone().unwrap_or_default();
//!
//!         // Each code once: the row is locked while the server is asked, and
//!         // the code is kept as the last one used.
//!         let accepted = token_server_accepts(&serial, &code).await;
//!
//!         token
//!             .consume(|mut stored| {
//!                 let last = stored.meta.get("last_code").and_then(Value::as_str);
//!                 if !accepted || last == Some(code.as_str()) {
//!                     return None;
//!                 }
//!                 stored.meta.insert("last_code".into(), json!(code));
//!                 Some(stored)
//!             })
//!             .await
//!     }
//! }
//!
//! impl Enrolls<User> for HardwareToken {
//!     async fn begin(&self, _user: &User, _request: &Request, input: &Input) -> laravel::Result<Enrollment> {
//!         let serial = input.get("serial").and_then(Value::as_str).unwrap_or_default();
//!
//!         Ok(Enrollment::default().prop("serial", serial).state("serial", serial))
//!     }
//!
//!     async fn confirm(&self, _user: &User, state: &Map<String, Value>, _request: &Request, input: &Input) -> laravel::Result<Option<NewAuthenticator>> {
//!         let serial = state.get("serial").and_then(Value::as_str).unwrap_or_default();
//!         let code = input.get("code").and_then(Value::as_str).unwrap_or_default();
//!
//!         Ok(token_server_accepts(serial, code).await.then(|| NewAuthenticator {
//!             secret: Some(serial.to_owned()),
//!             ..NewAuthenticator::default()
//!         }))
//!     }
//! }
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(
//!         KeyringServiceProvider::<Users>::new().second_factor(
//!             SecondFactor::new("hardware-token", "Hardware token", HardwareToken)
//!                 .enrollable(HardwareToken),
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

pub use crate::codes::NewAuthenticator;
pub use crate::login::factor::Category;
use crate::login::{Categories, Factor};
pub use crate::primary::{Authenticator, Input, Stored};
use crate::primary::{Settings, Traits};

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// What a second factor of the application's own does, as the PHP
/// package's `Factor::verify()`: check the proof in the request.
pub trait ChecksProofs<U>: Send + Sync + 'static {
    /// Check the proof in the request for the authenticator it's aimed at,
    /// on the challenge and confirm pages, as the PHP package's `verify()`.
    /// Validate the fields here, failing with Laravel for Rust's `InvalidInput`,
    /// as the PHP package's `rules()` would: Keyring doesn't.
    ///
    /// Anything single use has to be used up here, with
    /// [`Authenticator::consume`], so two requests with the same proof can't
    /// both pass.
    fn verify(
        &self,
        user: &U,
        authenticator: &Authenticator,
        request: &Request,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// What the challenge and confirm pages need to answer it, under
    /// `challenge`, as the PHP package's `challenge()`. It's asked on every
    /// load of the page, so it must be safe to repeat. `None`, the default,
    /// for nothing, which is sent as an empty list, as the PHP package
    /// writes an empty array.
    fn challenge(
        &self,
        user: &U,
        authenticator: &Authenticator,
        request: &Request,
    ) -> impl Future<Output = laravel::Result<Option<Map<String, Value>>>> + Send {
        let _ = (user, authenticator, request);

        std::future::ready(Ok(None))
    }
}

/// Adding a factor of the application's own, as the PHP package's
/// `Enrollable`: always two steps. [`begin`](Self::begin) shows the user
/// what they need and keeps what checks it, and [`confirm`](Self::confirm)
/// proves it works. Nothing is stored until it's confirmed.
pub trait Enrolls<U>: Send + Sync + 'static {
    /// Begin adding one, as the PHP package's `beginEnrollment()`: the props
    /// the browser is answered with, under `enrollment`, and the state kept
    /// (encrypted) in the session for the confirm, for
    /// `KeyringConfig::enrollments`. Validate the fields here, failing with
    /// Laravel for Rust's `InvalidInput`.
    fn begin(
        &self,
        user: &U,
        request: &Request,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<Enrollment>> + Send;

    /// Check the proof that it works, as the PHP package's
    /// `confirmEnrollment()`: the authenticator to save, or `None` when the
    /// proof is wrong, which is answered as any wrong proof is. Keyring
    /// counts the new one as verified in this session, so return one only
    /// when the proof shows it works. `state` is what [`begin`](Self::begin)
    /// kept. Validate the fields here, failing with `InvalidInput`: Keyring
    /// only checks the optional `name`.
    fn confirm(
        &self,
        user: &U,
        state: &Map<String, Value>,
        request: &Request,
        input: &Input,
    ) -> impl Future<Output = laravel::Result<Option<NewAuthenticator>>> + Send;
}

/// What [`Enrolls::begin`] gives, as the PHP package's `Enrollment::make()`:
/// the props the browser sees and the state kept to check the confirm.
#[derive(Clone, Default)]
pub struct Enrollment {
    pub props: Map<String, Value>,
    /// Kept encrypted in the session. Keys starting `keyring.` are
    /// Keyring's own.
    pub state: Map<String, Value>,
}

// By hand, so the state, which may hold a secret, never reaches a log.
impl std::fmt::Debug for Enrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Enrollment")
            .field("props", &self.props)
            .field("state", &"[redacted]")
            .finish()
    }
}

impl Enrollment {
    /// With a prop for the browser.
    #[must_use]
    pub fn prop(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.props.insert(key.into(), value.into());
        self
    }

    /// With something kept for the confirm.
    #[must_use]
    pub fn state(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.state.insert(key.into(), value.into());
        self
    }
}

pub(crate) trait ErasedChecks<U>: Send + Sync {
    fn verify<'a>(
        &'a self,
        user: &'a U,
        authenticator: &'a Authenticator,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, bool>;
    fn challenge<'a>(
        &'a self,
        user: &'a U,
        authenticator: &'a Authenticator,
        request: &'a Request,
    ) -> Boxed<'a, Option<Map<String, Value>>>;
}

impl<U: Sync + 'static, T: ChecksProofs<U>> ErasedChecks<U> for T {
    fn challenge<'a>(
        &'a self,
        user: &'a U,
        authenticator: &'a Authenticator,
        request: &'a Request,
    ) -> Boxed<'a, Option<Map<String, Value>>> {
        Box::pin(ChecksProofs::challenge(self, user, authenticator, request))
    }

    fn verify<'a>(
        &'a self,
        user: &'a U,
        authenticator: &'a Authenticator,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, bool> {
        Box::pin(ChecksProofs::verify(
            self,
            user,
            authenticator,
            request,
            input,
        ))
    }
}

pub(crate) trait ErasedEnrolls<U>: Send + Sync {
    fn begin<'a>(
        &'a self,
        user: &'a U,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, Enrollment>;
    fn confirm<'a>(
        &'a self,
        user: &'a U,
        state: &'a Map<String, Value>,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, Option<NewAuthenticator>>;
}

impl<U: Sync + 'static, T: Enrolls<U>> ErasedEnrolls<U> for T {
    fn begin<'a>(
        &'a self,
        user: &'a U,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, Enrollment> {
        Box::pin(Enrolls::begin(self, user, request, input))
    }

    fn confirm<'a>(
        &'a self,
        user: &'a U,
        state: &'a Map<String, Value>,
        request: &'a Request,
        input: &'a Input,
    ) -> Boxed<'a, Option<NewAuthenticator>> {
        Box::pin(Enrolls::confirm(self, user, state, request, input))
    }
}

/// A second factor of the application's own, given to the provider with
/// [`second_factor`](crate::KeyringServiceProvider::second_factor), as the
/// PHP package's `Factor` classes of the application's own. It proves
/// something the user has, isn't phishing resistant or device bound, has
/// priority 50, reports refusals on `code`, and isn't added by users,
/// unless it says otherwise.
pub struct SecondFactor<U> {
    pub(crate) settings: Settings,
    pub(crate) factor: Arc<dyn ErasedChecks<U>>,
    pub(crate) enrolls: Option<Arc<dyn ErasedEnrolls<U>>>,
}

impl<U> Clone for SecondFactor<U> {
    fn clone(&self) -> Self {
        Self {
            settings: self.settings.clone(),
            factor: Arc::clone(&self.factor),
            enrolls: self.enrolls.clone(),
        }
    }
}

impl<U> std::fmt::Debug for SecondFactor<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecondFactor")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<U: Sync + 'static> SecondFactor<U> {
    /// A factor under `key`, as the routes name it
    /// (`/login/challenge/hardware-token`), whose new authenticators are
    /// called `default_name` unless the user names them, and that `factor`
    /// checks. The key is the factor's across the process: lowercase
    /// letters, digits and dashes, and none of the crate's own or another
    /// factor's of the application's.
    pub fn new(
        key: impl Into<String>,
        default_name: impl Into<String>,
        factor: impl ChecksProofs<U>,
    ) -> Self {
        Self {
            settings: Settings {
                key: key.into(),
                default_name: default_name.into(),
                traits: Traits {
                    answers_challenges: true,
                    ..Traits::default()
                },
                identified_by: Vec::new(),
            },
            factor: Arc::new(factor),
            enrolls: None,
        }
    }

    /// What its proofs prove, as the PHP package's `categories()`. Something
    /// the user is only counts beside something they have, as [`Category`]
    /// says. One that proves nothing stops the application booting.
    #[must_use]
    pub fn categories(mut self, categories: impl IntoIterator<Item = Category>) -> Self {
        self.settings.traits.categories = Categories::of(categories);
        self
    }

    /// Its proofs are bound to the site's origin: the PHP package's
    /// `phishingResistant()`.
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

    /// Where it's offered among the user's factors, highest first, as the
    /// PHP package's `priority()`: 50 unless it says otherwise.
    #[must_use]
    pub fn priority(mut self, priority: i32) -> Self {
        self.settings.traits.priority = priority;
        self
    }

    /// The field a wrong answer is reported on, as the PHP package's
    /// `errorKey()`: `code` unless it says otherwise.
    #[must_use]
    pub fn error_key(mut self, field: &str) -> Self {
        self.settings.traits.error_key = crate::primary::leak(field);
        self
    }

    /// Users add their own, as the PHP package's `Enrollable`, through
    /// `enrolls`.
    #[must_use]
    pub fn enrollable(mut self, enrolls: impl Enrolls<U>) -> Self {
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
}

/// The application's second factors for the users `U`, as the provider was
/// given them.
pub(crate) struct SecondFactors<U>(pub(crate) Arc<Vec<SecondFactor<U>>>);

impl<U> Clone for SecondFactors<U> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// The application's second factor with this key for the users `U`, if it
/// has one.
pub(crate) async fn find<U: 'static>(key: &str) -> laravel::Result<Option<SecondFactor<U>>> {
    let config = crate::http::config();

    if !config.registers(&Factor::from_key(key)) || !is_registered(key) {
        return Ok(None);
    }

    let factors = laravel::container::resolve::<SecondFactors<U>>().await?;

    Ok(factors
        .0
        .iter()
        .find(|factor| factor.settings.key == key)
        .cloned())
}

/// Check the proof for a factor of the application's own, a second factor
/// or a first factor that answers challenges, as the challenge and confirm
/// pages run it. `false` for one that's gone, or a first factor whose proof
/// is who it identified.
pub(crate) async fn verify<U: Sync + 'static>(
    factor: &Factor,
    user: &U,
    authenticator: &Authenticator,
    request: &Request,
    input: &Input,
) -> laravel::Result<bool> {
    match factor {
        Factor::Primary(key) if factor.answers_challenges() => {
            match crate::primary::find::<U>(key).await? {
                Some(registered) => {
                    registered
                        .factor
                        .verify(user, authenticator, request, input)
                        .await
                }
                None => Ok(false),
            }
        }
        Factor::Second(key) => match find::<U>(key).await? {
            Some(registered) => {
                registered
                    .factor
                    .verify(user, authenticator, request, input)
                    .await
            }
            None => Ok(false),
        },
        _ => Ok(false),
    }
}

/// What a second factor of the application's own gives the challenge page,
/// if the factor is one and gives anything.
pub(crate) async fn challenge<U: Sync + 'static>(
    factor: &Factor,
    user: &U,
    authenticator: &Authenticator,
    request: &Request,
) -> laravel::Result<Option<Map<String, Value>>> {
    let Factor::Second(key) = factor else {
        return Ok(None);
    };

    match find::<U>(key).await? {
        Some(registered) => {
            registered
                .factor
                .challenge(user, authenticator, request)
                .await
        }
        None => Ok(None),
    }
}

/// How a factor of the application's own is added, with its default name,
/// if users may add it.
pub(crate) async fn enrolls<U: 'static>(
    factor: &Factor,
) -> laravel::Result<Option<(Arc<dyn ErasedEnrolls<U>>, String)>> {
    Ok(match factor {
        Factor::Primary(key) => crate::primary::find::<U>(key)
            .await?
            .and_then(|registered| {
                registered
                    .enrolls
                    .map(|enrolls| (enrolls, registered.settings.default_name))
            }),
        Factor::Second(key) => find::<U>(key).await?.and_then(|registered| {
            registered
                .enrolls
                .map(|enrolls| (enrolls, registered.settings.default_name))
        }),
        _ => None,
    })
}

/// Whether users may add the factor of the application's own themselves.
pub(crate) fn enrollable(factor: &Factor) -> bool {
    match factor {
        Factor::Primary(key) => crate::primary::traits(key).is_some_and(|traits| traits.enrollable),
        Factor::Second(key) => traits(key).is_some_and(|traits| traits.enrollable),
        _ => false,
    }
}

/// How each application second factor's key is classified, for the whole
/// process, as the primary factors' are.
static CLASSIFIED: LazyLock<RwLock<BTreeMap<String, Traits>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Whether a second factor with this key is registered in the process.
pub(crate) fn is_registered(key: &str) -> bool {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(key)
}

/// How the second factor with this key is classified, if one is registered.
pub(crate) fn traits(key: &str) -> Option<Traits> {
    CLASSIFIED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(key)
        .copied()
}

/// Classify the application's second factor for the process, once it's
/// checked: one that's refused, or whose key another registered with other
/// traits, is left out, and [`check_settings`] stops the application
/// booting with the reason.
pub(crate) fn register(settings: &Settings) -> laravel::Result<()> {
    crate::primary::validate(settings, |factor| {
        matches!(factor, Factor::Second(_) | Factor::Other(_))
    })?;

    let mut classified = CLASSIFIED.write().unwrap_or_else(PoisonError::into_inner);
    let traits = *classified
        .entry(settings.key.clone())
        .or_insert(settings.traits);

    if traits == settings.traits {
        Ok(())
    } else {
        Err(laravel::Error::msg(format!(
            "The second factor [{}] is registered twice in this process, differently. A factor's \
             key is the process's, so give each its own.",
            settings.key
        )))
    }
}

/// Check every second factor as the application boots, as [`register`]
/// took it, given to the provider once.
pub(crate) fn check_settings<U>(factors: &[SecondFactor<U>]) -> laravel::Result<()> {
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
                "The second factor [{}] was given to the provider twice.",
                settings.key
            )));
        }
    }

    Ok(())
}
