//! Single sign-on, the PHP package's `Keyring\Sso`: signing in with an
//! identity provider, linking an account there to a user, and confirming a
//! step-up by signing in there again.
//!
//! The providers are in [`SsoConfig::providers`], each with one of the
//! drivers the PHP package ships: any OpenID Connect provider found through
//! discovery ([`Driver::Oidc`]), Google, Microsoft, GitHub's OAuth 2.0
//! API and Sign in with Apple ([`Apple`]), or a driver of the application's own, an [`IdentityProvider`]
//! registered with [`SsoConfig::extend`], usually built on the pieces
//! Keyring's own are: [`OAuth2`], or [`Oidc`] and [`OpenIdConnect`]. Turn
//! the factor on with
//! `features.sso`:
//!
//! ```no_run
//! # fn configure() -> laravel::foundation::ApplicationBuilder {
//! use laravel_keyring::KeyringConfig;
//! use laravel_keyring::sso::SsoProvider;
//!
//! laravel::Application::configure().with_config(|config, env| {
//!     let keyring = config.section_mut::<KeyringConfig>();
//!     keyring.features.sso = true;
//!     keyring.sso.providers.push(SsoProvider::google(
//!         "google",
//!         env.get::<String>("GOOGLE_CLIENT_ID").unwrap_or_default(),
//!         env.get::<String>("GOOGLE_CLIENT_SECRET"),
//!     ));
//! })
//! # }
//! ```
//!
//! Each sign in is an [`AuthorizationRequest`] kept in the session until
//! the provider sends the user back: its state ties the callback to this
//! browser, its nonce ties the ID token to this request, and its PKCE
//! verifier makes the code worth nothing to anyone else. The ID token is
//! only believed once it's signed by one of the provider's published keys
//! (cached for `cache_for`), from its issuer, for this app, current, and
//! carrying the nonce.
//!
//! [`start`] and [`complete`] send a user to a provider and take them back
//! at the application's own routes, for a purpose of its own.

mod apple;
pub mod bindings;
mod config;
pub(crate) mod driver;
pub(crate) mod flow;
mod metadata;
pub mod notifications;
mod oauth2;
pub mod oidc;
mod providers;
mod request;
pub mod revocation;
mod token;

use std::fmt;

use laravel::db;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use self::apple::Apple;
pub use self::config::{AppleKey, Driver, SsoConfig, SsoProvider};
pub use self::driver::IdentityProvider;
pub(crate) use self::driver::Provider;
pub use self::metadata::{http, is_inward, is_local, is_secure, same_host};
pub use self::notifications::ProviderNotification;
pub use self::oauth2::{AUTH_METHODS, OAuth2, RESERVED, Tokens, printable};
pub use self::oidc::{Oidc, OpenIdConnect};
pub use self::providers::{GitHub, Google, Microsoft};
pub use self::request::AuthorizationRequest;
pub(crate) use self::request::pending;
use crate::config::KeyringConfig;

/// What a sign in through a provider is for, as the PHP package's
/// `SingleSignOn::LOGIN`, `LINK` and `CONFIRM`.
pub const LOGIN: &str = "login";
pub const LINK: &str = "link";
pub const CONFIRM: &str = "confirm";

/// Seconds the provider's clock and this server's may disagree by, as the
/// PHP package's `OidcProvider::LEEWAY`.
pub const LEEWAY: i64 = 60;

/// How much a sign in or a confirm through a provider counts toward a fresh
/// verification, as the PHP package's `SsoFreshness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsoFreshness {
    /// The provider says when the user signed in there (`auth_time`), and
    /// can be asked to have them sign in again (`max_age=0`,
    /// `prompt=login`). A sign in counts from its `auth_time`, never when it
    /// has none, and a confirm asks for a new sign in.
    Reauthenticate,
    /// A sign in, and a confirm, count as proved when the user comes back,
    /// however old their session there is.
    RoundTrip,
    /// A sign in never counts as fresh, and nor does a confirm, which
    /// counts toward the session's level alone.
    Never,
}

impl SsoFreshness {
    /// The one that counts for least: never over reauthenticate over a
    /// round trip. A provider that isn't known (`None`) loosens nothing, and
    /// with none known at all, nothing counts.
    pub fn strictest(modes: &[Option<Self>]) -> Self {
        let known: Vec<Self> = modes.iter().flatten().copied().collect();

        if known.is_empty() || known.contains(&Self::Never) {
            Self::Never
        } else if known.contains(&Self::Reauthenticate) {
            Self::Reauthenticate
        } else {
            Self::RoundTrip
        }
    }
}

/// Why a sign in through a provider didn't come back with someone, as the
/// PHP package's `SsoFailure`. Only `Denied` is the user's own doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoFailure {
    /// The user declined, or closed the consent page (`access_denied`).
    Denied,
    /// The callback's state is missing, unknown, used, expired, or was
    /// started for another provider.
    InvalidState,
    /// The provider answered the callback with an error of its own.
    ProviderError,
    /// The callback isn't one the provider would send: no code, or an
    /// `iss` that isn't the provider's (RFC 9207).
    InvalidResponse,
    /// The code couldn't be exchanged for tokens.
    ExchangeFailed,
    /// The ID token failed a check: its signature, issuer, audience, times
    /// or nonce.
    InvalidToken,
    /// The provider's metadata, keys or user API couldn't be read.
    Unavailable,
    /// Asked to have the user sign in again (`max_age`), the provider didn't
    /// say they had.
    StaleAuthentication,
}

impl SsoFailure {
    pub fn key(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::InvalidState => "invalid_state",
            Self::ProviderError => "provider_error",
            Self::InvalidResponse => "invalid_response",
            Self::ExchangeFailed => "exchange_failed",
            Self::InvalidToken => "invalid_token",
            Self::Unavailable => "unavailable",
            Self::StaleAuthentication => "stale_authentication",
        }
    }
}

/// A sign in through a provider that failed, as the PHP package's
/// `SsoFailed`. The message says which check failed and never carries a
/// code, token or secret, so it's safe to log.
#[derive(Debug, Clone)]
pub struct SsoFailed {
    pub reason: SsoFailure,
    message: String,
}

impl SsoFailed {
    /// A failure for this reason, saying which check failed. Never put a
    /// code, token or secret in it.
    pub fn because(reason: SsoFailure, detail: impl fmt::Display) -> Self {
        Self {
            reason,
            message: format!("Single sign-on failed ({}): {detail}", reason.key()),
        }
    }

    /// Whether it's a failure users bring about every day: they said no at
    /// the provider, or came back with a state that's spent, expired, or
    /// another browser's. Keyring reports every other one.
    pub fn expected(&self) -> bool {
        matches!(self.reason, SsoFailure::Denied | SsoFailure::InvalidState)
    }
}

impl fmt::Display for SsoFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SsoFailed {}

/// Why [`link_new_account`] refused, found on its error with
/// `downcast_ref::<LinkRefused>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkRefused {
    /// The user isn't new: they have a password, a stored authenticator, a
    /// session record or a device.
    NotNew,
    /// Someone already linked the account at this provider.
    Taken { provider: String },
}

impl fmt::Display for LinkRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNew => formatter.write_str(
                "Keyring only links a provider's account to a user with no sign-in method yet. \
                 Link it from the user's settings instead.",
            ),
            Self::Taken { provider } => {
                write!(formatter, "That account at [{provider}] is linked already.")
            }
        }
    }
}

impl std::error::Error for LinkRefused {}

/// Who an identity provider says signed in, once everything it sent has
/// been checked, as the PHP package's `Identity`. The issuer and subject
/// together name the account at the provider, and are the only pair that
/// does. `email_verified` is only true when the provider vouches for the
/// address itself.
#[derive(Clone)]
pub struct Identity {
    /// The request its state named, already taken from the session.
    pub request: AuthorizationRequest,
    pub provider: String,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    /// When the user signed in at the provider, where it says.
    pub auth_time: Option<i64>,
    /// How the provider says the user authenticated (RFC 8176).
    pub amr: Vec<String>,
    pub acr: Option<String>,
    /// Everything the provider sent about the user, as it sent it.
    pub claims: Map<String, Value>,
    /// The token endpoint's refresh token, which Keyring keeps on the link,
    /// encrypted, for a provider that [revokes](IdentityProvider::revokes)
    /// one. Never in a log, an event that's queued, or a response.
    pub refresh_token: Option<String>,
}

impl Identity {
    /// Who signed in, for a driver of the application's own to return
    /// from [`IdentityProvider::identify`]: the request it was given, its
    /// name, and the issuer and subject that name the account there, with
    /// nothing else said. Set the other fields as the provider says them.
    /// Keyring puts the provider's name and the request it took from the
    /// session on it whatever it says, and refuses one without an issuer
    /// or a subject.
    pub fn new(
        request: &AuthorizationRequest,
        provider: impl Into<String>,
        issuer: impl Into<String>,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            request: request.clone(),
            provider: provider.into(),
            issuer: issuer.into(),
            subject: subject.into(),
            email: None,
            email_verified: false,
            name: None,
            auth_time: None,
            amr: Vec::new(),
            acr: None,
            claims: Map::new(),
            refresh_token: None,
        }
    }

    /// The identity with its request's secrets left out, and the ID
    /// token's own `nonce`, `at_hash` and `c_hash` and the refresh token,
    /// as the PHP package's `withoutSecrets()`.
    #[must_use]
    pub fn without_secrets(&self) -> Self {
        let mut claims = self.claims.clone();

        for claim in ["nonce", "at_hash", "c_hash"] {
            claims.remove(claim);
        }

        Self {
            request: self.request.without_secrets(),
            claims,
            refresh_token: None,
            ..self.clone()
        }
    }
}

// By hand, so the request's secrets never reach a log.
impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("request", &self.request)
            .field("provider", &self.provider)
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("auth_time", &self.auth_time)
            .finish_non_exhaustive()
    }
}

/// What names the account at the provider among every authenticator's
/// credential ID, as the PHP package's `SingleSignOn::credentialId()`: its
/// issuer and subject, hashed to a fixed length no WebAuthn credential ID
/// takes.
pub fn credential_id(issuer: &str, subject: &str) -> String {
    use sha2::{Digest, Sha256};

    format!(
        "sso:{}",
        hex::encode(Sha256::digest(format!("{issuer}\0{subject}").as_bytes()))
    )
}

/// What else [`start`] sends a user to a provider with, as the PHP
/// package's `Sso::start()` takes it.
#[derive(Debug, Clone, Default)]
pub struct StartOptions {
    /// Anything the application wants back with the identity, in its
    /// request's `data`. It stays on the server, never in the URL.
    pub data: Map<String, Value>,
    /// The user has to have signed in at the provider no more than this
    /// many seconds before they were sent there, and `0` has them sign in
    /// again there and then. Only a provider that can reauthenticate can be
    /// asked: any other, or a negative one, is an error.
    pub max_age: Option<i64>,
    /// The account they should sign in with, for an OpenID Connect
    /// provider, as `login_hint`.
    pub login_hint: Option<String>,
}

/// Start signing in with a provider for a purpose of the application's
/// own, as the PHP package's `Keyring::sso()->start()`: the URL to send the
/// user to. The request is kept in the session, and `redirect_uri`, which
/// has to be registered with the provider exactly as it's given here, is
/// where it sends them back to, a route of the application's own that
/// calls [`complete`]. The purpose and `data` come back with the identity.
///
/// Its purpose can't be `login`, `link` or `confirm`, which are Keyring's
/// own: that's an error here. Keyring's callback
/// (`/auth/{provider}/callback`) spends a request with any other purpose
/// and answers `404`, so the application's requests only finish at its own
/// routes. Don't put those under `/auth/{provider}/`, and build their URL
/// with [`redirect_uri`], from `APP_URL`, never the request's host.
///
/// A provider that isn't configured is a `404`, and one whose metadata
/// can't be read fails with [`SsoFailed`], leaving nothing in the session.
/// One that posts the callback back ([`posts_back`]), such as Apple, is an
/// error here: start it with [`start_with_cookie`], which gives the cookie
/// that ties the `POST` to the browser too.
///
/// ```no_run
/// use laravel::auth::Auth;
/// use laravel::http::{IntoResponse, Redirect, Request, Response};
/// use laravel::session::Session;
/// use laravel::validation::InvalidInput;
/// use laravel_keyring::http::wants_json;
/// use laravel_keyring::sign_in::{self, SignInWith, Verified};
/// use laravel_keyring::sso::{self, StartOptions};
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # async fn create_user(_: &sso::Identity) -> laravel::Result<User> { Ok(User) }
/// # async fn delete_user(_: &User) -> laravel::Result<()> { Ok(()) }
///
/// async fn sign_up_with_google(session: Session) -> laravel::Result<Response> {
///     let url = sso::start(
///         &session,
///         "google",
///         "sign-up",
///         &sso::redirect_uri("/sign-up/google/callback"),
///         StartOptions::default(),
///     )
///     .await?;
///
///     Ok(Redirect::to(url).into_response())
/// }
///
/// async fn sign_up_callback(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
///     let identity = sso::complete(&session, &request, "google").await?;
///
///     if identity.request.purpose != "sign-up" {
///         return Err(laravel::abort(404));
///     }
///
///     // Someone who signed up already: an ordinary sign in.
///     if sso::linked(&identity).await?.is_some() {
///         let signed_in = sign_in::attempt(&auth, &session, &request, SignInWith::Sso { identity, remember: false }).await;
///
///         return to_login(&request, signed_in);
///     }
///
///     // Only once the address is one the provider vouches for, and nobody
///     // has it: see the sign-up docs.
///     // A user this request inserted, never one it found.
///     let user = create_user(&identity).await?;
///
///     // A refused link takes the new user with it. A user who isn't new
///     // existed before, so they stay.
///     let link = match sso::link_new_account(&user, &identity).await {
///         Ok(link) => link,
///         Err(error) if matches!(error.downcast_ref(), Some(sso::LinkRefused::NotNew)) => return Err(error),
///         Err(error) => {
///             // Yours: delete the row, then call laravel_keyring::user_deleted().
///             delete_user(&user).await?;
///
///             return Err(error);
///         }
///     };
///     let signed_in = sign_in::as_user(&auth, &session, &request, &user, &[Verified::authenticator(link)], false).await;
///
///     to_login(&request, signed_in.map(|_| Redirect::to("/settings/security").into_response()))
/// }
///
/// // A refusal goes to the login page with its errors, as Keyring's own
/// // callback sends it: back would be the provider.
/// fn to_login(request: &Request, answer: laravel::Result<Response>) -> laravel::Result<Response> {
///     match answer {
///         Err(error) if !wants_json(request) => match error.downcast_ref::<InvalidInput>() {
///             Some(errors) => Ok(Redirect::to("/login").with_errors(errors).into_response()),
///             None => Err(error),
///         },
///         answer => answer,
///     }
/// }
/// ```
pub async fn start(
    session: &laravel::session::Session,
    provider: &str,
    purpose: &str,
    redirect_uri: &str,
    options: StartOptions,
) -> laravel::Result<String> {
    applications_own(purpose)?;

    if posts_back(provider)? {
        return Err(laravel::Error::msg(format!(
            "Identity provider [{provider}] sends the user back with a POST, which needs a \
             cookie of its own: start it with sso::start_with_cookie(), and give the browser \
             the cookie with the response that sends it there."
        )));
    }

    Ok(
        start_with_cookie(session, provider, purpose, redirect_uri, options)
            .await?
            .0,
    )
}

/// As [`start`], for any provider, with the cookie a provider that posts
/// the callback back ([`posts_back`]) has the browser hold, as the PHP
/// package's `Keyring::sso()->start()` queues it: attach it to the response
/// that sends the browser to the URL (`cookie.attach(response)`). The
/// cookie is `None` for every other provider. Laravel for Rust has no queue
/// of cookies for the next response that Keyring can reach without the
/// request, so it's given back here, and as a [`bindings::BindingCookie`]
/// rather than a framework cookie, which would get `session.domain`.
///
/// The provider then posts to the redirect URI. Take that `POST` with
/// [`hold`], at a route of the same path outside the session and the CSRF
/// check, and send the browser on with a `303`; [`complete`] at the `GET`
/// route finishes it.
///
/// # Errors
///
/// As [`start`].
pub async fn start_with_cookie(
    session: &laravel::session::Session,
    provider: &str,
    purpose: &str,
    redirect_uri: &str,
    options: StartOptions,
) -> laravel::Result<(String, Option<bindings::BindingCookie>)> {
    applications_own(purpose)?;

    let config = crate::config::current();

    flow::start(
        session,
        &config,
        provider,
        purpose,
        redirect_uri,
        options.data,
        options.max_age,
        options.login_hint,
    )
    .await
}

/// Keyring's own callback finishes `login`, `link` and `confirm`, under its
/// own rules, so the application starts its own with another purpose.
fn applications_own(purpose: &str) -> laravel::Result<()> {
    if [LOGIN, LINK, CONFIRM].contains(&purpose) {
        return Err(laravel::Error::msg(format!(
            "The purpose [{purpose}] is Keyring's own. Start a sign in for one of the \
             application's own with another purpose, such as sign-up."
        )));
    }

    Ok(())
}

/// Whether the provider sends the user back with a `POST` from its own site
/// (`response_mode=form_post`), as Apple does, rather than a `GET`, as the
/// PHP package's `Keyring::sso()->postsBack()`.
///
/// # Errors
///
/// As [`provider()`].
pub fn posts_back(name: &str) -> laravel::Result<bool> {
    let config = crate::config::current();

    match self::provider_of(&config, name)? {
        Some(provider) => Ok(provider.posts_back()),
        None => Err(laravel::abort(404)),
    }
}

/// Take a callback the provider posted back, for the browser that started
/// the sign in, as the PHP package's `Keyring::sso()->hold()`: the URL to
/// send the browser on to with a `303`, the callback's with a one-time key,
/// which [`complete`] then finishes with as it would a callback in the
/// query string. A `POST` without the cookie the sign in was started with
/// is sent on to the callback's URL with nothing, and fails there.
///
/// Run it without the session and the CSRF check: a session cookie sent
/// back with the `POST` would replace the browser's, and the provider's
/// site can't send the token. See [`bindings`].
///
/// # Errors
///
/// As [`provider()`], and an error for a provider that sends the user back
/// with a `GET`.
pub async fn hold(request: &laravel::http::Request, name: &str) -> laravel::Result<String> {
    if !posts_back(name)? {
        return Err(laravel::Error::msg(format!(
            "Identity provider [{name}] sends the user back with a GET, not a POST."
        )));
    }

    let posted = request.parse::<Map<String, Value>>().unwrap_or_default();

    Ok(
        bindings::hold(&posted, |cookie| request.cookie(cookie), name)
            .await?
            .unwrap_or_else(|| request.url()),
    )
}

/// Who the provider sent back, from its callback to a redirect URI the
/// application gave [`start`], as the PHP package's
/// `Keyring::sso()->complete()`. For a provider that posts back, that's
/// the `GET` [`hold`] sent the browser on to, and what was posted is read
/// for its one-time key, once. The request its state names is taken from
/// the session first, so it's spent whether or not the rest succeeds, and
/// it has to have been started for this provider. One started with a
/// `max_age` has to come back with an `auth_time` within it of when the
/// user was sent there, give or take [`LEEWAY`], and not in the future.
///
/// Every check Keyring makes of what the provider sent has been made. It
/// fails with [`SsoFailed`] (inside the error: `downcast_ref`), and a
/// request Keyring itself started (`login`, `link` or `confirm`) comes back
/// with its purpose like any other, so check the purpose is the
/// application's own.
pub async fn complete(
    session: &laravel::session::Session,
    request: &laravel::http::Request,
    provider: &str,
) -> laravel::Result<Identity> {
    let config = crate::config::current();
    let query = flow::received(request, session, &config, provider).await?;

    flow::complete(session, &config, &query, provider).await
}

/// A provider as it's configured and built, as the PHP package's
/// `Keyring::sso()->provider()` gives one: its name, what its button says,
/// whether it can be asked for a new sign in, and how much a sign in through
/// it counts toward a fresh verification (its config's `freshness`, with
/// the driver's as the default). Send a user there with [`start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredProvider {
    pub name: String,
    pub label: String,
    pub supports_reauthentication: bool,
    pub freshness: SsoFreshness,
}

impl ConfiguredProvider {
    fn of(provider: &Provider) -> Self {
        Self {
            name: provider.name().to_owned(),
            label: provider.label(),
            supports_reauthentication: provider.supports_reauthentication(),
            freshness: provider.freshness(),
        }
    }
}

/// Whether a provider is configured under the name, as the PHP package's
/// `Keyring::sso()->has()`, without building it.
pub fn has(name: &str) -> bool {
    crate::config::current()
        .sso
        .providers
        .iter()
        .any(|provider| provider.name == name)
}

/// The name of every configured provider, in the config's order, without
/// building any of them, as the PHP package's `Keyring::sso()->names()`.
pub fn names() -> Vec<String> {
    crate::config::current()
        .sso
        .providers
        .iter()
        .map(|provider| provider.name.clone())
        .collect()
}

/// The provider configured under the name, built and checked, as the PHP
/// package's `Keyring::sso()->provider()`.
///
/// # Errors
///
/// A `404` for a name that isn't configured, where the PHP package throws
/// `UnknownSsoProvider`, and the reason for one that can't be built (an
/// empty `client_id`, say, or a driver of the application's own reporting
/// another name).
pub fn provider(name: &str) -> laravel::Result<ConfiguredProvider> {
    let config = crate::config::current();

    match self::provider_of(&config, name)? {
        Some(provider) => Ok(ConfiguredProvider::of(&provider)),
        None => Err(laravel::abort(404)),
    }
}

/// How much a sign in or a confirm through the provider counts toward a
/// fresh verification, as the PHP package's `Keyring::sso()->freshness()`:
/// its config's `freshness`, with the driver's only as the default.
///
/// # Errors
///
/// As [`provider()`].
pub fn freshness(name: &str) -> laravel::Result<SsoFreshness> {
    provider(name).map(|provider| provider.freshness)
}

/// Every configured provider, in the config's order, for the buttons on a
/// login page of the application's own, as the PHP package's
/// `Keyring::sso()->providers()`. One that can't be built is reported and
/// left out, so it doesn't take the page down with it; asked for by name
/// with [`provider()`], it's still an error.
pub fn providers() -> Vec<ConfiguredProvider> {
    let config = crate::config::current();

    config
        .sso
        .providers
        .iter()
        .filter_map(
            |configured| match Provider::build(configured, &config.sso) {
                Ok(provider) => Some(ConfiguredProvider::of(&provider)),
                Err(error) => {
                    laravel::report(error);
                    None
                }
            },
        )
        .collect()
}

/// A URL of the application's own for a provider to send users back to,
/// such as `/sign-up/google/callback`, built from `APP_URL` as Keyring's
/// own callback is, never from the request's host: a request with another
/// `Host` mustn't send the provider, and the code it hands back, elsewhere.
/// Register it with the provider exactly as it comes back.
pub fn redirect_uri(path: &str) -> String {
    crate::emails::link(&format!("/{}", path.trim_start_matches('/')))
}

/// The ID of the sign-in method the account at the provider an
/// [`Identity`] names is linked as, whoever it belongs to, or `None` when
/// nobody has linked it, as the PHP package's `SingleSignOn::linked()`:
/// for a sign-up route of the application's own, which signs someone who
/// signed up already in with
/// [`sign_in::attempt()`](crate::sign_in::attempt) and creates an account
/// for anyone else.
pub async fn linked(identity: &Identity) -> laravel::Result<Option<String>> {
    Ok(flow::linked(identity)
        .await?
        .map(|link| link.authenticator.id))
}

/// Link the account at the provider an [`Identity`] names to a user the
/// application has just created with it. It stores a confirmed single
/// sign-on link, as the PHP package's sign-up example creates the
/// authenticator. The link is named after the provider and the address. It's
/// stored under [`credential_id`], with the provider, issuer, subject and
/// address in its `meta`. So Keyring's own button signs the same user in,
/// and a password reset unlinks it. `AuthenticatorAdded` is dispatched, and
/// logged, as for any new sign-in method. Returns the authenticator's ID.
///
/// Pass only a user you just created, never one you looked up. It skips
/// what adding a sign-in method asks of an existing account: the password,
/// and the freeze. What protects existing accounts is your check that the
/// address isn't taken, before you create the user. Under the lock on the
/// user, it refuses:
///
/// - a user with a password stored on their row, even one
///   `allow_passwords_when()` turns off now;
/// - a user with any stored authenticator;
/// - a user with a session record or a device;
/// - an account at the provider someone already linked.
///
/// The session and device check is only a backstop. Both are pruned in
/// time, so a user who hasn't signed in for a while may have neither. Ended
/// sessions only count with the `database` session driver, which keeps
/// them. The emailed code every user has while codes sign in
/// (`EmailCodes::as_sign_in()`) doesn't count, as nobody adds it. Nor does
/// a stored `email-code` row, which is set aside then.
///
/// # Errors
///
/// A refusal is a [`LinkRefused`]. It also fails when:
///
/// - the user provider doesn't find the user;
/// - Keyring's service provider wasn't added for the user type;
/// - the database can't be read or written.
///
/// If it fails, delete the user only if this request inserted them. A
/// [`LinkRefused::NotNew`] user existed before, so never delete one.
pub async fn link_new_account<U>(user: &U, identity: &Identity) -> laravel::Result<String>
where
    U: laravel::auth::Authenticatable,
    U::Id: crate::user::IntegerId,
{
    let config = crate::config::current();
    let config = &config;
    let account = crate::account::Account::of(user, config)?;

    let check = || async {
        // The user as stored now: a password set since the caller loaded
        // them counts, even one `allow_passwords_when()` turns off now.
        let Some(stored) = crate::user::stored(user, "link_new_account()").await? else {
            return Err(laravel::Error::msg(
                "Keyring found no such user to link a provider's account to.",
            ));
        };
        // The emailed code every user signs in with while codes sign in
        // isn't one they added, and a new account always has it.
        let held = crate::changes::load(&stored, config).await?;
        let holds_any = held.iter().any(|authenticator| {
            !(authenticator.is_virtual() && authenticator.factor == crate::login::Factor::EmailCode)
        });

        let stored_password = stored
            .auth_password()
            .is_some_and(|hash| !hash.as_str().is_empty());

        // A user who signed in before isn't new, whatever they hold.
        if holds_any || stored_password || signed_in_before(&account).await? {
            return Err(LinkRefused::NotNew.into());
        }

        if flow::taken(identity).await? {
            return Err(LinkRefused::Taken {
                provider: identity.provider.clone(),
            }
            .into());
        }

        Ok(())
    };

    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let added = crate::changes::add_checked(
        user,
        flow::adding(config, identity, &label_of(config, &identity.provider)),
        None,
        false,
        false,
        true,
        config,
        &encrypter,
        check,
    )
    .await;

    match added {
        Ok(added) => Ok(added.authenticator.id),
        Err(crate::changes::Refused::Error(error)) if db::is_unique_violation(&error) => {
            Err(LinkRefused::Taken {
                provider: identity.provider.clone(),
            }
            .into())
        }
        Err(
            crate::changes::Refused::Error(error) | crate::changes::Refused::AfterSaved(_, error),
        ) => Err(error),
        Err(crate::changes::Refused::Frozen(_, _)) => Err(laravel::Error::msg(
            "The user's sign-in methods are frozen, so nothing can be linked now.",
        )),
    }
}

/// Whether the account has a session record or a device. Ended sessions
/// only count with the database registry, which keeps them. Both are pruned
/// in time, so a user who hasn't signed in for a while may have neither.
async fn signed_in_before(account: &crate::account::Account) -> laravel::Result<bool> {
    if crate::sessions::ever_recorded(account, laravel::now().timestamp().as_second()).await? {
        return Ok(true);
    }

    let (kind, id) = (account.kind.clone(), account.id);
    let devices = db::query!(
        "SELECT COUNT(*) FROM keyring_devices
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);

    Ok(devices > 0)
}

/// The query string, as the provider sent it: the last of a name given
/// twice, as PHP reads it.
pub(crate) fn query_of(request: &laravel::http::Request) -> Map<String, Value> {
    let query = request.uri().query().unwrap_or_default();

    url::form_urlencoded::parse(query.as_bytes())
        .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
        .collect()
}

/// The provider configured under the name, built, or `None` when there's
/// none. An error for one that can't be built, as the PHP package throws.
pub(crate) fn provider_of(config: &KeyringConfig, name: &str) -> laravel::Result<Option<Provider>> {
    match config
        .sso
        .providers
        .iter()
        .find(|provider| provider.name == name)
    {
        Some(provider) => Provider::build(provider, &config.sso).map(Some),
        None => Ok(None),
    }
}

/// The freshness of the provider configured under the name, or `None` when
/// there's none or it can't be built, as the PHP package's
/// `SingleSignOn::freshnessOf()`.
pub(crate) fn freshness_of(config: &KeyringConfig, name: Option<&str>) -> Option<SsoFreshness> {
    provider_of(config, name?)
        .ok()
        .flatten()
        .map(|provider| provider.freshness())
}

/// The name a link's provider is configured under, as the PHP package's
/// `Sso::nameOf()`: the one it was made with, unless that's another
/// provider's by now, or else the one with its issuer, for a provider that
/// was renamed. `None` when the app has none. Nothing is built, so one that
/// can't be just now is still named.
///
/// With `maybe`, one that might be it will do where nothing else is: a
/// Microsoft provider whose tenant is named by its domain, and then whatever
/// has the name now. That's only for what an account counts on.
pub(crate) fn name_of(
    config: &KeyringConfig,
    name: Option<&str>,
    issuer: Option<&str>,
    maybe: bool,
) -> Option<String> {
    let named = name.filter(|name| config.sso.providers.iter().any(|p| p.name == *name));

    let Some(issuer) = issuer else {
        return named.map(str::to_owned);
    };

    if let Some(named) = named
        && is_issuer(config, named, issuer) != Some(false)
    {
        return Some(named.to_owned());
    }

    if let Some(found) = config
        .sso
        .providers
        .iter()
        .find(|p| is_issuer(config, &p.name, issuer) == Some(true))
    {
        return Some(found.name.clone());
    }

    if maybe {
        config
            .sso
            .providers
            .iter()
            .find(|p| {
                built_in_driver(config, p) == Some(&Driver::Microsoft)
                    && is_issuer(config, &p.name, issuer).is_none()
            })
            .map(|p| p.name.clone())
            .or_else(|| named.map(str::to_owned))
    } else {
        None
    }
}

/// Whether the configured provider named `name` issues tokens for `issuer`,
/// or `None` when its config can't say.
fn is_issuer(config: &KeyringConfig, name: &str, issuer: &str) -> Option<bool> {
    let configured = config.sso.providers.iter().find(|p| p.name == name)?;

    match built_in_driver(config, configured) {
        Some(Driver::Google) => Some(issuer == providers::GOOGLE_ISSUER),
        Some(Driver::GitHub) => Some(issuer == providers::GITHUB_ISSUER),
        Some(Driver::Microsoft) => Microsoft::issues(configured.tenant.as_deref(), issuer),
        _ => configured
            .issuer
            .as_deref()
            .map(|configured| configured == issuer),
    }
}

/// Keyring's own driver for the provider, or `None` when overridden by
/// `SsoConfig::extend` or a custom driver.
fn built_in_driver<'a>(config: &KeyringConfig, provider: &'a SsoProvider) -> Option<&'a Driver> {
    if config.sso.driver(provider.driver.key()).is_some() {
        return None;
    }

    match &provider.driver {
        Driver::Custom(_) => None,
        driver => Some(driver),
    }
}

/// The name the link's provider is configured under now, if any, as the PHP
/// package's `SingleSignOn::providerOf()`.
pub(crate) fn provider_name_of(
    config: &KeyringConfig,
    authenticator: &crate::login::authenticators::Authenticator,
) -> Option<String> {
    name_of(
        config,
        authenticator.link_provider(),
        authenticator.link_issuer(),
        false,
    )
}

/// Whether the link's provider is still configured, even if it can't be
/// built right now or is a Microsoft domain tenant that might be it, as the
/// PHP package's `SingleSignOn::mayHaveProvider()`.
pub(crate) fn may_have_provider(
    config: &KeyringConfig,
    authenticator: &crate::login::authenticators::Authenticator,
) -> bool {
    name_of(
        config,
        authenticator.link_provider(),
        authenticator.link_issuer(),
        true,
    )
    .is_some()
}

/// Whether the link's provider is configured and can be built right now, as
/// the PHP package's `SingleSignOn::hasProvider()`.
pub(crate) fn has_provider(
    config: &KeyringConfig,
    authenticator: &crate::login::authenticators::Authenticator,
) -> bool {
    freshness_of(config, provider_name_of(config, authenticator).as_deref()).is_some()
}

/// Whether single sign-on is on: `features.sso`, with at least one provider
/// in `sso.providers`. Only then are its routes registered, as the PHP
/// package only registers them with a provider, and only then do the
/// confirm page and `POST /user/authenticators/sso` offer it.
pub(crate) fn enabled(config: &KeyringConfig) -> bool {
    config.features.sso && !config.sso.providers.is_empty()
}

/// The providers to offer on the login page, in the config's order: each
/// one's name, what its button says, and where it sends a user to sign in.
/// One that can't be built is reported and left out.
pub(crate) fn buttons(config: &KeyringConfig) -> Vec<Value> {
    if !enabled(config) {
        return Vec::new();
    }

    config
        .sso
        .providers
        .iter()
        .filter_map(
            |configured| match Provider::build(configured, &config.sso) {
                Ok(provider) => Some(serde_json::json!({
                    "name": provider.name(),
                    "label": provider.label(),
                    "url": crate::urls::url(&format!("/auth/{}/redirect", provider.name())),
                })),
                Err(error) => {
                    laravel::report(error);
                    None
                }
            },
        )
        .collect()
}

/// The message for a sign in or link with a provider that didn't work, as
/// the PHP package's `SingleSignOn::failure()`.
pub(crate) fn failure(config: &KeyringConfig, name: &str) -> String {
    format!(
        "We couldn't sign you in with {}. Please try again.",
        label_of(config, name)
    )
}

/// The message for an account that couldn't be linked.
pub(crate) fn link_failure(config: &KeyringConfig, name: &str) -> String {
    format!(
        "That {} account couldn't be linked. Please try again, or use another account.",
        label_of(config, name)
    )
}

fn label_of(config: &KeyringConfig, name: &str) -> String {
    provider_of(config, name)
        .ok()
        .flatten()
        .map_or_else(|| name.to_owned(), |provider| provider.label())
}

#[cfg(test)]
mod name_of_tests {
    use super::*;
    use crate::config::KeyringConfig;
    use crate::sso::{Driver, SsoProvider};

    const CONTOSO: &str = "22222222-3333-4444-5555-666666666666";

    fn oidc(name: &str, issuer: &str) -> SsoProvider {
        SsoProvider::oidc(name, issuer, "id", Some("secret".to_owned()))
    }

    fn tenant(name: &str, tenant: &str) -> SsoProvider {
        SsoProvider::microsoft(
            name,
            Some(tenant.to_owned()),
            "id",
            Some("secret".to_owned()),
        )
    }

    fn custom(name: &str) -> SsoProvider {
        SsoProvider {
            driver: Driver::Custom("own".to_owned()),
            issuer: None,
            ..SsoProvider::oidc(
                name,
                "https://unused.example",
                "id",
                Some("secret".to_owned()),
            )
        }
    }

    #[test]
    fn finds_a_links_provider_by_name_unless_taken_then_by_issuer() {
        let contoso = format!("https://login.microsoftonline.com/{CONTOSO}/v2.0");
        let another = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
        let personal =
            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";

        type NameCase<'a> = (
            &'a str,
            Vec<SsoProvider>,
            &'a str,
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a str>,
        );

        let cases: Vec<NameCase<'_>> = vec![
            (
                "its own name",
                vec![
                    oidc("work", "https://a.test"),
                    oidc("same", "https://a.test"),
                ],
                "same",
                Some("https://a.test"),
                Some("same"),
                Some("same"),
            ),
            (
                "renamed",
                vec![oidc("work", "https://a.test")],
                "old",
                Some("https://a.test"),
                Some("work"),
                Some("work"),
            ),
            (
                "renamed, and the name is another one's",
                vec![
                    oidc("old", "https://b.test"),
                    oidc("work", "https://a.test"),
                ],
                "old",
                Some("https://a.test"),
                Some("work"),
                Some("work"),
            ),
            (
                "the name is another one's, and it's nowhere",
                vec![oidc("old", "https://b.test")],
                "old",
                Some("https://a.test"),
                None,
                Some("old"),
            ),
            (
                "dropped",
                vec![oidc("work", "https://b.test")],
                "old",
                Some("https://a.test"),
                None,
                None,
            ),
            (
                "google and github, whatever they're called",
                vec![
                    SsoProvider::google("g", "id", Some("secret".to_owned())),
                    SsoProvider::github("h", "id", Some("secret".to_owned())),
                ],
                "old",
                Some(providers::GITHUB_ISSUER),
                Some("h"),
                Some("h"),
            ),
            (
                "a driver of the app's",
                vec![custom("own"), oidc("work", "https://a.test")],
                "own",
                Some("https://a.test"),
                Some("own"),
                Some("own"),
            ),
            (
                "a driver of the app's under another name",
                vec![custom("own")],
                "old",
                Some("https://a.test"),
                None,
                None,
            ),
            (
                "a link from before issuers were kept",
                vec![oidc("work", "https://a.test")],
                "work",
                None,
                Some("work"),
                Some("work"),
            ),
            (
                "a tenant by its ID, in capitals",
                vec![tenant("now", &CONTOSO.to_uppercase())],
                "old",
                Some(&contoso),
                Some("now"),
                Some("now"),
            ),
            (
                "another tenant",
                vec![tenant("now", CONTOSO)],
                "old",
                Some(another),
                None,
                None,
            ),
            (
                "any tenant",
                vec![tenant("now", "common")],
                "old",
                Some(another),
                Some("now"),
                Some("now"),
            ),
            (
                "a personal account, for organisations",
                vec![tenant("now", "organizations")],
                "old",
                Some(personal),
                None,
                None,
            ),
            (
                "an organisation, for personal accounts",
                vec![tenant("now", "consumers")],
                "old",
                Some(&contoso),
                None,
                None,
            ),
            (
                "what isn't a tenant",
                vec![tenant("now", "common")],
                "old",
                Some("https://login.microsoftonline.com/common/v2.0"),
                None,
                None,
            ),
            (
                "a tenant by its domain",
                vec![tenant("now", "contoso.example")],
                "old",
                Some(&contoso),
                None,
                Some("now"),
            ),
            (
                "a tenant by its domain, under its own name",
                vec![tenant("now", "contoso.example")],
                "now",
                Some(&contoso),
                Some("now"),
                Some("now"),
            ),
            (
                "a tenant by its domain, beside one that's certain",
                vec![tenant("now", "contoso.example"), tenant("by-id", CONTOSO)],
                "old",
                Some(&contoso),
                Some("by-id"),
                Some("by-id"),
            ),
        ];

        for (case, providers, name, issuer, is, may_be) in cases {
            let mut config = KeyringConfig::default();
            config.features.sso = true;
            config.sso.providers = providers;

            assert_eq!(
                name_of(&config, Some(name), issuer, false).as_deref(),
                is,
                "{case} (maybe = false)"
            );
            assert_eq!(
                name_of(&config, Some(name), issuer, true).as_deref(),
                may_be,
                "{case} (maybe = true)"
            );
        }
    }
}
