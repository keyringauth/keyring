//! Single sign-on, the PHP package's `Keyring\Sso`: signing in with an
//! identity provider, linking an account there to a user, and confirming a
//! step-up by signing in there again.
//!
//! The providers are in [`SsoConfig::providers`], each with one of the
//! drivers the PHP package ships: any OpenID Connect provider found through
//! discovery ([`Driver::Oidc`]), Google, Microsoft, and GitHub's OAuth 2.0
//! API. Turn the factor on with `features.sso`:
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

mod config;
pub(crate) mod flow;
mod metadata;
mod providers;
mod request;
mod token;

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use self::config::{Driver, SsoConfig, SsoProvider};

pub(crate) use self::providers::Provider;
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
    pub(crate) fn because(reason: SsoFailure, detail: impl fmt::Display) -> Self {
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
}

impl Identity {
    /// The identity with its request's secrets left out, and the ID
    /// token's own `nonce`, `at_hash` and `c_hash`, as the PHP package's
    /// `withoutSecrets()`.
    #[must_use]
    pub fn without_secrets(&self) -> Self {
        let mut claims = self.claims.clone();

        for claim in ["nonce", "at_hash", "c_hash"] {
            claims.remove(claim);
        }

        Self {
            request: self.request.without_secrets(),
            claims,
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
pub(crate) fn credential_id(issuer: &str, subject: &str) -> String {
    use sha2::{Digest, Sha256};

    format!(
        "sso:{}",
        hex::encode(Sha256::digest(format!("{issuer}\0{subject}").as_bytes()))
    )
}

/// The provider configured under the name, built, or `None` when there's
/// none. An error for one that can't be built, as the PHP package throws.
pub(crate) fn provider(config: &KeyringConfig, name: &str) -> laravel::Result<Option<Provider>> {
    match config
        .sso
        .providers
        .iter()
        .find(|provider| provider.name == name)
    {
        Some(provider) => Provider::build(provider).map(Some),
        None => Ok(None),
    }
}

/// The freshness of the provider configured under the name, or `None` when
/// there's none or it can't be built, as the PHP package's
/// `SingleSignOn::freshnessOf()`.
pub(crate) fn freshness_of(config: &KeyringConfig, name: Option<&str>) -> Option<SsoFreshness> {
    provider(config, name?)
        .ok()
        .flatten()
        .map(|provider| provider.freshness())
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
        .filter_map(|configured| match Provider::build(configured) {
            Ok(provider) => Some(serde_json::json!({
                "name": provider.name(),
                "label": provider.label(),
                "url": crate::emails::link(&format!("/auth/{}/redirect", provider.name())),
            })),
            Err(error) => {
                laravel::report(error);
                None
            }
        })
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
    provider(config, name)
        .ok()
        .flatten()
        .map_or_else(|| name.to_owned(), |provider| provider.label())
}
