//! Single sign-on's settings, the PHP package's `keyring.sso` section.

use std::fmt;
use std::time::Duration;

use super::SsoFreshness;

/// The identity providers users can sign in with, and how long what's
/// read from them is kept.
#[derive(Debug, Clone)]
pub struct SsoConfig {
    /// In the order the login page offers them. Each one's `name` is in its
    /// routes' URLs: `/auth/{name}/redirect` and `/auth/{name}/callback`,
    /// the redirect URI to register with the provider.
    pub providers: Vec<SsoProvider>,
    /// How long a user sent to a provider has to come back: `request_for`,
    /// ten minutes.
    pub request_for: Duration,
    /// How long providers' discovery documents and signing keys are cached:
    /// `cache_for`, an hour.
    pub cache_for: Duration,
    /// The cache store they're kept in, `None` for the default one.
    pub store: Option<String>,
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            request_for: Duration::from_secs(10 * 60),
            cache_for: Duration::from_secs(60 * 60),
            store: None,
        }
    }
}

/// Which of the PHP package's drivers a provider signs in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Driver {
    /// Any OpenID Connect provider, found from its `issuer` through
    /// discovery: `oidc`.
    Oidc,
    /// Google, at `https://accounts.google.com`: `google`.
    Google,
    /// The Microsoft identity platform: `microsoft`, with its `tenant`.
    Microsoft,
    /// GitHub's OAuth 2.0 API: `github`.
    GitHub,
}

/// One identity provider, as an entry of the PHP package's
/// `keyring.sso.providers`. Building it checks it, as the PHP driver's
/// constructor does: a provider that can't work fails its routes with a
/// server error, and is left off the login page.
#[derive(Clone)]
pub struct SsoProvider {
    /// Its name in the routes and the session: letters, digits, `-` and
    /// `_`.
    pub name: String,
    pub driver: Driver,
    pub client_id: String,
    /// `None` for a public client, which proves itself with PKCE alone.
    pub client_secret: Option<String>,
    /// Where an OpenID Connect provider's discovery document is. Google and
    /// Microsoft set their own.
    pub issuer: Option<String>,
    /// Microsoft's: a tenant's ID or domain, `organizations`, `consumers`
    /// or `common` (the default).
    pub tenant: Option<String>,
    /// What its button says: the PHP package's `name`.
    pub label: Option<String>,
    /// In place of the driver's. An empty one is left out.
    pub scopes: Option<Vec<String>>,
    /// Sent with the user, such as a `prompt`. Keyring's own can't be set.
    pub parameters: Vec<(String, String)>,
    /// `client_secret_basic` (the default), `client_secret_post` or `none`.
    pub token_endpoint_auth_method: Option<String>,
    /// How much its sign ins count toward a fresh verification, in place of
    /// the driver's: `reauthenticate` for `oidc` and `microsoft`, `never`
    /// for `google` and `github`.
    pub freshness: Option<SsoFreshness>,
    /// Whether its token endpoint and keys may be on a private address
    /// other than the issuer's own host.
    pub private_endpoints: bool,
}

impl SsoProvider {
    fn new(name: impl Into<String>, driver: Driver, client_id: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            driver,
            client_id: client_id.into(),
            client_secret: None,
            issuer: None,
            tenant: None,
            label: None,
            scopes: None,
            parameters: Vec::new(),
            token_endpoint_auth_method: None,
            freshness: None,
            private_endpoints: false,
        }
    }

    /// Any OpenID Connect provider, at `issuer`.
    pub fn oidc(
        name: impl Into<String>,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: Option<String>,
    ) -> Self {
        Self {
            issuer: Some(issuer.into()),
            client_secret,
            ..Self::new(name, Driver::Oidc, client_id)
        }
    }

    pub fn google(
        name: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: Option<String>,
    ) -> Self {
        Self {
            client_secret,
            ..Self::new(name, Driver::Google, client_id)
        }
    }

    pub fn microsoft(
        name: impl Into<String>,
        tenant: Option<String>,
        client_id: impl Into<String>,
        client_secret: Option<String>,
    ) -> Self {
        Self {
            tenant,
            client_secret,
            ..Self::new(name, Driver::Microsoft, client_id)
        }
    }

    pub fn github(
        name: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: Option<String>,
    ) -> Self {
        Self {
            client_secret,
            ..Self::new(name, Driver::GitHub, client_id)
        }
    }
}

// By hand, so the client secret never reaches a log.
impl fmt::Debug for SsoProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SsoProvider")
            .field("name", &self.name)
            .field("driver", &self.driver)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("issuer", &self.issuer)
            .field("tenant", &self.tenant)
            .field("label", &self.label)
            .field("scopes", &self.scopes)
            .field("parameters", &self.parameters)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("freshness", &self.freshness)
            .field("private_endpoints", &self.private_endpoints)
            .finish()
    }
}
