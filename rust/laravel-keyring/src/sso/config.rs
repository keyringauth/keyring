//! Single sign-on's settings, the PHP package's `keyring.sso` section.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};

use super::SsoFreshness;
use super::driver::{IdentityProvider, Resolve};

/// A team's Sign in with Apple key, for [`SsoProvider::apple`]: named
/// fields, so the two IDs can't be given the wrong way round.
#[derive(Clone, PartialEq, Eq)]
pub struct AppleKey {
    /// The team's 10-character Team ID.
    pub team_id: String,
    /// The key's 10-character ID.
    pub key_id: String,
    /// The `.p8` file's contents (its line breaks may be written `\n`), or
    /// its path.
    pub private_key: String,
}

// By hand, so the key never reaches a log.
impl fmt::Debug for AppleKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppleKey")
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// The identity providers users can sign in with, and how long what's
/// read from them is kept.
#[derive(Clone)]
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
    /// The name of the cookie a provider that posts the user back (Apple)
    /// gives the browser for each sign in, before part of the sign in's
    /// state: `sso_binding` when it's `None`, as the PHP package's
    /// `keyring.sso.cookie`.
    pub cookie: Option<String>,
    /// The drivers the application registered with [`extend`](Self::extend),
    /// by name.
    pub(crate) drivers: Vec<(String, Resolve)>,
}

impl SsoConfig {
    /// Register a driver of the application's own, or replace one of
    /// Keyring's (`oidc`, `google`, `microsoft`, `github` or `apple`), as the PHP
    /// package's `Keyring::sso()->extend()`: a provider whose
    /// [`driver`](SsoProvider::driver) has this [`key`](Driver::key) is
    /// built by `resolve`, given its entry in `providers`. A later one for
    /// the same driver replaces it.
    ///
    /// The provider it builds has to say it's named as it's configured,
    /// and its config's `freshness` wins over its own, as for Keyring's
    /// drivers: one that can't be asked for a new sign in can't be
    /// `reauthenticate`. A provider that can't be built, `resolve` failing
    /// among the ways, fails its routes with a server error and is left off
    /// the login page, as Keyring's own are. See
    /// [`IdentityProvider`] for writing one.
    ///
    /// ```no_run
    /// # use laravel_keyring::sso::{AuthorizationRequest, Identity, IdentityProvider};
    /// # struct Discord { name: String }
    /// # impl IdentityProvider for Discord {
    /// #     fn name(&self) -> &str { &self.name }
    /// #     fn label(&self) -> String { "Discord".into() }
    /// #     async fn authorization_url(&self, _: &AuthorizationRequest) -> laravel::Result<String> { todo!() }
    /// #     async fn identify(&self, _: &AuthorizationRequest, _: &serde_json::Map<String, serde_json::Value>) -> laravel::Result<Identity> { todo!() }
    /// # }
    /// use laravel_keyring::sso::{Driver, SsoProvider};
    ///
    /// # fn configure() -> laravel::foundation::ApplicationBuilder {
    /// laravel::Application::configure().with_config(|config, env| {
    ///     let sso = &mut config.section_mut::<laravel_keyring::KeyringConfig>().sso;
    ///
    ///     sso.extend("discord", |provider| Ok(Discord { name: provider.name.clone() }));
    ///     sso.providers.push(SsoProvider::custom(
    ///         "discord",
    ///         "discord",
    ///         env.get::<String>("DISCORD_CLIENT_ID").unwrap_or_default(),
    ///         env.get::<String>("DISCORD_CLIENT_SECRET"),
    ///     ));
    /// })
    /// # }
    /// ```
    pub fn extend<P: IdentityProvider>(
        &mut self,
        driver: impl Into<String>,
        resolve: impl Fn(&SsoProvider) -> laravel::Result<P> + Send + Sync + 'static,
    ) -> &mut Self {
        let driver = driver.into();
        let resolve: Resolve =
            Arc::new(move |provider: &SsoProvider| resolve(provider).map(super::driver::erase));

        self.drivers.retain(|(registered, _)| *registered != driver);
        self.drivers.push((driver, resolve));
        self
    }

    /// The application's driver registered under this key, if any.
    pub(crate) fn driver(&self, key: &str) -> Option<&Resolve> {
        self.drivers
            .iter()
            .find(|(registered, _)| registered == key)
            .map(|(_, resolve)| resolve)
    }
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            request_for: Duration::from_secs(10 * 60),
            cache_for: Duration::from_secs(60 * 60),
            store: None,
            cookie: None,
            drivers: Vec::new(),
        }
    }
}

impl fmt::Debug for SsoConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SsoConfig")
            .field("providers", &self.providers)
            .field("request_for", &self.request_for)
            .field("cache_for", &self.cache_for)
            .field("store", &self.store)
            .field("cookie", &self.cookie)
            .field(
                "drivers",
                &self
                    .drivers
                    .iter()
                    .map(|(driver, _)| driver.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Which driver a provider signs in with: one of the PHP package's, or one
/// the application registered with [`SsoConfig::extend`].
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
    /// Sign in with Apple, at `https://appleid.apple.com`: `apple`, with
    /// its team ID, key ID and key in the entry's `options`.
    Apple,
    /// A driver of the application's own, by the name it was registered
    /// under with [`SsoConfig::extend`]. One that isn't registered can't be
    /// built.
    Custom(String),
}

impl Driver {
    /// Its name, as the PHP package's `driver` option names it, and as
    /// [`SsoConfig::extend`] registers one.
    pub fn key(&self) -> &str {
        match self {
            Self::Oidc => "oidc",
            Self::Google => "google",
            Self::Microsoft => "microsoft",
            Self::GitHub => "github",
            Self::Apple => "apple",
            Self::Custom(driver) => driver,
        }
    }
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
    /// Apple's driver signs a secret of its own for each request, and
    /// ignores this.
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
    /// for `google`, `github` and `apple`.
    pub freshness: Option<SsoFreshness>,
    /// Whether its token endpoint and keys may be on a private address
    /// other than the issuer's own host.
    pub private_endpoints: bool,
    /// Anything else a driver of the application's own reads, as the rest
    /// of a PHP provider's config array: a Workspace `domain`, say.
    /// Keyring's drivers read none of it, but Apple's, which reads its
    /// `team_id`, `key_id` and `private_key` here, as
    /// [`apple`](Self::apple) puts them.
    pub options: Map<String, Value>,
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
            options: Map::new(),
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

    /// Sign in with Apple, as the PHP package's `apple` driver: the
    /// Services ID as `client_id`, and the team's Sign in with Apple
    /// [`AppleKey`]. The key signs a short-lived client secret for each code
    /// exchanged, so there's nothing to renew. Its parts are kept in
    /// [`options`](Self::options) as `team_id`, `key_id` and `private_key`,
    /// the PHP config's keys.
    ///
    /// ```no_run
    /// use laravel_keyring::sso::{AppleKey, SsoProvider};
    ///
    /// # fn configure(env: &laravel::config::Env) -> SsoProvider {
    /// SsoProvider::apple(
    ///     "apple",
    ///     env.get::<String>("APPLE_CLIENT_ID").unwrap_or_default(),
    ///     AppleKey {
    ///         team_id: env.get::<String>("APPLE_TEAM_ID").unwrap_or_default(),
    ///         key_id: env.get::<String>("APPLE_KEY_ID").unwrap_or_default(),
    ///         private_key: env.get::<String>("APPLE_PRIVATE_KEY").unwrap_or_default(),
    ///     },
    /// )
    /// # }
    /// ```
    pub fn apple(name: impl Into<String>, client_id: impl Into<String>, key: AppleKey) -> Self {
        let mut options = Map::new();
        options.insert("team_id".to_owned(), Value::String(key.team_id));
        options.insert("key_id".to_owned(), Value::String(key.key_id));
        options.insert("private_key".to_owned(), Value::String(key.private_key));

        Self {
            options,
            ..Self::new(name, Driver::Apple, client_id)
        }
    }

    /// A provider whose driver is the application's own, registered under
    /// `driver` with [`SsoConfig::extend`]. Naming one of Keyring's drivers
    /// (`oidc`, `google`, `microsoft`, `github`, `apple`) here doesn't make it that
    /// driver: without `extend()` for that name, it can't be built. Use
    /// [`oidc`](Self::oidc) and the others for Keyring's own.
    pub fn custom(
        name: impl Into<String>,
        driver: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: Option<String>,
    ) -> Self {
        Self {
            client_secret,
            ..Self::new(name, Driver::Custom(driver.into()), client_id)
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
            .field("options", &self.options.keys().collect::<Vec<_>>())
            .finish()
    }
}
