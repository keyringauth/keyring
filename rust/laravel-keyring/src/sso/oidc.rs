//! Any OpenID Connect provider, found from its issuer through discovery
//! (OpenID Connect Discovery 1.0), as the PHP package's `OidcProvider`: the
//! [`Oidc`] a driver keeps, the [`OpenIdConnect`] hooks it overrides, and
//! the steps of a sign in as functions of the driver here, which a hook
//! that only adds to one calls, as a PHP subclass calls `parent::`.
//!
//! Who signed in comes from the ID token, which is only believed once
//! every check OpenID Connect Core 1.0 asks for (Sec. 3.1.3.7) has passed:
//! it's signed by one of the provider's published keys with an asymmetric
//! algorithm, it's from the configured issuer, for this app, current, and
//! carries the nonce this sign in was started with.
//!
//! The token came straight from the provider's token endpoint over TLS, so
//! strictly its signature needn't be checked. It is anyway, so a token
//! endpoint that's misconfigured, or a TLS proxy in between, can't hand
//! over someone else.

use std::future::Future;
use std::sync::OnceLock;

use laravel::http::client::Client;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use super::driver::IdentityProvider;
use super::metadata::{self, Metadata};
use super::oauth2::{OAuth2, Parameters, Tokens, printable};
use super::token::{ALGORITHMS, SignedToken};
use super::{
    AuthorizationRequest, Identity, LEEWAY, SsoFailed, SsoFailure, SsoFreshness, SsoProvider,
};

/// What a discovery document has to name for a sign in to work.
pub const REQUIRED_ENDPOINTS: &[&str] = &["authorization_endpoint", "token_endpoint", "jwks_uri"];

/// The endpoints Keyring sends requests to itself, which have to stay out
/// of the server's own network (see [`may_fetch`]). The authorization
/// endpoint is only where the user's browser goes.
pub const FETCHED_ENDPOINTS: &[&str] = &[
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "revocation_endpoint",
];

/// An OpenID Connect provider's entry in `sso.providers`, checked as the
/// PHP package's `OidcProvider` constructor checks it, with its discovery
/// document once it's read: read once for each one built, which is once
/// per request. On its own it's a driver for any OpenID Connect provider,
/// as Keyring's `oidc` is; a driver of the application's own keeps one and
/// implements [`OpenIdConnect`] to change what it needs.
///
/// ```no_run
/// use laravel_keyring::sso::{Driver, Oidc, SsoProvider};
///
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, env| {
///     let sso = &mut config.section_mut::<laravel_keyring::KeyringConfig>().sso;
///
///     // Keyring's own oidc driver, but asking for less.
///     sso.extend("okta", |provider| Ok(Oidc::new(provider)?.default_scopes(["openid", "email"])));
/// })
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Oidc {
    oauth: OAuth2,
    issuer: String,
    default_freshness: SsoFreshness,
    discovery: OnceLock<Map<String, Value>>,
}

impl Oidc {
    /// The provider's entry, checked: as [`OAuth2::new`] checks it, and its
    /// `issuer` has to be HTTPS, or plain HTTP to this machine. Its default
    /// scopes are `openid`, `email` and `profile`, its default freshness
    /// [`Reauthenticate`](SsoFreshness::Reauthenticate), as OpenID Connect
    /// Core 1.0 has a provider send `auth_time` whenever `max_age` asks for
    /// it (Sec. 3.1.2.1).
    ///
    /// # Errors
    ///
    /// When the entry can't work, saying why.
    pub fn new(config: &SsoProvider) -> laravel::Result<Self> {
        let oauth = OAuth2::new(config)?.default_scopes(["openid", "email", "profile"]);
        let issuer = config.issuer.clone().unwrap_or_default();

        if !metadata::is_secure(&issuer, true) {
            return Err(laravel::Error::msg(format!(
                "Identity provider [{}] needs an HTTPS issuer.",
                config.name
            )));
        }

        Ok(Self {
            oauth,
            issuer,
            default_freshness: SsoFreshness::Reauthenticate,
            discovery: OnceLock::new(),
        })
    }

    /// The scopes asked for when the config names none. `openid` is always
    /// asked for as well.
    #[must_use]
    pub fn default_scopes<S: Into<String>>(mut self, scopes: impl IntoIterator<Item = S>) -> Self {
        self.oauth = self.oauth.default_scopes(scopes);
        self
    }

    /// What its button says when the config's `label` doesn't.
    #[must_use]
    pub fn default_label(mut self, label: impl Into<String>) -> Self {
        self.oauth = self.oauth.default_label(label);
        self
    }

    /// What a sign in through it counts for when the config's `freshness`
    /// doesn't say, as a PHP subclass's `defaultFreshness()`.
    #[must_use]
    pub fn default_freshness(mut self, freshness: SsoFreshness) -> Self {
        self.default_freshness = freshness;
        self
    }

    /// Send no PKCE challenge, as [`OAuth2::without_pkce`].
    #[must_use]
    pub fn without_pkce(mut self) -> Self {
        self.oauth = self.oauth.without_pkce();
        self
    }

    /// Have the provider post the callback back, as [`OAuth2::form_post`].
    #[must_use]
    pub fn form_post(mut self) -> Self {
        self.oauth = self.oauth.form_post();
        self
    }

    /// The same, with its discovery document if it was read, proving the
    /// client with this secret at the token endpoint, as
    /// [`OAuth2::with_client_secret`].
    #[must_use]
    pub fn with_client_secret(&self, secret: String) -> Self {
        Self {
            oauth: self.oauth.with_client_secret(secret),
            ..self.clone()
        }
    }

    /// The OAuth 2.0 pieces it signs in with.
    pub fn oauth2(&self) -> &OAuth2 {
        &self.oauth
    }

    /// The provider's entry, as checked.
    pub fn config(&self) -> &SsoProvider {
        self.oauth.config()
    }

    pub fn name(&self) -> &str {
        self.oauth.name()
    }

    pub fn client_id(&self) -> &str {
        self.oauth.client_id()
    }

    pub fn label(&self) -> String {
        self.oauth.label()
    }

    /// The issuer as configured, which is where its discovery document is.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Its default freshness: the config's `freshness` wins over it.
    pub fn freshness(&self) -> SsoFreshness {
        self.default_freshness
    }

    /// Where its discovery document is: the issuer's
    /// `/.well-known/openid-configuration`.
    pub fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        )
    }

    /// The scopes asked for, which always include `openid`, first: without
    /// it the provider sends no ID token.
    pub fn scopes(&self) -> Vec<String> {
        let mut scopes = vec!["openid".to_owned()];

        for scope in self.oauth.scopes() {
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }

        scopes
    }

    /// A failure of the ID token's checks, as the PHP package's `refuse()`.
    pub fn refuse(&self, why: &str) -> SsoFailed {
        SsoFailed::because(
            SsoFailure::InvalidToken,
            format!("[{}]: {why}", self.name()),
        )
    }

    fn unavailable(&self, what: &str) -> SsoFailed {
        SsoFailed::because(SsoFailure::Unavailable, format!("[{}]{what}", self.name()))
    }

    fn another_issuer(&self) -> SsoFailed {
        SsoFailed::because(
            SsoFailure::InvalidResponse,
            format!(
                "The callback for [{}] came from another issuer.",
                self.name()
            ),
        )
    }
}

/// An OpenID Connect provider, as a subclass of the PHP package's
/// `OidcProvider`: the [`Oidc`] it keeps, and the hooks it overrides, each
/// of which does what that class does unless the driver says otherwise.
/// Anything that implements it is an
/// [`IdentityProvider`](super::IdentityProvider), so it's registered with
/// [`SsoConfig::extend`](super::SsoConfig::extend) as it is.
///
/// Its name, label and default freshness are the [`Oidc`]'s, and it can
/// always be asked for a new sign in. A hook that only adds to what
/// Keyring does calls Keyring's own here, as a PHP subclass calls
/// `parent::`. This one only lets in accounts from one Google Workspace
/// domain:
///
/// ```no_run
/// use laravel_keyring::sso::{
///     self, AuthorizationRequest, Google, Identity, IdentityProvider, Oidc, OpenIdConnect,
///     SsoFailed, SsoFailure, SsoProvider, Tokens, oidc,
/// };
/// use serde_json::{Map, Value};
///
/// struct Workspace {
///     google: Google,
///     domain: String,
/// }
///
/// impl OpenIdConnect for Workspace {
///     fn oidc(&self) -> &Oidc {
///         self.google.oidc()
///     }
///
///     // What Google changes, kept.
///     fn accepted_issuer(&self, claims: &Map<String, Value>, discovered: &str) -> Option<String> {
///         self.google.accepted_issuer(claims, discovered)
///     }
///
///     fn takes_claims_parameter(&self, discovery: &Map<String, Value>) -> bool {
///         self.google.takes_claims_parameter(discovery)
///     }
///
///     fn reauthentication_parameters(&self, max_age: i64) -> Vec<(String, String)> {
///         self.google.reauthentication_parameters(max_age)
///     }
///
///     async fn identity_from(
///         &self,
///         request: &AuthorizationRequest,
///         tokens: &Tokens,
///         query: &Map<String, Value>,
///     ) -> laravel::Result<Identity> {
///         let identity = oidc::identity_from(self, request, tokens, query).await?;
///
///         if identity.claims.get("hd").and_then(Value::as_str) != Some(self.domain.as_str()) {
///             return Err(SsoFailed::because(
///                 SsoFailure::InvalidToken,
///                 format!("[{}] signed in an account outside the workspace.", self.oidc().name()),
///             )
///             .into());
///         }
///
///         Ok(identity)
///     }
/// }
///
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<laravel_keyring::KeyringConfig>().sso.extend("workspace", |provider| {
///         Ok(Workspace {
///             google: Google::new(provider)?,
///             domain: provider.options.get("domain").and_then(Value::as_str).unwrap_or_default().to_owned(),
///         })
///     });
/// })
/// # }
/// ```
///
/// # Wrapping Google or Microsoft
///
/// A PHP subclass inherits every override of the class it extends. A
/// driver that keeps a [`Google`](super::Google) or
/// [`Microsoft`](super::Microsoft) inherits none of them: each hook it
/// doesn't write itself is Keyring's default here, not that driver's. So
/// write every hook the wrapped driver changes, passing it on (or calling
/// it, then adding to it), as the example does for Google:
///
/// - **Google:** [`accepted_issuer`](Self::accepted_issuer),
///   [`takes_claims_parameter`](Self::takes_claims_parameter) and
///   [`reauthentication_parameters`](Self::reauthentication_parameters).
/// - **Microsoft:** [`trusts_discovered_issuer`](Self::trusts_discovered_issuer),
///   [`accepts_issuer_parameter`](Self::accepts_issuer_parameter),
///   [`accepted_issuer`](Self::accepted_issuer),
///   [`trusts_key`](Self::trusts_key),
///   [`reauthentication_parameters`](Self::reauthentication_parameters),
///   [`email_verified`](Self::email_verified) and
///   [`identity_from`](Self::identity_from).
///
/// Most of them fail closed when they're forgotten: without Microsoft's
/// issuer hooks, a multi-tenant sign in is refused. Two don't.
/// Microsoft's `trusts_key` is what ties each of its signing keys to its
/// own tenant on the `common` and `organizations` endpoints; without it,
/// any key Microsoft publishes is believed for any tenant. Microsoft's
/// `email` is whatever a tenant's administrator typed, and its
/// `email_verified` only believes one the tenant that owns the domain
/// vouches for (`xms_edov`); without it, Keyring goes by an
/// `email_verified` claim, which Microsoft doesn't use to say that.
///
/// Pass `identity_from` on by calling Keyring's [`identity_from`] with the
/// wrapper, then doing what the wrapped driver adds (for Microsoft,
/// refusing a request with `max_age` whose token has no `auth_time`).
/// Calling the wrapped driver's own `identity_from` checks the token with
/// that driver's hooks rather than the wrapper's.
pub trait OpenIdConnect: Send + Sync + 'static {
    /// The provider's entry and discovery document.
    fn oidc(&self) -> &Oidc;

    /// Whether a discovery document naming this issuer is the provider's
    /// own (Discovery, Sec. 4.3): when it's the configured one.
    fn trusts_discovered_issuer(&self, issuer: &str) -> bool {
        issuer == self.oidc().issuer()
    }

    /// Whether a callback's `iss` (RFC 9207) is this provider's: when it's
    /// the issuer discovery named.
    fn accepts_issuer_parameter(&self, issuer: &str, discovered: &str) -> bool {
        issuer == discovered
    }

    /// The issuer named the way Keyring keeps it, when the ID token's
    /// `iss` is one this provider issues as, or `None`: the issuer
    /// discovery named, only.
    fn accepted_issuer(&self, claims: &Map<String, Value>, discovered: &str) -> Option<String> {
        (claims.get("iss").and_then(Value::as_str) == Some(discovered))
            .then(|| discovered.to_owned())
    }

    /// Whether the key, one the provider publishes, may have signed a
    /// token with these claims: any of them may.
    fn trusts_key(
        &self,
        key: &Map<String, Value>,
        claims: &Map<String, Value>,
        discovered: &str,
    ) -> bool {
        let _ = (key, claims, discovered);

        true
    }

    /// Whether `auth_time` can be asked for with the claims parameter
    /// (Core, Sec. 5.5): when the provider's discovery says it takes one.
    /// Without it, a provider only has to send `auth_time` for `max_age`.
    fn takes_claims_parameter(&self, discovery: &Map<String, Value>) -> bool {
        discovery
            .get("claims_parameter_supported")
            .and_then(Value::as_bool)
            == Some(true)
    }

    /// What asks for a sign in no older than `max_age` seconds: `max_age`,
    /// and for `0`, `prompt=login` as well, in place of any `prompt` in the
    /// config.
    fn reauthentication_parameters(&self, max_age: i64) -> Vec<(String, String)> {
        let mut parameters = vec![("max_age".to_owned(), max_age.to_string())];

        if max_age == 0 {
            parameters.push(("prompt".to_owned(), "login".to_owned()));
        }

        parameters
    }

    /// How the code's exchange proves the client is who it says:
    /// `client_secret_basic`, the default OpenID Connect assumes, unless
    /// the config names one, or the provider's discovery lists only
    /// `client_secret_post`.
    fn auth_method(&self, discovery: &Map<String, Value>) -> String {
        if let Some(method) = &self.oidc().config().token_endpoint_auth_method {
            return method.clone();
        }

        let supported = discovery
            .get("token_endpoint_auth_methods_supported")
            .and_then(Value::as_array)
            .map(|methods| methods.iter().filter_map(Value::as_str).collect::<Vec<_>>());

        match supported {
            Some(methods)
                if !methods.contains(&"client_secret_basic")
                    && methods.contains(&"client_secret_post") =>
            {
                "client_secret_post".to_owned()
            }
            _ => "client_secret_basic".to_owned(),
        }
    }

    /// Whether the provider vouches for the address: `email_verified` is
    /// `true`, the boolean and not a string of it.
    fn email_verified(&self, claims: &Map<String, Value>) -> bool {
        claims.get("email_verified") == Some(&Value::Bool(true))
    }

    /// Who signed in, from what the token endpoint sent back: Keyring's
    /// own is [`identity_from`], the ID token's claims once it has passed
    /// every check. Read more from the provider (its
    /// [`userinfo`] endpoint, say), or refuse an identity, by calling it
    /// first.
    fn identity_from(
        &self,
        request: &AuthorizationRequest,
        tokens: &Tokens,
        query: &Map<String, Value>,
    ) -> impl Future<Output = laravel::Result<Identity>> + Send {
        identity_from(self, request, tokens, query)
    }
}

impl OpenIdConnect for Oidc {
    fn oidc(&self) -> &Oidc {
        self
    }
}

impl<T: OpenIdConnect> IdentityProvider for T {
    fn name(&self) -> &str {
        self.oidc().name()
    }

    fn label(&self) -> String {
        self.oidc().label()
    }

    /// OpenID Connect has `auth_time`, `max_age` and `prompt=login`, so any
    /// provider can be asked, though it's up to its freshness whether it
    /// is.
    fn supports_reauthentication(&self) -> bool {
        true
    }

    fn freshness(&self) -> SsoFreshness {
        self.oidc().freshness()
    }

    fn posts_back(&self) -> bool {
        self.oidc().oauth2().posts_back()
    }

    fn authorization_url(
        &self,
        request: &AuthorizationRequest,
    ) -> impl Future<Output = laravel::Result<String>> + Send {
        authorization_url(self, request)
    }

    fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> impl Future<Output = laravel::Result<Identity>> + Send {
        identify(self, request, query)
    }
}

/// The provider's discovery document, checked with [`check_discovery`]
/// before it's cached for `sso.cache_for`, and read once for each
/// [`Oidc`].
///
/// # Errors
///
/// An [`SsoFailed`], `Unavailable`, when it can't be read or isn't the
/// issuer's.
pub async fn discovery<P: OpenIdConnect + ?Sized>(
    provider: &P,
) -> laravel::Result<&Map<String, Value>> {
    let oidc = provider.oidc();

    if let Some(document) = oidc.discovery.get() {
        return Ok(document);
    }

    let document = Metadata::current()
        .discover(&oidc.discovery_url(), |document| {
            check_discovery(provider, document)
        })
        .await?;

    Ok(oidc.discovery.get_or_init(|| document))
}

/// Refuse a discovery document that isn't the issuer's own: one that names
/// another issuer ([`OpenIdConnect::trusts_discovered_issuer`]), or lacks
/// an HTTPS endpoint a sign in needs ([`REQUIRED_ENDPOINTS`]). The
/// endpoints' addresses are checked as they're used.
///
/// # Errors
///
/// An [`SsoFailed`], `Unavailable`.
pub fn check_discovery<P: OpenIdConnect + ?Sized>(
    provider: &P,
    document: &Map<String, Value>,
) -> Result<(), SsoFailed> {
    let trusted = document
        .get("issuer")
        .and_then(Value::as_str)
        .is_some_and(|issuer| provider.trusts_discovered_issuer(issuer));

    if !trusted {
        return Err(provider
            .oidc()
            .unavailable("'s discovery document is for another issuer."));
    }

    for key in REQUIRED_ENDPOINTS {
        secure_endpoint_in(provider.oidc(), document, key)?;
    }

    Ok(())
}

/// The issuer tokens come from, as discovery gave it.
///
/// # Errors
///
/// As [`discovery`].
pub async fn discovered_issuer<P: OpenIdConnect + ?Sized>(provider: &P) -> laravel::Result<String> {
    Ok(discovery(provider)
        .await?
        .get("issuer")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned())
}

/// An endpoint the document names, which has to be HTTPS, or for an issuer
/// on this machine, may be plain HTTP there.
fn secure_endpoint_in(
    oidc: &Oidc,
    document: &Map<String, Value>,
    key: &str,
) -> Result<String, SsoFailed> {
    match document.get(key).and_then(Value::as_str) {
        Some(url) if metadata::is_secure(url, metadata::is_local(oidc.issuer())) => {
            Ok(url.to_owned())
        }
        _ => Err(oidc.unavailable(&format!("'s discovery document has no HTTPS {key}."))),
    }
}

/// An endpoint from discovery, such as `userinfo_endpoint`: HTTPS, and for
/// one of [`FETCHED_ENDPOINTS`], somewhere [`may_fetch`] allows.
///
/// # Errors
///
/// An [`SsoFailed`], `Unavailable`, when discovery names none, or one that
/// isn't allowed.
pub async fn endpoint<P: OpenIdConnect + ?Sized>(
    provider: &P,
    key: &str,
) -> laravel::Result<String> {
    if FETCHED_ENDPOINTS.contains(&key) {
        return Ok(fetched_endpoint(provider, key).await?.0);
    }

    Ok(secure_endpoint_in(
        provider.oidc(),
        discovery(provider).await?,
        key,
    )?)
}

/// One of [`FETCHED_ENDPOINTS`], as [`endpoint`] gives it, with the client
/// Keyring requests it with: one that connects only to the addresses
/// [`may_fetch`] checked, unless the provider needn't be held to the public
/// internet.
pub(crate) async fn fetched_endpoint<P: OpenIdConnect + ?Sized>(
    provider: &P,
    key: &str,
) -> laravel::Result<(String, Client)> {
    let oidc = provider.oidc();
    let url = secure_endpoint_in(oidc, discovery(provider).await?, key)?;

    let client = if may_fetch_anywhere(oidc, &url) {
        Some(metadata::http())
    } else {
        metadata::public_http(&url).await
    };

    match client {
        Some(client) => Ok((url, client)),
        None => Err(oidc
            .unavailable(&format!(
                "'s discovery document names {key} on a private or local address. Set \"private_endpoints\" if that's where it is."
            ))
            .into()),
    }
}

/// Whether Keyring may send its own requests to the URL, so that a provider
/// can't have it call the server's own services (the token endpoint's
/// request carries the client secret): when it's on the public internet
/// ([`is_inward`](super::is_inward)), or on the issuer's own host and port,
/// which the app chose and Keyring already read discovery from. An issuer
/// on this machine may name anywhere, as may one whose config says
/// `private_endpoints`.
///
/// Keyring's own requests to an endpoint on the public internet connect
/// only to the addresses this checked, so the name can't be pointed
/// somewhere else in between (DNS rebinding).
pub async fn may_fetch(oidc: &Oidc, url: &str) -> bool {
    may_fetch_anywhere(oidc, url) || !metadata::is_inward(url).await
}

/// Whether the URL needn't be on the public internet: it's on the issuer's
/// own host and port, the issuer is on this machine, or the config says
/// `private_endpoints`.
fn may_fetch_anywhere(oidc: &Oidc, url: &str) -> bool {
    oidc.config().private_endpoints
        || metadata::is_local(oidc.issuer())
        || metadata::same_host(url, oidc.issuer())
}

/// Where to send the user, as the PHP package's `authorizationUrl()`: the
/// discovered authorization endpoint with the config's `parameters`, then
/// [`authorization_parameters`].
///
/// # Errors
///
/// As [`discovery`].
pub async fn authorization_url<P: OpenIdConnect + ?Sized>(
    provider: &P,
    request: &AuthorizationRequest,
) -> laravel::Result<String> {
    let endpoint = endpoint(provider, "authorization_endpoint").await?;
    let parameters = authorization_parameters(provider, request).await?;

    Ok(provider
        .oidc()
        .oauth2()
        .authorization_url(&endpoint, parameters))
}

/// What Keyring sends the user with, as the PHP package's
/// `authorizationParameters()`: OAuth 2.0's
/// ([`OAuth2::authorization_parameters`]) with every scope
/// [`Oidc::scopes`] asks for, the request's nonce, its `login_hint`,
/// `auth_time` asked for as an essential claim where the provider takes
/// the claims parameter (with every sign in when its freshness is
/// [`Reauthenticate`](SsoFreshness::Reauthenticate), and otherwise with a
/// request that has a `max_age`), and for one with a `max_age`, the
/// [`reauthentication_parameters`](OpenIdConnect::reauthentication_parameters).
///
/// # Errors
///
/// As [`discovery`].
pub async fn authorization_parameters<P: OpenIdConnect + ?Sized>(
    provider: &P,
    request: &AuthorizationRequest,
) -> laravel::Result<Vec<(String, String)>> {
    let oidc = provider.oidc();
    let mut parameters = Parameters::default();

    for (key, value) in oidc.oauth2().authorization_parameters(request) {
        parameters.set(&key, value);
    }

    parameters.set("scope", oidc.scopes().join(" "));
    parameters.set("nonce", request.nonce.clone());

    if let Some(hint) = &request.login_hint {
        parameters.set("login_hint", hint.clone());
    }

    // The config's freshness wins over the driver's, as Keyring goes by it.
    let freshness = oidc.config().freshness.unwrap_or_else(|| oidc.freshness());
    let asks_auth_time = request.max_age.is_some() || freshness == SsoFreshness::Reauthenticate;

    if asks_auth_time && provider.takes_claims_parameter(discovery(provider).await?) {
        parameters.set("claims", claims_parameter(oidc));
    }

    if let Some(max_age) = request.max_age {
        for (key, value) in provider.reauthentication_parameters(max_age) {
            parameters.set(&key, value);
        }
    }

    Ok(parameters.into_vec())
}

/// The claims parameter: any the config's `parameters` ask for, with
/// `auth_time` in the ID token as an essential claim.
pub fn claims_parameter(oidc: &Oidc) -> String {
    let mut claims = oidc
        .oauth2()
        .parameters()
        .iter()
        .find(|(key, _)| key == "claims")
        .and_then(|(_, value)| serde_json::from_str::<Value>(value).ok())
        .and_then(|value| match value {
            Value::Object(claims) => Some(claims),
            _ => None,
        })
        .unwrap_or_default();

    let mut id_token = match claims.remove("id_token") {
        Some(Value::Object(id_token)) => id_token,
        _ => Map::new(),
    };
    id_token.insert(
        "auth_time".to_owned(),
        serde_json::json!({ "essential": true }),
    );
    claims.insert("id_token".to_owned(), Value::Object(id_token));

    Value::Object(claims).to_string()
}

/// Who the callback says signed in, as the PHP package's `identify()`: the
/// callback checked ([`check_callback`]), its code exchanged ([`exchange`])
/// and the tokens read by the driver's
/// [`identity_from`](OpenIdConnect::identity_from).
///
/// # Errors
///
/// An [`SsoFailed`] for any check that fails.
pub async fn identify<P: OpenIdConnect + ?Sized>(
    provider: &P,
    request: &AuthorizationRequest,
    query: &Map<String, Value>,
) -> laravel::Result<Identity> {
    check_callback(provider, query).await?;

    let code = provider.oidc().oauth2().code(query)?;
    let tokens = exchange(provider, request, code).await?;

    provider.identity_from(request, &tokens, query).await
}

/// The callback has to come from this provider. One that says it's from
/// another issuer (RFC 9207's `iss`) was sent there, and its code belongs
/// to that issuer: it isn't sent to this one's token endpoint. A provider
/// whose discovery says it always sends `iss` mustn't leave it out. Then
/// it's checked as OAuth 2.0's ([`OAuth2::check_callback`]).
///
/// # Errors
///
/// An [`SsoFailed`], `InvalidResponse`, `Denied` or `ProviderError`.
pub async fn check_callback<P: OpenIdConnect + ?Sized>(
    provider: &P,
    query: &Map<String, Value>,
) -> laravel::Result<()> {
    let oidc = provider.oidc();
    let issuer = query.get("iss");

    if issuer.is_none()
        && discovery(provider)
            .await?
            .get("authorization_response_iss_parameter_supported")
            .and_then(Value::as_bool)
            == Some(true)
    {
        return Err(SsoFailed::because(
            SsoFailure::InvalidResponse,
            format!(
                "The callback from [{}] has no iss, which its discovery says it sends.",
                oidc.name()
            ),
        )
        .into());
    }

    if let Some(issuer) = issuer {
        let accepted = match issuer.as_str() {
            Some(issuer) => {
                let discovered = discovered_issuer(provider).await?;

                provider.accepts_issuer_parameter(issuer, &discovered)
            }
            None => false,
        };

        if !accepted {
            return Err(oidc.another_issuer().into());
        }
    }

    Ok(oidc.oauth2().check_callback(query)?)
}

/// Swap the code for tokens at the discovered token endpoint, proving the
/// client in the way [`auth_method`](OpenIdConnect::auth_method) picks.
///
/// # Errors
///
/// As [`OAuth2::exchange_with`], or [`endpoint`].
pub async fn exchange<P: OpenIdConnect + ?Sized>(
    provider: &P,
    request: &AuthorizationRequest,
    code: &str,
) -> laravel::Result<Tokens> {
    let (endpoint, client) = fetched_endpoint(provider, "token_endpoint").await?;
    let method = provider.auth_method(discovery(provider).await?);

    provider
        .oidc()
        .oauth2()
        .exchange_through(&client, &endpoint, &method, request, code)
        .await
}

/// Keyring's own [`OpenIdConnect::identity_from`], as the PHP package's
/// `OidcProvider::identityFrom()`: the ID token's claims once [`verify`]
/// has passed them, read with [`identity_from_claims`]. Where the issuer
/// is only known from the token (Microsoft's multi-tenant endpoints), the
/// callback's `iss` has to match it too.
///
/// # Errors
///
/// An [`SsoFailed`] when there's no ID token, or it fails a check.
pub async fn identity_from<P: OpenIdConnect + ?Sized>(
    provider: &P,
    request: &AuthorizationRequest,
    tokens: &Tokens,
    query: &Map<String, Value>,
) -> laravel::Result<Identity> {
    let oidc = provider.oidc();

    let Some(id_token) = tokens.id_token() else {
        return Err(SsoFailed::because(
            SsoFailure::InvalidToken,
            format!("[{}]'s token endpoint sent no ID token.", oidc.name()),
        )
        .into());
    };

    let claims = verify(provider, id_token, request).await?;

    if let Some(callback) = query.get("iss")
        && callback.as_str() != claims.get("iss").and_then(Value::as_str)
    {
        return Err(oidc.another_issuer().into());
    }

    Ok(Identity {
        refresh_token: tokens
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_owned),
        ..identity_from_claims(provider, request, claims)
    })
}

/// Who the claims say signed in: the provider's name, the issuer and
/// subject, the address (verified as
/// [`email_verified`](OpenIdConnect::email_verified) says), the name,
/// `auth_time`, `amr`, `acr`, and every claim as it came. Only give it
/// claims [`verify`] has passed.
pub fn identity_from_claims<P: OpenIdConnect + ?Sized>(
    provider: &P,
    request: &AuthorizationRequest,
    claims: Map<String, Value>,
) -> Identity {
    let string = |key: &str| claims.get(key).and_then(Value::as_str).map(str::to_owned);
    let email = string("email");

    Identity {
        request: request.clone(),
        provider: provider.oidc().name().to_owned(),
        issuer: string("iss").unwrap_or_default(),
        subject: string("sub").unwrap_or_default(),
        email_verified: email.is_some() && provider.email_verified(&claims),
        email,
        name: string("name"),
        auth_time: time(claims.get("auth_time")),
        amr: claims
            .get("amr")
            .and_then(Value::as_array)
            .map(|amr| {
                amr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        acr: string("acr"),
        claims,
        refresh_token: None,
    }
}

/// The claims of a JWT the provider signed with one of its published keys,
/// with an algorithm Keyring takes, and nothing else checked: for a
/// notification the provider sends, whose own claims the driver checks.
pub(crate) async fn signed_claims<P: OpenIdConnect + ?Sized>(
    provider: &P,
    jwt: &str,
    what: &str,
) -> laravel::Result<Map<String, Value>> {
    let oidc = provider.oidc();
    let token = SignedToken::parse(jwt)
        .map_err(|why| oidc.refuse(&format!("The {what} is unreadable: {why}")))?;

    if !token
        .algorithm()
        .is_some_and(|alg| ALGORITHMS.contains(&alg))
        || !signed_by_provider(provider, &token).await?
    {
        return Err(oidc
            .refuse(&format!(
                "The {what} is not signed by any of the provider's keys."
            ))
            .into());
    }

    Ok(token.claims.clone())
}

/// The ID token's claims, once it has passed every check OpenID Connect
/// Core 1.0 asks for (Sec. 3.1.3.7), as the PHP package's `verify()`: an
/// asymmetric algorithm, a signature by one of the provider's keys (read
/// again for a key ID it hasn't seen, at most once a minute), the issuer
/// ([`accepted_issuer`](OpenIdConnect::accepted_issuer)), this client in
/// its audience (and as `azp`, when it's named or the audience has others),
/// current within [`LEEWAY`], the request's nonce, and a subject of 1 to
/// 255 bytes. Its `iss` is then the issuer as it should be named.
///
/// # Errors
///
/// An [`SsoFailed`], `InvalidToken`, saying which check failed, or
/// `Unavailable` when the provider's keys can't be read.
pub async fn verify<P: OpenIdConnect + ?Sized>(
    provider: &P,
    id_token: &str,
    request: &AuthorizationRequest,
) -> laravel::Result<Map<String, Value>> {
    let oidc = provider.oidc();
    let token = SignedToken::parse(id_token)
        .map_err(|why| oidc.refuse(&format!("The ID token is unreadable: {why}")))?;

    if !token
        .algorithm()
        .is_some_and(|alg| ALGORITHMS.contains(&alg))
    {
        let algorithm = token
            .algorithm()
            .map_or(Value::Null, |alg| Value::String(alg.to_owned()));

        return Err(oidc
            .refuse(&format!(
                "The ID token is signed with [{}], which isn't allowed.",
                printable(&algorithm)
            ))
            .into());
    }

    if !signed_by_provider(provider, &token).await? {
        return Err(oidc
            .refuse("The ID token is not signed by any of the provider's keys.")
            .into());
    }

    let claims = token.claims.clone();
    let now = crate::login::unix_now();

    let discovered = discovered_issuer(provider).await?;

    let Some(issuer) = provider.accepted_issuer(&claims, &discovered) else {
        return Err(oidc.refuse("The ID token is from another issuer.").into());
    };

    let audience: Option<Vec<&Value>> = match claims.get("aud") {
        Some(Value::String(_)) => claims.get("aud").map(|aud| vec![aud]),
        Some(Value::Array(audience)) => Some(audience.iter().collect()),
        _ => None,
    };

    let Some(audience) = audience.filter(|audience| {
        audience
            .iter()
            .any(|aud| aud.as_str() == Some(oidc.client_id()))
    }) else {
        return Err(oidc.refuse("The ID token is for another app.").into());
    };

    // The party it was issued to, which has to be this app when it's
    // named, and has to be named when the token is for others too.
    let issued_to_another = match claims.get("azp") {
        Some(azp) => azp.as_str() != Some(oidc.client_id()),
        None => audience.len() > 1,
    };

    if issued_to_another {
        return Err(oidc
            .refuse("The ID token was issued to another app.")
            .into());
    }

    if time(claims.get("exp")).is_none_or(|expires| expires + LEEWAY <= now) {
        return Err(oidc.refuse("The ID token has expired.").into());
    }

    if time(claims.get("iat")).is_none_or(|issued| issued - LEEWAY > now) {
        return Err(oidc
            .refuse("The ID token has no time of issue, or one in the future.")
            .into());
    }

    if claims.contains_key("nbf")
        && time(claims.get("nbf")).is_none_or(|not_before| not_before - LEEWAY > now)
    {
        return Err(oidc.refuse("The ID token is not valid yet.").into());
    }

    let nonce_matches = claims
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|nonce| bool::from(nonce.as_bytes().ct_eq(request.nonce.as_bytes())));

    if !nonce_matches {
        return Err(oidc
            .refuse("The ID token was issued for another sign in.")
            .into());
    }

    if !claims
        .get("sub")
        .and_then(Value::as_str)
        .is_some_and(|sub| !sub.is_empty() && sub.len() <= 255)
    {
        return Err(oidc.refuse("The ID token names no subject.").into());
    }

    let mut claims = claims;
    claims.insert("iss".to_owned(), Value::String(issuer));

    Ok(claims)
}

/// Whether one of the provider's keys signed the token. A key ID that
/// isn't among them may be a key the provider has only just started
/// signing with, so the keys are read again, as often as
/// [`REFETCH_EVERY`](metadata::REFETCH_EVERY) allows. When they were read
/// again too recently, the token can't be checked yet, which fails as
/// [`Unavailable`](SsoFailure::Unavailable) rather than as a token that's
/// no good, as the PHP package's `OidcProvider::signedByProvider()`: a
/// notification is sent again, and a sign in can be tried again, once the
/// keys can be read.
async fn signed_by_provider<P: OpenIdConnect + ?Sized>(
    provider: &P,
    token: &SignedToken,
) -> laravel::Result<bool> {
    let metadata = Metadata::current();
    let (url, client) = fetched_endpoint(provider, "jwks_uri").await?;
    let keys = metadata.keys(&client, &url).await?;
    let discovered = discovered_issuer(provider).await?;

    if signed_by_one_of(provider, token, &keys, &discovered) {
        return Ok(true);
    }

    let Some(kid) = token.key_id() else {
        return Ok(false);
    };

    if keys
        .iter()
        .any(|key| key.get("kid").and_then(Value::as_str) == Some(kid))
    {
        return Ok(false);
    }

    match metadata.refresh_keys(&client, &url).await? {
        Some(keys) => Ok(signed_by_one_of(provider, token, &keys, &discovered)),
        None => Err(provider
            .oidc()
            .unavailable(": The token names a key that isn't among the provider's, which were read again too recently to look once more.")
            .into()),
    }
}

fn signed_by_one_of<P: OpenIdConnect + ?Sized>(
    provider: &P,
    token: &SignedToken,
    keys: &[Map<String, Value>],
    discovered: &str,
) -> bool {
    let kid = token.key_id();

    keys.iter().any(|key| {
        provider.trusts_key(key, &token.claims, discovered)
            && kid.is_none_or(|kid| key.get("kid").and_then(Value::as_str) == Some(kid))
            && token.signed_by(key)
    })
}

/// What the provider's userinfo endpoint (Core, Sec. 5.3) says about the
/// user the access token is for, as a JSON object: for a driver whose
/// [`identity_from`](OpenIdConnect::identity_from) needs more than the ID
/// token says. Its `sub` has to be `subject`, the ID token's (Sec. 5.3.2),
/// so call it with an identity [`identity_from`] gave. The endpoint is
/// discovery's `userinfo_endpoint`, held to [`may_fetch`]. A signed or
/// encrypted answer (`application/jwt`) isn't read. The PHP package's
/// drivers have no counterpart: a PHP subclass makes the request itself.
///
/// # Errors
///
/// An [`SsoFailed`], `Unavailable`, when discovery names no endpoint, or
/// it can't be read as a JSON object, and `InvalidToken` when it's about
/// another subject.
pub async fn userinfo<P: OpenIdConnect + ?Sized>(
    provider: &P,
    access_token: &str,
    subject: &str,
) -> laravel::Result<Map<String, Value>> {
    let oidc = provider.oidc();
    let (url, client) = fetched_endpoint(provider, "userinfo_endpoint").await?;
    let unreadable = || oidc.unavailable("'s userinfo endpoint could not be read.");

    let response = client
        .get(&url)
        .token(access_token)
        .accept_json()
        .send()
        .await
        .map_err(|_| unreadable())?;

    if !response.successful() {
        return Err(unreadable().into());
    }

    let Ok(Value::Object(info)) = response.json::<Value>() else {
        return Err(unreadable().into());
    };

    if info.get("sub").and_then(Value::as_str) != Some(subject) {
        return Err(oidc
            .refuse("The userinfo endpoint answered for another subject.")
            .into());
    }

    Ok(info)
}

/// A NumericDate (RFC 7519): seconds since the epoch, which may have a
/// fraction. One too large for an integer is no date.
pub fn time(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_number()?;

    if let Some(seconds) = number.as_i64() {
        return Some(seconds);
    }

    if number.is_u64() {
        return None;
    }

    number
        .as_f64()
        .filter(|seconds| seconds.abs() < 1e15)
        // Within ±1e15, so the conversion is exact.
        .map(|seconds| seconds.floor() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_dates_may_have_a_fraction() {
        assert_eq!(
            time(Some(&serde_json::json!(1_700_000_000))),
            Some(1_700_000_000)
        );
        assert_eq!(
            time(Some(&serde_json::json!(1_700_000_000.9))),
            Some(1_700_000_000)
        );
        assert_eq!(time(Some(&serde_json::json!("1700000000"))), None);
        assert_eq!(time(Some(&serde_json::json!(1e16))), None);
        assert_eq!(time(None), None);
    }
}
