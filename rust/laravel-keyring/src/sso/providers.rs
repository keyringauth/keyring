//! The drivers the PHP package ships: the OAuth 2.0 authorization code flow
//! every provider signs in with (`OAuth2Provider`), OpenID Connect on top of
//! it (`OidcProvider`), Google's and Microsoft's takes on that, and GitHub's
//! API, which says who its user is without an ID token.
//!
//! Every request carries a PKCE challenge (S256). The callback is only read
//! from the query string.

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use super::metadata::{self, Metadata};
use super::token::{ALGORITHMS, SignedToken};
use super::{
    AuthorizationRequest, Driver, Identity, LEEWAY, SsoFailed, SsoFailure, SsoFreshness,
    SsoProvider,
};
use crate::config::KeyringConfig;

/// What Keyring sends itself, which `parameters` can't replace.
const RESERVED: &[&str] = &[
    "response_type",
    "response_mode",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "max_age",
    "request",
    "request_uri",
];

const AUTH_METHODS: &[&str] = &["client_secret_basic", "client_secret_post", "none"];

/// What a discovery document has to name for a sign in to work.
const REQUIRED_ENDPOINTS: &[&str] = &["authorization_endpoint", "token_endpoint", "jwks_uri"];

/// The endpoints Keyring sends requests to itself, which have to stay out
/// of the server's own network.
const FETCHED_ENDPOINTS: &[&str] = &["token_endpoint", "jwks_uri", "userinfo_endpoint"];

const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const MICROSOFT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// The tenant every personal Microsoft account belongs to.
const MICROSOFT_CONSUMERS: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const MICROSOFT_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const GITHUB_ISSUER: &str = "https://github.com";
const GITHUB_API: &str = "https://api.github.com";

/// A provider from the config, checked as the PHP driver's constructor
/// checks it. Its discovery document is read once for each one built, which
/// is once per request.
pub(crate) struct Provider {
    config: SsoProvider,
    scopes: Option<Vec<String>>,
    tenant: String,
    discovery: OnceLock<Map<String, Value>>,
}

impl Provider {
    pub(crate) fn build(config: &SsoProvider) -> laravel::Result<Self> {
        let name = &config.name;
        let invalid = |message: String| Err(laravel::Error::msg(message));

        // The name goes in the routes' URLs, which take no other.
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return invalid(format!(
                "Identity provider [{name}] has a name with more than letters, digits, - and _."
            ));
        }

        if config.client_id.is_empty() {
            return invalid(format!("Identity provider [{name}] needs a client_id."));
        }

        if let Some(method) = &config.token_endpoint_auth_method
            && !AUTH_METHODS.contains(&method.as_str())
        {
            return invalid(format!(
                "Identity provider [{name}] has a \"token_endpoint_auth_method\" that isn't one of {}.",
                AUTH_METHODS.join(", ")
            ));
        }

        if let Some((parameter, _)) = config
            .parameters
            .iter()
            .find(|(parameter, _)| RESERVED.contains(&parameter.as_str()))
        {
            return invalid(format!(
                "Identity provider [{name}] can't set the [{parameter}] parameter: Keyring sends it."
            ));
        }

        // A null or empty scope is one left out on purpose, such as one an
        // env var turns on.
        let scopes = config.scopes.as_ref().map(|scopes| {
            scopes
                .iter()
                .filter(|scope| !scope.is_empty())
                .cloned()
                .collect::<Vec<_>>()
        });

        let mut tenant = String::new();

        let issuer = match config.driver {
            Driver::Oidc => config.issuer.clone().unwrap_or_default(),
            Driver::Google => GOOGLE_ISSUER.to_owned(),
            Driver::Microsoft => {
                let configured = config.tenant.clone().unwrap_or_else(|| "common".to_owned());

                if configured.is_empty()
                    || !configured
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
                {
                    return invalid(format!("Identity provider [{name}] has an invalid tenant."));
                }

                // Microsoft writes tenant IDs in lowercase, and domains are
                // the same either way.
                tenant = configured.to_lowercase();

                format!("{MICROSOFT_AUTHORITY}/{tenant}/v2.0")
            }
            Driver::GitHub => String::new(),
        };

        if config.driver != Driver::GitHub && !metadata::is_secure(&issuer, true) {
            return invalid(format!("Identity provider [{name}] needs an HTTPS issuer."));
        }

        let provider = Self {
            config: SsoProvider {
                issuer: Some(issuer),
                ..config.clone()
            },
            scopes,
            tenant,
            discovery: OnceLock::new(),
        };

        // A provider that can't be asked for a new sign in would have every
        // confirm through it fail, and no sign in through it count.
        if provider.config.freshness == Some(SsoFreshness::Reauthenticate)
            && !provider.supports_reauthentication()
        {
            return invalid(format!(
                "Identity provider [{name}] can't be asked for a new sign in, so its \"freshness\" can't be reauthenticate."
            ));
        }

        Ok(provider)
    }

    pub(crate) fn name(&self) -> &str {
        &self.config.name
    }

    pub(crate) fn label(&self) -> String {
        if let Some(label) = &self.config.label {
            return label.clone();
        }

        match self.config.driver {
            Driver::Google => "Google".to_owned(),
            Driver::Microsoft => "Microsoft".to_owned(),
            Driver::GitHub => "GitHub".to_owned(),
            Driver::Oidc => headline(&self.config.name),
        }
    }

    fn is_oidc(&self) -> bool {
        self.config.driver != Driver::GitHub
    }

    /// Whether it can say when the user signed in there, and be asked to
    /// have them sign in again: OpenID Connect can, GitHub can't.
    pub(crate) fn supports_reauthentication(&self) -> bool {
        self.is_oidc()
    }

    /// Its `freshness` from the config, or the driver's: reauthenticate for
    /// OpenID Connect and Microsoft, never for Google and GitHub.
    pub(crate) fn freshness(&self) -> SsoFreshness {
        self.config.freshness.unwrap_or(match self.config.driver {
            Driver::Oidc | Driver::Microsoft => SsoFreshness::Reauthenticate,
            Driver::Google | Driver::GitHub => SsoFreshness::Never,
        })
    }

    fn issuer(&self) -> &str {
        self.config.issuer.as_deref().unwrap_or_default()
    }

    fn client_id(&self) -> &str {
        &self.config.client_id
    }

    fn scopes(&self) -> Vec<String> {
        let configured = self
            .scopes
            .clone()
            .unwrap_or_else(|| match self.config.driver {
                Driver::GitHub => vec!["read:user".to_owned(), "user:email".to_owned()],
                _ => vec![
                    "openid".to_owned(),
                    "email".to_owned(),
                    "profile".to_owned(),
                ],
            });

        if !self.is_oidc() {
            return configured;
        }

        // Without openid the provider sends no ID token.
        let mut scopes = vec!["openid".to_owned()];

        for scope in configured {
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }

        scopes
    }

    /// The provider's discovery document, checked before it's cached.
    async fn discovery(&self, keyring: &KeyringConfig) -> laravel::Result<&Map<String, Value>> {
        if let Some(document) = self.discovery.get() {
            return Ok(document);
        }

        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer().trim_end_matches('/')
        );
        let document = Metadata::new(keyring)
            .discover(&url, |document| self.check_discovery(document))
            .await?;

        Ok(self.discovery.get_or_init(|| document))
    }

    /// Refuse a discovery document that isn't the issuer's own: one that
    /// names another issuer, or lacks an endpoint a sign in needs. The
    /// endpoints' addresses are checked as they're used.
    fn check_discovery(&self, document: &Map<String, Value>) -> Result<(), SsoFailed> {
        let trusted = document
            .get("issuer")
            .and_then(Value::as_str)
            .is_some_and(|issuer| self.trusts_discovered_issuer(issuer));

        if !trusted {
            return Err(self.unavailable("'s discovery document is for another issuer."));
        }

        for key in REQUIRED_ENDPOINTS {
            self.secure_endpoint_in(document, key)?;
        }

        Ok(())
    }

    fn trusts_discovered_issuer(&self, issuer: &str) -> bool {
        if self.config.driver != Driver::Microsoft {
            return issuer == self.issuer();
        }

        match self.tenant.as_str() {
            "common" | "organizations" => issuer == MICROSOFT_TEMPLATE,
            "consumers" => issuer == format!("{MICROSOFT_AUTHORITY}/{MICROSOFT_CONSUMERS}/v2.0"),
            // A tenant named by its domain is only known by its ID once
            // discovery answers.
            tenant => is_tenant_issuer(issuer) && (issuer == self.issuer() || !is_guid(tenant)),
        }
    }

    async fn discovered_issuer(&self, keyring: &KeyringConfig) -> laravel::Result<String> {
        Ok(self
            .discovery(keyring)
            .await?
            .get("issuer")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    /// An endpoint the document names, which has to be HTTPS, or for an
    /// issuer on this machine, may be plain HTTP there.
    fn secure_endpoint_in(
        &self,
        document: &Map<String, Value>,
        key: &str,
    ) -> Result<String, SsoFailed> {
        match document.get(key).and_then(Value::as_str) {
            Some(url) if metadata::is_secure(url, metadata::is_local(self.issuer())) => {
                Ok(url.to_owned())
            }
            _ => Err(self.unavailable(&format!("'s discovery document has no HTTPS {key}."))),
        }
    }

    /// An endpoint from discovery. One Keyring sends its own requests to
    /// also has to be somewhere [`Self::may_fetch`] allows.
    async fn endpoint(&self, keyring: &KeyringConfig, key: &str) -> laravel::Result<String> {
        let url = self.secure_endpoint_in(self.discovery(keyring).await?, key)?;

        if FETCHED_ENDPOINTS.contains(&key) && !self.may_fetch(&url).await {
            return Err(self
                .unavailable(&format!(
                    "'s discovery document names {key} on a private or local address. Set \"private_endpoints\" if that's where it is."
                ))
                .into());
        }

        Ok(url)
    }

    /// Whether Keyring may send its own requests to the URL, so a provider
    /// can't have it call the server's own services: when it's on the
    /// public internet, or on the issuer's own host and port. An issuer on
    /// this machine may name anywhere, as may one with `private_endpoints`.
    async fn may_fetch(&self, url: &str) -> bool {
        self.config.private_endpoints
            || metadata::is_local(self.issuer())
            || metadata::same_host(url, self.issuer())
            || !metadata::is_inward(url).await
    }

    async fn authorization_endpoint(&self, keyring: &KeyringConfig) -> laravel::Result<String> {
        match self.config.driver {
            Driver::GitHub => Ok("https://github.com/login/oauth/authorize".to_owned()),
            _ => self.endpoint(keyring, "authorization_endpoint").await,
        }
    }

    async fn token_endpoint(&self, keyring: &KeyringConfig) -> laravel::Result<String> {
        match self.config.driver {
            Driver::GitHub => Ok("https://github.com/login/oauth/access_token".to_owned()),
            _ => self.endpoint(keyring, "token_endpoint").await,
        }
    }

    /// Where to send the user: the configured parameters, then the
    /// request's state, PKCE challenge and, for OpenID Connect, its nonce,
    /// login hint, the claims parameter asking for `auth_time`, and what
    /// asks for a recent sign in.
    pub(crate) async fn authorization_url(
        &self,
        keyring: &KeyringConfig,
        request: &AuthorizationRequest,
    ) -> laravel::Result<String> {
        let endpoint = self.authorization_endpoint(keyring).await?;
        let mut parameters: Vec<(String, String)> = Vec::new();
        let mut set = |key: &str, value: String| {
            parameters.retain(|(kept, _)| kept != key);
            parameters.push((key.to_owned(), value));
        };

        for (key, value) in &self.config.parameters {
            set(key, value.clone());
        }

        set("response_type", "code".to_owned());
        set("client_id", self.client_id().to_owned());
        set("redirect_uri", request.redirect_uri.clone());
        set("scope", self.scopes().join(" "));
        set("state", request.state.clone());
        set("code_challenge", request.code_challenge());
        set("code_challenge_method", "S256".to_owned());

        if self.is_oidc() {
            set("nonce", request.nonce.clone());

            if let Some(hint) = &request.login_hint {
                set("login_hint", hint.clone());
            }

            let asks_auth_time =
                request.max_age.is_some() || self.freshness() == SsoFreshness::Reauthenticate;

            if asks_auth_time && self.takes_claims_parameter(keyring).await? {
                set("claims", self.claims_parameter());
            }

            if let Some(max_age) = request.max_age {
                match self.config.driver {
                    // Microsoft documents prompt=login, not max_age=0.
                    Driver::Microsoft if max_age == 0 => set("prompt", "login".to_owned()),
                    // Google takes no prompt=login.
                    Driver::Microsoft | Driver::Google => set("max_age", max_age.to_string()),
                    _ => {
                        set("max_age", max_age.to_string());

                        if max_age == 0 {
                            set("prompt", "login".to_owned());
                        }
                    }
                }
            }
        }

        let query = parameters
            .iter()
            .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
            .collect::<Vec<_>>()
            .join("&");

        let separator = if endpoint.contains('?') { '&' } else { '?' };

        Ok(format!("{endpoint}{separator}{query}"))
    }

    /// Whether `auth_time` can be asked for with the claims parameter: when
    /// discovery says the provider takes one. Google's doesn't say so, but
    /// its documentation asks for it that way.
    async fn takes_claims_parameter(&self, keyring: &KeyringConfig) -> laravel::Result<bool> {
        if self.config.driver == Driver::Google {
            return Ok(true);
        }

        Ok(self
            .discovery(keyring)
            .await?
            .get("claims_parameter_supported")
            .and_then(Value::as_bool)
            == Some(true))
    }

    /// The claims parameter: any the config's `parameters` ask for, with
    /// `auth_time` in the ID token as an essential claim.
    fn claims_parameter(&self) -> String {
        let mut claims = self
            .config
            .parameters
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

    /// Who the callback says signed in.
    pub(crate) async fn identify(
        &self,
        keyring: &KeyringConfig,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        self.check_callback(keyring, query).await?;

        let code = match query.get("code").and_then(Value::as_str) {
            Some(code) if !code.is_empty() => code,
            _ => {
                return Err(SsoFailed::because(
                    SsoFailure::InvalidResponse,
                    format!("The callback from [{}] has no code.", self.name()),
                )
                .into());
            }
        };

        let tokens = self.exchange(keyring, request, code).await?;

        if self.is_oidc() {
            self.oidc_identity(keyring, request, &tokens, query).await
        } else {
            self.github_identity(request, &tokens).await
        }
    }

    /// Refuse a callback that says the provider didn't sign anyone in, or
    /// for OpenID Connect, came from another issuer (RFC 9207).
    async fn check_callback(
        &self,
        keyring: &KeyringConfig,
        query: &Map<String, Value>,
    ) -> laravel::Result<()> {
        if self.is_oidc() {
            let issuer = query.get("iss");

            if issuer.is_none()
                && self
                    .discovery(keyring)
                    .await?
                    .get("authorization_response_iss_parameter_supported")
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                return Err(SsoFailed::because(
                    SsoFailure::InvalidResponse,
                    format!(
                        "The callback from [{}] has no iss, which its discovery says it sends.",
                        self.name()
                    ),
                )
                .into());
            }

            if let Some(issuer) = issuer {
                let accepted = match issuer.as_str() {
                    Some(issuer) => self.accepts_issuer_parameter(keyring, issuer).await?,
                    None => false,
                };

                if !accepted {
                    return Err(self.another_issuer().into());
                }
            }
        }

        if let Some(error) = query.get("error").filter(|error| !error.is_null()) {
            if error.as_str() == Some("access_denied") {
                return Err(SsoFailed::because(
                    SsoFailure::Denied,
                    format!("The user declined to sign in with [{}].", self.name()),
                )
                .into());
            }

            return Err(SsoFailed::because(
                SsoFailure::ProviderError,
                format!(
                    "[{}] answered with the error [{}].",
                    self.name(),
                    printable(error)
                ),
            )
            .into());
        }

        Ok(())
    }

    async fn accepts_issuer_parameter(
        &self,
        keyring: &KeyringConfig,
        issuer: &str,
    ) -> laravel::Result<bool> {
        let discovered = self.discovered_issuer(keyring).await?;

        Ok(
            if self.config.driver == Driver::Microsoft && discovered == MICROSOFT_TEMPLATE {
                is_tenant_issuer(issuer)
            } else {
                issuer == discovered
            },
        )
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

    /// How the exchange proves the client is who it says: GitHub's in the
    /// form, the config's method, or for OpenID Connect, what discovery
    /// lists when it lists only `client_secret_post`.
    async fn auth_method(&self, keyring: &KeyringConfig) -> laravel::Result<String> {
        if self.config.driver == Driver::GitHub {
            return Ok("client_secret_post".to_owned());
        }

        if let Some(method) = &self.config.token_endpoint_auth_method {
            return Ok(method.clone());
        }

        let supported = self
            .discovery(keyring)
            .await?
            .get("token_endpoint_auth_methods_supported")
            .and_then(Value::as_array)
            .map(|methods| methods.iter().filter_map(Value::as_str).collect::<Vec<_>>());

        Ok(match supported {
            Some(methods)
                if !methods.contains(&"client_secret_basic")
                    && methods.contains(&"client_secret_post") =>
            {
                "client_secret_post".to_owned()
            }
            _ => "client_secret_basic".to_owned(),
        })
    }

    /// Swap the code for tokens, proving with the code verifier that this
    /// is who asked for it, and with the client's secret, where it has one.
    async fn exchange(
        &self,
        keyring: &KeyringConfig,
        request: &AuthorizationRequest,
        code: &str,
    ) -> laravel::Result<Map<String, Value>> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", request.redirect_uri.clone()),
            ("code_verifier", request.code_verifier.clone()),
        ];

        let endpoint = self.token_endpoint(keyring).await?;
        let method = self.auth_method(keyring).await?;
        let mut pending = metadata::http().post(&endpoint).accept_json();

        match self
            .config
            .client_secret
            .as_deref()
            .filter(|secret| !secret.is_empty())
        {
            Some(secret) if method == "client_secret_post" => {
                form.push(("client_id", self.client_id().to_owned()));
                form.push(("client_secret", secret.to_owned()));
            }
            Some(secret) if method != "none" => {
                // Each half is form-encoded first (RFC 6749, Sec. 2.3.1), so
                // a colon in the ID can't move where the secret starts.
                let credentials =
                    format!("{}:{}", form_encode(self.client_id()), form_encode(secret));
                pending = pending.header(
                    "Authorization",
                    format!("Basic {}", STANDARD.encode(credentials)),
                );
            }
            _ => form.push(("client_id", self.client_id().to_owned())),
        }

        let response = pending.form(form).send().await.map_err(|_| {
            SsoFailed::because(
                SsoFailure::ExchangeFailed,
                format!("[{}]'s token endpoint could not be reached.", self.name()),
            )
        })?;

        let tokens = match response.json::<Value>() {
            Ok(Value::Object(tokens)) => Some(tokens),
            _ => None,
        };

        // Some providers (GitHub) answer a refused code with a 200 and an
        // error in the body. A null one is none, as PHP's `isset()` reads it.
        let error = tokens
            .as_ref()
            .and_then(|tokens| tokens.get("error"))
            .filter(|error| !error.is_null());

        let tokens = match tokens {
            Some(tokens) if error.is_none() && response.successful() => tokens,
            _ => {
                let error = error.map_or_else(String::new, |error| {
                    format!(" with the error [{}]", printable(error))
                });

                return Err(SsoFailed::because(
                    SsoFailure::ExchangeFailed,
                    format!(
                        "[{}]'s token endpoint refused the code ({}){error}.",
                        self.name(),
                        response.status().as_u16()
                    ),
                )
                .into());
            }
        };

        if !tokens.get("access_token").is_some_and(Value::is_string) {
            return Err(SsoFailed::because(
                SsoFailure::ExchangeFailed,
                format!("[{}]'s token endpoint sent no access token.", self.name()),
            )
            .into());
        }

        Ok(tokens)
    }

    async fn oidc_identity(
        &self,
        keyring: &KeyringConfig,
        request: &AuthorizationRequest,
        tokens: &Map<String, Value>,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let Some(id_token) = tokens.get("id_token").and_then(Value::as_str) else {
            return Err(SsoFailed::because(
                SsoFailure::InvalidToken,
                format!("[{}]'s token endpoint sent no ID token.", self.name()),
            )
            .into());
        };

        let claims = self.verify(keyring, id_token, request).await?;
        let issuer = claims
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        // Where the issuer is only known from the token (Microsoft's
        // multi-tenant endpoints), the callback's has to match it too.
        if let Some(callback) = query.get("iss")
            && callback.as_str() != Some(issuer.as_str())
        {
            return Err(self.another_issuer().into());
        }

        let string = |key: &str| claims.get(key).and_then(Value::as_str).map(str::to_owned);
        let email = string("email");
        let email_verified = email.is_some()
            && match self.config.driver {
                // Microsoft's email is whatever an administrator typed,
                // unless the tenant that owns its domain vouches for it.
                Driver::Microsoft => claims.get("xms_edov") == Some(&Value::Bool(true)),
                _ => claims.get("email_verified") == Some(&Value::Bool(true)),
            };
        let auth_time = time(claims.get("auth_time"));

        // A request for a recent sign in needs auth_time, which Microsoft
        // only sends once the app registration asks for it.
        if self.config.driver == Driver::Microsoft
            && request.max_age.is_some()
            && claims.get("auth_time").is_none_or(Value::is_null)
        {
            return Err(SsoFailed::because(
                SsoFailure::StaleAuthentication,
                format!(
                    "[{}] didn't say when the user signed in, which a request with max_age needs. Microsoft only sends auth_time as an optional claim: in the Microsoft Entra admin center, open the app registration, then Token configuration, Add optional claim, choose the ID token type and tick auth_time (or add {{\"name\": \"auth_time\"}} to optionalClaims.idToken in its manifest). See https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims. Or set the provider's \"freshness\" to \"never\".",
                    self.name()
                ),
            )
            .into());
        }

        Ok(Identity {
            request: request.clone(),
            provider: self.name().to_owned(),
            issuer,
            subject: string("sub").unwrap_or_default(),
            email,
            email_verified,
            name: string("name"),
            auth_time,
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
        })
    }

    /// The ID token's claims, once it has passed every check OpenID
    /// Connect Core 1.0 asks for (Sec. 3.1.3.7). Its `iss` is then the
    /// issuer as it should be named, and its `sub` a string.
    async fn verify(
        &self,
        keyring: &KeyringConfig,
        id_token: &str,
        request: &AuthorizationRequest,
    ) -> laravel::Result<Map<String, Value>> {
        let token = SignedToken::parse(id_token)
            .map_err(|why| self.refuse(&format!("The ID token is unreadable: {why}")))?;

        if !token
            .algorithm()
            .is_some_and(|alg| ALGORITHMS.contains(&alg))
        {
            let algorithm = token
                .algorithm()
                .map_or(Value::Null, |alg| Value::String(alg.to_owned()));

            return Err(self
                .refuse(&format!(
                    "The ID token is signed with [{}], which isn't allowed.",
                    printable(&algorithm)
                ))
                .into());
        }

        if !self.signed_by_provider(keyring, &token).await? {
            return Err(self
                .refuse("The ID token is not signed by any of the provider's keys.")
                .into());
        }

        let claims = token.claims.clone();
        let now = crate::login::unix_now();

        let Some(issuer) = self.accepted_issuer(keyring, &claims).await? else {
            return Err(self.refuse("The ID token is from another issuer.").into());
        };

        let audience: Option<Vec<&Value>> = match claims.get("aud") {
            Some(Value::String(_)) => claims.get("aud").map(|aud| vec![aud]),
            Some(Value::Array(audience)) => Some(audience.iter().collect()),
            _ => None,
        };

        let Some(audience) = audience.filter(|audience| {
            audience
                .iter()
                .any(|aud| aud.as_str() == Some(self.client_id()))
        }) else {
            return Err(self.refuse("The ID token is for another app.").into());
        };

        // The party it was issued to, which has to be this app when it's
        // named, and has to be named when the token is for others too.
        let issued_to_another = match claims.get("azp") {
            Some(azp) => azp.as_str() != Some(self.client_id()),
            None => audience.len() > 1,
        };

        if issued_to_another {
            return Err(self
                .refuse("The ID token was issued to another app.")
                .into());
        }

        if time(claims.get("exp")).is_none_or(|expires| expires + LEEWAY <= now) {
            return Err(self.refuse("The ID token has expired.").into());
        }

        if time(claims.get("iat")).is_none_or(|issued| issued - LEEWAY > now) {
            return Err(self
                .refuse("The ID token has no time of issue, or one in the future.")
                .into());
        }

        if claims.contains_key("nbf")
            && time(claims.get("nbf")).is_none_or(|not_before| not_before - LEEWAY > now)
        {
            return Err(self.refuse("The ID token is not valid yet.").into());
        }

        let nonce_matches = claims
            .get("nonce")
            .and_then(Value::as_str)
            .is_some_and(|nonce| bool::from(nonce.as_bytes().ct_eq(request.nonce.as_bytes())));

        if !nonce_matches {
            return Err(self
                .refuse("The ID token was issued for another sign in.")
                .into());
        }

        if !claims
            .get("sub")
            .and_then(Value::as_str)
            .is_some_and(|sub| !sub.is_empty() && sub.len() <= 255)
        {
            return Err(self.refuse("The ID token names no subject.").into());
        }

        let mut claims = claims;
        claims.insert("iss".to_owned(), Value::String(issuer));

        Ok(claims)
    }

    /// The issuer named the way Keyring keeps it, when the token's `iss` is
    /// one this provider issues as.
    async fn accepted_issuer(
        &self,
        keyring: &KeyringConfig,
        claims: &Map<String, Value>,
    ) -> laravel::Result<Option<String>> {
        let iss = claims.get("iss").and_then(Value::as_str);
        let discovered = self.discovered_issuer(keyring).await?;

        Ok(match self.config.driver {
            // Google names its issuer with or without the scheme.
            Driver::Google => iss
                .filter(|iss| [GOOGLE_ISSUER, "accounts.google.com"].contains(iss))
                .map(|_| GOOGLE_ISSUER.to_owned()),
            Driver::Microsoft if discovered == MICROSOFT_TEMPLATE => {
                let tenant = claims
                    .get("tid")
                    .and_then(Value::as_str)
                    .filter(|tid| is_guid(tid));

                // "organizations" is for work and school accounts alone.
                match tenant {
                    Some(tenant)
                        if !(self.tenant == "organizations" && tenant == MICROSOFT_CONSUMERS) =>
                    {
                        let issuer = MICROSOFT_TEMPLATE.replace("{tenantid}", tenant);

                        (iss == Some(issuer.as_str())).then_some(issuer)
                    }
                    _ => None,
                }
            }
            _ => (iss == Some(discovered.as_str())).then_some(discovered),
        })
    }

    /// Whether one of the provider's keys signed the token. A key ID that
    /// isn't among them may be a key the provider has only just started
    /// signing with, so the keys are read again, as often as
    /// [`REFETCH_EVERY`](metadata::REFETCH_EVERY) allows.
    async fn signed_by_provider(
        &self,
        keyring: &KeyringConfig,
        token: &SignedToken,
    ) -> laravel::Result<bool> {
        let metadata = Metadata::new(keyring);
        let url = self.endpoint(keyring, "jwks_uri").await?;
        let keys = metadata.keys(&url).await?;

        if self.signed_by_one_of(keyring, token, &keys).await? {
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

        Ok(match metadata.refresh_keys(&url).await? {
            Some(keys) => self.signed_by_one_of(keyring, token, &keys).await?,
            None => false,
        })
    }

    async fn signed_by_one_of(
        &self,
        keyring: &KeyringConfig,
        token: &SignedToken,
        keys: &[Map<String, Value>],
    ) -> laravel::Result<bool> {
        let kid = token.key_id();
        let template = self.config.driver == Driver::Microsoft
            && self.discovered_issuer(keyring).await? == MICROSOFT_TEMPLATE;

        // With Microsoft's template, a key with an "issuer" only vouches for
        // a token whose "iss" it is, with the token's own "tid" in it.
        let tenant = token.claims.get("tid").and_then(Value::as_str);
        let iss = token.claims.get("iss").and_then(Value::as_str);
        let vouches = |key: &Map<String, Value>| {
            !template
                || match key.get("issuer") {
                    None => true,
                    Some(Value::String(issuer)) => match (tenant, iss) {
                        (Some(tenant), Some(iss)) => issuer.replace("{tenantid}", tenant) == iss,
                        _ => false,
                    },
                    Some(_) => false,
                }
        };

        Ok(keys.iter().any(|key| {
            vouches(key)
                && kid.is_none_or(|kid| key.get("kid").and_then(Value::as_str) == Some(kid))
                && token.signed_by(key)
        }))
    }

    /// Who GitHub's API says the access token is for. The subject is the
    /// account's numeric ID: a login can be renamed. An address is only
    /// verified when it's the primary one and GitHub says so, which takes
    /// the `user:email` scope.
    async fn github_identity(
        &self,
        request: &AuthorizationRequest,
        tokens: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let access = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let user = match self.github_api(access, "/user").await? {
            Value::Object(user) => user,
            _ => Map::new(),
        };

        let Some(id) = user.get("id").and_then(Value::as_i64).filter(|id| *id >= 1) else {
            return Err(SsoFailed::because(
                SsoFailure::Unavailable,
                format!("[{}]'s user API named no account.", self.name()),
            )
            .into());
        };

        let mut email = user.get("email").and_then(Value::as_str).map(str::to_owned);
        let mut verified = false;

        // GitHub lists the scopes it granted with commas, which may be
        // fewer than were asked for.
        let granted: Vec<&str> = tokens
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .collect();

        if granted
            .iter()
            .any(|scope| ["user:email", "user"].contains(scope))
            && let Value::Array(addresses) = self.github_api(access, "/user/emails").await?
        {
            for address in addresses {
                if address.get("primary") == Some(&Value::Bool(true))
                    && let Some(primary) = address.get("email").and_then(Value::as_str)
                {
                    email = Some(primary.to_owned());
                    verified = address.get("verified") == Some(&Value::Bool(true));
                }
            }
        }

        let string = |key: &str| user.get(key).and_then(Value::as_str).map(str::to_owned);

        Ok(Identity {
            request: request.clone(),
            provider: self.name().to_owned(),
            issuer: GITHUB_ISSUER.to_owned(),
            subject: id.to_string(),
            email,
            email_verified: verified,
            name: string("name").or_else(|| string("login")),
            auth_time: None,
            amr: Vec::new(),
            acr: None,
            claims: user,
        })
    }

    async fn github_api(&self, token: &str, path: &str) -> laravel::Result<Value> {
        let unreadable = || {
            SsoFailed::because(
                SsoFailure::Unavailable,
                format!("[{}]'s API could not be read at [{path}].", self.name()),
            )
        };

        let response = metadata::http()
            .get(format!("{GITHUB_API}{path}"))
            .token(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|_| unreadable())?;

        if !response.successful() {
            return Err(unreadable().into());
        }

        match response.json::<Value>() {
            Ok(body @ (Value::Object(_) | Value::Array(_))) => Ok(body),
            _ => Err(SsoFailed::because(
                SsoFailure::Unavailable,
                format!(
                    "[{}]'s API did not answer with JSON at [{path}].",
                    self.name()
                ),
            )
            .into()),
        }
    }

    fn refuse(&self, why: &str) -> SsoFailed {
        SsoFailed::because(
            SsoFailure::InvalidToken,
            format!("[{}]: {why}", self.name()),
        )
    }

    fn unavailable(&self, what: &str) -> SsoFailed {
        SsoFailed::because(SsoFailure::Unavailable, format!("[{}]{what}", self.name()))
    }
}

/// A NumericDate (RFC 7519): seconds since the epoch, which may have a
/// fraction. One too large for an integer is no date.
fn time(value: Option<&Value>) -> Option<i64> {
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

/// An error code from the provider, as far as it's safe to put in a message
/// that gets logged: short ASCII words, as RFC 6749 has them.
fn printable(value: &Value) -> String {
    match value.as_str() {
        Some(code)
            if !code.is_empty()
                && code.len() <= 64
                && code.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                }) =>
        {
            code.to_owned()
        }
        _ => "unreadable".to_owned(),
    }
}

fn is_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();

    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length
                && group
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn is_tenant_issuer(issuer: &str) -> bool {
    issuer
        .strip_prefix(MICROSOFT_AUTHORITY)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.strip_suffix("/v2.0"))
        .is_some_and(is_guid)
}

/// A provider's name as a label, as Laravel's `Str::headline()` writes it:
/// split before each capital letter, each piece in title case, and `-` and
/// `_` as spaces. So `my_provider` is `My Provider`, and `AzureAD` is
/// `Azure A D`, as it is in the PHP package.
fn headline(name: &str) -> String {
    let mut pieces: Vec<String> = Vec::new();

    for character in name.chars() {
        match pieces.last_mut() {
            Some(piece) if !character.is_uppercase() => piece.push(character),
            _ => pieces.push(character.to_string()),
        }
    }

    pieces
        .iter()
        .map(|piece| title(piece))
        .collect::<Vec<_>>()
        .join("_")
        .split(['-', '_', ' '])
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// PHP's `MB_CASE_TITLE`: each word's first letter in capitals, the rest
/// in lower case.
fn title(piece: &str) -> String {
    let mut titled = String::new();
    let mut in_word = false;

    for character in piece.chars() {
        if in_word {
            titled.extend(character.to_lowercase());
        } else {
            titled.extend(character.to_uppercase());
        }

        in_word = character.is_alphabetic();
    }

    titled
}

/// RFC 3986 percent-encoding, as PHP's `http_build_query()` with
/// `PHP_QUERY_RFC3986`.
fn encode(value: &str) -> String {
    let mut encoded = String::new();

    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }

    encoded
}

/// Form encoding, as PHP's `urlencode()`: a space is a `+`.
fn form_encode(value: &str) -> String {
    let mut encoded = String::new();

    for byte in value.bytes() {
        match byte {
            b' ' => encoded.push('+'),
            _ if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }

    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_default_to_the_name_as_a_headline() {
        // As Laravel's `Str::headline()` gives them.
        for (name, label) in [
            ("acme", "Acme"),
            ("my_provider", "My Provider"),
            ("okta-workforce", "Okta Workforce"),
            ("myProvider", "My Provider"),
            ("AzureAD", "Azure A D"),
            ("azure_ad", "Azure Ad"),
            ("OKTA", "O K T A"),
            ("keycloak2", "Keycloak2"),
            ("K8S", "K8 S"),
            ("k8s", "K8S"),
            ("2fa", "2Fa"),
            ("a1b", "A1B"),
        ] {
            assert_eq!(headline(name), label, "{name}");
        }
    }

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

    #[test]
    fn only_short_error_codes_are_logged() {
        assert_eq!(
            printable(&serde_json::json!("invalid_grant")),
            "invalid_grant"
        );
        assert_eq!(printable(&serde_json::json!("<script>")), "unreadable");
        assert_eq!(printable(&serde_json::json!(1)), "unreadable");
    }

    #[test]
    fn microsoft_tenants_are_guids() {
        assert!(is_guid(MICROSOFT_CONSUMERS));
        assert!(!is_guid("contoso.onmicrosoft.com"));
        assert!(is_tenant_issuer(&format!(
            "{MICROSOFT_AUTHORITY}/{MICROSOFT_CONSUMERS}/v2.0"
        )));
        assert!(!is_tenant_issuer(MICROSOFT_TEMPLATE));
    }

    #[test]
    fn a_colon_in_the_client_id_cant_move_where_the_secret_starts() {
        assert_eq!(form_encode("a:b c"), "a%3Ab+c");
    }
}
