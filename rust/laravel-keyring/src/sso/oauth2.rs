//! The OAuth 2.0 authorization code flow (RFC 6749) that every provider
//! signs in with, as the PHP package's `OAuth2Provider`: the user is sent to
//! the provider, comes back with a code, and the code is exchanged for
//! tokens, which a driver turns into who they are.
//!
//! Every request carries a PKCE challenge (RFC 7636, S256), as OAuth 2.1
//! and RFC 9700 ask of every client, secret or not, unless the driver says
//! the provider takes none ([`OAuth2::without_pkce`]). The callback is read
//! from the query string. A driver whose provider posts it back
//! (`response_mode=form_post`, as Apple's does, [`OAuth2::form_post`]) gets
//! it through Keyring's `POST` callback, which holds it for the browser
//! that started the sign in, since a cross-site `POST` comes without the
//! `SameSite=Lax` session cookie.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::http::client::{Client, PendingRequest};
use serde_json::{Map, Value};

use super::metadata;
use super::{AuthorizationRequest, SsoFailed, SsoFailure, SsoProvider};

/// What Keyring sends itself, which a provider's `parameters` can't
/// replace, as the PHP package's `OAuth2Provider::RESERVED`. `max_age` is
/// here because asking for it means checking `auth_time` against it, which
/// Keyring does when it asks for it itself.
pub const RESERVED: &[&str] = &[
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

/// The `token_endpoint_auth_method` values [`OAuth2::exchange`] knows, as
/// the PHP package's `allowedAuthMethods()`.
pub const AUTH_METHODS: &[&str] = &["client_secret_basic", "client_secret_post", "none"];

/// The pieces of the OAuth 2.0 authorization code flow, for a driver of the
/// application's own, as the PHP package's `OAuth2Provider` gives a
/// subclass: the provider's entry in `sso.providers`, checked as that
/// class's constructor checks it, the URL to send the user to, the
/// callback's checks and the code's exchange, with PKCE and the client's
/// authentication.
///
/// A driver keeps one and implements
/// [`IdentityProvider`](super::IdentityProvider) with it, supplying what a
/// PHP subclass does: the authorization and token endpoints, its default
/// scopes and label, and who the tokens say signed in, usually read from
/// the provider's API with [`read_api`](Self::read_api). Use the account's
/// permanent ID as the subject, never a username or an address, and set
/// `email_verified` only when the provider says so.
///
/// ```no_run
/// use laravel_keyring::sso::{
///     self, AuthorizationRequest, Identity, IdentityProvider, OAuth2, SsoFailed, SsoFailure,
///     SsoProvider,
/// };
/// use serde_json::{Map, Value};
///
/// struct Discord {
///     oauth: OAuth2,
/// }
///
/// impl Discord {
///     fn new(provider: &SsoProvider) -> laravel::Result<Self> {
///         Ok(Self {
///             oauth: OAuth2::new(provider)?
///                 .default_scopes(["identify", "email"])
///                 .default_label("Discord"),
///         })
///     }
/// }
///
/// impl IdentityProvider for Discord {
///     fn name(&self) -> &str {
///         self.oauth.name()
///     }
///
///     fn label(&self) -> String {
///         self.oauth.label()
///     }
///
///     async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
///         Ok(self.oauth.authorization_url(
///             "https://discord.com/oauth2/authorize",
///             self.oauth.authorization_parameters(request),
///         ))
///     }
///
///     async fn identify(
///         &self,
///         request: &AuthorizationRequest,
///         query: &Map<String, Value>,
///     ) -> laravel::Result<Identity> {
///         let tokens = self
///             .oauth
///             .tokens("https://discord.com/api/oauth2/token", request, query)
///             .await?;
///         let user = self
///             .oauth
///             .read_api(
///                 sso::http()
///                     .get("https://discord.com/api/users/@me")
///                     .token(tokens.access_token()),
///                 "/users/@me",
///             )
///             .await?;
///
///         let Some(id) = user.get("id").and_then(Value::as_str) else {
///             return Err(SsoFailed::because(SsoFailure::Unavailable, "Discord named no account.").into());
///         };
///         let email = user.get("email").and_then(Value::as_str).map(str::to_owned);
///
///         Ok(Identity {
///             email_verified: email.is_some() && user.get("verified") == Some(&Value::Bool(true)),
///             email,
///             ..Identity::new(request, self.name(), "https://discord.com", id)
///         })
///     }
/// }
/// ```
#[derive(Clone)]
pub struct OAuth2 {
    config: SsoProvider,
    default_scopes: Vec<String>,
    default_label: Option<String>,
    pkce: bool,
    form_post: bool,
}

impl OAuth2 {
    /// The provider's entry, checked as the PHP package's `OAuth2Provider`
    /// constructor checks it: it needs a `client_id`, its
    /// `token_endpoint_auth_method` has to be one of [`AUTH_METHODS`], and
    /// its `parameters` can't set any of [`RESERVED`]. An empty scope is
    /// one left out on purpose, such as one an env var turns on, so it's
    /// dropped.
    ///
    /// # Errors
    ///
    /// When the entry can't work, saying why. Keyring reports it, fails
    /// the provider's routes with a server error and leaves it off the
    /// login page.
    pub fn new(config: &SsoProvider) -> laravel::Result<Self> {
        Self::with_auth_methods(config, AUTH_METHODS)
    }

    /// As [`new`](Self::new), with the `token_endpoint_auth_method` values
    /// the config may name, as a PHP subclass overrides
    /// `allowedAuthMethods()`: for a driver that exchanges the code itself
    /// for a method [`exchange`](Self::exchange) doesn't know.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn with_auth_methods(config: &SsoProvider, allowed: &[&str]) -> laravel::Result<Self> {
        let name = &config.name;
        let invalid = |message: String| Err(laravel::Error::msg(message));

        if config.client_id.is_empty() {
            return invalid(format!("Identity provider [{name}] needs a client_id."));
        }

        if let Some(method) = &config.token_endpoint_auth_method
            && !allowed.contains(&method.as_str())
        {
            return invalid(format!(
                "Identity provider [{name}] has a \"token_endpoint_auth_method\" that isn't one of {}.",
                allowed.join(", ")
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

        let mut config = config.clone();
        config.scopes = config.scopes.map(|scopes| {
            scopes
                .into_iter()
                .filter(|scope| !scope.is_empty())
                .collect()
        });

        Ok(Self {
            config,
            default_scopes: Vec::new(),
            default_label: None,
            pkce: true,
            form_post: false,
        })
    }

    /// Send no PKCE challenge, nor its verifier with the code, as the PHP
    /// package's `usesPkce()` returning `false`: for a provider that doesn't
    /// document it (Apple). Every provider should take one; without it, the
    /// nonce is what ties the code to the sign in.
    #[must_use]
    pub fn without_pkce(mut self) -> Self {
        self.pkce = false;
        self
    }

    /// Whether the user is sent with a PKCE challenge.
    pub fn uses_pkce(&self) -> bool {
        self.pkce
    }

    /// Have the provider post the callback back (`response_mode=form_post`),
    /// as the PHP package's `responseMode()` returning `"form_post"`. Keyring
    /// then binds each sign in to the browser with a cookie of its own and
    /// takes the callback at `POST /auth/{provider}/callback`; a driver
    /// says so with [`IdentityProvider::posts_back`](super::IdentityProvider::posts_back).
    #[must_use]
    pub fn form_post(mut self) -> Self {
        self.form_post = true;
        self
    }

    /// Whether the provider posts the callback back.
    pub fn posts_back(&self) -> bool {
        self.form_post
    }

    /// The same, proving the client with this secret at the token endpoint:
    /// for a driver that makes one for each request, as Apple's signs it.
    #[must_use]
    pub fn with_client_secret(&self, secret: String) -> Self {
        let mut oauth = self.clone();
        oauth.config.client_secret = Some(secret);
        oauth
    }

    /// The scopes asked for when the config names none, as a PHP
    /// subclass's `defaultScopes()`.
    #[must_use]
    pub fn default_scopes<S: Into<String>>(mut self, scopes: impl IntoIterator<Item = S>) -> Self {
        self.default_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// What its button says when the config's `label` doesn't, as a PHP
    /// subclass's `defaultLabel()`. Without one, the provider's name as a
    /// headline: `my_provider` is `My Provider`.
    #[must_use]
    pub fn default_label(mut self, label: impl Into<String>) -> Self {
        self.default_label = Some(label.into());
        self
    }

    /// The provider's entry, as checked.
    pub fn config(&self) -> &SsoProvider {
        &self.config
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub fn client_id(&self) -> &str {
        &self.config.client_id
    }

    /// What its button says: the config's `label`, else the default.
    pub fn label(&self) -> String {
        self.config.label.clone().unwrap_or_else(|| {
            self.default_label
                .clone()
                .unwrap_or_else(|| headline(self.name()))
        })
    }

    /// The scopes asked for: the config's, else the default ones.
    pub fn scopes(&self) -> Vec<String> {
        self.config
            .scopes
            .clone()
            .unwrap_or_else(|| self.default_scopes.clone())
    }

    /// Anything more the config sends the user with: a `prompt` or a
    /// `login_hint`, say.
    pub fn parameters(&self) -> &[(String, String)] {
        &self.config.parameters
    }

    /// How [`exchange`](Self::exchange) proves the client is who it says:
    /// the config's `token_endpoint_auth_method`, or `client_secret_basic`
    /// without one.
    pub fn auth_method(&self) -> &str {
        self.config
            .token_endpoint_auth_method
            .as_deref()
            .unwrap_or("client_secret_basic")
    }

    /// What Keyring sends the user with, as the PHP package's
    /// `authorizationParameters()`: `response_type=code`, the client's ID,
    /// the request's redirect URI, the [`scopes`](Self::scopes), the
    /// request's state, its PKCE challenge (S256) unless
    /// [`without_pkce`](Self::without_pkce), and `response_mode=form_post`
    /// with [`form_post`](Self::form_post). Add to them before building the
    /// URL with [`authorization_url`](Self::authorization_url).
    pub fn authorization_parameters(
        &self,
        request: &AuthorizationRequest,
    ) -> Vec<(String, String)> {
        let mut parameters = vec![
            ("response_type".to_owned(), "code".to_owned()),
            ("client_id".to_owned(), self.client_id().to_owned()),
            ("redirect_uri".to_owned(), request.redirect_uri.clone()),
            ("scope".to_owned(), self.scopes().join(" ")),
            ("state".to_owned(), request.state.clone()),
        ];

        if self.pkce {
            parameters.push(("code_challenge".to_owned(), request.code_challenge()));
            parameters.push(("code_challenge_method".to_owned(), "S256".to_owned()));
        }

        if self.form_post {
            parameters.push(("response_mode".to_owned(), "form_post".to_owned()));
        }

        parameters
    }

    /// Where to send the user: the endpoint with the config's `parameters`,
    /// then these, a later one with the same name in place of an earlier
    /// one, each encoded as RFC 3986 has it.
    pub fn authorization_url(
        &self,
        endpoint: &str,
        parameters: impl IntoIterator<Item = (String, String)>,
    ) -> String {
        let mut query = Parameters::default();

        for (key, value) in self.parameters() {
            query.set(key, value.clone());
        }

        for (key, value) in parameters {
            query.set(&key, value);
        }

        let separator = if endpoint.contains('?') { '&' } else { '?' };

        format!("{endpoint}{separator}{}", query.encoded())
    }

    /// Refuse a callback that says the provider didn't sign anyone in: the
    /// user declined (`access_denied`), or it answered with an error of its
    /// own.
    ///
    /// # Errors
    ///
    /// An [`SsoFailed`], `Denied` or `ProviderError`.
    pub fn check_callback(&self, query: &Map<String, Value>) -> Result<(), SsoFailed> {
        let Some(error) = query.get("error").filter(|error| !error.is_null()) else {
            return Ok(());
        };

        if error.as_str() == Some("access_denied") {
            return Err(SsoFailed::because(
                SsoFailure::Denied,
                format!("The user declined to sign in with [{}].", self.name()),
            ));
        }

        Err(SsoFailed::because(
            SsoFailure::ProviderError,
            format!(
                "[{}] answered with the error [{}].",
                self.name(),
                printable(error)
            ),
        ))
    }

    /// The callback's code.
    ///
    /// # Errors
    ///
    /// An [`SsoFailed`], `InvalidResponse`, for a callback with none.
    pub fn code<'q>(&self, query: &'q Map<String, Value>) -> Result<&'q str, SsoFailed> {
        match query.get("code").and_then(Value::as_str) {
            Some(code) if !code.is_empty() => Ok(code),
            _ => Err(SsoFailed::because(
                SsoFailure::InvalidResponse,
                format!("The callback from [{}] has no code.", self.name()),
            )),
        }
    }

    /// The tokens the callback's code is worth, as the PHP package's
    /// `identify()` gets them before `identityFrom()`: the callback checked
    /// ([`check_callback`](Self::check_callback)), its code taken
    /// ([`code`](Self::code)) and exchanged at the token endpoint
    /// ([`exchange`](Self::exchange)).
    ///
    /// # Errors
    ///
    /// An [`SsoFailed`] from any of those.
    pub async fn tokens(
        &self,
        token_endpoint: &str,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Tokens> {
        self.check_callback(query)?;
        let code = self.code(query)?;

        self.exchange(token_endpoint, request, code).await
    }

    /// Swap the code for tokens at the token endpoint, proving with the
    /// request's code verifier that this is who asked for it, and with the
    /// client's secret in the way [`auth_method`](Self::auth_method) picks.
    ///
    /// # Errors
    ///
    /// As [`exchange_with`](Self::exchange_with).
    pub async fn exchange(
        &self,
        token_endpoint: &str,
        request: &AuthorizationRequest,
        code: &str,
    ) -> laravel::Result<Tokens> {
        self.exchange_with(token_endpoint, self.auth_method(), request, code)
            .await
    }

    /// As [`exchange`](Self::exchange), proving the client with `method`:
    /// `client_secret_basic` (the ID and secret, each form-encoded, in an
    /// `Authorization: Basic` header), `client_secret_post` (both in the
    /// form) or `none`. A client without a secret (a public client) sends
    /// only its ID in the form, whatever the method. Keyring calls the
    /// endpoint with [`http()`](super::http), so a redirect isn't followed.
    ///
    /// # Errors
    ///
    /// An [`SsoFailed`], `ExchangeFailed`, when the endpoint can't be
    /// reached, refuses the code (an error status, or an `error` in the
    /// body, as GitHub answers with a `200`), or sends no access token.
    pub async fn exchange_with(
        &self,
        token_endpoint: &str,
        method: &str,
        request: &AuthorizationRequest,
        code: &str,
    ) -> laravel::Result<Tokens> {
        self.exchange_through(&metadata::http(), token_endpoint, method, request, code)
            .await
    }

    /// As [`exchange_with`](Self::exchange_with), calling the endpoint with
    /// `client`, such as one held to the addresses Keyring checked.
    pub(crate) async fn exchange_through(
        &self,
        client: &Client,
        token_endpoint: &str,
        method: &str,
        request: &AuthorizationRequest,
        code: &str,
    ) -> laravel::Result<Tokens> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", request.redirect_uri.clone()),
        ];

        if self.pkce {
            form.push(("code_verifier", request.code_verifier.clone()));
        }

        let mut pending = client.post(token_endpoint).accept_json();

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

        Ok(Tokens(tokens))
    }

    /// The JSON object or array a request to the provider's API answers
    /// with, such as one made with [`http()`](super::http) and the access
    /// token, as the PHP GitHub driver's `api()`. `what` names it in the
    /// failure, so leave tokens and secrets out of it: a path is enough.
    ///
    /// # Errors
    ///
    /// An [`SsoFailed`], `Unavailable`, when the request fails, is answered
    /// with an error status, or with anything but a JSON object or array.
    pub async fn read_api(&self, request: PendingRequest, what: &str) -> laravel::Result<Value> {
        let unreadable = || {
            SsoFailed::because(
                SsoFailure::Unavailable,
                format!("[{}]'s API could not be read at [{what}].", self.name()),
            )
        };

        let response = request.send().await.map_err(|_| unreadable())?;

        if !response.successful() {
            return Err(unreadable().into());
        }

        match response.json::<Value>() {
            Ok(body @ (Value::Object(_) | Value::Array(_))) => Ok(body),
            _ => Err(SsoFailed::because(
                SsoFailure::Unavailable,
                format!(
                    "[{}]'s API did not answer with JSON at [{what}].",
                    self.name()
                ),
            )
            .into()),
        }
    }
}

impl fmt::Debug for OAuth2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuth2")
            .field("config", &self.config)
            .field("default_scopes", &self.default_scopes)
            .field("default_label", &self.default_label)
            .field("pkce", &self.pkce)
            .field("form_post", &self.form_post)
            .finish()
    }
}

/// What a provider's token endpoint sent back for a code: an access token,
/// at least, and whatever else it sent. Its `Debug` leaves the tokens out.
#[derive(Clone)]
pub struct Tokens(Map<String, Value>);

impl Tokens {
    /// The access token, which [`OAuth2::exchange`] made sure is there.
    pub fn access_token(&self) -> &str {
        self.0
            .get("access_token")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// The ID token, which an OpenID Connect provider sends.
    pub fn id_token(&self) -> Option<&str> {
        self.0.get("id_token").and_then(Value::as_str)
    }

    /// Anything else it sent, such as the `scope` it granted.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }

    /// Everything it sent.
    pub fn as_map(&self) -> &Map<String, Value> {
        &self.0
    }
}

impl From<Map<String, Value>> for Tokens {
    fn from(tokens: Map<String, Value>) -> Self {
        Self(tokens)
    }
}

// By hand, so no token reaches a log.
impl fmt::Debug for Tokens {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tokens")
            .field("keys", &self.0.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Query parameters in order, a later one with the same name in place of
/// an earlier one.
#[derive(Default)]
pub(crate) struct Parameters(Vec<(String, String)>);

impl Parameters {
    pub(crate) fn set(&mut self, key: &str, value: String) {
        self.0.retain(|(kept, _)| kept != key);
        self.0.push((key.to_owned(), value));
    }

    pub(crate) fn into_vec(self) -> Vec<(String, String)> {
        self.0
    }

    fn encoded(&self) -> String {
        self.0
            .iter()
            .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

/// An error code from the provider, as far as it's safe to put in a message
/// that gets logged, as the PHP package's `printable()`: short ASCII words,
/// as RFC 6749 has them (Sec. 4.1.2.1). Anything else was made up by
/// whoever sent the callback, and is `unreadable`.
pub fn printable(value: &Value) -> String {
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

/// A provider's name as a label, as Laravel's `Str::headline()` writes it:
/// split before each capital letter, each piece in title case, and `-` and
/// `_` as spaces. So `my_provider` is `My Provider`, and `AzureAD` is
/// `Azure A D`, as it is in the PHP package.
pub(crate) fn headline(name: &str) -> String {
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
    fn only_short_error_codes_are_logged() {
        assert_eq!(
            printable(&serde_json::json!("invalid_grant")),
            "invalid_grant"
        );
        assert_eq!(printable(&serde_json::json!("<script>")), "unreadable");
        assert_eq!(printable(&serde_json::json!(1)), "unreadable");
    }

    #[test]
    fn a_colon_in_the_client_id_cant_move_where_the_secret_starts() {
        assert_eq!(form_encode("a:b c"), "a%3Ab+c");
    }

    #[test]
    fn a_later_parameter_replaces_an_earlier_one() {
        let mut parameters = Parameters::default();
        parameters.set("prompt", "consent".to_owned());
        parameters.set("hd", "acme.com".to_owned());
        parameters.set("prompt", "login".to_owned());

        assert_eq!(parameters.encoded(), "hd=acme.com&prompt=login");
    }
}
