//! Drivers of the application's own, the PHP package's `IdentityProvider`
//! contract and `Keyring::sso()->extend()`, and the provider Keyring
//! builds from an entry in `sso.providers`: one of its own drivers, or the
//! application's.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{Map, Value};

use super::{
    AuthorizationRequest, Identity, ProviderNotification, SsoConfig, SsoFreshness, SsoProvider,
};

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// Somewhere users can sign in instead, as the PHP package's
/// `IdentityProvider`: an OpenID Connect provider, or an OAuth 2.0 API
/// that says who its user is. Register one with
/// [`SsoConfig::extend`](super::SsoConfig::extend).
///
/// Keyring makes the [`AuthorizationRequest`], keeps it in the session and
/// takes it back from the callback by its state, and checks a request
/// that asked for a recent sign in (`max_age`) against the identity's
/// `auth_time`. The provider only turns the request into a URL to send the
/// user to, and the callback into who signed in, so everything else it
/// sends has to be checked here: send the request's `state` and PKCE
/// challenge ([`code_challenge`](AuthorizationRequest::code_challenge),
/// S256) and exchange the code with its `code_verifier`; for OpenID
/// Connect, send its `nonce` and refuse an ID token without it, and check
/// the token's signature, issuer, audience and times. Use the account's
/// permanent ID as the subject, never a username or an address, and set
/// `email_verified` only when the provider vouches for the address itself.
/// A failure is an [`SsoFailed`](super::SsoFailed), which never carries a
/// code, token or secret.
///
/// Most drivers needn't do that by hand. As a PHP driver extends
/// `OAuth2Provider` or `OidcProvider`, build one on the same pieces
/// Keyring's own drivers are built on: [`OAuth2`](super::OAuth2) for the
/// authorization code flow (the URL, the callback's checks, and the code's
/// exchange with PKCE and the client's authentication), or, for OpenID
/// Connect, an [`Oidc`](super::Oidc) and the hooks of
/// [`OpenIdConnect`](super::OpenIdConnect), which make it an
/// `IdentityProvider` with discovery and every check on the ID token.
/// Keyring's own [`Google`](super::Google), [`Microsoft`](super::Microsoft)
/// and [`GitHub`](super::GitHub) are public, to build on too.
pub trait IdentityProvider: Send + Sync + 'static {
    /// Its name in `sso.providers`, as routes and the session know it: it
    /// has to be the name it's configured under.
    fn name(&self) -> &str;

    /// What it's called on a "Sign in with ..." button.
    fn label(&self) -> String;

    /// Whether it can say when the user signed in there, and be asked to
    /// have them sign in again there and then: OpenID Connect's
    /// `auth_time`, `prompt=login` and `max_age`. One that can't (any plain
    /// OAuth 2.0 API) can't have a freshness of
    /// [`Reauthenticate`](SsoFreshness::Reauthenticate), nor be started
    /// with a `max_age`. It can't, unless it says so.
    fn supports_reauthentication(&self) -> bool {
        false
    }

    /// How much a sign in or a confirm through it counts toward a fresh
    /// verification by default. The config's `freshness` wins over this.
    /// `Never` unless it says otherwise, as the PHP package's
    /// `OAuth2Provider`.
    fn freshness(&self) -> SsoFreshness {
        SsoFreshness::Never
    }

    /// Whether it sends the user back with a `POST` from its own site
    /// (`response_mode=form_post`), as the PHP package's
    /// `OAuth2Provider::postsBack()`: Keyring then gives the browser a cookie
    /// that ties the `POST` to it when it [`start`](super::start)s, takes the
    /// `POST` at the callback's URL, and sends the browser on to the
    /// callback with a one-time key, where [`identify`](Self::identify) gets
    /// what was posted as its query. It doesn't, unless it says so.
    fn posts_back(&self) -> bool {
        false
    }

    /// Whether it can be told to forget what the user authorized, with
    /// [`revoke`](Self::revoke), as the PHP package's `RevokesTokens`:
    /// Keyring then keeps the refresh token each sign in brings on the link
    /// (the identity's `refresh_token`), encrypted, and revokes it when the
    /// link goes. It can't, unless it says so.
    fn revokes(&self) -> bool {
        false
    }

    /// Revoke a refresh token it gave, and with it what the user
    /// authorized. Fails with an [`SsoFailed`](super::SsoFailed) when the
    /// provider can't be reached or refuses, and is retried from the queue.
    fn revoke(&self, refresh_token: &str) -> impl Future<Output = laravel::Result<()>> + Send {
        let _ = refresh_token;

        std::future::ready(Ok(()))
    }

    /// Whether it sends the application server-to-server notifications
    /// about its users, as the PHP package's `ReceivesNotifications`: Keyring
    /// takes them at `POST /auth/{provider}/notifications`. It doesn't,
    /// unless it says so.
    fn receives_notifications(&self) -> bool {
        false
    }

    /// The notification a request's body holds, once it's checked to come
    /// from the provider, for this app, and recently. Fails with an
    /// [`SsoFailed`](super::SsoFailed) for one that isn't.
    fn notification(
        &self,
        body: &Map<String, Value>,
    ) -> impl Future<Output = laravel::Result<ProviderNotification>> + Send {
        let _ = body;

        std::future::ready(Err(super::SsoFailed::because(
            super::SsoFailure::InvalidToken,
            format!("[{}] sends no notifications.", self.name()),
        )
        .into()))
    }

    /// Where to send the user, with the request's state, PKCE challenge,
    /// its nonce and `login_hint` where the provider takes them, and for a
    /// request with a `max_age`, what asks the provider for a sign in that
    /// recent.
    fn authorization_url(
        &self,
        request: &AuthorizationRequest,
    ) -> impl Future<Output = laravel::Result<String>> + Send;

    /// Who the callback says signed in, from its query string, with when
    /// they signed in at the provider (`auth_time`) where it says. The
    /// request is the one its state named, already taken from the session:
    /// the identity carries it.
    fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> impl Future<Output = laravel::Result<Identity>> + Send;
}

/// An [`IdentityProvider`] behind a pointer, whatever its type.
pub(crate) trait ErasedProvider: Send + Sync {
    fn name(&self) -> &str;
    fn label(&self) -> String;
    fn supports_reauthentication(&self) -> bool;
    fn freshness(&self) -> SsoFreshness;
    fn posts_back(&self) -> bool;
    fn revokes(&self) -> bool;
    fn revoke<'a>(&'a self, refresh_token: &'a str) -> Boxed<'a, ()>;
    fn receives_notifications(&self) -> bool;
    fn notification<'a>(&'a self, body: &'a Map<String, Value>) -> Boxed<'a, ProviderNotification>;
    fn authorization_url<'a>(&'a self, request: &'a AuthorizationRequest) -> Boxed<'a, String>;
    fn identify<'a>(
        &'a self,
        request: &'a AuthorizationRequest,
        query: &'a Map<String, Value>,
    ) -> Boxed<'a, Identity>;
}

impl<T: IdentityProvider> ErasedProvider for T {
    fn name(&self) -> &str {
        IdentityProvider::name(self)
    }

    fn label(&self) -> String {
        IdentityProvider::label(self)
    }

    fn supports_reauthentication(&self) -> bool {
        IdentityProvider::supports_reauthentication(self)
    }

    fn freshness(&self) -> SsoFreshness {
        IdentityProvider::freshness(self)
    }

    fn posts_back(&self) -> bool {
        IdentityProvider::posts_back(self)
    }

    fn revokes(&self) -> bool {
        IdentityProvider::revokes(self)
    }

    fn revoke<'a>(&'a self, refresh_token: &'a str) -> Boxed<'a, ()> {
        Box::pin(IdentityProvider::revoke(self, refresh_token))
    }

    fn receives_notifications(&self) -> bool {
        IdentityProvider::receives_notifications(self)
    }

    fn notification<'a>(&'a self, body: &'a Map<String, Value>) -> Boxed<'a, ProviderNotification> {
        Box::pin(IdentityProvider::notification(self, body))
    }

    fn authorization_url<'a>(&'a self, request: &'a AuthorizationRequest) -> Boxed<'a, String> {
        Box::pin(IdentityProvider::authorization_url(self, request))
    }

    fn identify<'a>(
        &'a self,
        request: &'a AuthorizationRequest,
        query: &'a Map<String, Value>,
    ) -> Boxed<'a, Identity> {
        Box::pin(IdentityProvider::identify(self, request, query))
    }
}

/// Builds an application's provider from its entry in `sso.providers`.
pub(crate) type Resolve =
    Arc<dyn Fn(&SsoProvider) -> laravel::Result<Arc<dyn ErasedProvider>> + Send + Sync>;

pub(crate) fn erase<P: IdentityProvider>(provider: P) -> Arc<dyn ErasedProvider> {
    Arc::new(provider)
}

/// Refuse a name the routes can't take: letters, digits, `-` and `_`.
pub(crate) fn check_name(name: &str) -> laravel::Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(laravel::Error::msg(format!(
            "Identity provider [{name}] has a name with more than letters, digits, - and _."
        )));
    }

    Ok(())
}

/// A provider from the config, built: by one of Keyring's drivers, or by
/// the application's, as the PHP package's `Sso::provider()` builds one.
pub(crate) struct Provider {
    provider: Arc<dyn ErasedProvider>,
    freshness: SsoFreshness,
    /// Whether the application's driver built it, so what it says is held
    /// to what Keyring knows.
    applications: bool,
}

impl Provider {
    /// Build the provider, checked: a driver the application registered
    /// for its driver first, as the PHP package's `extend()` can replace
    /// one of Keyring's, else Keyring's own. One of the application's has
    /// to report the name it's configured under. The config's `freshness`
    /// wins over the driver's own, and can't be `reauthenticate` for one
    /// that can't be asked for a new sign in.
    pub(crate) fn build(configured: &SsoProvider, sso: &SsoConfig) -> laravel::Result<Self> {
        let name = &configured.name;
        check_name(name)?;

        let (provider, applications) = match sso.driver(configured.driver.key()) {
            Some(resolve) => (resolve(configured)?, true),
            None => match super::providers::build(configured) {
                Some(provider) => (provider?, false),
                // A driver of the application's own that it didn't register.
                None => {
                    return Err(laravel::Error::msg(format!(
                        "Identity provider [{name}] has no driver Keyring knows."
                    )));
                }
            },
        };

        if provider.name() != name {
            return Err(laravel::Error::msg(format!(
                "Identity provider configured as [{name}] reports the name [{}].",
                provider.name()
            )));
        }

        // A provider that can't be asked for a new sign in would have every
        // confirm through it fail, and no sign in through it count.
        let freshness = configured.freshness.unwrap_or_else(|| provider.freshness());

        if freshness == SsoFreshness::Reauthenticate && !provider.supports_reauthentication() {
            return Err(laravel::Error::msg(format!(
                "Identity provider [{name}] can't be asked for a new sign in, so its \"freshness\" can't be reauthenticate."
            )));
        }

        Ok(Self {
            provider,
            freshness,
            applications,
        })
    }

    pub(crate) fn name(&self) -> &str {
        self.provider.name()
    }

    pub(crate) fn label(&self) -> String {
        self.provider.label()
    }

    pub(crate) fn supports_reauthentication(&self) -> bool {
        self.provider.supports_reauthentication()
    }

    /// What counts: the config's `freshness`, else the driver's.
    pub(crate) fn freshness(&self) -> SsoFreshness {
        self.freshness
    }

    pub(crate) fn posts_back(&self) -> bool {
        self.provider.posts_back()
    }

    pub(crate) fn revokes(&self) -> bool {
        self.provider.revokes()
    }

    pub(crate) async fn revoke(&self, refresh_token: &str) -> laravel::Result<()> {
        self.provider.revoke(refresh_token).await
    }

    pub(crate) fn receives_notifications(&self) -> bool {
        self.provider.receives_notifications()
    }

    /// The notification, held to the provider it came to, as an identity
    /// is.
    pub(crate) async fn notification(
        &self,
        body: &Map<String, Value>,
    ) -> laravel::Result<ProviderNotification> {
        Ok(ProviderNotification {
            provider: self.provider.name().to_owned(),
            ..self.provider.notification(body).await?
        })
    }

    pub(crate) async fn authorization_url(
        &self,
        request: &AuthorizationRequest,
    ) -> laravel::Result<String> {
        self.provider.authorization_url(request).await
    }

    pub(crate) async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let identity = self.provider.identify(request, query).await?;

        if self.applications {
            vouched(identity, self.provider.name(), request)
        } else {
            Ok(identity)
        }
    }
}

/// What the application's driver said, held to what Keyring knows: the
/// provider is the one the callback came to, the request the one its state
/// named, whatever the driver put there, since a link's provider and
/// freshness, and what a callback was for, are read from them. An identity
/// without an issuer or a subject names no account at all, so it's
/// refused.
fn vouched(
    identity: Identity,
    name: &str,
    request: &AuthorizationRequest,
) -> laravel::Result<Identity> {
    if identity.issuer.is_empty() || identity.subject.is_empty() {
        return Err(super::SsoFailed::because(
            super::SsoFailure::InvalidResponse,
            format!("[{name}] said who signed in without an issuer or a subject."),
        )
        .into());
    }

    Ok(Identity {
        provider: name.to_owned(),
        request: request.clone(),
        ..identity
    })
}
