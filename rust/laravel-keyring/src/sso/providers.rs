//! The drivers the PHP package ships, built on the same pieces a driver of
//! the application's own is: any OpenID Connect provider ([`Oidc`] on its
//! own), Google's and Microsoft's takes on it, and GitHub's API, which says
//! who its user is without an ID token, on [`OAuth2`].

use serde_json::{Map, Value};

use super::oauth2::{OAuth2, Tokens};
use super::oidc::{self, Oidc, OpenIdConnect};
use super::{
    AuthorizationRequest, Driver, Identity, IdentityProvider, SsoFailed, SsoFailure, SsoProvider,
};

pub(crate) const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const MICROSOFT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// The tenant every personal Microsoft account belongs to.
const MICROSOFT_CONSUMERS: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const MICROSOFT_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
pub(crate) const GITHUB_ISSUER: &str = "https://github.com";
const GITHUB_API: &str = "https://api.github.com";

/// One of Keyring's own drivers, for the provider's entry: `None` for a
/// driver of the application's own.
pub(crate) fn build(
    config: &SsoProvider,
) -> Option<laravel::Result<std::sync::Arc<dyn super::driver::ErasedProvider>>> {
    use super::driver::erase;

    Some(match config.driver {
        Driver::Oidc => Oidc::new(config).map(erase),
        Driver::Google => Google::new(config).map(erase),
        Driver::Microsoft => Microsoft::new(config).map(erase),
        Driver::GitHub => GitHub::new(config).map(erase),
        Driver::Apple => super::Apple::new(config).map(erase),
        Driver::Custom(_) => return None,
    })
}

/// Sign in with Google: OpenID Connect at `accounts.google.com`, as the
/// PHP package's `GoogleProvider`.
///
/// Google's ID tokens name their issuer either way, with or without the
/// scheme, as its documentation warns, so both are taken and kept as the
/// one with it. Its `email_verified` is reliable for Gmail and Workspace
/// addresses. A Workspace account's domain is in the `hd` claim.
///
/// Google only puts `auth_time` in its ID tokens for an app that's
/// published, verified and has "Session age claims" turned on, and then
/// only when the claims parameter asks for it, and documents no way to have
/// the user sign in again (no `prompt=login`, nor `max_age`). So its
/// freshness is [`Never`](super::SsoFreshness::Never) unless the config
/// says otherwise, and a request for a new sign in is sent as `max_age`
/// alone.
#[derive(Clone, Debug)]
pub struct Google {
    oidc: Oidc,
}

impl Google {
    /// The provider's entry, checked as [`Oidc::new`] checks it, at
    /// Google's issuer whatever the entry's `issuer` says.
    ///
    /// # Errors
    ///
    /// When the entry can't work, saying why.
    pub fn new(config: &SsoProvider) -> laravel::Result<Self> {
        let config = SsoProvider {
            issuer: Some(GOOGLE_ISSUER.to_owned()),
            ..config.clone()
        };

        Ok(Self {
            oidc: Oidc::new(&config)?
                .default_label("Google")
                .default_freshness(super::SsoFreshness::Never),
        })
    }
}

impl OpenIdConnect for Google {
    fn oidc(&self) -> &Oidc {
        &self.oidc
    }

    /// Google's discovery doesn't say so, but its documentation asks for
    /// `auth_time` with the claims parameter.
    fn takes_claims_parameter(&self, _: &Map<String, Value>) -> bool {
        true
    }

    /// `max_age` alone: Google takes no `prompt=login`.
    fn reauthentication_parameters(&self, max_age: i64) -> Vec<(String, String)> {
        vec![("max_age".to_owned(), max_age.to_string())]
    }

    fn accepted_issuer(&self, claims: &Map<String, Value>, _: &str) -> Option<String> {
        claims
            .get("iss")
            .and_then(Value::as_str)
            .filter(|iss| [GOOGLE_ISSUER, "accounts.google.com"].contains(iss))
            .map(|_| GOOGLE_ISSUER.to_owned())
    }
}

/// Sign in with the Microsoft identity platform, as the PHP package's
/// `MicrosoftProvider`, for one tenant: a tenant's ID or domain,
/// `organizations`, `consumers` or `common` (the default). The multi-tenant
/// ones share a discovery document whose issuer is a template, with the
/// tenant's ID in each token's `tid`. An address is only verified when the
/// tenant that owns its domain says so (`xms_edov`), and `auth_time` is an
/// optional claim the app registration has to ask for.
#[derive(Clone, Debug)]
pub struct Microsoft {
    oidc: Oidc,
    tenant: String,
}

impl Microsoft {
    /// The provider's entry, with its `tenant` checked, and then as
    /// [`Oidc::new`] checks it, at that tenant's issuer.
    ///
    /// # Errors
    ///
    /// When the entry can't work, saying why.
    pub fn new(config: &SsoProvider) -> laravel::Result<Self> {
        let name = &config.name;
        let configured = config.tenant.clone().unwrap_or_else(|| "common".to_owned());

        if configured.is_empty()
            || !configured
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
        {
            return Err(laravel::Error::msg(format!(
                "Identity provider [{name}] has an invalid tenant."
            )));
        }

        // Microsoft writes tenant IDs in lowercase, and domains are the
        // same either way.
        let tenant = configured.to_lowercase();
        let config = SsoProvider {
            issuer: Some(format!("{MICROSOFT_AUTHORITY}/{tenant}/v2.0")),
            tenant: Some(tenant.clone()),
            ..config.clone()
        };

        Ok(Self {
            oidc: Oidc::new(&config)?.default_label("Microsoft"),
            tenant,
        })
    }

    /// Whether tokens from a provider with this `tenant` can carry this
    /// `issuer`, or `None` when the tenant is a domain name whose GUID the
    /// config doesn't have, as the PHP package's `MicrosoftProvider::issues()`.
    pub(crate) fn issues(tenant: Option<&str>, issuer: &str) -> Option<bool> {
        let Some(guid) = tenant_issuer_guid(issuer) else {
            return Some(false);
        };

        let tenant = tenant
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
        let tenant = tenant.as_deref().unwrap_or("common");

        match tenant {
            "common" => Some(true),
            "organizations" => Some(guid != MICROSOFT_CONSUMERS),
            "consumers" => Some(guid == MICROSOFT_CONSUMERS),
            value if is_guid(value) => Some(guid == value),
            _ => None,
        }
    }
}

impl OpenIdConnect for Microsoft {
    fn oidc(&self) -> &Oidc {
        &self.oidc
    }

    fn trusts_discovered_issuer(&self, issuer: &str) -> bool {
        match self.tenant.as_str() {
            "common" | "organizations" => issuer == MICROSOFT_TEMPLATE,
            "consumers" => issuer == format!("{MICROSOFT_AUTHORITY}/{MICROSOFT_CONSUMERS}/v2.0"),
            // A tenant named by its domain is only known by its ID once
            // discovery answers.
            tenant => {
                is_tenant_issuer(issuer) && (issuer == self.oidc.issuer() || !is_guid(tenant))
            }
        }
    }

    fn accepts_issuer_parameter(&self, issuer: &str, discovered: &str) -> bool {
        if discovered == MICROSOFT_TEMPLATE {
            is_tenant_issuer(issuer)
        } else {
            issuer == discovered
        }
    }

    fn accepted_issuer(&self, claims: &Map<String, Value>, discovered: &str) -> Option<String> {
        let iss = claims.get("iss").and_then(Value::as_str);

        if discovered != MICROSOFT_TEMPLATE {
            return (iss == Some(discovered)).then(|| discovered.to_owned());
        }

        let tenant = claims
            .get("tid")
            .and_then(Value::as_str)
            .filter(|tid| is_guid(tid));

        // "organizations" shares the template with "common", but is for
        // work and school accounts alone.
        match tenant {
            Some(tenant) if !(self.tenant == "organizations" && tenant == MICROSOFT_CONSUMERS) => {
                let issuer = MICROSOFT_TEMPLATE.replace("{tenantid}", tenant);

                (iss == Some(issuer.as_str())).then_some(issuer)
            }
            _ => None,
        }
    }

    /// With the template, a key with an `issuer` only vouches for a token
    /// whose `iss` it is, with the token's own `tid` in it.
    fn trusts_key(
        &self,
        key: &Map<String, Value>,
        claims: &Map<String, Value>,
        discovered: &str,
    ) -> bool {
        if discovered != MICROSOFT_TEMPLATE {
            return true;
        }

        let tenant = claims.get("tid").and_then(Value::as_str);
        let iss = claims.get("iss").and_then(Value::as_str);

        match key.get("issuer") {
            None => true,
            Some(Value::String(issuer)) => match (tenant, iss) {
                (Some(tenant), Some(iss)) => issuer.replace("{tenantid}", tenant) == iss,
                _ => false,
            },
            Some(_) => false,
        }
    }

    /// Microsoft documents `prompt=login`, not `max_age=0`.
    fn reauthentication_parameters(&self, max_age: i64) -> Vec<(String, String)> {
        if max_age == 0 {
            vec![("prompt".to_owned(), "login".to_owned())]
        } else {
            vec![("max_age".to_owned(), max_age.to_string())]
        }
    }

    /// Microsoft's `email` is whatever an administrator typed, unless the
    /// tenant that owns its domain vouches for it.
    fn email_verified(&self, claims: &Map<String, Value>) -> bool {
        claims.get("xms_edov") == Some(&Value::Bool(true))
    }

    /// A request for a recent sign in needs `auth_time`, which Microsoft
    /// only sends once the app registration asks for it.
    async fn identity_from(
        &self,
        request: &AuthorizationRequest,
        tokens: &Tokens,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        let identity = oidc::identity_from(self, request, tokens, query).await?;

        if request.max_age.is_some() && identity.claims.get("auth_time").is_none_or(Value::is_null)
        {
            return Err(SsoFailed::because(
                SsoFailure::StaleAuthentication,
                format!(
                    "[{}] didn't say when the user signed in, which a request with max_age needs. Microsoft only sends auth_time as an optional claim: in the Microsoft Entra admin center, open the app registration, then Token configuration, Add optional claim, choose the ID token type and tick auth_time (or add {{\"name\": \"auth_time\"}} to optionalClaims.idToken in its manifest). See https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims. Or set the provider's \"freshness\" to \"never\".",
                    self.oidc.name()
                ),
            )
            .into());
        }

        Ok(identity)
    }
}

/// Sign in with GitHub, an OAuth app or a GitHub App's user authorization,
/// as the PHP package's `GitHubProvider`. GitHub doesn't speak OpenID
/// Connect, so there's no ID token: who signed in is whoever the access
/// token reads back from its API.
///
/// The subject is the account's numeric ID: a login can be renamed, and
/// the old name taken by someone else. An address is only verified when
/// it's the primary one and GitHub says it's verified, which takes the
/// `user:email` scope: without it, the profile's public address, if any,
/// is kept unverified.
#[derive(Clone, Debug)]
pub struct GitHub {
    oauth: OAuth2,
}

impl GitHub {
    /// The provider's entry, checked as [`OAuth2::new`] checks it.
    ///
    /// # Errors
    ///
    /// When the entry can't work, saying why.
    pub fn new(config: &SsoProvider) -> laravel::Result<Self> {
        Ok(Self {
            oauth: OAuth2::new(config)?
                .default_scopes(["read:user", "user:email"])
                .default_label("GitHub"),
        })
    }

    /// What GitHub's API answers at the path, with the access token.
    async fn api(&self, token: &str, path: &str) -> laravel::Result<Value> {
        self.oauth
            .read_api(
                super::http()
                    .get(format!("{GITHUB_API}{path}"))
                    .token(token)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28"),
                path,
            )
            .await
    }
}

impl IdentityProvider for GitHub {
    fn name(&self) -> &str {
        self.oauth.name()
    }

    fn label(&self) -> String {
        self.oauth.label()
    }

    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        Ok(self.oauth.authorization_url(
            "https://github.com/login/oauth/authorize",
            self.oauth.authorization_parameters(request),
        ))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        self.oauth.check_callback(query)?;
        let code = self.oauth.code(query)?;

        // GitHub takes the client's credentials in the form, as its own
        // documentation sends them.
        let tokens = self
            .oauth
            .exchange_with(
                "https://github.com/login/oauth/access_token",
                "client_secret_post",
                request,
                code,
            )
            .await?;

        let access = tokens.access_token();
        let user = match self.api(access, "/user").await? {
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
            && let Value::Array(addresses) = self.api(access, "/user/emails").await?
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
            email,
            email_verified: verified,
            name: string("name").or_else(|| string("login")),
            claims: user.clone(),
            ..Identity::new(request, self.name(), GITHUB_ISSUER, id.to_string())
        })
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

fn tenant_issuer_guid(issuer: &str) -> Option<&str> {
    issuer
        .strip_prefix(MICROSOFT_AUTHORITY)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.strip_suffix("/v2.0"))
        .filter(|guid| is_guid(guid))
}

fn is_tenant_issuer(issuer: &str) -> bool {
    tenant_issuer_guid(issuer).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microsoft_tenants_are_guids() {
        assert!(is_guid(MICROSOFT_CONSUMERS));
        assert!(!is_guid("contoso.onmicrosoft.com"));
        assert!(is_tenant_issuer(&format!(
            "{MICROSOFT_AUTHORITY}/{MICROSOFT_CONSUMERS}/v2.0"
        )));
        assert!(!is_tenant_issuer(MICROSOFT_TEMPLATE));
    }
}
