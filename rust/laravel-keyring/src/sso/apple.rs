//! Sign in with Apple, as the PHP package's `AppleProvider`: OpenID Connect
//! at `appleid.apple.com`, with what Apple does its own way.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::SigningKey;
use serde_json::{Map, Value, json};

use super::oidc::{self, Oidc, OpenIdConnect};
use super::{
    AuthorizationRequest, Identity, IdentityProvider, ProviderNotification, SsoFailed, SsoFailure,
    SsoFreshness, SsoProvider,
};

/// Sign in with Apple, as the PHP package's `AppleProvider`.
///
/// - Asked for the user's name or address, Apple only sends them back with
///   a `POST` from its own site (`response_mode=form_post`), which Keyring
///   takes at `POST /auth/{provider}/callback` and ties to the browser that
///   started the sign in with a cookie of its own.
/// - The client secret is a JWT the app signs with its Sign in with Apple
///   key (ES256), which this signs afresh for each code it exchanges, so
///   there's nothing to renew. See [`SsoProvider::apple`].
/// - The name only comes once, on the user's first sign in with the app, in
///   the `POST`'s `user` field and not the ID token. It's the identity's
///   name then, and `None` on every sign in after. Apple doesn't sign it.
/// - `email_verified` and `is_private_email` are `true` or `false`, or
///   `"true"` or `"false"`: both are read, and kept in the claims as
///   booleans. A private relay address (`@privaterelay.appleid.com`) is
///   verified, and only forwards mail from the domains the app registered
///   with Apple.
/// - Apple documents no PKCE, so none is sent, and the nonce is what ties
///   the code to this sign in. Nor does it say when the user signed in, or
///   take `prompt=login` or `max_age`, so its freshness is
///   [`Never`](SsoFreshness::Never).
/// - The subject is the user's ID for the app's team, the same for every
///   Services ID and app the team has.
#[derive(Clone)]
pub struct Apple {
    oidc: AppleOidc,
    team_id: String,
    key_id: String,
    key: SigningKey,
}

impl std::fmt::Debug for Apple {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Apple")
            .field("oidc", &self.oidc.oidc)
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl Apple {
    /// Apple's issuer.
    pub const ISSUER: &str = "https://appleid.apple.com";

    /// A private relay address's domain.
    pub const RELAY_DOMAIN: &str = "privaterelay.appleid.com";

    /// Seconds each client secret is valid for: long enough for the one
    /// request it's made for. Apple takes up to six months.
    pub const SECRET_FOR: i64 = 300;

    /// Seconds a server-to-server notification is taken for after Apple
    /// issued it, as it sends one again until it's answered.
    pub const NOTIFICATION_FOR: i64 = 86400;

    /// Apple's error for a user who cancelled.
    const CANCELLED: &str = "user_cancelled_authorize";

    /// The provider's entry, checked as [`Oidc::new`] checks it, at Apple's
    /// issuer whatever the entry's `issuer` says, with a `team_id`, a
    /// `key_id` and a `private_key` in its `options` that's a P-256 key.
    ///
    /// # Errors
    ///
    /// When the entry can't work, saying why.
    pub fn new(config: &SsoProvider) -> laravel::Result<Self> {
        let name = &config.name;
        let config = SsoProvider {
            issuer: Some(Self::ISSUER.to_owned()),
            ..config.clone()
        };
        let oidc = Oidc::new(&config)?
            .default_label("Apple")
            .default_scopes(["name", "email"])
            .default_freshness(SsoFreshness::Never)
            .without_pkce()
            .form_post();

        let option = |key: &str| -> laravel::Result<String> {
            match config.options.get(key).and_then(Value::as_str) {
                Some(value) if !value.is_empty() => Ok(value.to_owned()),
                _ => Err(laravel::Error::msg(format!(
                    "Identity provider [{name}] needs a {key}."
                ))),
            }
        };
        let team_id = option("team_id")?;
        let key_id = option("key_id")?;
        let key = private_key(name, &option("private_key")?)?;

        Ok(Self {
            oidc: AppleOidc { oidc },
            team_id,
            key_id,
            key,
        })
    }

    /// A client secret for one request: a JWT from the team (`iss`) for the
    /// Services ID (`sub`), for Apple (`aud`), signed with the key.
    fn client_secret(&self) -> String {
        use p256::ecdsa::signature::Signer;

        let now = crate::login::unix_now();
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({ "alg": "ES256", "kid": self.key_id }).to_string()),
            URL_SAFE_NO_PAD.encode(
                json!({
                    "iss": self.team_id,
                    "iat": now,
                    "exp": now + Self::SECRET_FOR,
                    "aud": Self::ISSUER,
                    "sub": self.oidc.oidc.client_id(),
                })
                .to_string()
            )
        );
        let signature: p256::ecdsa::Signature = self.key.sign(signed.as_bytes());

        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }
}

impl IdentityProvider for Apple {
    fn name(&self) -> &str {
        self.oidc.oidc.name()
    }

    fn label(&self) -> String {
        self.oidc.oidc.label()
    }

    fn freshness(&self) -> SsoFreshness {
        SsoFreshness::Never
    }

    fn posts_back(&self) -> bool {
        true
    }

    fn revokes(&self) -> bool {
        true
    }

    /// Revoke a refresh token at Apple's revocation endpoint, with a client
    /// secret signed for it, which ends what the user authorized: Apple asks
    /// for this when a user deletes their account.
    async fn revoke(&self, refresh_token: &str) -> laravel::Result<()> {
        let (endpoint, client) = oidc::fetched_endpoint(&self.oidc, "revocation_endpoint").await?;
        let name = self.name();

        let response = client
            .post(&endpoint)
            .accept_json()
            .form([
                ("client_id", self.oidc.oidc.client_id().to_owned()),
                ("client_secret", self.client_secret()),
                ("token", refresh_token.to_owned()),
                ("token_type_hint", "refresh_token".to_owned()),
            ])
            .send()
            .await
            .map_err(|_| {
                SsoFailed::because(
                    SsoFailure::Unavailable,
                    format!("[{name}]'s revocation endpoint could not be reached."),
                )
            })?;

        if !response.status().is_success() {
            return Err(SsoFailed::because(
                SsoFailure::ProviderError,
                format!(
                    "[{name}] refused to revoke the token ({}).",
                    response.status().as_u16()
                ),
            )
            .into());
        }

        Ok(())
    }

    fn receives_notifications(&self) -> bool {
        true
    }

    /// A server-to-server notification: Apple posts `{"payload": "<JWT>"}`,
    /// signed with one of the keys it signs ID tokens with, from Apple, for
    /// this app, issued within [`NOTIFICATION_FOR`](Self::NOTIFICATION_FOR),
    /// with the event in its `events` claim, a JSON string. Its `jti` is its
    /// ID, or failing one, the payload's hash.
    async fn notification(
        &self,
        body: &Map<String, Value>,
    ) -> laravel::Result<ProviderNotification> {
        let oidc = &self.oidc.oidc;
        let refuse = |why: &str| -> laravel::Error { oidc.refuse(why).into() };

        let Some(payload) = body.get("payload").and_then(Value::as_str) else {
            return Err(refuse("The notification has no payload."));
        };

        let claims = oidc::signed_claims(&self.oidc, payload, "notification").await?;
        let now = crate::login::unix_now();

        if claims.get("iss").and_then(Value::as_str) != Some(Self::ISSUER) {
            return Err(refuse("The notification is from another issuer."));
        }

        let for_this_app = match claims.get("aud") {
            Some(Value::String(aud)) => aud == oidc.client_id(),
            Some(Value::Array(audience)) => audience
                .iter()
                .any(|aud| aud.as_str() == Some(oidc.client_id())),
            _ => false,
        };

        if !for_this_app {
            return Err(refuse("The notification is for another app."));
        }

        if oidc::time(claims.get("iat")).is_none_or(|issued| {
            issued - super::LEEWAY > now || issued < now - Self::NOTIFICATION_FOR
        }) {
            return Err(refuse("The notification is too old, or from the future."));
        }

        let event = match claims.get("events") {
            Some(Value::String(events)) => serde_json::from_str::<Value>(events).ok(),
            Some(events) => Some(events.clone()),
            None => None,
        };
        let event = event.and_then(|event| event.as_object().cloned());

        let Some((event, kind, subject)) = event.and_then(|event| {
            let kind = event.get("type")?.as_str()?.to_owned();
            let subject = event
                .get("sub")?
                .as_str()
                .filter(|sub| !sub.is_empty() && sub.len() <= 255)?
                .to_owned();

            Some((event, kind, subject))
        }) else {
            return Err(refuse("The notification names no event, or no user."));
        };

        let id = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|jti| !jti.is_empty())
            .map_or_else(
                || {
                    use sha2::{Digest, Sha256};

                    hex::encode(Sha256::digest(payload.as_bytes()))
                },
                str::to_owned,
            );

        Ok(ProviderNotification {
            provider: self.name().to_owned(),
            issuer: Self::ISSUER.to_owned(),
            subject,
            kind,
            id,
            email: event
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_owned),
            event,
        })
    }

    /// Only what Apple documents: its own scopes, with no `openid` (Apple
    /// sends an ID token anyway), and no `login_hint`.
    async fn authorization_url(&self, request: &AuthorizationRequest) -> laravel::Result<String> {
        let oauth = self.oidc.oidc.oauth2();
        let endpoint = oidc::endpoint(&self.oidc, "authorization_endpoint").await?;
        let scope = oauth.scopes().join(" ");
        let parameters = oidc::authorization_parameters(&self.oidc, request)
            .await?
            .into_iter()
            .filter(|(key, _)| key != "login_hint")
            .map(|(key, value)| {
                if key == "scope" {
                    (key, scope.clone())
                } else {
                    (key, value)
                }
            });

        Ok(oauth.authorization_url(&endpoint, parameters))
    }

    async fn identify(
        &self,
        request: &AuthorizationRequest,
        query: &Map<String, Value>,
    ) -> laravel::Result<Identity> {
        if query.get("error").and_then(Value::as_str) == Some(Self::CANCELLED) {
            return Err(SsoFailed::because(
                SsoFailure::Denied,
                format!("The user declined to sign in with [{}].", self.name()),
            )
            .into());
        }

        let signed = AppleOidc {
            oidc: self.oidc.oidc.with_client_secret(self.client_secret()),
        };
        let identity = oidc::identify(&signed, request, query).await?;
        let user = posted_user(query);
        let private = truthy(identity.claims.get("is_private_email"))
            || identity.email.as_deref().is_some_and(|email| {
                email
                    .to_ascii_lowercase()
                    .ends_with(&format!("@{}", Self::RELAY_DOMAIN))
            });

        let mut claims = identity.claims.clone();
        claims.insert(
            "email_verified".to_owned(),
            Value::Bool(truthy(claims.get("email_verified"))),
        );
        claims.insert("is_private_email".to_owned(), Value::Bool(private));

        if let Some(user) = &user {
            claims.insert("user".to_owned(), Value::Object(user.clone()));
        }

        Ok(Identity {
            name: user.as_ref().and_then(full_name),
            claims,
            ..identity
        })
    }
}

/// The OpenID Connect pieces Apple is checked with: Keyring's own, but for
/// `email_verified` as a string, and the secret in the form, which Apple's
/// discovery lists alone.
#[derive(Clone)]
struct AppleOidc {
    oidc: Oidc,
}

impl OpenIdConnect for AppleOidc {
    fn oidc(&self) -> &Oidc {
        &self.oidc
    }

    fn auth_method(&self, _: &Map<String, Value>) -> String {
        "client_secret_post".to_owned()
    }

    fn email_verified(&self, claims: &Map<String, Value>) -> bool {
        truthy(claims.get("email_verified"))
    }
}

/// Apple sends its booleans as booleans or as strings of them.
fn truthy(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Bool(true))) || value.and_then(Value::as_str) == Some("true")
}

/// The `user` Apple posts on the user's first sign in with the app: their
/// name, and the address they chose to share.
fn posted_user(query: &Map<String, Value>) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(query.get("user")?.as_str()?).ok()? {
        // "{}" says nothing, as PHP's empty array does.
        Value::Object(user) if !user.is_empty() => Some(user),
        _ => None,
    }
}

fn full_name(user: &Map<String, Value>) -> Option<String> {
    let name = user.get("name")?.as_object()?;
    let full = ["firstName", "lastName"]
        .iter()
        .filter_map(|part| name.get(*part).and_then(Value::as_str))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    (!full.is_empty()).then(|| full.chars().take(255).collect())
}

/// The key from the entry: the `.p8` file's contents, or its path. An
/// environment variable may hold the contents with its line breaks as
/// `\n`.
fn private_key(name: &str, configured: &str) -> laravel::Result<SigningKey> {
    use p256::pkcs8::DecodePrivateKey;

    let pem = if configured.contains("-----BEGIN") {
        Some(configured.replace("\\n", "\n"))
    } else {
        std::fs::read_to_string(configured).ok()
    };

    pem.and_then(|pem| SigningKey::from_pkcs8_pem(pem.trim()).ok())
        .ok_or_else(|| {
            laravel::Error::msg(format!(
                "Identity provider [{name}] has a \"private_key\" that isn't a Sign in with Apple key (a .p8 file, or its contents)."
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apples_booleans_are_read_either_way() {
        assert!(truthy(Some(&json!(true))));
        assert!(truthy(Some(&json!("true"))));
        assert!(!truthy(Some(&json!("false"))));
        assert!(!truthy(Some(&json!(false))));
        assert!(!truthy(None));
    }

    #[test]
    fn the_name_is_what_parts_there_are() {
        let user = |first: &str, last: &str| {
            json!({ "name": { "firstName": first, "lastName": last } })
                .as_object()
                .cloned()
                .unwrap()
        };

        assert_eq!(
            full_name(&user("Taylor", "Otwell")).as_deref(),
            Some("Taylor Otwell")
        );
        assert_eq!(full_name(&user("Taylor", " ")).as_deref(), Some("Taylor"));
        assert_eq!(full_name(&user("", "")), None);
    }
}
