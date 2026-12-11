//! A user sent to an identity provider and not back yet, the PHP package's
//! `AuthorizationRequest`, and where a browser's are kept until their
//! callback, its `PendingAuthorizations`.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// A sign in started with a provider, kept in the session under its state
/// until the callback, which can use it once. Kept with the PHP package's
/// `toArray()` keys.
///
/// The state ties the callback to this browser's session, the nonce ties
/// the ID token to this request, and the code verifier is PKCE's (RFC
/// 7636). The purpose (`login`, `link`, `confirm`) and data stay on the
/// server, never in the URL. `max_age` asks for a user who signed in at the
/// provider at most that many seconds before `created_at`, and `login_hint`
/// says which account to use there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuthorizationRequest {
    pub provider: String,
    pub purpose: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub expires_at: i64,
    #[serde(default)]
    pub data: Map<String, Value>,
    #[serde(default)]
    pub max_age: Option<i64>,
    pub created_at: i64,
    #[serde(default)]
    pub login_hint: Option<String>,
}

impl AuthorizationRequest {
    /// An authorization request with the given provider, purpose, and
    /// redirect URI and every other field at its default, for custom drivers
    /// and tests.
    pub fn new(
        provider: impl Into<String>,
        purpose: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            provider: provider.into(),
            purpose: purpose.into(),
            redirect_uri: redirect_uri.into(),
            state: String::new(),
            nonce: String::new(),
            code_verifier: String::new(),
            expires_at: 0,
            data: Map::new(),
            max_age: None,
            created_at: 0,
            login_hint: None,
        }
    }

    /// A new request, valid for `request_for`. Each secret is 32 random
    /// bytes, base64url encoded: 43 characters, the shortest code verifier
    /// RFC 7636 allows.
    pub(crate) fn make(
        provider: &str,
        purpose: &str,
        redirect_uri: &str,
        data: Map<String, Value>,
        max_age: Option<i64>,
        login_hint: Option<String>,
        request_for: std::time::Duration,
    ) -> laravel::Result<Self> {
        let now = crate::login::unix_now();

        Ok(Self {
            provider: provider.to_owned(),
            purpose: purpose.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            state: secret()?,
            nonce: secret()?,
            code_verifier: secret()?,
            expires_at: now
                .saturating_add(i64::try_from(request_for.as_secs()).unwrap_or(i64::MAX)),
            data,
            max_age,
            created_at: now,
            login_hint,
        })
    }

    pub fn expired(&self, now: i64) -> bool {
        self.expires_at < now
    }

    /// The S256 challenge sent with the user, for the verifier sent with
    /// the code.
    pub fn code_challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.code_verifier.as_bytes()))
    }

    /// The request without its state, nonce or code verifier: what's left
    /// of one that's spent. It can never finish a sign in.
    #[must_use]
    pub fn without_secrets(&self) -> Self {
        Self {
            state: String::new(),
            nonce: String::new(),
            code_verifier: String::new(),
            ..self.clone()
        }
    }

    /// A text value of the data it was started with.
    pub fn data_str(&self, key: &str) -> Option<&str> {
        self.data.get(key).and_then(Value::as_str)
    }
}

// By hand, so the secrets never reach a log.
impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationRequest")
            .field("provider", &self.provider)
            .field("purpose", &self.purpose)
            .field("redirect_uri", &self.redirect_uri)
            .field("expires_at", &self.expires_at)
            .field("max_age", &self.max_age)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

fn secret() -> laravel::Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;

    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The requests a browser has started, in its session, keyed by state, as
/// the PHP package's `PendingAuthorizations`. A few can be going at once
/// (two tabs, a button clicked twice), but no more than [`MAX`]: each new
/// one past that takes the place of the oldest.
pub(crate) mod pending {
    use laravel::session::Session;
    use serde_json::Map;
    use sha2::{Digest, Sha256};

    use super::AuthorizationRequest;
    use crate::login::unix_now;

    pub(crate) const MAX: usize = 5;

    /// The session key, as the PHP package's.
    const KEY: &str = "keyring.sso";

    pub(crate) fn put(session: &Session, request: &AuthorizationRequest) -> laravel::Result<()> {
        let now = unix_now();
        let mut pending: Vec<(String, AuthorizationRequest)> = all(session)
            .into_iter()
            .filter(|(state, kept)| !kept.expired(now) && state != &request.state)
            .collect();
        pending.push((request.state.clone(), request.clone()));

        let keep = pending.len().saturating_sub(MAX);

        save(session, pending.split_off(keep))
    }

    /// The request a callback's state names, left where it is, to see what
    /// a callback is for before deciding who may finish it. `None` when
    /// there's none, or it expired.
    pub(crate) fn find(session: &Session, state: &str) -> Option<AuthorizationRequest> {
        all(session)
            .into_iter()
            .find(|(kept, _)| kept == state)
            .map(|(_, request)| request)
            .filter(|request| !request.expired(unix_now()))
    }

    /// The request a callback's state names, expired or not, left where it
    /// is: to tell what a callback was for even once it can't finish.
    pub(crate) fn peek(session: &Session, state: &str) -> Option<AuthorizationRequest> {
        all(session)
            .into_iter()
            .find(|(kept, _)| kept == state)
            .map(|(_, request)| request)
    }

    /// Take the request a callback's state names, which is then gone
    /// whatever the callback goes on to do. `None` when there's none, or it
    /// expired.
    ///
    /// Forgetting it clears the session, but where the browser holds the
    /// session an earlier copy still has it, so the state is also claimed in
    /// the cache until it would have expired.
    pub(crate) async fn pull(
        session: &Session,
        state: &str,
    ) -> laravel::Result<Option<AuthorizationRequest>> {
        let mut pending = all(session);
        let Some(at) = pending.iter().position(|(kept, _)| kept == state) else {
            return Ok(None);
        };
        let (_, request) = pending.remove(at);
        save(session, pending)?;

        let now = unix_now();

        if request.expired(now) || !claim(&request, now).await? {
            return Ok(None);
        }

        Ok(Some(request))
    }

    /// Take the request a callback's state names once it has expired, to
    /// say where the callback should go now. `None` when there's none, or it
    /// hasn't expired.
    pub(crate) fn pull_expired(
        session: &Session,
        state: &str,
    ) -> laravel::Result<Option<AuthorizationRequest>> {
        let mut pending = all(session);
        let Some(at) = pending
            .iter()
            .position(|(kept, request)| kept == state && request.expired(unix_now()))
        else {
            return Ok(None);
        };
        let (_, request) = pending.remove(at);
        save(session, pending)?;

        Ok(Some(request))
    }

    /// Every request kept, oldest first. One that can't be read back is as
    /// good as gone.
    fn all(session: &Session) -> Vec<(String, AuthorizationRequest)> {
        let Some(kept) = session.get::<String>(KEY).and_then(|payload| {
            laravel::crypt::decrypt::<Map<String, serde_json::Value>>(&payload).ok()
        }) else {
            return Vec::new();
        };

        kept.into_iter()
            .filter_map(|(state, request)| {
                serde_json::from_value::<AuthorizationRequest>(request)
                    .ok()
                    .map(|request| (state, request))
            })
            .collect()
    }

    /// Kept encrypted with the application key, as the PHP package's
    /// `EncryptedSession` keeps them, whatever the session driver.
    fn save(
        session: &Session,
        pending: Vec<(String, AuthorizationRequest)>,
    ) -> laravel::Result<()> {
        if pending.is_empty() {
            session.forget(KEY);

            return Ok(());
        }

        let mut kept = Map::new();

        for (state, request) in pending {
            kept.insert(state, serde_json::to_value(request)?);
        }

        session.put(KEY, laravel::crypt::encrypt(&kept)?);

        Ok(())
    }

    async fn claim(request: &AuthorizationRequest, now: i64) -> laravel::Result<bool> {
        let key = format!(
            "keyring:sso:state:{}",
            hex::encode(Sha256::digest(request.state.as_bytes()))
        );
        let lasts = u64::try_from((request.expires_at - now).max(1) + 1).unwrap_or(1);

        laravel::cache::add(&key, true, std::time::Duration::from_secs(lasts)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_challenge_is_rfc_7636s_s256() {
        let request = AuthorizationRequest {
            provider: "p".into(),
            purpose: "login".into(),
            redirect_uri: "https://app.test/auth/p/callback".into(),
            state: "s".into(),
            nonce: "n".into(),
            // RFC 7636, Appendix B.
            code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into(),
            expires_at: 0,
            data: Map::new(),
            max_age: None,
            created_at: 0,
            login_hint: None,
        };

        assert_eq!(
            request.code_challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );

        let kept = serde_json::to_value(&request).unwrap();
        assert_eq!(
            kept.as_object().unwrap().keys().collect::<Vec<_>>(),
            [
                "provider",
                "purpose",
                "redirect_uri",
                "state",
                "nonce",
                "code_verifier",
                "expires_at",
                "data",
                "max_age",
                "created_at",
                "login_hint"
            ]
        );

        let spent = request.without_secrets();
        assert!(spent.state.is_empty() && spent.nonce.is_empty() && spent.code_verifier.is_empty());
    }
}
