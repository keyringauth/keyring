//! Ties a callback a provider posts back (`response_mode=form_post`, as
//! Apple sends it) to the browser that started the sign in, without the
//! session, as the PHP package's `CallbackBindings`.
//!
//! The `POST` comes from the provider's site, so the browser leaves the
//! `SameSite=Lax` session cookie off it, and the request the state names
//! can't be found. So starting such a sign in also gives the browser a
//! cookie of its own: a random value, `SameSite=None` so the `POST` brings
//! it, `HttpOnly`, `Secure`, and kept to the callback's path, so no other
//! page of the application is sent it. Only its hash is kept on the server,
//! under the state's.
//!
//! The `POST` ([`hold`]) is only taken with the cookie the state was
//! started with. What it carries is kept in the cache for [`HOLD_FOR`]
//! under a one-time key, and the browser is sent on with a `303` to the
//! callback's URL with that key, a top-level `GET` that brings the session
//! cookie. There ([`redeem`]) the key works once, only with the same
//! cookie, and the callback then finishes as one sent back in the query
//! string does: the state has to be in this browser's session, the nonce
//! in the ID token, and so on. A code an attacker posts from their own sign
//! in carries a state this browser's session doesn't have, so it can never
//! finish one here, even with the cookie planted.
//!
//! The session is never started for the `POST`: a session cookie sent back
//! with it would replace the one the browser holds, and lose the state.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::cookie::{Cookie, Removal, SameSite};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::AuthorizationRequest;
use crate::login::unix_now;

/// How long a held callback waits for the browser to come back for it,
/// which it does at once, following the `303`.
pub const HOLD_FOR: Duration = Duration::from_secs(60);

/// The query parameter the `303` names the held callback with.
pub const KEY: &str = "resume";

/// What a provider posts back that the callback reads, and nothing else:
/// Apple's first sign in adds `user`, the name and address the user shared.
const FIELDS: &[&str] = &["code", "state", "error", "error_description", "iss", "user"];

/// The longest a posted field may be. Codes and states are far shorter, and
/// Apple's `user` is a name and an address.
const LONGEST: usize = 8 * 1024;

#[derive(Serialize, Deserialize)]
struct Bound {
    provider: String,
    redirect_uri: String,
    binding: String,
}

#[derive(Serialize, Deserialize)]
struct Held {
    provider: String,
    binding: String,
    fields: Map<String, Value>,
}

/// The binding cookie's name for a provider: Keyring's, prefixed where the
/// application is served over HTTPS so that a page sent over plain HTTP
/// can't set it. Kept to a path, it can't have the `__Host-` prefix.
pub fn cookie_name(provider: &str) -> String {
    let prefix = if crate::cookies::served_securely(&laravel::config()) {
        "__Secure-"
    } else {
        ""
    };

    format!("{prefix}keyring_sso_{provider}")
}

/// The cookie for a sign in the browser is starting, with its hash kept
/// under the request's state until the request would expire. Give it to
/// the browser with the response that sends it to the provider.
pub(crate) async fn bind(request: &AuthorizationRequest) -> laravel::Result<Cookie> {
    let value = secret();
    let lasts = u64::try_from((request.expires_at - unix_now()).max(1)).unwrap_or(1);

    laravel::cache::put(
        &binding_key(&request.state),
        Bound {
            provider: request.provider.clone(),
            redirect_uri: request.redirect_uri.clone(),
            binding: digest(&value),
        },
        Duration::from_secs(lasts + 1),
    )
    .await?;

    Ok(cookie(
        &request.provider,
        &request.redirect_uri,
        value,
        Duration::from_secs(lasts),
    ))
}

/// Take what the provider posted to `provider`'s callback, when the browser
/// brings the cookie its state was started with: the URL to send the
/// browser on to, with the one-time key. `None` otherwise. Either way, a
/// state is only held once.
pub(crate) async fn hold(
    posted: &Map<String, Value>,
    cookie: Option<String>,
    provider: &str,
) -> laravel::Result<Option<String>> {
    let fields = fields(posted);

    let bound = match fields.get("state").and_then(Value::as_str) {
        Some(state) => laravel::cache::pull::<Bound>(&binding_key(state))
            .await
            .ok()
            .flatten(),
        None => None,
    };

    let Some(bound) = bound.filter(|bound| {
        bound.provider == provider
            && cookie
                .as_deref()
                .is_some_and(|cookie| matches(&bound.binding, cookie))
    }) else {
        return Ok(None);
    };

    let key = secret();
    laravel::cache::put(
        &held_key(&key),
        Held {
            provider: provider.to_owned(),
            binding: bound.binding,
            fields,
        },
        HOLD_FOR,
    )
    .await?;

    let separator = if bound.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };

    Ok(Some(format!(
        "{}{separator}{KEY}={key}",
        bound.redirect_uri
    )))
}

/// What the provider posted, for the browser that comes back with its
/// one-time key and the cookie the `POST` brought: once, within
/// [`HOLD_FOR`], and for `provider`. `None` for anything else.
pub(crate) async fn redeem(
    key: Option<&str>,
    cookie: Option<&str>,
    provider: &str,
) -> laravel::Result<Option<Map<String, Value>>> {
    let Some(key) = key.filter(|key| !key.is_empty() && key.len() <= 64) else {
        return Ok(None);
    };

    // Two requests with one key both find it before either forgets it, so
    // the key is claimed first: only one of them goes on.
    let claimed = format!("{}:claimed", held_key(key));

    if !laravel::cache::add(&claimed, true, HOLD_FOR + Duration::from_secs(1)).await? {
        return Ok(None);
    }

    let held = laravel::cache::pull::<Held>(&held_key(key))
        .await
        .ok()
        .flatten();

    Ok(held
        .filter(|held| {
            held.provider == provider && cookie.is_some_and(|cookie| matches(&held.binding, cookie))
        })
        .map(|held| held.fields))
}

/// Takes the cookie back, kept to the callback's path.
pub(crate) fn removal(provider: &str, callback: &str) -> Cookie {
    Removal::from(cookie(provider, callback, String::new(), Duration::ZERO)).into()
}

/// The cookie: `SameSite=None`, which a browser only takes when it's
/// `Secure`, for the callback's path alone, and for this host alone (no
/// domain).
fn cookie(provider: &str, callback: &str, value: String, lifetime: Duration) -> Cookie {
    let path = url::Url::parse(callback)
        .map(|url| url.path().to_owned())
        .unwrap_or_else(|_| callback.split('?').next().unwrap_or_default().to_owned());
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };

    Cookie::new(cookie_name(provider), value)
        .max_age(lifetime)
        .path(path)
        .secure(true)
        .http_only(true)
        .same_site(SameSite::None)
}

fn fields(posted: &Map<String, Value>) -> Map<String, Value> {
    FIELDS
        .iter()
        .filter_map(|field| {
            posted
                .get(*field)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= LONGEST)
                .map(|value| ((*field).to_owned(), Value::String(value.to_owned())))
        })
        .collect()
}

fn matches(binding: &str, cookie: &str) -> bool {
    bool::from(binding.as_bytes().ct_eq(digest(cookie).as_bytes()))
}

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn secret() -> String {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).expect("the system has randomness");

    URL_SAFE_NO_PAD.encode(bytes)
}

fn binding_key(state: &str) -> String {
    format!("keyring:sso:binding:{}", digest(state))
}

fn held_key(key: &str) -> String {
    format!("keyring:sso:held:{}", digest(key))
}
