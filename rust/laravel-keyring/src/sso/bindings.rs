//! Ties a callback a provider posts back (`response_mode=form_post`, as
//! Apple sends it) to the browser that started the sign in, without the
//! session, as the PHP package's `CallbackBindings`.
//!
//! The `POST` comes from the provider's site, so the browser leaves the
//! `SameSite=Lax` session cookie off it, and the request the state names
//! can't be found. So starting such a sign in also gives the browser a
//! cookie of its own: a random value, `SameSite=None` so the `POST` brings
//! it, `HttpOnly`, `Secure`, and kept to the callback's path and this host,
//! so no other page of the application, nor any other host, is sent it.
//! Only its hash is kept on the server, under the state's. Its name ends in
//! part of the state's hash, so a browser can have several sign ins going
//! at once.
//!
//! The `POST` ([`hold`]) is only taken with the cookie the state was
//! started with. What it carries is kept in the cache for [`HOLD_FOR`]
//! under a one-time key, and the browser is sent on with a `303` to the
//! callback's URL with that key, a top-level `GET` that brings the session
//! cookie. There ([`received`]) the key is redeemed once, only with the
//! same cookie, and what it held moves into the browser's session,
//! encrypted, under the key: a callback the purpose's checks send away
//! first (to confirm it's the user, to sign in, or a `429`) comes back to
//! the same URL and finds it there, and only there. [`forget`] takes it out
//! once the callback has read it. The callback then finishes as one sent
//! back in the query string does: the state has to be in this browser's session, the nonce
//! in the ID token, and so on. A code an attacker posts from their own sign
//! in carries a state this browser's session doesn't have, so it can never
//! finish one here, even with the cookie planted.
//!
//! The session is never started for the `POST`: a session cookie sent back
//! with it would replace the one the browser holds, and lose the state.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::Response;
use laravel::http::header::{self, HeaderValue};
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::AuthorizationRequest;
use crate::config::KeyringConfig;
use crate::login::unix_now;

/// How long a held callback waits for the browser to come back for it,
/// which it does at once, following the `303`.
pub const HOLD_FOR: Duration = Duration::from_secs(60);

/// The query parameter the `303` names the held callback with.
pub const KEY: &str = "resume";

/// The cookie's name before its prefix and the state's part, unless
/// `sso.cookie` names it. It says what it's for, not what set it.
pub const COOKIE: &str = "sso_binding";

/// Where redeemed callbacks wait in the session, as the PHP package's, and
/// how many at most: each new one past that takes the oldest's place.
const SESSION_KEY: &str = "keyring.sso_resumed";

const MAX: usize = 5;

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

#[derive(Serialize, Deserialize)]
struct Resumed {
    provider: String,
    fields: Map<String, Value>,
    expires_at: i64,
}

/// The cookie that ties a provider's `POST` to the browser that started the
/// sign in: give it to the browser with the response that sends it to the
/// provider, with [`attach`](Self::attach).
///
/// It's written as its own `Set-Cookie` header rather than as a
/// [`laravel::cookie::Cookie`], which Laravel for Rust gives the session's
/// domain when it has none: this one is for this host alone, whatever
/// `session.domain` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingCookie {
    name: String,
    value: String,
    path: String,
    max_age: u64,
}

impl BindingCookie {
    /// Its name: see [`cookie_name`].
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The `Set-Cookie` header's value, before `EncryptCookies` encrypts
    /// the value as it does any other cookie's.
    pub fn header(&self) -> String {
        format!(
            "{}={}; HttpOnly; SameSite=None; Secure; Path={}; Max-Age={}",
            self.name, self.value, self.path, self.max_age
        )
    }

    /// The response, also giving the browser this cookie.
    pub fn attach(&self, response: Response) -> Response {
        let mut response = response.into_http();

        if let Ok(value) = HeaderValue::try_from(self.header()) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }

        Response::from_http(response)
    }
}

/// The binding cookie's name for a sign in, from its state: the name
/// `sso.cookie` gives, or [`COOKIE`], and the start of the state's hash.
/// Prefixed where the application is served over HTTPS so that a page sent
/// over plain HTTP can't set it. Kept to a path, it can't have the
/// `__Host-` prefix.
pub fn cookie_name(state: &str) -> String {
    let config = laravel::config();
    let prefix = if crate::cookies::served_securely(&config) {
        "__Secure-"
    } else {
        ""
    };
    let name = config
        .section::<KeyringConfig>()
        .sso
        .cookie
        .clone()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| COOKIE.to_owned());

    format!("{prefix}{name}_{}", &digest(state)[..16])
}

/// The cookie for a sign in the browser is starting, with its hash kept
/// under the request's state until the request would expire.
pub(crate) async fn bind(request: &AuthorizationRequest) -> laravel::Result<BindingCookie> {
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

    Ok(cookie(&request.state, &request.redirect_uri, value, lasts))
}

/// Take what the provider posted to `provider`'s callback, when the browser
/// brings the cookie its state was started with (`cookie` finds a cookie
/// by name): the URL to send the browser on to, with the one-time key.
/// `None` otherwise. Either way, a state is only held once.
pub(crate) async fn hold(
    posted: &Map<String, Value>,
    cookie: impl Fn(&str) -> Option<String>,
    provider: &str,
) -> laravel::Result<Option<String>> {
    let fields = fields(posted);

    let Some(state) = fields.get("state").and_then(Value::as_str) else {
        return Ok(None);
    };

    let bound = laravel::cache::pull::<Bound>(&binding_key(state))
        .await
        .ok()
        .flatten();
    let cookie = cookie(&cookie_name(state));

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
/// one-time key (`key`): from the session, where an earlier visit with the
/// key moved it, or else redeemed from the cache, once, within
/// [`HOLD_FOR`], with the cookie the `POST` brought, and then moved into
/// the session. The binding cookie, once the key names it, is done with:
/// `remove` is given the cookie that takes it back. `None` for anything
/// else.
pub(crate) async fn received(
    session: &Session,
    key: Option<&str>,
    cookie: impl Fn(&str) -> Option<String>,
    remove: impl FnOnce(BindingCookie),
    callback: &str,
    provider: &str,
    request_for: Duration,
) -> laravel::Result<Option<Map<String, Value>>> {
    let Some(key) = valid(key) else {
        return Ok(None);
    };

    let mut resumed = resumed(session);

    if let Some((_, kept)) = resumed.iter().find(|(hash, _)| *hash == digest(key)) {
        return Ok((kept.provider == provider).then(|| kept.fields.clone()));
    }

    // Nothing is written for a key that holds nothing.
    let Some(held) = laravel::cache::get::<Held>(&held_key(key))
        .await
        .ok()
        .flatten()
    else {
        return Ok(None);
    };
    let Some(state) = held.fields.get("state").and_then(Value::as_str) else {
        return Ok(None);
    };

    let name = cookie_name(state);
    let sent = cookie(&name);

    if sent.is_some() {
        remove(removal(state, callback));
    }

    // Two requests with one key both find it before either forgets it, so
    // the key is claimed first: only one of them goes on.
    let claimed = format!("{}:claimed", held_key(key));

    if !laravel::cache::add(&claimed, true, HOLD_FOR + Duration::from_secs(1)).await? {
        return Ok(None);
    }

    laravel::cache::forget(&held_key(key)).await?;

    if held.provider != provider
        || !sent
            .as_deref()
            .is_some_and(|sent| matches(&held.binding, sent))
    {
        return Ok(None);
    }

    resumed.push((
        digest(key),
        Resumed {
            provider: provider.to_owned(),
            fields: held.fields.clone(),
            expires_at: unix_now()
                .saturating_add(i64::try_from(request_for.as_secs()).unwrap_or(i64::MAX)),
        },
    ));
    let keep = resumed.len().saturating_sub(MAX);
    save(session, resumed.split_off(keep))?;

    Ok(Some(held.fields))
}

/// Take the callback's held fields out of the session once it has read
/// them: its state is spent either way.
pub(crate) fn forget(session: &Session, key: Option<&str>) -> laravel::Result<()> {
    let Some(key) = valid(key) else {
        return Ok(());
    };

    let mut resumed = resumed(session);
    let before = resumed.len();
    resumed.retain(|(hash, _)| *hash != digest(key));

    if resumed.len() == before {
        return Ok(());
    }

    save(session, resumed)
}

fn valid(key: Option<&str>) -> Option<&str> {
    key.filter(|key| !key.is_empty() && key.len() <= 64)
}

/// The callbacks redeemed in this session, by their key's hash, that
/// haven't expired, oldest first.
fn resumed(session: &Session) -> Vec<(String, Resumed)> {
    let now = unix_now();

    session
        .get::<String>(SESSION_KEY)
        .and_then(|payload| laravel::crypt::decrypt::<Map<String, Value>>(&payload).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(hash, kept)| {
            serde_json::from_value::<Resumed>(kept)
                .ok()
                .filter(|kept| kept.expires_at >= now)
                .map(|kept| (hash, kept))
        })
        .collect()
}

/// Kept encrypted with the application key, as the pending requests are.
fn save(session: &Session, resumed: Vec<(String, Resumed)>) -> laravel::Result<()> {
    if resumed.is_empty() {
        session.forget(SESSION_KEY);

        return Ok(());
    }

    let mut kept = Map::new();

    for (hash, entry) in resumed {
        kept.insert(hash, serde_json::to_value(entry)?);
    }

    session.put(SESSION_KEY, laravel::crypt::encrypt(&kept)?);

    Ok(())
}

/// Takes the cookie back, kept to the callback's path.
fn removal(state: &str, callback: &str) -> BindingCookie {
    cookie(state, callback, String::new(), 0)
}

/// The cookie: `SameSite=None`, which a browser only takes when it's
/// `Secure`, for the callback's path alone, and for this host alone.
fn cookie(state: &str, callback: &str, value: String, max_age: u64) -> BindingCookie {
    let path = url::Url::parse(callback)
        .map(|url| url.path().to_owned())
        .unwrap_or_else(|_| callback.split('?').next().unwrap_or_default().to_owned());

    BindingCookie {
        name: cookie_name(state),
        value,
        path: if path.is_empty() {
            "/".to_owned()
        } else {
            path
        },
        max_age,
    }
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
