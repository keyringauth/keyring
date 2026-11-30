//! The browsers each account signs in from, as the PHP package's
//! `DeviceManager` keeps them with `Features::devices()` on: recognised by a
//! long-lived, `HttpOnly` cookie holding a random token, which the
//! `keyring_devices` table keeps as its SHA-256. A device is a risk signal,
//! never a factor: it names the session's device in the sessions list, and
//! gives the browsers an account has signed in from rate limits of their own.
//!
//! The cookie is shared by everyone who signs in on the browser, so one
//! token can find several accounts' devices. Each account's device is made
//! with a token of Keyring's own making, never one the browser sent, and the
//! accounts already on the browser move to the new token with it.

use std::sync::{Arc, Mutex, PoisonError};

use laravel::cookie::{Cookie, SameSite};
use laravel::db;
use laravel::http::{Request, Response, header};
use sha2::{Digest, Sha256};

use crate::config::KeyringConfig;
use crate::sessions::describe_device;

/// The cookie's name without a prefix, as the PHP package names it: for
/// what it does, so it doesn't tell anyone what the app runs.
const COOKIE: &str = "known_device";

/// The account a device belongs to, as `keyring_devices` keeps it: the user
/// model's morph class and the user's ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub kind: String,
    pub id: i64,
}

/// The device cookie a sign in gave the browser, for
/// [`AuthenticateSession`](crate::http::AuthenticateSession) to attach to the
/// response: laravel-rust only lets its own code queue a cookie from outside
/// the handler that returns the response.
#[derive(Debug, Clone, Default)]
pub(crate) struct QueuedCookie(Arc<Mutex<Option<Cookie>>>);

impl QueuedCookie {
    fn queue(&self, cookie: Cookie) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(cookie);
    }

    /// Give the browser the cookie queued, if any.
    pub fn attach_to(&self, response: Response) -> Response {
        let queued = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();

        match queued {
            Some(cookie) => response.with_cookie(cookie),
            None => response,
        }
    }
}

/// The cookie's name: the app's own when it set one, or `known_device` with
/// the prefix the app's setup allows, as the PHP package's `Cookies::name()`
/// gives it. A browser only takes a `__Host-` cookie that's `Secure`, for
/// the whole site and from this host alone; one shared with subdomains, or
/// kept to a path, can only be `__Secure-`. Over plain HTTP it keeps its
/// plain name.
pub(crate) fn cookie_name(config: &KeyringConfig) -> String {
    if let Some(name) = &config.devices.cookie {
        return name.clone();
    }

    let app = laravel::config();

    if !secure(&app) {
        COOKIE.to_owned()
    } else if app.session.domain.is_none() && app.session.path == "/" {
        format!("__Host-{COOKIE}")
    } else {
        format!("__Secure-{COOKIE}")
    }
}

/// Whether the app is served over HTTPS, as the settings say rather than the
/// request: the name depends on it, so it has to be the same every time.
fn secure(app: &laravel::config::Config) -> bool {
    app.session.secure == Some(true) || app.app.url.to_lowercase().starts_with("https://")
}

/// The token the browser holds, if it holds one that could be a token: 40
/// characters, as the PHP package makes them.
pub(crate) fn token(request: &Request, config: &KeyringConfig) -> Option<String> {
    request
        .cookie(&cookie_name(config))
        .filter(|token| token.len() == 40)
}

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// The owner's device for this browser, by its ID, if the browser's token
/// is one of theirs and the device hasn't been signed out. With `since` (in
/// seconds), only one seen after it.
async fn find_since(
    token: Option<&str>,
    owner: &Owner,
    since: Option<i64>,
) -> laravel::Result<Option<String>> {
    let Some(token) = token else {
        return Ok(None);
    };
    let (hash, kind, id) = (hash(token), &owner.kind, owner.id);

    let Some(since) = since else {
        return db::query!(
            "SELECT id FROM keyring_devices
            WHERE token_hash = {hash} AND authenticatable_type = {kind} AND authenticatable_id = {id}
                AND revoked_at IS NULL"
        )
        .scalar::<String>()
        .await;
    };
    let since = laravel::time::Timestamp::from_second(since)
        .map_err(|error| laravel::Error::msg(error.to_string()))?;

    db::query!(
        "SELECT id FROM keyring_devices
        WHERE token_hash = {hash} AND authenticatable_type = {kind} AND authenticatable_id = {id}
            AND revoked_at IS NULL AND last_seen_at > {since}"
    )
    .scalar::<String>()
    .await
}

/// The owner's device for this browser, by its ID, as the PHP package's
/// `DeviceManager::find()`.
pub(crate) async fn find(token: Option<&str>, owner: &Owner) -> laravel::Result<Option<String>> {
    find_since(token, owner, None).await
}

/// Whether the browser is one the owner has signed in from since their
/// browsers were last forgotten (`since`, in seconds, 0 for never), as the
/// PHP package's `Throttle::knownBrowser()` asks.
pub(crate) async fn known(token: Option<&str>, owner: &Owner, since: i64) -> laravel::Result<bool> {
    let since = (since > 0).then_some(since);

    Ok(find_since(token, owner, since).await?.is_some())
}

/// Record a sign in from this browser, and return its device's ID, as the
/// PHP package's `DeviceManager::signIn()` does. A browser the account
/// hasn't signed in from gets a device and a new token, and so does one
/// whose sign in proved a second factor: neither a new device nor a proved
/// factor may rest on a token the browser could have been handed. The
/// cookie for a new token is queued on the request, for the response.
///
/// A new device past `devices.limit` takes the place of the one seen longest
/// ago, which is signed out everywhere and forgotten.
pub(crate) async fn sign_in(
    request: &Request,
    config: &KeyringConfig,
    owner: &Owner,
    proved_second_factor: bool,
) -> laravel::Result<String> {
    let presented = token(request, config);
    let found = find(presented.as_deref(), owner).await?;
    let now = laravel::now();
    let name = describe_device(request.header(header::USER_AGENT));
    let user_agent = request
        .header(header::USER_AGENT)
        .map(|agent| agent.chars().take(500).collect::<String>());
    let ip = request.ip().to_string();

    let (id, new) = match found {
        Some(device) => (device, false),
        None => (laravel::str::ulid().to_string().to_lowercase(), true),
    };

    // A new device always gets a token of its own making, and a proved
    // second factor a fresh one.
    let token = (new || proved_second_factor).then(new_token);

    if let Some(token) = &token {
        let fresh = hash(token);

        // Everyone signed in on this browser moves to the new token with
        // it, or the cookie would stop matching their devices.
        if let Some(presented) = &presented {
            let old = hash(presented);

            db::query!(
                "UPDATE keyring_devices SET token_hash = {fresh}, updated_at = {now}
                WHERE token_hash = {old} AND revoked_at IS NULL"
            )
            .update()
            .await?;
        }

        if new {
            let (kind, user) = (&owner.kind, owner.id);

            db::query!(
                "INSERT INTO keyring_devices
                    (id, authenticatable_type, authenticatable_id, token_hash, name, user_agent, ip,
                        first_seen_at, last_seen_at, created_at, updated_at)
                VALUES ({id}, {kind}, {user}, {fresh}, {name}, {user_agent}, {ip},
                    {now}, {now}, {now}, {now})"
            )
            .insert()
            .await?;
        }
    }

    if !new {
        db::query!(
            "UPDATE keyring_devices
            SET name = {name}, user_agent = {user_agent}, ip = {ip}, last_seen_at = {now}, updated_at = {now}
            WHERE id = {id}"
        )
        .update()
        .await?;
    }

    if let Some(token) = token {
        queue(request, config, token);
    }

    if new {
        forget_oldest(config, owner, &id).await?;
    }

    Ok(id)
}

/// 40 random letters and digits, as the PHP package's `Str::random(40)`.
fn new_token() -> String {
    laravel::str::random(40)
}

fn queue(request: &Request, config: &KeyringConfig, token: String) {
    let Some(queued) = request.extension::<QueuedCookie>() else {
        return;
    };

    let cookie = Cookie::new(cookie_name(config), token)
        .max_age(config.devices.cookie_lifetime)
        .path(laravel::config().session.path.clone())
        .http_only(true)
        .same_site(SameSite::Lax);
    let cookie = if secure(&laravel::config()) {
        cookie.secure(true)
    } else {
        cookie
    };

    queued.queue(cookie);
}

/// Keep an account to `devices.limit` devices: every one past it but the new
/// one, seen longest ago first, is signed out everywhere and forgotten.
/// Every sign in from a browser without the cookie makes a device, so
/// without a limit one account could fill the table just by signing in.
async fn forget_oldest(config: &KeyringConfig, owner: &Owner, new: &str) -> laravel::Result<()> {
    let Some(limit) = config.devices.limit else {
        return Ok(());
    };
    let (kind, id) = (&owner.kind, owner.id);
    let keep = i64::from(limit.saturating_sub(1));

    let devices: Vec<String> = db::query!(
        "SELECT id FROM keyring_devices
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND revoked_at IS NULL
            AND id != {new}
        ORDER BY last_seen_at DESC, id DESC"
    )
    .select()
    .await?
    .iter()
    .map(|row| row.try_get::<String>("id"))
    .collect::<Result<_, _>>()?;

    let oldest: Vec<&str> = devices
        .iter()
        .skip(usize::try_from(keep).unwrap_or(usize::MAX))
        .map(String::as_str)
        .collect();

    if oldest.is_empty() {
        return Ok(());
    }

    let now = crate::login::unix_now();
    let reason = crate::sessions::EndReason::DeviceLimit.as_str();

    db::query!(
        "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {reason}
        WHERE device_id IN ({...oldest}) AND revoked_at IS NULL AND replaced_by IS NULL"
    )
    .update()
    .await?;

    db::query!("DELETE FROM keyring_devices WHERE id IN ({...oldest})")
        .delete()
        .await?;

    Ok(())
}

/// Stop trusting the owner's devices but `except`, and stop their browsers
/// counting as known until each signs in again, as the PHP package's
/// `Sessions::distrustDevices()` does after signing out everywhere else.
/// Whoever held the account may still hold its device cookies, and those
/// get no rate limits of their own against what's set now.
pub(crate) async fn distrust(owner: &Owner, except: Option<&str>) -> laravel::Result<()> {
    crate::login::throttle::forget_browsers(owner).await?;

    let (kind, id, now) = (&owner.kind, owner.id, laravel::now());
    let except = except.unwrap_or("");

    db::query!(
        "UPDATE keyring_devices SET trusted_until = NULL, updated_at = {now}
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
            AND trusted_until IS NOT NULL AND id != {except}"
    )
    .update()
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_kept_as_their_sha_256() {
        assert_eq!(
            hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn new_tokens_are_40_letters_and_digits() {
        let token = new_token();

        assert_eq!(token.len(), 40);
        assert!(token.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }
}
