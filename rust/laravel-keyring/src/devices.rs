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

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::sessions::describe_device;

/// The cookie's name without a prefix, as the PHP package names it: for
/// what it does, so it doesn't tell anyone what the app runs.
const COOKIE: &str = "known_device";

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
    name_for(config, &laravel::config())
}

fn name_for(config: &KeyringConfig, app: &laravel::config::Config) -> String {
    if let Some(name) = &config.devices.cookie {
        return name.clone();
    }

    if !secure(app) {
        COOKIE.to_owned()
    } else if domain(app).is_none() && path(app) == "/" {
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

/// The path the session cookie is kept to, `/` when it's left empty, as the
/// PHP package's `Cookies::path()`.
fn path(app: &laravel::config::Config) -> &str {
    match app.session.path.as_str() {
        "" => "/",
        path => path,
    }
}

/// The domain the session cookie is shared with, if any: an empty one is
/// none, as the PHP package's `blank()` takes it.
fn domain(app: &laravel::config::Config) -> Option<&str> {
    app.session
        .domain
        .as_deref()
        .filter(|domain| !domain.is_empty())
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
    account: &Account,
    since: Option<i64>,
) -> laravel::Result<Option<Found>> {
    let Some(token) = token else {
        return Ok(None);
    };
    let (hash, kind, id) = (hash(token), &account.kind, account.id);

    let Some(since) = since else {
        return db::query!(
            "SELECT id, created_at FROM keyring_devices
            WHERE token_hash = {hash} AND authenticatable_type = {kind} AND authenticatable_id = {id}
                AND revoked_at IS NULL"
        )
        .select_one_as::<Found>()
        .await;
    };
    let since = laravel::time::Timestamp::from_second(since)
        .map(crate::time::stored)
        .map_err(|error| laravel::Error::msg(error.to_string()))?;

    db::query!(
        "SELECT id, created_at FROM keyring_devices
        WHERE token_hash = {hash} AND authenticatable_type = {kind} AND authenticatable_id = {id}
            AND revoked_at IS NULL AND last_seen_at > {since}"
    )
    .select_one_as::<Found>()
    .await
}

/// A device found for a browser: its ID, and when the account first used
/// it.
#[derive(Debug, Clone, db::FromRow)]
struct Found {
    id: String,
    created_at: Option<laravel::time::Timestamp>,
}

/// The owner's device for this browser, by its ID, as the PHP package's
/// `DeviceManager::find()`.
pub(crate) async fn find(
    token: Option<&str>,
    account: &Account,
) -> laravel::Result<Option<String>> {
    Ok(find_since(token, account, None)
        .await?
        .map(|found| found.id))
}

/// Whether the browser is one the owner has signed in from since their
/// browsers were last forgotten (`since`, in seconds, 0 for never), as the
/// PHP package's `Throttle::knownBrowser()` asks.
pub(crate) async fn known(
    token: Option<&str>,
    account: &Account,
    since: i64,
) -> laravel::Result<bool> {
    let since = (since > 0).then_some(since);

    Ok(find_since(token, account, since).await?.is_some())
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
    account: &Account,
    proved_second_factor: bool,
) -> laravel::Result<SignedIn> {
    let presented = token(request, config);
    let found = find_since(presented.as_deref(), account, None).await?;
    let now = crate::time::now();
    let name = describe_device(request.header(header::USER_AGENT));
    let user_agent = request
        .header(header::USER_AGENT)
        .map(|agent| agent.chars().take(500).collect::<String>());
    let ip = config.recorded_ip(request);

    // When the account first used the browser, which the "was this you?"
    // alerts go by.
    let (id, new, created_at) = match found {
        Some(device) => (device.id, false, device.created_at),
        None => (
            laravel::str::ulid().to_string().to_lowercase(),
            true,
            Some(crate::time::whole_seconds(laravel::now().timestamp())),
        ),
    };

    // A new device always gets a token of its own making, and a proved
    // second factor a fresh one.
    let token = (new || proved_second_factor).then(new_token);
    // Found before anything is written, so a browser that couldn't be given
    // the new token isn't moved to it.
    let queued = match &token {
        Some(_) => Some(queued(request)?),
        None => None,
    };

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
            let (kind, user) = (&account.kind, account.id);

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

    if let (Some(queued), Some(token)) = (queued, token) {
        queued.queue(make(config, &laravel::config(), token));
    }

    if new {
        forget_oldest(config, account, &id).await?;
    }

    Ok(SignedIn {
        id,
        new,
        name,
        created_at,
    })
}

/// The device a sign in was recorded on.
#[derive(Debug, Clone)]
pub(crate) struct SignedIn {
    pub id: String,
    /// Whether the account hadn't used the browser before.
    pub new: bool,
    /// A readable name for its browser.
    pub name: Option<String>,
    pub created_at: Option<laravel::time::Timestamp>,
}

/// 40 random letters and digits, as the PHP package's `Str::random(40)`.
fn new_token() -> String {
    laravel::str::random(40)
}

/// Where the cookie for a new token goes, for
/// [`AuthenticateSession`](crate::http::AuthenticateSession) to give the
/// browser. Without it on the request the browser would keep a token the
/// table no longer has, so that's an error rather than a cookie dropped.
fn queued(request: &Request) -> laravel::Result<QueuedCookie> {
    request.extension::<QueuedCookie>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the device cookie can't be given to the browser: AuthenticateSession isn't running \
            on this route, so add it to the route's middleware",
        )
    })
}

/// The device cookie, made as the PHP package's `Cookies::make()` makes it:
/// `HttpOnly`, `SameSite=Lax`, with the session cookie's path and domain,
/// and `Secure` wherever the app is served over HTTPS. Where the settings
/// don't say so, `Secure` is left to the session's setting, as Laravel
/// leaves it.
fn make(config: &KeyringConfig, app: &laravel::config::Config, token: String) -> Cookie {
    let cookie = Cookie::new(name_for(config, app), token)
        .max_age(config.devices.cookie_lifetime)
        .path(path(app).to_owned())
        .http_only(true)
        .same_site(SameSite::Lax);
    let cookie = match domain(app) {
        Some(domain) => cookie.domain(domain.to_owned()),
        None => cookie,
    };

    if secure(app) {
        cookie.secure(true)
    } else {
        cookie
    }
}

/// Keep an account to `devices.limit` devices: every one past it but the new
/// one, seen longest ago first, is signed out everywhere and forgotten.
/// Every sign in from a browser without the cookie makes a device, so
/// without a limit one account could fill the table just by signing in.
async fn forget_oldest(
    config: &KeyringConfig,
    account: &Account,
    new: &str,
) -> laravel::Result<()> {
    let Some(limit) = config.devices.limit else {
        return Ok(());
    };
    let (kind, id) = (&account.kind, account.id);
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

    crate::sessions::end_on_devices(
        account,
        &oldest,
        crate::sessions::EndReason::DeviceLimit,
        crate::login::unix_now(),
    )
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
pub(crate) async fn distrust(account: &Account, except: Option<&str>) -> laravel::Result<()> {
    crate::login::throttle::forget_browsers(account).await?;

    let (kind, id, now) = (&account.kind, account.id, crate::time::now());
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
    use std::time::Duration;

    use super::*;

    /// An app served from `url`, with the session cookie kept to `domain`
    /// and `path`.
    fn served(url: &str, domain: Option<&str>, path: &str) -> laravel::config::Config {
        let mut app = laravel::config::Config::default();
        app.app.url = url.to_owned();
        app.session.secure = None;
        app.session.domain = domain.map(str::to_owned);
        app.session.path = path.to_owned();
        app
    }

    fn made(app: &laravel::config::Config) -> cookie::Cookie<'static> {
        make(&KeyringConfig::default(), app, "token".to_owned()).into()
    }

    #[test]
    fn the_cookie_is_named_for_what_the_browser_will_hold_it_to() {
        let config = KeyringConfig::default();
        let name = |app: &laravel::config::Config| name_for(&config, app);

        assert_eq!(
            name(&served("http://example.test", None, "/")),
            "known_device"
        );
        assert_eq!(
            name(&served("https://example.test", None, "/")),
            "__Host-known_device"
        );
        // An empty path is the whole site, and an empty domain none.
        assert_eq!(
            name(&served("https://example.test", Some(""), "")),
            "__Host-known_device"
        );
        assert_eq!(
            name(&served("https://example.test", Some("example.test"), "/")),
            "__Secure-known_device"
        );
        assert_eq!(
            name(&served("https://example.test", None, "/app")),
            "__Secure-known_device"
        );

        let mut secure = served("http://example.test", None, "/");
        secure.session.secure = Some(true);
        assert_eq!(name(&secure), "__Host-known_device");

        let named = KeyringConfig {
            devices: crate::config::Devices {
                cookie: Some("device".to_owned()),
                ..KeyringConfig::default().devices
            },
            ..KeyringConfig::default()
        };
        assert_eq!(
            name_for(&named, &served("https://example.test", None, "/")),
            "device"
        );
    }

    #[test]
    fn over_plain_http_the_cookie_is_kept_to_the_site_and_hidden_from_scripts() {
        let cookie = made(&served("http://example.test", None, ""));

        assert_eq!(cookie.name(), "known_device");
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.domain(), None);
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(cookie::SameSite::Lax));
        assert_eq!(cookie.secure(), None);
        assert_eq!(
            cookie.max_age().map(|age| age.whole_seconds()),
            Some(i64::try_from(Duration::from_secs(400 * 24 * 60 * 60).as_secs()).unwrap())
        );
    }

    #[test]
    fn a_host_cookie_is_secure_for_the_whole_site_and_this_host_alone() {
        let cookie = made(&served("https://example.test", None, "/"));

        assert_eq!(cookie.name(), "__Host-known_device");
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.domain(), None);
    }

    #[test]
    fn a_secure_cookie_goes_where_the_session_cookie_goes() {
        let shared = made(&served("https://example.test", Some("example.test"), "/"));

        assert_eq!(shared.name(), "__Secure-known_device");
        assert_eq!(shared.secure(), Some(true));
        assert_eq!(shared.domain(), Some("example.test"));
        assert_eq!(shared.path(), Some("/"));

        let kept = made(&served("https://example.test", None, "/app"));

        assert_eq!(kept.name(), "__Secure-known_device");
        assert_eq!(kept.path(), Some("/app"));
        assert_eq!(kept.domain(), None);
    }

    #[test]
    fn a_new_token_with_no_way_to_the_browser_is_an_error() {
        let bare = Request::from_http(laravel::axum::http::Request::new(
            laravel::axum::body::Body::empty(),
        ));
        assert!(queued(&bare).is_err());

        let mut request = Request::from_http(laravel::axum::http::Request::new(
            laravel::axum::body::Body::empty(),
        ));
        request.extensions_mut().insert(QueuedCookie::default());
        assert!(queued(&request).is_ok());
    }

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
