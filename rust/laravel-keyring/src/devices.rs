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

use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::http::{Request, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::cookies;
use crate::events;
use crate::sessions::{EndReason, describe_device};
use crate::user::IntegerId;

/// The cookie's name without a prefix, as the PHP package names it: for
/// what it does, so it doesn't tell anyone what the app runs.
const COOKIE: &str = "known_device";

/// The cookie's name: the app's own when it set one, or `known_device` with
/// the prefix the app's setup allows, as the PHP package's `Cookies::name()`
/// gives it.
pub(crate) fn cookie_name(config: &KeyringConfig) -> String {
    name_for(config, &laravel::config())
}

fn name_for(config: &KeyringConfig, app: &laravel::config::Config) -> String {
    cookies::name_for(config.devices.cookie.as_deref(), COOKIE, app)
}

/// The token the browser holds, if it holds one that could be a token: 40
/// characters, as the PHP package makes them. With devices off there's
/// none, so no device is ever found.
pub(crate) fn token(request: &Request, config: &KeyringConfig) -> Option<String> {
    presented(request, config).map(|presented| presented.token)
}

/// A token the browser sent, and whether it came under the cookie's name
/// from before the app was served over HTTPS.
struct Presented {
    token: String,
    earlier: bool,
}

/// The browser's token, under today's name or, when it holds nothing
/// there, the name it was given before the app was served over HTTPS, as
/// the PHP package's `earlierToken()` reads it. The earlier one finds the
/// devices that have it, and is never the token of a new one.
fn presented(request: &Request, config: &KeyringConfig) -> Option<Presented> {
    if !config.features.devices {
        return None;
    }

    let name = cookie_name(config);
    let token = |value: Option<String>| value.filter(|token| token.len() == 40);

    if let Some(token) = token(request.cookie(&name)) {
        return Some(Presented {
            token,
            earlier: false,
        });
    }

    token(cookies::earlier(request, &name)).map(|token| Presented {
        token,
        earlier: true,
    })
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

/// Whether the owner's device for this browser is one they trust, as the
/// PHP package's `Device::isTrusted()`: not signed out, and trusted until a
/// time still to come.
pub(crate) async fn trusted(token: Option<&str>, account: &Account) -> laravel::Result<bool> {
    let Some(token) = token else {
        return Ok(false);
    };
    let (hash, kind, id, now) = (hash(token), &account.kind, account.id, crate::time::now());

    let found = db::query!(
        "SELECT id FROM keyring_devices
        WHERE token_hash = {hash} AND authenticatable_type = {kind} AND authenticatable_id = {id}
            AND revoked_at IS NULL AND trusted_until IS NOT NULL AND trusted_until > {now}"
    )
    .select()
    .await?;

    Ok(!found.is_empty())
}

/// What a sign in proved, for [`sign_in`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Proved {
    /// It proved a second factor: the browser gets a new token.
    pub second_factor: bool,
    /// The user asked to trust the device, and the sign in earned it.
    pub trust: bool,
    /// It proved anything at all. "Remember me" coming back proves
    /// nothing, so it never makes room under `devices.limit`.
    pub anything: bool,
}

/// Record a sign in from this browser, and return its device, as the PHP
/// package's `DeviceManager::signIn()` does, or `None` when devices are off.
/// A browser the account hasn't signed in from gets a device and a new
/// token, and so does one whose sign in proved a second factor: neither a
/// new device, nor trust, nor a proved factor may rest on a token the
/// browser could have been handed. The cookie for a new token is queued on
/// the request, for the response. One found by the cookie from before the
/// app was served over HTTPS gets its token back under today's name. The
/// device keeps where `devices.locator` places the request, or where it was
/// last placed when the locator doesn't know.
///
/// A new device past `devices.limit` takes the place of the one seen longest
/// ago, which is signed out everywhere and forgotten. A sign in that proved
/// nothing never does: on an account at the limit, a browser it hasn't used
/// gets no device (`None`).
pub(crate) async fn sign_in(
    request: &Request,
    config: &KeyringConfig,
    account: &Account,
    proved: Proved,
) -> laravel::Result<Option<SignedIn>> {
    if !config.features.devices {
        if proved.anything {
            remember_browser(request, config, account)?;
        }

        return Ok(None);
    }

    let presented = presented(request, config);
    let found = find_since(
        presented.as_ref().map(|presented| presented.token.as_str()),
        account,
        None,
    )
    .await?;

    if found.is_none() && !proved.anything && at_limit(config, account).await? {
        return Ok(None);
    }

    let now = crate::time::now();
    let name = describe_device(request.header(header::USER_AGENT));
    let user_agent = request
        .header(header::USER_AGENT)
        .map(|agent| agent.chars().take(500).collect::<String>());
    let ip = config.recorded_ip(request);
    // Where it is now, or where it was last seen when that's unknown.
    let location = crate::location::of(request, config)
        .await
        .map(Value::Object);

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
    let token = (new || proved.second_factor).then(new_token);
    // Found before anything is written, so a browser that couldn't be given
    // the new token isn't moved to it.
    let queued = cookies::queued(request)?;
    // Counted from when it's given, as the PHP package's `trust_for`.
    let trusted_until = match config.devices.trust_for {
        Some(trust_for) if proved.second_factor && proved.trust => Some(crate::time::stored(
            laravel::now()
                .timestamp()
                .saturating_add(trust_for)
                .map_err(|error| laravel::Error::msg(error.to_string()))?,
        )),
        _ => None,
    };

    if let Some(token) = &token {
        let fresh = hash(token);

        // Everyone signed in on this browser moves to the new token with
        // it, or the cookie would stop matching their devices.
        if let Some(presented) = &presented {
            let old = hash(&presented.token);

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
                        location, first_seen_at, last_seen_at, trusted_until, created_at, updated_at)
                VALUES ({id}, {kind}, {user}, {fresh}, {name}, {user_agent}, {ip}, {location},
                    {now}, {now}, {trusted_until}, {now}, {now})"
            )
            .insert()
            .await?;
        }
    }

    if !new {
        // The device's own token, by its ID as well as by the old token
        // above, so it's on the new one however it was found.
        let fresh = token.as_deref().map(hash);

        db::query!(
            "UPDATE keyring_devices
            SET name = {name}, user_agent = {user_agent}, ip = {ip}, last_seen_at = {now},
                token_hash = COALESCE({fresh}, token_hash), updated_at = {now}
            WHERE id = {id}"
        )
        .update()
        .await?;

        // Where it was last placed stays when the locator doesn't know.
        if let Some(location) = &location {
            db::query!("UPDATE keyring_devices SET location = {location} WHERE id = {id}")
                .update()
                .await?;
        }

        if let Some(trusted_until) = trusted_until {
            db::query!(
                "UPDATE keyring_devices SET trusted_until = {trusted_until} WHERE id = {id}"
            )
            .update()
            .await?;
        }
    }

    match (token, presented) {
        (Some(token), _) => queue_cookie(&queued, request, config, token),
        // Found by the cookie from before the app was served over HTTPS:
        // the browser gets its token back under today's name.
        (None, Some(presented)) if presented.earlier => {
            queue_cookie(&queued, request, config, presented.token);
        }
        _ => {}
    }

    if new && proved.anything {
        forget_oldest(config, account, &id).await?;
    }

    Ok(Some(SignedIn {
        id,
        new,
        name,
        location,
        created_at,
    }))
}

/// Give the browser the device cookie, and take back the one it held under
/// the name from before the app was served over HTTPS.
fn queue_cookie(
    queued: &cookies::QueuedCookies,
    request: &Request,
    config: &KeyringConfig,
    token: String,
) {
    cookies::queue(
        queued,
        &cookies::Sent::of(request),
        &cookie_name(config),
        token,
        config.devices.cookie_lifetime,
    );
}

/// The cookie's name without a prefix that, with devices off, says the
/// browser finished a sign in to an account, as the PHP package's
/// `DeviceManager::browserCookie()` names it.
const BROWSER_COOKIE: &str = "known_browser";

/// What the browser is given as a sign in to an account finishes, with
/// devices off: the account and when, encrypted with the application's key,
/// as the PHP package's `DeviceManager::rememberBrowser()` makes it.
#[derive(Debug, Serialize, Deserialize)]
struct SignedInProof {
    account: String,
    at: i64,
}

/// Give the browser proof that it finished a sign in to the account, now,
/// where there's no device to say so: see [`signed_in_before`]. It lasts as
/// long as a device cookie does.
fn remember_browser(
    request: &Request,
    config: &KeyringConfig,
    account: &Account,
) -> laravel::Result<()> {
    let proof = serde_json::to_string(&SignedInProof {
        account: account.key(),
        at: crate::login::unix_now(),
    })?;

    cookies::queue(
        &cookies::queued(request)?,
        &cookies::Sent::of(request),
        &cookies::name(None, BROWSER_COOKIE),
        laravel::crypt::encrypt_string(&proof)?,
        config.devices.cookie_lifetime,
    );

    Ok(())
}

/// Whether the browser holds the proof, given it as a sign in to the account
/// finished, that it signed in to them after their browsers were last
/// forgotten (`since`, in seconds, 0 for never), as the PHP package's
/// `DeviceManager::signedInBefore()`. It's encrypted with the application's
/// key and names the account, so it can't be made or moved to another, and
/// only a sign in that got past every step the account asks for is given
/// one. For the rate limits, while devices are off: with them on, a known
/// device is the proof.
pub(crate) fn signed_in_before(request: &Request, account: &Account, since: i64) -> bool {
    let name = cookies::name(None, BROWSER_COOKIE);

    request
        .cookie(&name)
        .or_else(|| cookies::earlier(request, &name))
        .and_then(|value| laravel::crypt::decrypt_string(&value).ok())
        .and_then(|proof| serde_json::from_str::<SignedInProof>(&proof).ok())
        .is_some_and(|proof| proof.account == account.key() && (since == 0 || proof.at > since))
}

/// Whether the account already has `devices.limit` devices, or more.
async fn at_limit(config: &KeyringConfig, account: &Account) -> laravel::Result<bool> {
    let Some(limit) = config.devices.limit else {
        return Ok(false);
    };
    let (kind, id) = (&account.kind, account.id);

    let count = db::query!(
        "SELECT COUNT(*) FROM keyring_devices
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND revoked_at IS NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or_default();

    Ok(count >= i64::from(limit))
}

/// The device a sign in was recorded on.
#[derive(Debug, Clone)]
pub(crate) struct SignedIn {
    pub id: String,
    /// Whether the account hadn't used the browser before.
    pub new: bool,
    /// A readable name for its browser.
    pub name: Option<String>,
    /// Where `devices.locator` placed this request, when it did.
    pub location: Option<Value>,
    pub created_at: Option<laravel::time::Timestamp>,
}

/// 40 random letters and digits, as the PHP package's `Str::random(40)`.
fn new_token() -> String {
    laravel::str::random(40)
}

/// The device cookie, as [`sign_in`] gives it.
#[cfg(test)]
fn make(
    config: &KeyringConfig,
    app: &laravel::config::Config,
    token: String,
) -> laravel::cookie::Cookie {
    cookies::make(
        &name_for(config, app),
        token,
        config.devices.cookie_lifetime,
        app,
    )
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

/// A device as the devices list and its routes read it.
#[derive(Debug, Clone)]
pub(crate) struct Device {
    pub id: String,
    pub authenticatable_type: String,
    pub authenticatable_id: i64,
    pub name: Option<String>,
    pub ip: Option<String>,
    pub location: Option<Value>,
    pub last_seen_at: Option<laravel::time::Timestamp>,
    pub trusted_until: Option<laravel::time::Timestamp>,
    pub revoked_at: Option<laravel::time::Timestamp>,
}

impl Device {
    pub(crate) fn from_row(row: &db::AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            authenticatable_type: row.try_get("authenticatable_type")?,
            authenticatable_id: row.try_get("authenticatable_id")?,
            name: row.try_get("name")?,
            ip: row.try_get("ip")?,
            location: match row.try_get::<Option<Value>>("location")? {
                Some(Value::String(text)) => serde_json::from_str(&text).ok(),
                Some(Value::Null) | None => None,
                Some(location) => Some(location),
            },
            last_seen_at: row.try_get("last_seen_at")?,
            trusted_until: row.try_get("trusted_until")?,
            revoked_at: row.try_get("revoked_at")?,
        })
    }

    /// Whether it's trusted, as the PHP package's `Device::isTrusted()`: not
    /// signed out, and trusted until a time still to come.
    pub fn is_trusted(&self) -> bool {
        self.revoked_at.is_none()
            && self
                .trusted_until
                .is_some_and(|until| until > laravel::now().timestamp())
    }

    /// "Firefox on Windows near Manchester", as the PHP package's
    /// `Device::description()`: its name, or "Unknown device", and the
    /// place its location names, when it has one (see `devices.locator`).
    pub fn description(&self) -> String {
        self.event().description()
    }

    /// The device as an event names it.
    pub fn event(&self) -> events::Device {
        events::Device {
            id: self.id.clone(),
            name: self.name.clone(),
            location: self.location.clone(),
        }
    }
}

/// The device with this ID, whoever's it is and whatever its state, as the
/// report link finds it.
pub(crate) async fn by_id(id: &str) -> laravel::Result<Option<Device>> {
    let rows = db::query!("SELECT id, authenticatable_type, authenticatable_id, name, ip, location, last_seen_at, trusted_until, revoked_at FROM keyring_devices WHERE id = {id}")
        .select()
        .await?;

    rows.first().map(Device::from_row).transpose()
}

/// The owner's device with this ID, if it hasn't been signed out.
pub(crate) async fn owned(account: &Account, id: &str) -> laravel::Result<Option<Device>> {
    let (kind, user) = (&account.kind, account.id);
    let rows = db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, name, ip, location, last_seen_at, trusted_until, revoked_at FROM keyring_devices
        WHERE id = {id} AND authenticatable_type = {kind} AND authenticatable_id = {user}
            AND revoked_at IS NULL"
    )
    .select()
    .await?;

    rows.first().map(Device::from_row).transpose()
}

/// The user's devices that haven't been signed out, most recently seen
/// first, as the PHP package's `DeviceManager::list()` answers them: each
/// with whether it's this browser and how many sessions are on it.
pub(crate) async fn list(
    request: &Request,
    config: &KeyringConfig,
    account: &Account,
    sessions: &[crate::sessions::Record],
) -> laravel::Result<Vec<Value>> {
    let current = find(token(request, config).as_deref(), account).await?;
    let (kind, user) = (&account.kind, account.id);
    let rows = db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, name, ip, location, last_seen_at, trusted_until, revoked_at FROM keyring_devices
        WHERE authenticatable_type = {kind} AND authenticatable_id = {user} AND revoked_at IS NULL
        ORDER BY last_seen_at DESC"
    )
    .select()
    .await?;

    rows.iter()
        .map(|row| {
            let device = Device::from_row(row)?;
            let count = sessions
                .iter()
                .filter(|session| session.device_id.as_deref() == Some(device.id.as_str()))
                .count();

            Ok(json!({
                "id": device.id,
                "name": device.name,
                "description": device.description(),
                "ip": device.ip,
                "location": device.location,
                "lastActiveAt": device
                    .last_seen_at
                    .and_then(|seen| crate::http::iso8601(seen.as_second())),
                "trusted": device.is_trusted(),
                "current": current.as_deref() == Some(device.id.as_str()),
                "sessions": count,
            }))
        })
        .collect()
}

/// Sign the device out everywhere and stop trusting it, as the PHP
/// package's `DeviceManager::revoke()`: its sessions end, for
/// `device_reported` when the user said it wasn't them and `device_revoked`
/// otherwise, the owner gets a new remember token, and
/// [`DeviceRevoked`](events::DeviceRevoked) says so. The token is changed
/// even when ending the sessions fails part way, and that failure is the one
/// returned. `user` is the device's owner, when the provider can still load
/// them: without one, its sessions still end, and there's no token to change
/// or anyone to tell.
pub(crate) async fn revoke<P>(
    users: &P,
    user: Option<&P::User>,
    account: &Account,
    device: &Device,
    reported: bool,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let (id, now) = (&device.id, crate::time::now());

    db::query!(
        "UPDATE keyring_devices SET revoked_at = {now}, trusted_until = NULL, updated_at = {now}
        WHERE id = {id}"
    )
    .update()
    .await?;

    let reason = if reported {
        EndReason::DeviceReported
    } else {
        EndReason::DeviceRevoked
    };
    // Whether or not the owner can still be loaded: the sessions on it are
    // the device's, and a deactivated account may be let back.
    let ended =
        crate::sessions::end_on_devices(account, &[id.as_str()], reason, crate::login::unix_now())
            .await;

    let Some(user) = user else {
        return ended.map(|_| ());
    };

    // So no "remember me" cookie brings a session on the device back.
    let cycled = cycle_remember_token(users, user).await;

    ended?;
    cycled?;

    events::dispatch(events::DeviceRevoked {
        user: user.clone(),
        device: device.event(),
        reported,
    })
    .await
}

/// Give the user a new remember token, as the PHP package's
/// `cycleRememberToken()`: only a user who has one gets a new one.
pub(crate) async fn cycle_remember_token<P: UserProvider>(
    users: &P,
    user: &P::User,
) -> laravel::Result<()> {
    match user.remember_token() {
        Some(_) => {
            users
                .update_remember_token(user, &laravel::str::random(60))
                .await
        }
        None => Ok(()),
    }
}

/// The device's owner, through the provider, when the device is one of its
/// users': the same `authenticatable_type`.
pub(crate) async fn owner<P>(
    users: &P,
    config: &KeyringConfig,
    device: &Device,
) -> laravel::Result<Option<P::User>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if device.authenticatable_type != config.authenticatable_type {
        return Ok(None);
    }

    users
        .find(&<P::User as Authenticatable>::Id::from_i64(
            device.authenticatable_id,
        )?)
        .await
}

/// A signed link to the device's "this wasn't me" page, as the PHP
/// package's `Device::revokeUrl()`: relative to the site as Laravel signs
/// it, so either side checks it, from `APP_URL`, for `report_link_for` or
/// `days`.
pub(crate) fn revoke_url(
    id: &str,
    days: Option<u32>,
    config: &KeyringConfig,
) -> laravel::Result<String> {
    let lasts = match days {
        Some(days) => i64::from(days) * 24 * 60 * 60,
        None => i64::try_from(config.devices.report_link_for.as_secs()).unwrap_or(i64::MAX / 2),
    };
    let expires = crate::login::unix_now().saturating_add(lasts);

    Ok(crate::emails::link(&crate::signed::sign(
        &format!("/devices/{id}/report"),
        &[],
        expires,
    )?))
}

/// Forget devices signed out longer ago than `keep_revoked_for`, or not
/// seen for `keep_unseen_for`, as the PHP package's `Device::prunable()`
/// lets `keyring:prune` find them. Returns how many were forgotten.
pub async fn prune(config: &KeyringConfig) -> laravel::Result<u64> {
    let before = |kept: std::time::Duration| -> laravel::Result<_> {
        Ok(crate::time::stored(
            laravel::now()
                .timestamp()
                .checked_sub(kept)
                .map_err(|error| laravel::Error::msg(error.to_string()))?,
        ))
    };
    let (revoked, unseen) = (
        before(config.devices.keep_revoked_for)?,
        before(config.devices.keep_unseen_for)?,
    );

    db::query!(
        "DELETE FROM keyring_devices WHERE revoked_at < {revoked} OR last_seen_at < {unseen}"
    )
    .delete()
    .await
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
        assert!(cookies::queued(&bare).is_err());

        let mut request = Request::from_http(laravel::axum::http::Request::new(
            laravel::axum::body::Body::empty(),
        ));
        request
            .extensions_mut()
            .insert(cookies::QueuedCookies::default());
        assert!(cookies::queued(&request).is_ok());
    }

    fn device(location: Option<Value>, name: Option<&str>) -> Device {
        Device {
            id: "01".into(),
            authenticatable_type: "App\\Models\\User".into(),
            authenticatable_id: 1,
            name: name.map(str::to_owned),
            ip: None,
            location,
            last_seen_at: None,
            trusted_until: None,
            revoked_at: None,
        }
    }

    #[test]
    fn a_device_is_described_by_its_name_and_the_place_it_was_near() {
        assert_eq!(device(None, None).description(), "Unknown device");
        assert_eq!(
            device(None, Some("Firefox on Windows")).description(),
            "Firefox on Windows"
        );
        assert_eq!(
            device(
                Some(json!({ "country": "GB", "city": "Leeds" })),
                Some("Firefox on Windows")
            )
            .description(),
            "Firefox on Windows near Leeds"
        );
        assert_eq!(
            device(Some(json!({ "country": "GB" })), None).description(),
            "Unknown device near GB"
        );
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
