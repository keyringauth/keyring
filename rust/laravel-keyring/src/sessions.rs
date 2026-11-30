//! Keyring's registry of signed-in sessions, the `keyring_sessions` table,
//! so a user can list where they're signed in on any session driver.
//!
//! Each record has an ID of its own, never the session ID: 40 random
//! characters kept inside the session, which never leave the server. What a
//! page shows and a revocation names is the record's handle, a keyed hash of
//! the ID it started on, as the PHP package makes it.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use laravel::crypt::Encrypter;
use laravel::db;
use laravel::session::Session;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// The session key that holds the ID of the browser's record. The PHP
/// package's `Sessions::KEY`.
pub(crate) const KEY: &str = "keyring.session";

/// Who a record belongs to, as the table keeps it: the user's ID as text and
/// the `session_user_type` setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub id: String,
    pub kind: String,
}

/// A new record's details, from the sign-in request.
#[derive(Debug, Clone)]
pub(crate) struct Started<'a> {
    pub owner: &'a Owner,
    pub guard: &'a str,
    pub assurance: u8,
    /// The device the browser signed in from.
    pub device_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub now: i64,
    pub expires_at: i64,
}

/// A record, as the session middleware and the sessions list read it.
#[derive(Debug, Clone, db::FromRow)]
pub(crate) struct Record {
    pub id: String,
    pub user_id: String,
    pub user_type: String,
    pub device_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub authenticated_at: i64,
    pub last_activity_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub replaced_by: Option<String>,
    pub remembered: bool,
    pub origin: Option<String>,
    pub impersonator_id: Option<String>,
}

impl Record {
    /// The ID of the record this session started on, which every record it
    /// moves to keeps. The first record names none: its own ID is the origin.
    pub fn origin(&self) -> &str {
        self.origin.as_deref().unwrap_or(&self.id)
    }

    pub fn belongs_to(&self, owner: &Owner) -> bool {
        self.user_id == owner.id && self.user_type == owner.kind
    }

    /// Whether the record has gone unused for longer than `idle` by `now`.
    pub fn idled_out(&self, now: i64, idle: i64) -> bool {
        now - self.last_activity_at > idle
    }
}

/// A new record ID: 40 random letters and digits, as the PHP package's
/// `Str::random(40)` makes them.
pub(crate) fn new_id() -> String {
    laravel::str::random(40)
}

/// What a session goes by outside the server: HMAC-SHA256 of the ID of the
/// record it started on, with a key derived from the application key for
/// this purpose alone, as the PHP package's `KeyedHash` makes it. One per
/// key, the current key's first, so a handle given out before the key was
/// rotated still names its session.
pub(crate) fn handles(encrypter: &Encrypter, origin: &str) -> Vec<String> {
    encrypter
        .keys()
        .map(|key| keyed_hash(key, "session-handles", origin))
        .collect()
}

/// HMAC-SHA256 of `value` in hex, with a key derived from `key` with HKDF
/// and the purpose's name, as `KeyedHash::make()` does.
pub(crate) fn keyed_hash(key: &[u8], purpose: &str, value: &str) -> String {
    let mut derived = [0_u8; 32];
    Hkdf::<Sha256>::new(None, key)
        .expand(format!("keyring:{purpose}").as_bytes(), &mut derived)
        .expect("32 bytes is a valid HKDF-SHA256 output length");

    let mut mac =
        Hmac::<Sha256>::new_from_slice(&derived).expect("HMAC accepts keys of any length");
    mac.update(value.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// Record a session that just signed in, and return the record's ID.
pub(crate) async fn start(started: Started<'_>) -> laravel::Result<String> {
    let id = new_id();
    let Started {
        owner,
        guard,
        assurance,
        device_id,
        ip,
        user_agent,
        now,
        expires_at,
    } = started;
    let (user_id, user_type) = (&owner.id, &owner.kind);

    db::query!(
        "INSERT INTO keyring_sessions
            (id, user_id, user_type, guard, device_id, assurance, ip, user_agent, authenticated_at,
                last_activity_at, expires_at)
        VALUES ({id}, {user_id}, {user_type}, {guard}, {device_id}, {assurance}, {ip}, {user_agent},
            {now}, {now}, {expires_at})"
    )
    .insert()
    .await?;

    Ok(id)
}

/// The record with this ID, whatever its state.
pub(crate) async fn find(id: &str) -> laravel::Result<Option<Record>> {
    db::query!(
        "SELECT id, user_id, user_type, device_id, ip, user_agent, authenticated_at, last_activity_at,
            expires_at, revoked_at, replaced_by, remembered, origin, impersonator_id
        FROM keyring_sessions WHERE id = {id}"
    )
    .select_one_as::<Record>()
    .await
}

/// Why a record ended, as the PHP package's `SessionEndReason` stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndReason {
    /// Ended without a more particular reason, as the session middleware ends
    /// one it finds unusable, or a sign in whose session couldn't be saved.
    Revoked,
    LoggedOut,
    SignedOutEverywhere,
    SignedInAgain,
    DeviceLimit,
    Idle,
    Expired,
    OtherUser,
    /// Two requests holding one record each tried to move it, and nothing
    /// says which is the owner's: neither carries on.
    Contested,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::LoggedOut => "logged_out",
            Self::SignedOutEverywhere => "signed_out_everywhere",
            Self::SignedInAgain => "signed_in_again",
            Self::DeviceLimit => "device_limit",
            Self::Idle => "idle",
            Self::Expired => "expired",
            Self::OtherUser => "other_user",
            Self::Contested => "contested",
        }
    }
}

/// End a record, for the reason given. A record that has already ended keeps
/// the reason it ended for.
pub(crate) async fn end(id: &str, reason: EndReason, now: i64) -> laravel::Result<()> {
    let reason = reason.as_str();

    db::query!(
        "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {reason}
        WHERE id = {id} AND revoked_at IS NULL"
    )
    .update()
    .await?;

    Ok(())
}

/// Note that the session was used at `now`.
pub(crate) async fn touch(id: &str, now: i64) -> laravel::Result<()> {
    db::query!("UPDATE keyring_sessions SET last_activity_at = {now} WHERE id = {id}")
        .update()
        .await?;

    Ok(())
}

/// The owner's records that can still be carried on, most recently active
/// first. One that has idled out is over, though its record only says so
/// once something comes across it.
pub(crate) async fn active(owner: &Owner, now: i64, idle: i64) -> laravel::Result<Vec<Record>> {
    let (user_id, user_type) = (&owner.id, &owner.kind);

    let records = db::query!(
        "SELECT id, user_id, user_type, device_id, ip, user_agent, authenticated_at, last_activity_at,
            expires_at, revoked_at, replaced_by, remembered, origin, impersonator_id
        FROM keyring_sessions
        WHERE user_type = {user_type} AND user_id = {user_id}
            AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > {now}
        ORDER BY last_activity_at DESC"
    )
    .select_as::<Record>()
    .await?;

    Ok(records
        .into_iter()
        .filter(|record| !record.idled_out(now, idle))
        .collect())
}

/// The owner's session with this handle, if it's one that can still be
/// carried on, as the PHP package's `Sessions::find()`: only ever looked for
/// among the owner's own. A handle given under a previous application key
/// still counts. Every handle is compared, whichever matches, so how long it
/// takes doesn't say which.
pub(crate) async fn find_by_handle(
    owner: &Owner,
    handle: &str,
    encrypter: &Encrypter,
    now: i64,
    idle: i64,
) -> laravel::Result<Option<Record>> {
    Ok(active(owner, now, idle).await?.into_iter().find(|record| {
        // Counted rather than found, so every handle is compared.
        handles(encrypter, record.origin())
            .iter()
            .filter(|candidate| bool::from(candidate.as_bytes().ct_eq(handle.as_bytes())))
            .count()
            > 0
    }))
}

/// The record this one has become by now, following each move to a new
/// record. `None` when there's no record with the ID.
pub(crate) async fn latest(id: &str) -> laravel::Result<Option<Record>> {
    let mut record = find(id).await?;

    // A record is only ever replaced by a newer one, so this ends; the
    // bound only guards against a table someone else wrote a loop into.
    for _ in 0..64 {
        let Some(next) = record
            .as_ref()
            .and_then(|record| record.replaced_by.clone())
        else {
            break;
        };

        match find(&next).await? {
            Some(moved) => record = Some(moved),
            None => break,
        }
    }

    Ok(record)
}

/// End one of the user's sessions for `reason`, wherever it is by now: a
/// confirm or signing out everywhere else may have moved it to another
/// record since it was listed.
pub(crate) async fn revoke(record: &Record, reason: EndReason, now: i64) -> laravel::Result<()> {
    if let Some(latest) = latest(&record.id).await? {
        end(&latest.id, reason, now).await?;
    }

    Ok(())
}

/// End every one of the owner's sessions but `except`, for signing out
/// everywhere else. Returns how many ended.
pub(crate) async fn revoke_others(
    owner: &Owner,
    except: Option<&str>,
    now: i64,
) -> laravel::Result<u64> {
    let (user_id, user_type) = (&owner.id, &owner.kind);
    let except = except.unwrap_or("");
    let reason = EndReason::SignedOutEverywhere.as_str();

    db::query!(
        "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {reason}
        WHERE user_type = {user_type} AND user_id = {user_id}
            AND revoked_at IS NULL AND replaced_by IS NULL AND id != {except}"
    )
    .update()
    .await
}

/// Record the level a confirm reached, for the sessions list. A level only
/// goes up.
pub(crate) async fn elevate(id: &str, assurance: u8) -> laravel::Result<()> {
    db::query!(
        "UPDATE keyring_sessions SET assurance = {assurance} WHERE id = {id} AND assurance < {assurance}"
    )
    .update()
    .await?;

    Ok(())
}

/// Give the session a new ID and move its record to a new one, so a copy of
/// the session made before now stops working, as the PHP package's
/// `Sessions::rotate()` does after a confirm or signing out everywhere else.
/// Regenerating destroys the old session on the server, but a copy can
/// outlive that: a cookie session lives in the browser. So the record is
/// swapped for a new one, which keeps the session's handle, and the old one
/// ends: whoever holds the copy is signed out on their next request.
///
/// The session gets its new ID whatever happens to the record. When another
/// request holding the same record moved it first, nothing says which of
/// the two is the owner's, so wherever it went ends, and neither carries on.
pub(crate) async fn rotate(session: &Session, now: i64) -> laravel::Result<()> {
    let swapped = match session.get::<String>(KEY) {
        Some(id) => swap(session, &id, now).await,
        None => Ok(()),
    };

    session.regenerate()?;

    swapped
}

async fn swap(session: &Session, id: &str, now: i64) -> laravel::Result<()> {
    let new = new_id();

    let moved = db::transaction(async |_| {
        let replaced = db::query!(
            "UPDATE keyring_sessions SET replaced_by = {new}, replaced_at = {now}, revoked_at = {now}
            WHERE id = {id} AND revoked_at IS NULL AND replaced_by IS NULL"
        )
        .update()
        .await?;

        if replaced == 1 {
            db::query!(
                "INSERT INTO keyring_sessions
                    (id, origin, user_id, user_type, guard, device_id, assurance, ip, user_agent,
                        authenticated_at, last_activity_at, expires_at, remembered,
                        impersonator_id, impersonator_type, impersonator_session)
                SELECT {new}, COALESCE(origin, id), user_id, user_type, guard, device_id, assurance, ip,
                    user_agent, authenticated_at, last_activity_at, expires_at, remembered,
                    impersonator_id, impersonator_type, impersonator_session
                FROM keyring_sessions WHERE id = {id}"
            )
            .insert()
            .await?;
        }

        Ok(replaced == 1)
    })
    .await?;

    if moved {
        session.put(KEY, &new);
    } else if let Some(latest) = latest(id).await? {
        end(&latest.id, EndReason::Contested, now).await?;
    }

    Ok(())
}

/// A user agent as a name people recognise, like "Firefox on Windows", as
/// the PHP package's `UserAgent::describe()` names it. `None` when neither
/// the browser nor the platform is one it knows.
pub(crate) fn describe_device(user_agent: Option<&str>) -> Option<String> {
    let agent = user_agent.filter(|agent| !agent.is_empty())?;
    let has = |needle: &str| agent.contains(needle);

    // In the PHP package's order: the first that matches names it.
    let browser = [
        (
            "Edge",
            has("Edg/") || has("Edge/") || has("EdgA/") || has("EdgiOS/"),
        ),
        ("Opera", has("OPR/") || has("Opera")),
        ("Samsung Internet", has("SamsungBrowser")),
        ("Firefox", has("Firefox/") || has("FxiOS")),
        ("Chrome", has("Chrome/") || has("CriOS")),
        ("Safari", has("Safari/")),
    ]
    .into_iter()
    .find_map(|(name, found)| found.then_some(name));

    let platform = [
        ("iPhone", has("iPhone")),
        ("iPad", has("iPad")),
        ("Android", has("Android")),
        ("ChromeOS", has("CrOS")),
        ("Windows", has("Windows")),
        ("macOS", has("Macintosh") || has("Mac OS X")),
        ("Linux", has("Linux")),
    ]
    .into_iter()
    .find_map(|(name, found)| found.then_some(name));

    match (browser, platform) {
        (Some(browser), Some(platform)) => Some(format!("{browser} on {platform}")),
        (browser, platform) => browser.or(platform).map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use laravel::crypt::Cipher;

    use super::*;

    #[test]
    fn ids_are_40_letters_and_digits() {
        let id = new_id();

        assert_eq!(id.len(), 40);
        assert!(id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_ne!(id, new_id());
    }

    #[test]
    fn handles_are_the_php_packages_keyed_hash_of_the_origin() {
        let encrypter =
            Encrypter::new("0123456789abcdef0123456789abcdef", Cipher::Aes256Cbc).unwrap();

        // hash_hmac('sha256', 'abc', hash_hkdf('sha256', $key, 32, 'keyring:session-handles'))
        assert_eq!(
            handles(&encrypter, "abc"),
            ["eea6ee4f09c1ebc55b8e5eac2dced39c41ebcac3448af9d302f1ab831b83428c"]
        );
    }

    #[test]
    fn devices_are_named_by_browser_and_platform() {
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        let edge = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0";

        assert_eq!(
            describe_device(Some(firefox)).as_deref(),
            Some("Firefox on Windows")
        );
        assert_eq!(
            describe_device(Some(edge)).as_deref(),
            Some("Edge on macOS")
        );
        assert_eq!(
            describe_device(Some("curl/8.0 (Linux)")).as_deref(),
            Some("Linux")
        );
        assert_eq!(
            describe_device(Some("KeyringContract/1.0 (Browser 7)")),
            None
        );
        assert_eq!(describe_device(Some("")), None);
        assert_eq!(describe_device(None), None);
    }

    #[test]
    fn a_record_idles_out_once_unused_for_longer_than_the_limit() {
        let record = Record {
            id: new_id(),
            user_id: "1".into(),
            user_type: "sqlite:users".into(),
            device_id: None,
            ip: None,
            user_agent: None,
            authenticated_at: 0,
            last_activity_at: 100,
            expires_at: 10_000,
            revoked_at: None,
            replaced_by: None,
            remembered: false,
            origin: None,
            impersonator_id: None,
        };

        assert!(!record.idled_out(160, 60));
        assert!(record.idled_out(161, 60));
        assert_eq!(record.origin(), record.id);
    }
}
