//! The security log: what happens to each account, as rows in
//! `keyring_events`, written and read as the PHP package's `SecurityLog`
//! writes and reads them, so a log either side wrote reads on the other.
//!
//! Keyring writes it from its own [events](crate::events): the listeners
//! here are the PHP package's `RecordSecurityEvents`, and
//! [`KeyringServiceProvider`](crate::KeyringServiceProvider) registers them.
//! An application writes entries of its own with [`record`]:
//!
//! ```no_run
//! # async fn example<U>(user: &U)
//! # where U: laravel::auth::Authenticatable, U::Id: laravel_keyring::IntegerId {
//! use laravel_keyring::security_log::{self, Entry, Severity};
//!
//! security_log::record(Entry::new("exported_data").user(user).severity(Severity::Notice)).await;
//! # }
//! ```
//!
//! The log never holds passwords, codes, tokens, signatures or session IDs.
//! It never stops a sign in: an entry the table won't take is reported, and
//! written to the application's log instead.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::db;
use laravel::event::{Dispatcher, Event};
use laravel::http::{Request, header};
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};

use crate::config::KeyringConfig;
use crate::events;
use crate::login::throttle::rate;
use crate::sessions::describe_device;
use crate::user::IntegerId;

/// Every entry type Keyring writes, in the order the PHP package's docs list
/// them. An application's or a package's own types are any others.
pub const TYPES: &[&str] = &[
    "signed_in",
    "confirmed",
    "factor_failed",
    "second_factor_failed",
    "locked_out",
    "rate_limited",
    "account_locked",
    "signed_out",
    "authenticator_added",
    "authenticator_removed",
    "recovery_codes_generated",
    "recovery_code_used",
    "new_device",
    "device_revoked",
    "device_reported",
    "sessions_revoked",
    "session_ended",
    "session_resumed",
    "remember_me_reused",
    "session_contested",
    "email_change_requested",
    "email_changed",
    "email_change_reverted",
    "password_changed",
    "password_removed",
    "password_reset",
    "password_outcome_unknown",
    "protection_bypassed",
    "clone_suspected",
    "risk_step_up",
    "risk_reauthenticate",
    "risk_notified",
    "risk_password_change",
    "risk_denied",
    "risk_locked",
    "risk_revoked_sessions",
    "access_refused",
    "enrollment_refused",
    "authenticator_removal_refused",
    "password_removal_refused",
    "link_refused",
    "verification_refused",
    "refusals_limited",
    "impersonation_started",
    "impersonation_ended",
    "impersonation_refused",
    "provider_unlinked",
];

/// How much attention an entry wants, as the PHP package's `Severity`. The
/// values are PSR-3 log levels, as the `severity` column stores them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Someone did what they were allowed to: signed in, signed out.
    Info,
    /// Worth a look when it wasn't expected: a new device, a changed
    /// password.
    Notice,
    /// Something was refused, or looks like someone else at work.
    Warning,
    /// A sign-in method or a safeguard can no longer be relied on.
    Critical,
}

impl Severity {
    /// The severity of one of Keyring's entry types. A type of the
    /// application's own is `info` unless it says otherwise.
    pub fn of(entry_type: &str) -> Self {
        match entry_type {
            "new_device"
            | "authenticator_added"
            | "authenticator_removed"
            | "recovery_code_used"
            | "email_changed"
            | "password_changed"
            | "password_removed"
            | "password_reset"
            | "password_outcome_unknown"
            | "risk_step_up"
            | "risk_reauthenticate"
            | "risk_notified"
            | "risk_password_change"
            | "impersonation_started"
            | "provider_unlinked" => Self::Notice,

            "factor_failed"
            | "second_factor_failed"
            | "locked_out"
            | "rate_limited"
            | "account_locked"
            | "device_reported"
            | "remember_me_reused"
            | "session_contested"
            | "email_change_reverted"
            | "protection_bypassed"
            | "access_refused"
            | "enrollment_refused"
            | "authenticator_removal_refused"
            | "password_removal_refused"
            | "link_refused"
            | "refusals_limited"
            | "risk_denied"
            | "risk_locked"
            | "risk_revoked_sessions"
            | "impersonation_refused" => Self::Warning,

            "clone_suspected" | "verification_refused" => Self::Critical,

            _ => Self::Info,
        }
    }

    /// Its value, as the `severity` column stores it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// The severity a stored value names, `info` for one it doesn't know.
    pub fn from_value(value: &str) -> Self {
        match value {
            "notice" => Self::Notice,
            "warning" => Self::Warning,
            "critical" => Self::Critical,
            _ => Self::Info,
        }
    }
}

/// One row of `keyring_events`, as the PHP package's `SecurityEvent` model
/// reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct SecurityEvent {
    /// A lowercase ULID, so a later entry has a greater one.
    pub id: String,
    /// The user's morph class, `authenticatable_type`, or `None` for an
    /// entry that names nobody.
    pub authenticatable_type: Option<String>,
    pub authenticatable_id: Option<i64>,
    /// The entry's type, the `type` column, such as `signed_in`.
    pub event_type: String,
    pub severity: Severity,
    pub factor: Option<String>,
    pub device_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// The same for every entry one request wrote.
    pub request_id: Option<String>,
    pub meta: Option<Value>,
    pub seen_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

#[derive(db::FromRow)]
struct Row {
    id: String,
    authenticatable_type: Option<String>,
    authenticatable_id: Option<i64>,
    event_type: String,
    severity: String,
    factor: Option<String>,
    device_id: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    meta: Option<Value>,
    seen_at: Option<Timestamp>,
    created_at: Timestamp,
}

impl From<Row> for SecurityEvent {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            authenticatable_type: row.authenticatable_type,
            authenticatable_id: row.authenticatable_id,
            event_type: row.event_type,
            severity: Severity::from_value(&row.severity),
            factor: row.factor,
            device_id: row.device_id,
            ip: row.ip,
            user_agent: row.user_agent,
            request_id: row.request_id,
            // A JSON column some drivers hand back as text.
            meta: row.meta.map(|meta| match meta {
                Value::String(text) => serde_json::from_str(&text).unwrap_or(Value::String(text)),
                meta => meta,
            }),
            seen_at: row.seen_at,
            created_at: row.created_at,
        }
    }
}

/// An entry to write, built up before it's kept.
#[derive(Debug, Clone)]
pub struct Entry {
    event_type: String,
    owner: Option<(String, i64)>,
    factor: Option<String>,
    device: Option<String>,
    meta: Map<String, Value>,
    severity: Option<Severity>,
}

impl Entry {
    /// An entry of this type, about nobody yet.
    pub fn new(event_type: impl Into<String>) -> Self {
        Self {
            event_type: event_type.into(),
            owner: None,
            factor: None,
            device: None,
            meta: Map::new(),
            severity: None,
        }
    }

    /// Whose account it's about: under `authenticatable_type` and the
    /// user's ID. A user whose ID doesn't fit the table names nobody.
    #[must_use]
    pub fn user<U>(mut self, user: &U) -> Self
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        self.owner = user
            .auth_id()
            .to_i64()
            .ok()
            .map(|id| (config().authenticatable_type, id));
        self
    }

    /// The factor it's about, by its key. Cut to the column's 64
    /// characters.
    #[must_use]
    pub fn factor(mut self, factor: impl Into<String>) -> Self {
        self.factor = Some(factor.into().chars().take(64).collect());
        self
    }

    /// The device it's about, by its ID.
    #[must_use]
    pub fn device(mut self, device: Option<String>) -> Self {
        self.device = device;
        self
    }

    /// A detail, in `meta`.
    #[must_use]
    pub fn meta(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.meta.insert(key.to_owned(), value.into());
        self
    }

    /// Its severity, when it isn't [`Severity::of`] its type.
    #[must_use]
    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// The account it's about, as the refusal limits name it.
    fn about(&self, ip: Option<&str>) -> String {
        match &self.owner {
            Some((kind, id)) => format!("{}|{kind}:{id}", self.event_type),
            None => format!("{}|ip:{}", self.event_type, ip.unwrap_or_default()),
        }
    }
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// The request an entry is written in: its address and browser, noted by
/// [`note_request`] at the start of each request in the `web` group, and
/// read by entries and emails written anywhere in it, listeners included.
#[derive(Clone, Default)]
pub(crate) struct Visitor {
    /// The address as Keyring keeps it (`record_ips_using`).
    pub ip: Option<String>,
    /// The address itself, which the refusal limits count by.
    pub real_ip: Option<String>,
    pub user_agent: Option<String>,
    /// The user this request's browser is impersonating, or was until the
    /// request ended it: the address and browser are the impersonator's,
    /// so they're left off that user's entries, as the PHP package's
    /// `aboutImpersonated()` leaves them.
    pub impersonated: Option<i64>,
    /// The request without its body, for the locator: a security email
    /// written in a listener says where the request came from, asking
    /// `devices.locator` only then, and at most once a request.
    pub request: Option<Arc<Request>>,
}

// By hand, so the request's copy, with its cookies and credentials, never
// reaches a log through `{:?}`.
impl std::fmt::Debug for Visitor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Visitor")
            .field("ip", &self.ip)
            .field("real_ip", &self.real_ip)
            .field("user_agent", &self.user_agent)
            .field("impersonated", &self.impersonated)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct Current(Mutex<Option<Visitor>>);

async fn current() -> Arc<Current> {
    laravel::once(|| async { Arc::new(Current::default()) }).await
}

/// Note the request entries are written in, as the PHP package reads
/// `request()` wherever an entry is made. Outside a request, such as in a
/// queued job, entries have no address or browser.
pub(crate) async fn note_request(request: &mut Request) {
    // Everything but the body, which the locator has no use for.
    let mut head = laravel::axum::http::Request::new(laravel::axum::body::Body::empty());
    *head.method_mut() = request.method().clone();
    *head.uri_mut() = request.uri().clone();
    *head.headers_mut() = request.headers().clone();
    *head.extensions_mut() = request.extensions_mut().clone();

    let visitor = Visitor {
        ip: config().recorded_ip(request),
        real_ip: Some(config().client_ip(request).to_string()),
        user_agent: request
            .header(header::USER_AGENT)
            .map(|agent| agent.chars().take(500).collect::<String>())
            .filter(|agent| !agent.is_empty()),
        impersonated: None,
        request: Some(Arc::new(Request::from_http(head))),
    };

    *current()
        .await
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(visitor);
}

/// The current request's client IP address, if inside a request.
pub(crate) async fn current_ip() -> Option<std::net::IpAddr> {
    let cell = current().await;
    let visitor = cell.0.lock().unwrap_or_else(PoisonError::into_inner);
    visitor
        .as_ref()
        .and_then(|visitor| visitor.real_ip.as_deref())
        .and_then(|ip| ip.parse().ok())
}

/// Note that the request's browser is impersonating this user, by ID, for
/// the rest of the request.
pub(crate) async fn note_impersonated(user: i64) {
    if let Some(visitor) = current()
        .await
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()
    {
        visitor.impersonated = Some(user);
    }
}

/// The request this is written in, if it's one.
pub(crate) async fn visitor() -> Visitor {
    current()
        .await
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

/// Where Keyring keeps the ID it gives a request, in the hidden context,
/// when the application hasn't given it one.
pub const REQUEST_ID: &str = "keyring_request_id";

/// What ties one request's entries together: the application's own ID for
/// the request, from the context under `security_log.context_key`, or one
/// Keyring makes and keeps hidden for as long as the request lasts. At most
/// 64 characters.
fn request_id(config: &KeyringConfig) -> Option<String> {
    let key = config.security_log.context_key.as_deref()?;

    let given = laravel::context::get::<Value>(key)
        .or_else(|| laravel::context::get_hidden::<Value>(key))
        .and_then(|id| match id {
            Value::String(id) => Some(id),
            Value::Number(id) => Some(id.to_string()),
            Value::Bool(true) => Some("1".to_owned()),
            _ => None,
        })
        .filter(|id| !id.is_empty());

    let id = given.unwrap_or_else(|| {
        laravel::context::get_hidden::<String>(REQUEST_ID).unwrap_or_else(|| {
            let id = laravel::str::uuid().to_string();
            laravel::context::add_hidden(REQUEST_ID, &id);
            id
        })
    });

    Some(id.chars().take(64).collect())
}

/// A new entry's ID: a lowercase ULID, as the PHP package's `HasUlids`
/// makes them. Those come from Symfony's `Ulid`, which goes up within a
/// millisecond too, and the log relies on it: a later entry has a greater
/// ID ([`count`] reads "since" by it). Laravel for Rust's own ULIDs are random
/// within a millisecond, so the last one this process made is kept, and
/// one made in the same millisecond (or before it, should the clock step
/// back) is that one plus one.
pub(crate) fn next_id() -> String {
    static LAST: Mutex<(u64, u128)> = Mutex::new((0, 0));

    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    // 80 random bits, as a ULID holds.
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes[6..]).expect("system randomness");
    let random = u128::from_be_bytes(bytes);

    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    let (millisecond, bits) = if now > last.0 {
        (now, random)
    } else {
        // Overflowing 80 bits within one millisecond won't happen.
        (last.0, last.1.wrapping_add(1) & ((1 << 80) - 1))
    };
    *last = (millisecond, bits);

    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let value = (u128::from(millisecond) << 80) | bits;
    let mut out = [0_u8; 26];
    for (index, slot) in out.iter_mut().enumerate() {
        let shift = (25 - index) * 5;
        *slot = ALPHABET[((value >> shift) & 0x1f) as usize];
    }

    String::from_utf8(out.to_vec()).expect("Crockford base32 is ASCII")
}

/// An entry ready to keep: the row the table would hold.
struct Prepared {
    id: String,
    owner: Option<(String, i64)>,
    event_type: String,
    severity: Severity,
    factor: Option<String>,
    device: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    meta: Option<Value>,
    created_at: Timestamp,
}

impl Prepared {
    async fn of(entry: Entry) -> Self {
        let config = config();
        let visitor = visitor().await;

        // Written about a user someone is impersonating, or the start or
        // end of that: the request is the impersonator's, so its address
        // and browser are theirs, and are left off. The start and end say
        // so with their `role`. The impersonator's own entries keep them.
        let impersonated = if matches!(
            entry.event_type.as_str(),
            "impersonation_started" | "impersonation_ended"
        ) {
            entry.meta.get("role").and_then(Value::as_str) == Some("impersonated")
        } else {
            visitor.impersonated.is_some()
                && entry.owner.as_ref().map(|(_, id)| *id) == visitor.impersonated
        };
        let (ip, user_agent) = if impersonated {
            (None, None)
        } else {
            (visitor.ip, visitor.user_agent)
        };

        Self {
            id: next_id(),
            severity: entry
                .severity
                .unwrap_or_else(|| Severity::of(&entry.event_type)),
            owner: entry.owner,
            event_type: entry.event_type,
            factor: entry.factor,
            device: entry.device,
            ip,
            user_agent,
            request_id: request_id(&config),
            meta: (!entry.meta.is_empty()).then_some(Value::Object(entry.meta)),
            created_at: crate::time::whole_seconds(laravel::now().timestamp()),
        }
    }

    fn into_event(self) -> SecurityEvent {
        SecurityEvent {
            id: self.id,
            authenticatable_type: self.owner.as_ref().map(|(kind, _)| kind.clone()),
            authenticatable_id: self.owner.as_ref().map(|(_, id)| *id),
            event_type: self.event_type,
            severity: self.severity,
            factor: self.factor,
            device_id: self.device,
            ip: self.ip,
            user_agent: self.user_agent,
            request_id: self.request_id,
            meta: self.meta,
            seen_at: None,
            created_at: self.created_at,
        }
    }

    /// Keep it in the table, in a transaction of its own: a savepoint inside
    /// the caller's, as the PHP package's `keep()` has it, so an insert that
    /// fails doesn't abort the caller's transaction on PostgreSQL.
    async fn insert(&self) -> laravel::Result<()> {
        let (kind, owner) = match &self.owner {
            Some((kind, id)) => (Some(kind.as_str()), Some(*id)),
            None => (None, None),
        };
        let (id, event_type, severity) = (&self.id, &self.event_type, self.severity.as_str());
        let (factor, device, ip, user_agent, request_id, meta, created_at) = (
            &self.factor,
            &self.device,
            &self.ip,
            &self.user_agent,
            &self.request_id,
            &self.meta,
            crate::time::stored(self.created_at),
        );

        db::transaction(async |tx| {
            db::query!(
                tx,
                "INSERT INTO keyring_events
                    (id, authenticatable_type, authenticatable_id, type, severity, factor, device_id,
                        ip, user_agent, request_id, meta, created_at)
                VALUES ({id}, {kind}, {owner}, {event_type}, {severity}, {factor}, {device}, {ip},
                    {user_agent}, {request_id}, {meta}, {created_at})"
            )
            .insert()
            .await?;

            Ok(())
        })
        .await
    }

    /// The entry as a line in the application's log, at its own severity,
    /// with what the table would hold as its context, as the PHP package
    /// writes one to its log channel. The time carries its offset.
    fn write(&self) {
        let mut context = Map::new();
        context.insert(
            "at".into(),
            json!(
                self.created_at
                    .strftime("%Y-%m-%dT%H:%M:%S+00:00")
                    .to_string()
            ),
        );
        if let Some((kind, id)) = &self.owner {
            context.insert("user".into(), json!(format!("{kind}:{id}")));
        }
        for (key, value) in [
            ("factor", &self.factor),
            ("device_id", &self.device),
            ("ip", &self.ip),
            ("user_agent", &self.user_agent),
            ("request_id", &self.request_id),
        ] {
            if let Some(value) = value {
                context.insert(key.into(), json!(value));
            }
        }
        if let Some(meta) = &self.meta {
            context.insert("meta".into(), meta.clone());
        }

        let context = Value::Object(context).to_string();
        let message = format!("Keyring: {}", self.event_type);

        // tracing has no level between info and warn for `notice`, nor one
        // above error for `critical`.
        match self.severity {
            Severity::Info | Severity::Notice => {
                tracing::info!(target: "keyring::security_log", severity = self.severity.as_str(), context, "{message}");
            }
            Severity::Warning => {
                tracing::warn!(target: "keyring::security_log", severity = self.severity.as_str(), context, "{message}");
            }
            Severity::Critical => {
                tracing::error!(target: "keyring::security_log", severity = self.severity.as_str(), context, "{message}");
            }
        }
    }
}

/// Log an event: in `keyring_events` with `security_log.enabled`, and in
/// the application's log without it, so it's always recorded somewhere. An
/// entry the table won't take is reported, and goes to the application's
/// log instead. Returns the entry the table kept, if it kept one.
pub async fn record(entry: Entry) -> Option<SecurityEvent> {
    let prepared = Prepared::of(entry).await;

    if config().security_log.enabled {
        match prepared.insert().await {
            Ok(()) => return Some(prepared.into_event()),
            Err(error) => laravel::report(error),
        }
    }

    prepared.write();

    None
}

/// Log an event that mustn't happen unlogged: a failed write is returned,
/// so whatever was about to happen doesn't.
///
/// # Errors
///
/// Returns the database's error when the table won't take the entry.
pub async fn record_or_fail(entry: Entry) -> laravel::Result<Option<SecurityEvent>> {
    let prepared = Prepared::of(entry).await;

    if config().security_log.enabled {
        prepared.insert().await?;

        return Ok(Some(prepared.into_event()));
    }

    prepared.write();

    Ok(None)
}

/// Log something that was refused, as the PHP package's `recordRefusal()`.
/// Whoever was refused can ask again as often as they like, so only
/// `security_log.refusals` entries of one type are written every
/// `refusals_per` about one account, or from one IP address when the entry
/// names nobody. The first one left out is a `refusals_limited` entry.
///
/// With `once`, `(what, for)`, a refusal that repeats is written once every
/// `for`: a lock is logged when it starts, not each time it turns someone
/// away. The counts are kept in the cache, as the PHP package keeps them in
/// its rate limiter's store.
pub async fn record_refusal(entry: Entry, once: Option<(&str, Duration)>) -> Option<SecurityEvent> {
    match refusal(entry, once).await {
        Ok(event) => event,
        Err(error) => {
            laravel::report(error);

            None
        }
    }
}

async fn refusal(
    entry: Entry,
    once: Option<(&str, Duration)>,
) -> laravel::Result<Option<SecurityEvent>> {
    let config = config();
    let ip = visitor().await.real_ip;
    let about = entry.about(ip.as_deref());

    if let Some((what, decay)) = once {
        let key = format!("keyring-log:{}", sha1(&format!("{about}|{what}")));

        if rate::too_many_attempts(&key, 1).await? {
            return Ok(None);
        }

        rate::hit(&key, decay.max(Duration::from_secs(1))).await?;
    }

    let Some(limit) = config.security_log.refusals else {
        return Ok(record(entry).await);
    };

    let written = rate::hit(
        &format!("keyring-log:{}", sha1(&about)),
        config.security_log.refusals_per,
    )
    .await?;
    let limit = u64::from(limit);

    Ok(if written <= limit {
        record(entry).await
    } else if written == limit + 1 {
        let limited = Entry {
            meta: Map::from_iter([("type".to_owned(), json!(entry.event_type))]),
            ..Entry::new("refusals_limited")
        };

        record(Entry {
            owner: entry.owner,
            ..limited
        })
        .await
    } else {
        None
    })
}

fn sha1(value: &str) -> String {
    hex::encode(Sha1::digest(value.as_bytes()))
}

/// The user's owner columns, or `None` for one whose ID doesn't fit.
fn owner_of<U>(user: &U) -> Option<(String, i64)>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    Entry::new("").user(user).owner
}

/// Recent security activity, newest first, for a settings page, as the PHP
/// package's `Keyring::activity()`: at most `limit` entries, leaving out
/// [`unlisted_activity_types`].
///
/// # Errors
///
/// Returns the database's error.
pub async fn activity<U>(user: &U, limit: u32) -> laravel::Result<Vec<SecurityEvent>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some((kind, id)) = owner_of(user) else {
        return Ok(Vec::new());
    };
    let unlisted = unlisted_activity_types();
    let limit = i64::from(limit);

    let rows = if unlisted.is_empty() {
        db::query!(
            "SELECT id, authenticatable_type, authenticatable_id, type AS event_type, severity, factor,
                device_id, ip, user_agent, request_id, meta, seen_at, created_at FROM keyring_events
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
            ORDER BY created_at DESC, id DESC LIMIT {limit}"
        )
        .select_as::<Row>()
        .await?
    } else {
        db::query!(
            "SELECT id, authenticatable_type, authenticatable_id, type AS event_type, severity, factor,
                device_id, ip, user_agent, request_id, meta, seen_at, created_at FROM keyring_events
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND type NOT IN ({...unlisted})
            ORDER BY created_at DESC, id DESC LIMIT {limit}"
        )
        .select_as::<Row>()
        .await?
    };

    Ok(rows.into_iter().map(SecurityEvent::from).collect())
}

/// The types [`activity`] leaves out: `security_log.unlisted`, without any
/// of Keyring's own in any spelling a database would take for one, as the
/// PHP package's `unlistedActivityTypes()`. A package adds its types where
/// the application doesn't see them, and one of Keyring's there would take
/// the user's real sign ins off their page. A type with a character
/// outside ASCII is passed over too: the PHP package's `Collation::fold()`
/// transliterates those, which isn't ported, so one could be a spelling of
/// Keyring's own. Plus the impersonation types when
/// `impersonation.show_in_activity` is off: the one way to leave out any of
/// Keyring's, and the application's alone to take.
pub fn unlisted_activity_types() -> Vec<String> {
    let keyrings: Vec<String> = TYPES.iter().map(|kind| fold(kind)).collect();
    let config = config();
    let impersonation = if config.impersonation.show_in_activity {
        Vec::new()
    } else {
        vec![
            "impersonation_started".to_owned(),
            "impersonation_ended".to_owned(),
        ]
    };

    config
        .security_log
        .unlisted
        .into_iter()
        .filter(|kind| kind.is_ascii() && !keyrings.contains(&fold(kind)))
        .chain(impersonation)
        .collect()
}

/// An ASCII type as a database's collation might compare it, as the PHP
/// package's `Collation::fold()` folds it: without case, whitespace or
/// control characters, and with a run of "s" as one.
fn fold(value: &str) -> String {
    let folded: String = value
        .chars()
        .filter(|character| !character.is_whitespace() && !character.is_control())
        .map(|character| character.to_ascii_lowercase())
        .collect();

    // A collation may take "ss" for "ß", so a run of "s" counts as one.
    let mut squeezed = String::with_capacity(folded.len());
    for character in folded.chars() {
        if !(character == 's' && squeezed.ends_with('s')) {
            squeezed.push(character);
        }
    }

    squeezed
}

/// The user's unseen entries worth asking "was this you?" about
/// (`security_log.alerts`), newest first, as the PHP package's
/// `pullAlerts()`. Marks them seen. With `since`, only those logged after
/// it: the rest stay unseen. A failure is reported, and finds nothing.
pub async fn pull_alerts<U>(user: &U, since: Option<Timestamp>) -> Vec<SecurityEvent>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    match alerts(user, since).await {
        Ok(alerts) => alerts,
        Err(error) => {
            laravel::report(error);

            Vec::new()
        }
    }
}

async fn alerts<U>(user: &U, since: Option<Timestamp>) -> laravel::Result<Vec<SecurityEvent>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some((kind, id)) = owner_of(user) else {
        return Ok(Vec::new());
    };
    let types = config().security_log.alerts;

    if types.is_empty() {
        return Ok(Vec::new());
    }

    let rows = match since.map(crate::time::stored) {
        Some(since) => {
            db::query!(
                "SELECT id, authenticatable_type, authenticatable_id, type AS event_type, severity, factor,
                device_id, ip, user_agent, request_id, meta, seen_at, created_at FROM keyring_events
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                    AND type IN ({...types}) AND seen_at IS NULL AND created_at > {since}
                ORDER BY created_at DESC"
            )
            .select_as::<Row>()
            .await?
        }
        None => {
            db::query!(
                "SELECT id, authenticatable_type, authenticatable_id, type AS event_type, severity, factor,
                device_id, ip, user_agent, request_id, meta, seen_at, created_at FROM keyring_events
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                    AND type IN ({...types}) AND seen_at IS NULL
                ORDER BY created_at DESC"
            )
            .select_as::<Row>()
            .await?
        }
    };

    let alerts: Vec<SecurityEvent> = rows.into_iter().map(SecurityEvent::from).collect();

    if !alerts.is_empty() {
        let ids: Vec<&str> = alerts.iter().map(|alert| alert.id.as_str()).collect();
        let now = crate::time::now();

        db::query!("UPDATE keyring_events SET seen_at = {now} WHERE id IN ({...ids})")
            .update()
            .await?;
    }

    Ok(alerts)
}

/// How many entries of a type the user had in the last `within`, as the
/// PHP package's `count()`. With `since`, another type, only those after
/// the user's last entry of that one: the failures since they last signed
/// in, say. A failure is reported, and counts nothing.
pub async fn count<U>(user: &U, entry_type: &str, within: Duration, since: Option<&str>) -> u64
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some((kind, id)) = owner_of(user) else {
        return 0;
    };

    safely(counted(&kind, id, entry_type, within, since)).await
}

/// [`count`], for an account as Keyring names it.
pub(crate) async fn count_for(
    account: &crate::account::Account,
    entry_type: &str,
    within: Duration,
    since: Option<&str>,
) -> u64 {
    safely(counted(
        &account.kind,
        account.id,
        entry_type,
        within,
        since,
    ))
    .await
}

/// A count, or 0 with the failure reported, as the PHP package's `safely()`.
async fn safely(count: impl Future<Output = laravel::Result<u64>>) -> u64 {
    match count.await {
        Ok(count) => count,
        Err(error) => {
            laravel::report(error);

            0
        }
    }
}

/// The time `within` ago, as the table keeps it.
fn ago(within: Duration) -> laravel::Result<laravel::time::civil::DateTime> {
    laravel::now()
        .timestamp()
        .checked_sub(laravel::time::SignedDuration::try_from(within).unwrap_or_default())
        .map(crate::time::stored)
        .map_err(|error| laravel::Error::msg(error.to_string()))
}

async fn counted(
    kind: &str,
    id: i64,
    entry_type: &str,
    within: Duration,
    since: Option<&str>,
) -> laravel::Result<u64> {
    let from = ago(within)?;

    // IDs are ULIDs, so a later entry has a greater one, also when both were
    // written within the same second.
    let last = match since {
        Some(since) => db::query!(
            "SELECT MAX(id) FROM keyring_events
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND type = {since}"
        )
        .scalar::<Option<String>>()
        .await?
        .flatten(),
        None => None,
    };

    let count = match last {
        Some(last) => db::query!(
            "SELECT COUNT(*) FROM keyring_events
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND type = {entry_type}
                AND created_at >= {from} AND id > {last}"
        )
        .scalar::<i64>()
        .await?,
        None => db::query!(
            "SELECT COUNT(*) FROM keyring_events
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND type = {entry_type}
                AND created_at >= {from}"
        )
        .scalar::<i64>()
        .await?,
    };

    Ok(count.map_or(0, |count| u64::try_from(count).unwrap_or(0)))
}

/// How many accounts had entries of a type in the last `within` from this
/// address, as Keyring records it (`record_ips_using`), leaving out
/// `except`'s own, as the PHP package's `accountsFrom()`. Entries that name
/// nobody can't be told apart, so together they count as one. With no
/// recorded address there's nothing to match, and it's 0. A failure is
/// reported, and counts nothing.
pub(crate) async fn accounts_from(
    ip: Option<&str>,
    entry_type: &str,
    within: Duration,
    except: Option<&crate::account::Account>,
) -> u64 {
    let Some(ip) = ip else {
        return 0;
    };

    safely(async {
        let from = ago(within)?;

        // Spelled out for entries with no user: NOT on a comparison with
        // NULL is NULL, which would leave them out too.
        let count = match except {
            Some(except) => {
                let (kind, id) = (&except.kind, except.id);

                db::query!(
                    "SELECT COUNT(*) FROM (
                        SELECT DISTINCT authenticatable_type, authenticatable_id FROM keyring_events
                        WHERE type = {entry_type} AND ip = {ip} AND created_at >= {from}
                            AND (authenticatable_id IS NULL OR authenticatable_type != {kind}
                                OR authenticatable_id != {id})
                    ) accounts"
                )
                .scalar::<i64>()
                .await?
            }
            None => {
                db::query!(
                    "SELECT COUNT(*) FROM (
                    SELECT DISTINCT authenticatable_type, authenticatable_id FROM keyring_events
                    WHERE type = {entry_type} AND ip = {ip} AND created_at >= {from}
                ) accounts"
                )
                .scalar::<i64>()
                .await?
            }
        };

        Ok(count.map_or(0, |count| u64::try_from(count).unwrap_or(0)))
    })
    .await
}

/// The PHP package's `RecordSecurityEvents`: Keyring's events as log
/// entries, for the users `U`.
pub(crate) fn listen<U>(events: &mut Dispatcher)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    events
        .listen(authenticated::<U>)
        .listen(confirmed::<U>)
        .listen(factor_failed::<U>)
        .listen(lockout)
        .listen(rate_limited::<U>)
        .listen(account_locked::<U>)
        .listen(logged_out::<U>)
        .listen(authenticator_added::<U>)
        .listen(authenticator_removed::<U>)
        .listen(recovery_code_used::<U>)
        .listen(recovery_codes_generated::<U>)
        .listen(new_device::<U>)
        .listen(unrecorded_device::<U>)
        .listen(device_revoked::<U>)
        .listen(sessions_revoked::<U>)
        .listen(session_ended::<U>)
        .listen(remember_me_reused::<U>)
        .listen(session_contested::<U>)
        .listen(session_resumed::<U>)
        .listen(password_changed::<U>)
        .listen(password_removed::<U>)
        .listen(password_removal_refused::<U>)
        .listen(password_reset::<U>)
        .listen(password_outcome_unknown::<U>)
        .listen(clone_suspected::<U>)
        .listen(risk_assessed::<U>)
        .listen(access_refused::<U>)
        .listen(enrollment_refused::<U>)
        .listen(authenticator_removal_refused::<U>)
        .listen(link_refused::<U>)
        .listen(verification_refused::<U>)
        .listen(impersonation_ended::<U>)
        .listen(email_change_requested::<U>)
        .listen(email_changed::<U>)
        .listen(email_change_reverted::<U>)
        .listen(protection_bypassed::<U>);
}

async fn email_change_requested<U>(event: Event<events::EmailChangeRequested<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(Entry::new("email_change_requested").user(&event.user)).await;
}

async fn email_changed<U>(event: Event<events::EmailChanged<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(Entry::new("email_changed").user(&event.user)).await;
}

async fn email_change_reverted<U>(event: Event<events::EmailChangeReverted<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(Entry::new("email_change_reverted").user(&event.user)).await;
}

/// A bypass is never left unlogged: when the entry can't be written this
/// fails, and the dispatch with it, before the protected attributes are
/// touched. Against whoever made the change, not the user it changed.
async fn protection_bypassed<U>(event: Event<events::ProtectionBypassed<U>>) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let mut entry = Entry::new("protection_bypassed").meta("reason", json!(event.reason));
    if let Some(user) = &event.user {
        entry = entry.user(user);
    }

    record_or_fail(entry).await.map(|_| ())
}

async fn authenticated<U>(event: Event<events::Authenticated<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("signed_in")
            .user(&event.user)
            .device(event.device.as_ref().map(|device| device.id.clone()))
            .meta("factors", json!(event.attempt.factors())),
    )
    .await;
}

async fn confirmed<U>(event: Event<events::Confirmed<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("confirmed")
            .user(&event.user)
            .meta("factors", json!(event.attempt.factors())),
    )
    .await;
}

/// A failed second factor after a right password is the classic sign of a
/// stolen password, so it's also logged as an alert for the user. A name
/// nobody has can be made up without end, so its failures are a refusal,
/// and so are a passkey's alone.
async fn factor_failed<U>(event: Event<events::FactorFailed<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let user = match (&event.attempt, &event.user) {
        (Some(_), Some(user)) => user,
        _ => {
            record_refusal(Entry::new("factor_failed").factor(&*event.factor), None).await;

            return;
        }
    };

    let entry = Entry::new("factor_failed")
        .user(user)
        .factor(&*event.factor);

    // A passkey alone names its account, and only the address's limit
    // bounds how often it's tried: anyone with a credential's ID could
    // write the account a row a request. So it's counted as a refusal, on
    // the account, where the PHP package writes every one.
    let alone = event.attempt.as_ref().is_some_and(|attempt| {
        attempt.purpose == events::Purpose::Login && attempt.verifications.is_empty()
    });

    if alone && event.factor == "passkey" {
        record_refusal(entry, None).await;

        return;
    }

    record(entry).await;

    if event.after_first_factor() {
        record(
            Entry::new("second_factor_failed")
                .user(user)
                .factor(&*event.factor),
        )
        .await;
    }
}

/// Once per factor and IP address until the lock's wait is over. A refusal
/// waiting won't end is noted once for as long as the longest lock.
async fn lockout(event: Event<events::Lockout>) {
    let wait = event
        .retry_after
        .map_or(config().limits.longest_lock, Duration::from_secs);

    record_refusal(
        Entry::new("locked_out")
            .factor(&*event.factor)
            .meta("retry_after", json!(event.retry_after)),
        Some((&event.factor, wait)),
    )
    .await;
}

/// Once per limiter and route until the limiter has room again.
async fn rate_limited<U>(event: Event<events::RateLimited<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let mut entry = Entry::new("rate_limited")
        .meta("limiter", json!(event.limiter))
        .meta("route", json!(event.route))
        .meta("retry_after", json!(event.retry_after));
    if let Some(user) = &event.user {
        entry = entry.user(user);
    }
    let once = format!(
        "{}|{}",
        event.limiter,
        event.route.as_deref().unwrap_or_default()
    );

    record_refusal(entry, Some((&once, Duration::from_secs(event.retry_after)))).await;
}

async fn account_locked<U>(event: Event<events::AccountLocked<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("account_locked")
            .user(&event.user)
            .factor(&*event.factor),
    )
    .await;
}

async fn logged_out<U>(event: Event<events::LoggedOut<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(Entry::new("signed_out").user(&event.user)).await;
}

async fn authenticator_added<U>(event: Event<events::AuthenticatorAdded<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("authenticator_added")
            .user(&event.user)
            .factor(&*event.authenticator.factor)
            .meta("name", json!(event.authenticator.name)),
    )
    .await;
}

async fn authenticator_removed<U>(event: Event<events::AuthenticatorRemoved<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("authenticator_removed")
            .user(&event.user)
            .factor(&*event.authenticator.factor)
            .meta("name", json!(event.authenticator.name)),
    )
    .await;
}

async fn recovery_code_used<U>(event: Event<events::RecoveryCodeUsed<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("recovery_code_used")
            .user(&event.user)
            .factor("recovery")
            .meta("remaining", json!(event.remaining)),
    )
    .await;
}

async fn recovery_codes_generated<U>(event: Event<events::RecoveryCodesGenerated<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("recovery_codes_generated")
            .user(&event.user)
            .factor("recovery"),
    )
    .await;
}

async fn new_device<U>(event: Event<events::NewDeviceSignedIn<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("new_device")
            .user(&event.user)
            .device(Some(event.device.id.clone()))
            .meta("device", json!(event.device.description())),
    )
    .await;
}

/// A new browser with no device of its own: the entry names none.
async fn unrecorded_device<U>(event: Event<events::UnrecordedDeviceSignedIn<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("new_device")
            .user(&event.user)
            .meta("device", json!(event.device)),
    )
    .await;
}

async fn device_revoked<U>(event: Event<events::DeviceRevoked<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let kind = if event.reported {
        "device_reported"
    } else {
        "device_revoked"
    };

    record(
        Entry::new(kind)
            .user(&event.user)
            .device(Some(event.device.id.clone()))
            .meta("device", json!(event.device.description())),
    )
    .await;
}

async fn sessions_revoked<U>(event: Event<events::SessionsRevoked<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("sessions_revoked")
            .user(&event.user)
            .meta("count", json!(event.count)),
    )
    .await;
}

async fn session_ended<U>(event: Event<events::SessionEnded<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("session_ended")
            .user(&event.user)
            .meta("reason", json!(event.reason)),
    )
    .await;
}

/// The entry's own address and browser are the request that brought the
/// used cookie. The device is the one the ended session was on.
async fn remember_me_reused<U>(event: Event<events::RememberMeReused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("remember_me_reused")
            .user(&event.user)
            .device(event.session.device_id.clone())
            .meta(
                "device",
                json!(describe_device(event.session.user_agent.as_deref())),
            ),
    )
    .await;
}

/// The entry's own address and browser are the request that found the
/// session moved on elsewhere. The device is the one the ended session was
/// on.
async fn session_contested<U>(event: Event<events::SessionContested<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("session_contested")
            .user(&event.user)
            .device(event.session.device_id.clone())
            .meta(
                "device",
                json!(describe_device(event.session.user_agent.as_deref())),
            ),
    )
    .await;
}

async fn session_resumed<U>(event: Event<events::SessionResumed<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("session_resumed")
            .user(&event.user)
            .device(event.session.device_id.clone()),
    )
    .await;
}

async fn password_changed<U>(event: Event<events::PasswordChanged<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(Entry::new("password_changed").user(&event.user)).await;
}

async fn password_removed<U>(event: Event<events::PasswordRemoved<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(Entry::new("password_removed").user(&event.user)).await;
}

async fn password_removal_refused<U>(event: Event<events::PasswordRemovalRefused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record_refusal(
        Entry::new("password_removal_refused")
            .user(&event.user)
            .factor("password")
            .meta("reason", json!(event.reason)),
        None,
    )
    .await;
}

async fn password_reset<U>(event: Event<events::PasswordReset<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("password_reset")
            .user(&event.user)
            .meta("sign_in_locks_cleared", true),
    )
    .await;
}

/// With which flow it was in `meta.via`.
async fn password_outcome_unknown<U>(event: Event<events::PasswordOutcomeUnknown<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("password_outcome_unknown")
            .user(&event.user)
            .meta("via", event.via.clone()),
    )
    .await;
}

/// Under the strongest thing the action did, with where it was assessed,
/// the score and the reasons.
async fn risk_assessed<U>(event: Event<events::RiskAssessed<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new(format!("risk_{}", event.action.name()))
            .user(&event.user)
            .meta("checkpoint", json!(event.checkpoint.key()))
            .meta("score", json!(event.risk.score))
            .meta("reasons", json!(event.risk.reasons())),
    )
    .await;
}

async fn clone_suspected<U>(event: Event<events::CloneSuspected<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record(
        Entry::new("clone_suspected")
            .user(&event.user)
            .factor(&*event.authenticator.factor)
            .meta("name", json!(event.authenticator.name)),
    )
    .await;
}

async fn access_refused<U>(event: Event<events::AccessRefused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record_refusal(
        Entry::new("access_refused")
            .user(&event.user)
            .meta("resource", json!(event.resource))
            .meta("id", json!(event.id.chars().take(64).collect::<String>())),
        None,
    )
    .await;
}

async fn enrollment_refused<U>(event: Event<events::EnrollmentRefused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record_refusal(
        Entry::new("enrollment_refused")
            .user(&event.user)
            .factor(&*event.factor)
            .meta("reason", json!(event.reason)),
        None,
    )
    .await;
}

async fn authenticator_removal_refused<U>(event: Event<events::AuthenticatorRemovalRefused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record_refusal(
        Entry::new("authenticator_removal_refused")
            .user(&event.user)
            .factor(&*event.authenticator.factor)
            .meta("name", json!(event.authenticator.name))
            .meta("reason", json!(event.reason)),
        None,
    )
    .await;
}

/// The steps that didn't run, by name, as the PHP package keeps their class
/// names without the namespace.
async fn verification_refused<U>(event: Event<events::VerificationRefused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    record_refusal(
        Entry::new("verification_refused")
            .user(&event.user)
            .factor(&*event.factor)
            .meta("skipped", json!(event.skipped)),
        None,
    )
    .await;
}

/// Which link and why, never the token or signature that came with it.
async fn link_refused<U>(event: Event<events::LinkRefused<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let mut entry = Entry::new("link_refused")
        .meta("link", json!(event.link))
        .meta("reason", json!(event.reason));
    if let Some(user) = &event.user {
        entry = entry.user(user);
    }

    record_refusal(entry, None).await;
}

/// On both accounts, as it started (the start is logged where it happens,
/// before the browser changes hands), but for one that can no longer be
/// loaded, deleted say: then on the other's alone. `role` says which of
/// them the entry's account was.
async fn impersonation_ended<U>(event: Event<events::ImpersonationEnded<U>>)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let id = |user: &Option<U>| {
        user.as_ref()
            .and_then(|user| user.auth_id().to_i64().ok())
            .map(|id| id.to_string())
    };
    let entry = |owner: &U, role: &str| {
        Entry::new("impersonation_ended")
            .user(owner)
            .meta("impersonator", json!(id(&event.impersonator)))
            .meta("user", json!(id(&event.user)))
            .meta("reason", event.reason.key())
            .meta("returned", event.returned)
            .meta("role", role)
    };

    if let Some(impersonator) = &event.impersonator {
        record(entry(impersonator, "impersonator")).await;
    }

    if let Some(user) = &event.user {
        record(entry(user, "impersonated")).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_visitor_never_shows_the_requests_copy_in_debug() {
        let request = laravel::axum::http::Request::builder()
            .uri("/")
            .header("cookie", "session=secret-cookie")
            .header("authorization", "Bearer secret-token")
            .body(laravel::axum::body::Body::empty())
            .unwrap();
        let visitor = super::Visitor {
            ip: Some("203.0.113.9".into()),
            request: Some(std::sync::Arc::new(Request::from_http(request))),
            ..super::Visitor::default()
        };
        let shown = format!("{visitor:?}");

        assert!(shown.contains("203.0.113.9"));
        assert!(!shown.contains("secret"), "{shown}");
    }

    use super::*;

    #[test]
    fn every_type_of_keyrings_has_the_php_packages_severity() {
        assert_eq!(Severity::of("signed_in"), Severity::Info);
        assert_eq!(Severity::of("new_device"), Severity::Notice);
        assert_eq!(Severity::of("second_factor_failed"), Severity::Warning);
        assert_eq!(Severity::of("clone_suspected"), Severity::Critical);
        assert_eq!(Severity::of("acme.exported"), Severity::Info);
        assert_eq!(Severity::of("password_removed"), Severity::Notice);
        assert_eq!(Severity::of("password_removal_refused"), Severity::Warning);
        assert_eq!(Severity::of("password_outcome_unknown"), Severity::Notice);
        assert_eq!(Severity::of("provider_unlinked"), Severity::Notice);
        // The PHP package's 46, and `password_outcome_unknown`, which only
        // the ports write: the PHP package has no deadline to stop a
        // password action at.
        assert_eq!(TYPES.len(), 47);
    }

    #[test]
    fn a_type_folds_as_a_collation_would_compare_it() {
        assert_eq!(fold("Signed_Out "), "signed_out");
        assert_eq!(fold("sessions_revoked"), fold("sesions_revoked"));
        assert_ne!(fold("acme.token_issued"), fold("signed_in"));
    }
}
