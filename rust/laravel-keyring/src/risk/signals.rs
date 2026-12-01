//! The built-in signals, as the PHP package's `Keyring\Risk\Signals`, with
//! the same scores, thresholds and findings. Each is a struct whose fields
//! are its options, with the PHP package's defaults from `Default`:
//!
//! ```
//! use std::time::Duration;
//! use laravel_keyring::risk::signals::{NewDevice, RepeatedFactorFailures};
//!
//! let new_device = NewDevice { score: 20 };
//! let failures = RepeatedFactorFailures { threshold: 3, within: Duration::from_secs(60 * 60), ..Default::default() };
//! ```

use std::time::Duration;

use laravel::db;
use laravel::http::client;
use serde_json::Value;
use sha1::{Digest, Sha1};

use super::{Assessing, Assessment, Checkpoint, Finding, Signal};
use crate::devices::Device;
use crate::location::coordinates;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// A duration as the PHP package's config writes one, such as `15m` or
/// `90d`, for a finding's reason: in the largest unit it's a whole number
/// of.
fn written(duration: Duration) -> String {
    let seconds = duration.as_secs();

    match seconds {
        0 => "0s".to_owned(),
        _ if seconds.is_multiple_of(DAY) => format!("{}d", seconds / DAY),
        _ if seconds.is_multiple_of(HOUR) => format!("{}h", seconds / HOUR),
        _ if seconds.is_multiple_of(MINUTE) => format!("{}m", seconds / MINUTE),
        _ => format!("{seconds}s"),
    }
}

/// Now, in seconds with the fraction, as Carbon's `now()` is.
fn now_seconds() -> f64 {
    let now = laravel::now().timestamp();

    now.as_second() as f64 + f64::from(now.subsec_microsecond()) / 1_000_000.0
}

/// A browser the account hasn't signed in from. Without
/// `features.devices`, every browser looks new, so it says nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    pub score: u32,
}

impl Default for NewDevice {
    fn default() -> Self {
        Self { score: 15 }
    }
}

impl Signal for NewDevice {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            Ok(
                (assessment.config.features.devices && assessment.is_new_device()).then(|| {
                    Finding::new("new_device", self.score, "Signing in from a new device.")
                }),
            )
        })
    }
}

/// A country none of the user's devices that haven't been signed out have
/// been seen in. Needs a locator (`devices.locator`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCountry {
    pub score: u32,
}

impl Default for NewCountry {
    fn default() -> Self {
        Self { score: 30 }
    }
}

impl Signal for NewCountry {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let Some(country) = assessment
                .location()
                .await
                .and_then(|location| location.get("country").cloned())
                .filter(|country| !country.is_null())
            else {
                return Ok(None);
            };

            let (kind, id) = (&assessment.account.kind, assessment.account.id);
            let rows = db::query!(
                "SELECT id, authenticatable_type, authenticatable_id, name, ip, location, last_seen_at, trusted_until, revoked_at
                FROM keyring_devices
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND revoked_at IS NULL"
            )
            .select()
            .await?;

            let mut known = Vec::new();
            for row in &rows {
                if let Some(seen) = Device::from_row(row)?
                    .location
                    .and_then(|location| location.get("country").cloned())
                    .filter(truthy)
                {
                    known.push(seen);
                }
            }

            let text = match &country {
                Value::String(country) => country.clone(),
                other => other.to_string(),
            };

            Ok(
                (!known.is_empty() && !known.iter().any(|seen| loosely_equal(seen, &country)))
                    .then(|| {
                        Finding::new(
                            "new_country",
                            self.score,
                            format!("Signing in from a new country ({text})."),
                        )
                    }),
            )
        })
    }
}

/// Whether PHP's `filter()` keeps a value: anything but `null`, `false`,
/// `0`, `""` and `"0"`.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty() && text != "0",
        Value::Array(items) => !items.is_empty(),
        Value::Object(_) => true,
    }
}

/// Two country values compared as PHP's `contains()` compares them: as
/// text, which is what a locator gives.
fn loosely_equal(one: &Value, other: &Value) -> bool {
    match (one, other) {
        (Value::String(one), Value::String(other)) => one == other,
        (one, other) => one == other,
    }
}

/// Two sign ins further apart than anyone could travel in the time between:
/// the last device seen with coordinates, `min_km` or more away, and
/// getting here since means going faster than `max_kph`. Needs a locator
/// that gives coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpossibleTravel {
    pub score: u32,
    pub max_kph: u32,
    pub min_km: u32,
}

impl Default for ImpossibleTravel {
    fn default() -> Self {
        Self {
            score: 60,
            max_kph: 900,
            min_km: 500,
        }
    }
}

impl Signal for ImpossibleTravel {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let Some(here) = coordinates(assessment.location().await.map(Value::Object).as_ref())
            else {
                return Ok(None);
            };

            // The device seen last whose location has both, signed out or
            // not, as the PHP package's `whereNotNull('location->latitude')`
            // finds it, in the database's own order.
            let (kind, id) = (&assessment.account.kind, assessment.account.id);
            let rows = db::query!(
                "SELECT id, authenticatable_type, authenticatable_id, name, ip, location, last_seen_at, trusted_until, revoked_at
                FROM keyring_devices
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND location IS NOT NULL
                ORDER BY last_seen_at DESC"
            )
            .select()
            .await?;

            let mut last = None;
            for row in &rows {
                let device = Device::from_row(row)?;
                let has = |key: &str| {
                    device
                        .location
                        .as_ref()
                        .and_then(|location| location.get(key))
                        .is_some_and(|value| !value.is_null())
                };

                if has("latitude") && has("longitude") {
                    last = Some(device);
                    break;
                }
            }

            let Some(last) = last else {
                return Ok(None);
            };
            let (Some(seen), Some(there)) =
                (last.last_seen_at, coordinates(last.location.as_ref()))
            else {
                return Ok(None);
            };

            let km = distance(there, here);
            let hours = ((now_seconds() - seen.as_second() as f64) / 3600.0).max(1.0 / 60.0);

            Ok(
                (km >= f64::from(self.min_km) && km / hours > f64::from(self.max_kph)).then(|| {
                    Finding::new(
                        "impossible_travel",
                        self.score,
                        // `%d`, as the PHP package's `sprintf()` truncates them.
                        format!(
                            "{} km from the last sign in, {} minutes later.",
                            km as i64,
                            (hours * 60.0) as i64
                        ),
                    )
                }),
            )
        })
    }
}

/// The great-circle distance in kilometres, as the PHP package works it out.
fn distance((lat1, lon1): (f64, f64), (lat2, lon2): (f64, f64)) -> f64 {
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);

    6371.0 * 2.0 * a.sqrt().atan2((1.0 - a).sqrt())
}

/// `threshold` or more failed second factors after a right first factor in
/// the last `within`; twice the threshold doubles the score. Only those
/// count: anyone can type a wrong password for a known address, and
/// counting those would let a stranger raise the owner's risk. Reads the
/// security log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatedFactorFailures {
    pub threshold: u64,
    pub score: u32,
    pub within: Duration,
}

impl Default for RepeatedFactorFailures {
    fn default() -> Self {
        Self {
            threshold: 5,
            score: 25,
            within: Duration::from_secs(15 * MINUTE),
        }
    }
}

impl Signal for RepeatedFactorFailures {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let failures = crate::security_log::count_for(
                assessment.account,
                "second_factor_failed",
                self.within,
                None,
            )
            .await;

            Ok((failures >= self.threshold).then(|| {
                let score = if failures >= self.threshold.saturating_mul(2) {
                    self.score.saturating_mul(2)
                } else {
                    self.score
                };

                Finding::new(
                    "repeated_failures",
                    score,
                    format!(
                        "{failures} failed second factors in the last {}.",
                        written(self.within)
                    ),
                )
            }))
        })
    }
}

/// A first factor that's right after `threshold` or more failed attempts on
/// the account in the last `within`, counted since it last signed in: what
/// a password that was finally guessed looks like, and also one its owner
/// half remembered. Reads the security log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessAfterFailures {
    pub threshold: u64,
    pub score: u32,
    pub within: Duration,
}

impl SuccessAfterFailures {
    /// What its finding is called, in [`Risk::has`](super::Risk::has).
    pub const FINDING: &'static str = "success_after_failures";
}

impl Default for SuccessAfterFailures {
    fn default() -> Self {
        Self {
            threshold: 5,
            score: 30,
            within: Duration::from_secs(HOUR),
        }
    }
}

impl Signal for SuccessAfterFailures {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let failures = crate::security_log::count_for(
                assessment.account,
                "factor_failed",
                self.within,
                Some("signed_in"),
            )
            .await;

            Ok((failures >= self.threshold).then(|| {
                Finding::new(
                    Self::FINDING,
                    self.score,
                    format!(
                        "Signed in after {failures} failed attempts in the last {}.",
                        written(self.within)
                    ),
                )
            }))
        })
    }
}

/// A first factor that's right, from an address where `threshold` or more
/// other accounts failed a factor in the last `within`: what working
/// through a list of leaked passwords looks like when one of them fits. It
/// counts accounts, not attempts, and failures for names nobody has count
/// as one account together. A shared address (an office, a mobile network)
/// can fire it for its other users, so it's off unless turned on. Reads the
/// security log, by the address Keyring records (`record_ips_using`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialStuffing {
    pub threshold: u64,
    pub score: u32,
    pub within: Duration,
}

impl CredentialStuffing {
    /// What its finding is called, in [`Risk::has`](super::Risk::has).
    pub const FINDING: &'static str = "credential_stuffing";
}

impl Default for CredentialStuffing {
    fn default() -> Self {
        Self {
            threshold: 5,
            score: 40,
            within: Duration::from_secs(HOUR),
        }
    }
}

impl Signal for CredentialStuffing {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let ip = assessment.config.recorded_ip(assessment.request);
            let accounts = crate::security_log::accounts_from(
                ip.as_deref(),
                "factor_failed",
                self.within,
                Some(assessment.account),
            )
            .await;

            Ok((accounts >= self.threshold).then(|| {
                Finding::new(
                    Self::FINDING,
                    self.score,
                    format!(
                        "Failed attempts on {accounts} other accounts from this IP address in the last {}.",
                        written(self.within)
                    ),
                )
            }))
        })
    }
}

/// The account's first sign in for `after` (90 days) or more, going by
/// when its devices last signed in, so it needs `features.devices`, and
/// says nothing about an account with no sign in on record. One with a
/// session used since isn't quiet, unless that session is impersonated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InactiveAccount {
    pub score: u32,
    pub after: Duration,
}

impl InactiveAccount {
    /// What its finding is called, in [`Risk::has`](super::Risk::has).
    pub const FINDING: &'static str = "inactive_account";
}

impl Default for InactiveAccount {
    fn default() -> Self {
        Self {
            score: 30,
            after: Duration::from_secs(90 * DAY),
        }
    }
}

impl Signal for InactiveAccount {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            if !assessment.config.features.devices {
                return Ok(None);
            }

            let account = assessment.account;
            let (kind, id) = (&account.kind, account.id);
            let last = db::query!(
                "SELECT last_seen_at FROM keyring_devices
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND last_seen_at IS NOT NULL
                ORDER BY last_seen_at DESC LIMIT 1"
            )
            .scalar::<laravel::time::Timestamp>()
            .await?;

            let Some(last) = last else {
                return Ok(None);
            };

            let now = laravel::now().timestamp().as_second();
            let quiet_since =
                now.saturating_sub(i64::try_from(self.after.as_secs()).unwrap_or(i64::MAX));

            if last.as_second() > quiet_since {
                return Ok(None);
            }

            // One of the user's own sessions used since: an impersonated one
            // is someone else using the account.
            let (user_id, user_type) = (&account.session_user_id(), &account.session_kind);
            let in_use = db::query!(
                "SELECT COUNT(*) FROM keyring_sessions
                WHERE user_type = {user_type} AND user_id = {user_id}
                    AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > {now}
                    AND impersonator_id IS NULL AND last_activity_at > {quiet_since}"
            )
            .scalar::<i64>()
            .await?
            .unwrap_or(0);

            if in_use > 0 {
                return Ok(None);
            }

            let days = ((now_seconds() - last.as_second() as f64) / DAY as f64) as i64;

            Ok(Some(Finding::new(
                Self::FINDING,
                self.score,
                format!("The first sign in for {days} days."),
            )))
        })
    }
}

/// The email address changed, or was changed back, within
/// `risk.recent_change` (7 days): recovery details that just changed
/// shouldn't be trusted on their own. Reads the email changes the PHP
/// package keeps in `keyring_pending_changes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentlyChangedRecovery {
    pub score: u32,
}

impl Default for RecentlyChangedRecovery {
    fn default() -> Self {
        Self { score: 25 }
    }
}

impl Signal for RecentlyChangedRecovery {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let account = assessment.account;
            let (kind, id, attribute) = (&account.kind, account.id, &assessment.config.email);
            let window =
                i64::try_from(assessment.config.risk.recent_change.as_secs()).unwrap_or(i64::MAX);
            let since = crate::time::stored(
                laravel::now()
                    .timestamp()
                    .checked_sub(laravel::time::SignedDuration::from_secs(window))
                    .unwrap_or(laravel::time::Timestamp::MIN),
            );

            let changed = db::query!(
                "SELECT COUNT(*) FROM keyring_pending_changes
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                    AND attribute = {attribute} AND applied_at IS NOT NULL
                    AND (applied_at >= {since} OR reverted_at >= {since})"
            )
            .scalar::<i64>()
            .await?
            .unwrap_or(0);

            Ok((changed > 0).then(|| {
                Finding::new(
                    "recent_recovery_change",
                    self.score,
                    "The email address changed recently.",
                )
            }))
        })
    }
}

/// The same session suddenly comes from a different browser or platform:
/// a strong sign its cookie was stolen. A new IP address alone is normal
/// (mobile networks) and doesn't count. Runs on every signed-in request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFingerprintChanged {
    pub score: u32,
}

impl Default for SessionFingerprintChanged {
    fn default() -> Self {
        Self { score: 60 }
    }
}

impl Signal for SessionFingerprintChanged {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let Some(before) = assessment
                .session
                .and_then(|session| session.user_agent.as_deref())
            else {
                return Ok(None);
            };

            // Like with like: the session keeps its user agent trimmed, so
            // the request's is trimmed the same way.
            let agent = assessment
                .request
                .header(laravel::http::header::USER_AGENT)
                .map(|agent| agent.chars().take(500).collect::<String>());
            let before = crate::sessions::describe_device(Some(before));
            let now = crate::sessions::describe_device(agent.as_deref());

            Ok(match before {
                Some(before) if Some(&before) != now.as_ref() => Some(Finding::new(
                    "session_fingerprint_changed",
                    self.score,
                    format!(
                        "The session moved from {before} to {}.",
                        now.as_deref().unwrap_or("an unknown browser")
                    ),
                )),
                _ => None,
            })
        })
    }

    fn checkpoints(&self) -> &'static [Checkpoint] {
        &[Checkpoint::Request]
    }
}

/// The password just used appears in known breaches, as Have I Been Pwned
/// says through its range API (k-anonymity: only the first five characters
/// of its SHA-1 leave the server). Makes a network call at sign in, so it
/// isn't on by default. Keyring's own response holds the user until they
/// choose another password. An answer that doesn't come, or isn't a `2xx`,
/// is reported and taken as not breached, as Laravel's `NotPwnedVerifier`
/// takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachedPassword {
    pub score: u32,
    /// How long to wait for Have I Been Pwned: 30 seconds, as Laravel's.
    pub timeout: Duration,
}

impl BreachedPassword {
    /// What its finding is called, in [`Risk::has`](super::Risk::has) and
    /// a password hold's reason.
    pub const FINDING: &'static str = "breached_password";
}

impl Default for BreachedPassword {
    fn default() -> Self {
        Self {
            score: 40,
            timeout: Duration::from_secs(30),
        }
    }
}

impl Signal for BreachedPassword {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            let used_password = assessment.attempt.is_some_and(|attempt| {
                attempt
                    .verifications
                    .iter()
                    .any(|verification| verification.factor == "password")
            });
            let input = assessment
                .request
                .parse::<serde_json::Map<String, Value>>()
                .unwrap_or_default();

            let (true, Some(Value::String(password))) = (used_password, input.get("password"))
            else {
                return Ok(None);
            };

            // As it was hashed, which is the form a breach list has it in.
            let breached = pwned(&crate::passwords::rules::normalize(password), self.timeout).await;

            Ok(breached.then(|| {
                Finding::new(
                    Self::FINDING,
                    self.score,
                    "The password appears in a known data breach.",
                )
            }))
        })
    }
}

/// Whether Have I Been Pwned lists the password at least once, as Laravel's
/// `NotPwnedVerifier` asks with a threshold of 0, padding included.
async fn pwned(password: &str, timeout: Duration) -> bool {
    let hash = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = hash.split_at(5);

    let sent = client::get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .header("Add-Padding", "true")
        .timeout(laravel::time::SignedDuration::try_from(timeout).unwrap_or_default())
        .await;

    let body = match sent {
        Ok(response) if response.successful() => response.text().into_owned(),
        Ok(response) => {
            laravel::report(laravel::Error::msg(format!(
                "Have I Been Pwned answered {}",
                response.status()
            )));

            String::new()
        }
        Err(error) => {
            laravel::report(laravel::Error::from(error));

            String::new()
        }
    };

    body.trim().lines().any(|line| {
        let Some((listed, count)) = line.trim().split_once(':') else {
            return false;
        };

        listed.eq_ignore_ascii_case(suffix)
            && count.trim().parse::<u64>().is_ok_and(|count| count > 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_written_as_the_php_package_writes_them() {
        assert_eq!(written(Duration::from_secs(15 * 60)), "15m");
        assert_eq!(written(Duration::from_secs(60 * 60)), "1h");
        assert_eq!(written(Duration::from_secs(90 * DAY)), "90d");
        assert_eq!(written(Duration::from_secs(90)), "90s");
    }

    #[test]
    fn distances_are_great_circles() {
        let london = (51.5072, -0.1276);
        let new_york = (40.7128, -74.0060);

        assert_eq!(distance(london, new_york) as i64, 5570);
        assert_eq!(distance(london, london) as i64, 0);
    }

    #[test]
    fn countries_are_kept_as_php_filters_them() {
        assert!(truthy(&Value::from("GB")));
        assert!(!truthy(&Value::from("")));
        assert!(!truthy(&Value::from("0")));
        assert!(!truthy(&Value::Null));
    }

    #[test]
    fn the_defaults_are_the_php_packages() {
        assert_eq!(NewDevice::default().score, 15);
        assert_eq!(NewCountry::default().score, 30);
        assert_eq!(
            ImpossibleTravel::default(),
            ImpossibleTravel {
                score: 60,
                max_kph: 900,
                min_km: 500
            }
        );
        assert_eq!(
            RepeatedFactorFailures::default(),
            RepeatedFactorFailures {
                threshold: 5,
                score: 25,
                within: Duration::from_secs(15 * 60)
            }
        );
        assert_eq!(
            SuccessAfterFailures::default(),
            SuccessAfterFailures {
                threshold: 5,
                score: 30,
                within: Duration::from_secs(60 * 60)
            }
        );
        assert_eq!(
            CredentialStuffing::default(),
            CredentialStuffing {
                threshold: 5,
                score: 40,
                within: Duration::from_secs(60 * 60)
            }
        );
        assert_eq!(
            InactiveAccount::default(),
            InactiveAccount {
                score: 30,
                after: Duration::from_secs(90 * DAY)
            }
        );
        assert_eq!(RecentlyChangedRecovery::default().score, 25);
        assert_eq!(SessionFingerprintChanged::default().score, 60);
        assert_eq!(BreachedPassword::default().score, 40);
    }
}
