//! The rate limits on signing in, ported from the PHP package's `Throttle`,
//! `EnsureNotThrottled` and `FailureCounts`.
//!
//! A password attempt counts against five limits: its IP address, the
//! username as typed (a minute's attempts, and its failures in a row), and
//! the account the name found (a minute's attempts, and the failures in a
//! row on its password). A second factor's answer, at the challenge step,
//! counts against three of its own: the address, the account, and the
//! failures in a row on the authenticator it's aimed at. A sign in with a
//! passkey alone counts against the address only: the passkey is what names
//! the account. The address's and the name's limits say so when they refuse.
//! The account's refuse quietly: the attempt is answered like a wrong
//! password without the password being looked at, so locking an account
//! under one name doesn't show which other names are the same account's.
//!
//! The per-minute limits and their locks live in the cache, counted the way
//! Laravel's `RateLimiter` counts: a window that starts at the first attempt.
//! Laravel for Rust's own limiter is a token bucket, which can't lock a key for
//! a while or tell a lock from a count, so it isn't used. Failures in a row
//! on an account's password live in the `keyring_failure_counts` table,
//! where clearing the cache can't reach them.
//!
//! Browsers the account has signed in from (its devices, known by the
//! `known_device` cookie) count apart: per address they count for that
//! account alone, they have a minute's attempts of their own, and of the
//! failures in a row on an authenticator everyone else may only make
//! `consecutive_elsewhere`, so someone guessing elsewhere can't use the whole
//! cap up for the owner. One count for all of an account's known browsers,
//! not one each, as the PHP package keeps it.
//!
//! Signing in clears an account's counts. A password reset or change clears
//! the rest with [`clear_account`], as the PHP package's calls
//! `Throttle::clearAccount()`, and so can a support flow: until then, a
//! password the failures in a row got refused stays refused.

use std::net::IpAddr;
use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::{cache, db};
use sha1::{Digest, Sha1};

use super::factor::Factor;
use crate::account::Account;
use crate::config::{KeyringConfig, Limits};
use crate::user::IntegerId;

/// The factor a password sign in's limits are for. Every key is under its
/// factor, as in the PHP package, so each factor counts apart.
const FACTOR: &str = "password";

/// A lockout counter lasts a day after the first lockout.
const LOCKOUTS_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// How a throttled attempt ended.
#[derive(Debug)]
pub(crate) enum Throttled<T> {
    /// The limits let it through and the proof was right.
    Verified(T),
    /// The proof was wrong, or a limit refused it without saying so. Either
    /// way it's answered as wrong credentials.
    Failed,
    /// A limit (or a pipeline step) refused it, and says so. Seconds until it
    /// lets one through, or `None` when waiting won't: the failures in a row
    /// reached the cap.
    LockedOut(Option<u64>),
}

/// What the check inside [`run`] decided.
#[derive(Debug)]
pub(crate) enum Check<T> {
    /// The proof and pipeline steps passed.
    Verified(T),
    /// The proof was wrong or a pipeline step failed it.
    Failed,
    /// A pipeline step locked the attempt out without counting a failure.
    LockedOut(Option<u64>),
}

#[derive(Debug, Clone)]
enum Kind {
    /// Shared by every account, like the one per IP address. A success only
    /// takes back its own attempt, and its locks stay short.
    Shared,
    /// Attempts a minute for an account, or for a name as it was typed.
    PerMinute { typed: bool },
    /// Failures in a row under a name as it was typed, whoever has it, in
    /// the cache: a name nobody has has no row to count them in.
    Name,
    /// Failures in a row on the account's password, in the database.
    Consecutive(Consecutive),
}

#[derive(Debug, Clone)]
pub(crate) struct Limit {
    key: String,
    max: u64,
    decay: Duration,
    kind: Kind,
    /// Whether it refuses without saying so.
    quiet: bool,
    /// Whether it stands in for an account: the name found none.
    unowned: bool,
    /// How many lockouts in a day hold the account as if at the cap.
    hold_after: Option<u32>,
}

impl Limit {
    fn per_minute(key: String, max: u32, typed: bool) -> Self {
        Self {
            key,
            max: max.into(),
            decay: Duration::from_secs(60),
            kind: Kind::PerMinute { typed },
            quiet: false,
            unowned: false,
            hold_after: None,
        }
    }

    fn is_account(&self) -> bool {
        !matches!(self.kind, Kind::Shared)
    }
}

/// The failures in a row behind a [`Kind::Consecutive`] limit.
#[derive(Debug, Clone)]
struct Consecutive {
    /// Whose authenticator it is. `None` when the name typed found nobody:
    /// its queries look for a row that can't exist, so they cost what a
    /// real one's do.
    account: Option<Account>,
    /// The factor's key.
    factor: String,
    /// The authenticator's ID, or the factor's key for one with no row of
    /// its own, like the password.
    authenticator: String,
    /// Failures in a row allowed from anywhere. `None` for no cap.
    cap: Option<u32>,
    /// How many of them the attempt's kind of browser may make.
    share: Option<u32>,
    /// Whether the attempt comes from a browser the account has signed in
    /// from, which counts in `known_failures` and is refused by
    /// `known_locked_at`.
    known: bool,
    /// The row as it stood when the attempt was checked.
    count: Option<Count>,
    /// Whether the attempt was counted before its proof was looked at.
    reserved: bool,
}

#[derive(Debug, Clone, db::FromRow)]
struct Count {
    failures: i64,
    known_failures: i64,
    /// Whether the attempt's kind of browser is refused: `locked_at` for
    /// strangers, `known_locked_at` for known browsers.
    locked: i64,
}

impl Consecutive {
    /// The failures in a row the attempt's kind of browser had made when it
    /// was checked.
    fn failures(&self) -> i64 {
        self.count.as_ref().map_or(0, |count| {
            if self.known {
                count.known_failures
            } else {
                count.failures
            }
        })
    }

    /// The `known` flag as the queries take it, 1 or 0, so it binds the same
    /// on every database.
    fn known(&self) -> i64 {
        i64::from(self.known)
    }

    fn cap(&self) -> i64 {
        self.cap.map_or(i64::MAX, i64::from)
    }

    fn share(&self) -> i64 {
        self.share.map_or(i64::MAX, i64::from)
    }

    /// The owner columns to match: a type no row has for nobody.
    fn owner(&self) -> (String, i64) {
        self.account.as_ref().map_or((String::new(), 0), |account| {
            (account.kind.clone(), account.id)
        })
    }
}

/// The limits a password sign in runs under, in the order the PHP package
/// checks them: the address first, so an attempt it refuses is never
/// counted against the account.
///
/// `known` says whether the browser is one the account has signed in from:
/// then its attempts count apart from everyone else's. `cleared` is the
/// mark the account's limits were last cleared under ([`cleared`]), which
/// the account's minute counts under, so clearing it starts that over.
pub(crate) fn limits_for(
    settings: &Limits,
    typed: &str,
    ip: IpAddr,
    account: Option<&Account>,
    known: bool,
    cleared: &str,
) -> Vec<Limit> {
    limits_for_factor(settings, FACTOR, typed, ip, account, known, cleared)
}

/// The same limits for any factor that names its user by the username, as
/// the PHP package's `Throttle::limitsFor()` gives a primary factor whose
/// `identificationRules()` has the username: the password, or a first
/// factor of the application's own. Each counts under its own key.
pub(crate) fn limits_for_factor(
    settings: &Limits,
    factor: &str,
    typed: &str,
    ip: IpAddr,
    account: Option<&Account>,
    known: bool,
    cleared: &str,
) -> Vec<Limit> {
    // Nobody's name has no browsers.
    let known = known && account.is_some();
    let consecutive = consecutive(settings, factor, account, known);
    let name = match account {
        Some(account) => account.key(),
        None => format!("name:{typed}"),
    };
    let suffix = if known { "|known" } else { "" };
    let (account_kind, consecutive_kind) = if known {
        ("account-known", "consecutive-known")
    } else {
        ("account", "consecutive")
    };

    let mut limits = Vec::new();

    if let Some(per_ip) = settings.per_ip {
        limits.push(Limit {
            kind: Kind::Shared,
            ..Limit::per_minute(ip_key(factor, ip, known.then_some(&name)), per_ip, false)
        });
    }

    limits.push(Limit {
        hold_after: settings.lock_after,
        ..Limit::per_minute(
            format!("{factor}|{account_kind}|typed:{typed}"),
            settings.per_account,
            true,
        )
    });

    if let Some(consecutive) = &consecutive {
        limits.push(Limit {
            key: format!("{factor}|{consecutive_kind}|typed:{typed}"),
            max: consecutive.share.map_or(u64::MAX, u64::from),
            decay: settings.remember_names_for,
            kind: Kind::Name,
            quiet: false,
            unowned: false,
            hold_after: None,
        });
    }

    limits.push(Limit {
        quiet: true,
        unowned: account.is_none(),
        hold_after: settings.lock_after,
        ..Limit::per_minute(
            format!("{factor}|{account_kind}|{name}|cleared|{cleared}"),
            settings.per_account,
            false,
        )
    });

    if let Some(consecutive) = consecutive {
        limits.push(Limit {
            key: format!("{factor}|consecutive{suffix}"),
            max: u64::MAX,
            decay: Duration::ZERO,
            kind: Kind::Consecutive(consecutive),
            quiet: true,
            unowned: account.is_none(),
            hold_after: None,
        });
    }

    limits
}

/// The failures in a row the factor allows, and how many of them the
/// attempt's kind of browser may make. `None` when nothing counts them: no
/// cap, and no `lock_after` to hold one either.
fn consecutive(
    settings: &Limits,
    factor: &str,
    account: Option<&Account>,
    known: bool,
) -> Option<Consecutive> {
    if settings.consecutive.is_none() && settings.lock_after.is_none() {
        return None;
    }

    Some(Consecutive {
        account: account.cloned(),
        factor: factor.to_owned(),
        authenticator: factor.to_owned(),
        cap: settings.consecutive,
        share: share(settings, known),
        known,
        count: None,
        reserved: false,
    })
}

/// How many of the failures in a row the attempt's kind of browser may
/// make: all of them from a known browser, `consecutive_elsewhere` from
/// anywhere else, never more than the cap.
fn share(settings: &Limits, known: bool) -> Option<u32> {
    let cap = settings.consecutive?;
    let elsewhere = settings.consecutive_elsewhere.filter(|_| !known);

    Some(elsewhere.map_or(cap, |elsewhere| elsewhere.min(cap)))
}

/// The per-address limit's key: for one account alone from a browser it
/// knows, so others on a shared address can't hold it up.
fn ip_key(factor: &str, ip: IpAddr, known_to: Option<&String>) -> String {
    match known_to {
        Some(account) => format!("{factor}|ip|{ip}|account|{account}"),
        None => format!("{factor}|ip|{ip}"),
    }
}

/// The limits a sign in that names no account runs under, such as one with
/// a passkey alone: only the address's, as the PHP package's
/// `Throttle::limitsFor()` gives a factor whose proof is what finds the
/// user. There's nobody to count against until the proof is checked.
///
/// All standalone passkey factors (`passkey` and every entry in
/// `webauthn.passkeys`) share one per-IP bucket so adding more passkey
/// factors doesn't multiply the IP rate limit.
pub(crate) fn identifying_limits(settings: &Limits, factor: &Factor, ip: IpAddr) -> Vec<Limit> {
    let bucket = if factor.is_passkey() {
        Factor::Passkey.key()
    } else {
        factor.key()
    };

    settings
        .per_ip
        .map(|per_ip| Limit {
            kind: Kind::Shared,
            ..Limit::per_minute(format!("{bucket}|ip|{ip}"), per_ip, false)
        })
        .into_iter()
        .collect()
}

/// The limits an answer at the challenge step runs under, as the PHP
/// package's `Throttle::limitsFor()` and `aim()` make them for a sign in
/// that already knows its user: the address, then the account's minute,
/// then the failures in a row on the authenticator the answer is aimed at.
/// None of them is quiet: the user is known, so there's nothing to hide.
///
/// `lock_after` only holds a factor that can start a sign in, and only such
/// a factor's minute counts under the mark the account's limits were last
/// `cleared` under. An answer aimed at no authenticator checks no proof, so
/// it counts no failure in a row either.
pub(crate) fn challenge_limits(
    settings: &Limits,
    factor: &Factor,
    ip: IpAddr,
    account: &Account,
    authenticator: Option<&str>,
    known: bool,
    cleared: &str,
) -> Vec<Limit> {
    let key = factor.key();
    let name = account.key();
    let since = if factor.starts_sign_in() {
        format!("|cleared|{cleared}")
    } else {
        String::new()
    };
    let suffix = if known { "|known" } else { "" };
    let bucket = if known { "account-known" } else { "account" };
    let hold_after = settings.lock_after.filter(|_| factor.starts_sign_in());
    let mut limits = Vec::new();

    if let Some(per_ip) = settings.per_ip {
        limits.push(Limit {
            kind: Kind::Shared,
            ..Limit::per_minute(ip_key(key, ip, known.then_some(&name)), per_ip, false)
        });
    }

    limits.push(Limit {
        hold_after,
        ..Limit::per_minute(
            format!("{key}|{bucket}|{name}{since}"),
            settings.per_account,
            false,
        )
    });

    let counted = settings.consecutive.is_some() || hold_after.is_some();

    if let Some(authenticator) = authenticator.filter(|_| counted) {
        limits.push(Limit {
            key: format!("{key}|consecutive{suffix}"),
            max: u64::MAX,
            decay: Duration::ZERO,
            kind: Kind::Consecutive(Consecutive {
                account: Some(account.clone()),
                factor: key.to_owned(),
                authenticator: authenticator.to_owned(),
                cap: settings.consecutive,
                share: share(settings, known),
                known,
                count: None,
                reserved: false,
            }),
            quiet: false,
            unowned: false,
            hold_after: None,
        });
    }

    limits
}

/// How long a mark lasts. The PHP package keeps its marks forever; the
/// cache here has no forever, so they last ten years, longer than any device
/// lasts unseen.
const MARKS_LAST: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

fn mark_key(kind: &str, account: &str) -> String {
    format!(
        "keyring:{kind}:{}",
        hex::encode(Sha1::digest(account.as_bytes()))
    )
}

/// When the account's browsers were last forgotten, in seconds, or 0 when
/// they never were: a device has to have signed in since to count as
/// known. Read for a name nobody has too, so it costs what a real one does.
pub(crate) async fn known_since(account: &str) -> laravel::Result<i64> {
    Ok(cache::get::<i64>(&mark_key("known-since", account))
        .await?
        .unwrap_or(0))
}

/// Stop the browsers the account has signed in from counting as known,
/// until each signs in again, as the PHP package's
/// `Throttle::forgetBrowsers()` does when it signs out everywhere else.
pub(crate) async fn forget_browsers(account: &Account) -> laravel::Result<()> {
    cache::put(
        &mark_key("known-since", &account.key()),
        super::unix_now(),
        MARKS_LAST,
    )
    .await
}

/// The mark the account's limits were last cleared under, or nothing when
/// they never were. Read for a name nobody has too, so it costs what a real
/// one does.
pub(crate) async fn cleared(account: &str) -> laravel::Result<String> {
    Ok(cache::get::<String>(&mark_key("cleared", account))
        .await?
        .unwrap_or_default())
}

/// Start the user's sign-in limits over, as the PHP package's
/// `Throttle::clearAccount()` does when a password is reset: the account's
/// minute counts, its locks and how long the next would last, for its known
/// browsers and everyone else's, and the failures in a row on the factors
/// that can start a sign in (the password, passkeys, single sign-on links
/// and the application's own first factors), with whatever they had got
/// refused. A password refused for too many failures in a row, or held by
/// `lock_after`, stays refused until this is called. Keyring's
/// password reset and change call it; call it from a support tool once the
/// owner has proved who they are some other way, say. Nothing here checks
/// who asked.
///
/// What it leaves, as the PHP package does: the counts under the names
/// typed for the account, which run out by themselves (the right password
/// still gets past a refused name), the limits on an IP address, or a reset
/// would be a way round them, and a second factor's, which a reset proves
/// nothing about.
///
/// The minute counts and locks aren't deleted: they're counted under a
/// mark this replaces with a new random one, so the old ones are left to
/// run out. The mark lasts ten years, as the cache has no forever.
///
/// ```no_run
/// # async fn reset<U>(user: &U) -> laravel::Result<()>
/// # where U: laravel::auth::Authenticatable, U::Id: laravel_keyring::IntegerId {
/// // Once a support tool has seen the owner prove who they are.
/// laravel_keyring::clear_account(user).await?;
/// # Ok(()) }
/// ```
///
/// # Errors
///
/// When the cache or the database fails. The mark is replaced first, so a
/// failure after it still starts the minute counts over.
pub async fn clear_account<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let account = Account::of(user, &config)?;

    // Never the same twice, so no lock outlasts the mark it was made under
    // and comes back with a later one.
    cache::put(
        &mark_key("cleared", &account.key()),
        laravel::str::random(16),
        MARKS_LAST,
    )
    .await?;

    let (kind, id) = (&account.kind, account.id);
    // The factors that can start a sign in, whose limits are the account's,
    // as the PHP package's `clearAccount()` takes them: single sign-on's
    // links, emailed codes when they sign in on their own, and the
    // application's own first factors among them.
    let mut factors = vec![
        Factor::Password.key().to_owned(),
        Factor::Passkey.key().to_owned(),
        Factor::Sso.key().to_owned(),
    ];
    if Factor::EmailCode.starts_sign_in() {
        factors.push(Factor::EmailCode.key().to_owned());
    }
    factors.extend(config.webauthn.passkeys.iter().map(|keys| keys.key.clone()));
    factors.extend(crate::primary::keys());

    db::query!(
        "DELETE FROM keyring_failure_counts
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND factor IN ({...factors})"
    )
    .delete()
    .await?;

    Ok(())
}

/// Start the user's limits over on one factor, as the PHP package's
/// `Throttle::clearFactor()`, so one refused for too many failures in a row
/// works again. A factor that can start a sign in shares its limits with
/// the others that can, so it clears them all ([`clear_account`]). A second
/// factor's minute counts and locks are cleared from every kind of browser,
/// with its failures in a row. Nothing here proves who asked.
pub(crate) async fn clear_factor<U>(user: &U, factor: &Factor) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if factor.starts_sign_in() {
        return clear_account(user).await;
    }

    let config = laravel::config().section::<KeyringConfig>().clone();
    let account = Account::of(user, &config)?;
    let (name, factor) = (account.key(), factor.key());

    // A second factor's limits aren't under the mark, and nobody types a
    // name for one, so its keys can be cleared where they are.
    for bucket in ["account", "account-known"] {
        let limit = format!("{factor}|{bucket}|{name}");

        for key in [
            key(&limit),
            format!("{}:lockouts", key(&limit)),
            lock(&limit),
        ] {
            rate::clear(&key).await?;
        }
    }

    let (kind, id) = (&account.kind, account.id);

    db::query!(
        "DELETE FROM keyring_failure_counts
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND factor = {factor}"
    )
    .delete()
    .await?;

    Ok(())
}

/// Run an attempt under its limits, as the PHP package's
/// `EnsureNotThrottled` step does. `verify` checks the proof, and isn't
/// called when a limit refuses the attempt. Each refusal is dispatched as a
/// [`Lockout`](crate::events::Lockout) for `factor`. A wrong proof calls
/// `failed`, for the caller to say so (`FactorFailed`), and a failure that
/// got the factor refused for the account until its limits are cleared then
/// calls `locked` (`AccountLocked`), in the PHP package's order. Both are
/// called once the failure is counted, so a listener that fails can't keep it
/// from being counted. A pipeline step locking out releases the attempt's
/// limits and dispatches [`Lockout`](crate::events::Lockout) without counting
/// a failure.
pub(crate) async fn run<T>(
    limits: Vec<Limit>,
    settings: &Limits,
    factor: &Factor,
    verify: impl AsyncFnOnce() -> laravel::Result<Check<T>>,
    failed: impl AsyncFnOnce() -> laravel::Result<()>,
    locked: impl AsyncFnOnce() -> laravel::Result<()>,
) -> laravel::Result<Throttled<T>> {
    let (mut quiet, mut announced): (Vec<_>, Vec<_>) =
        limits.into_iter().partition(|limit| limit.quiet);

    // With no quiet limit there's nothing behind the ones that say so: an
    // attempt one of them refuses is counted against none.
    if quiet.is_empty() {
        if let Some(refusing) = hit(&mut announced).await? {
            return locked_out(factor, retry_after(&announced[refusing]).await?).await;
        }

        return counted(announced, settings, factor, None, verify, failed, locked).await;
    }

    let (mut shared, mut named): (Vec<_>, Vec<_>) =
        announced.into_iter().partition(|limit| !limit.is_account());

    // The address first, so an attempt it refuses is never counted against
    // the account.
    if let Some(refusing) = hit(&mut shared).await? {
        return locked_out(factor, retry_after(&shared[refusing]).await?).await;
    }

    // A typed name that's refused says so, but only once the attempt has
    // failed: whether a name is refused goes only by what was tried under
    // it. The account behind it has limits of its own, and those decide
    // whether the password is looked at.
    let held = match hit(&mut named).await? {
        Some(refusing) => Some(retry_after(&named[refusing]).await?),
        None => None,
    };
    let mut limits = shared;
    if held.is_none() {
        limits.append(&mut named);
    }

    // A quiet limit's refusal isn't answered here. The attempt carries on,
    // to fail like a wrong password and count like one against the limits
    // that let it through.
    let refused = if let Some(refusing) = hit(&mut quiet).await? {
        Some(retry_after(&quiet[refusing]).await?)
    } else if let Some(held) = held.filter(|_| {
        quiet
            .iter()
            .all(|limit| limit.is_account() && limit.unowned)
    }) {
        // Nobody is behind the name, so there's no password to look at.
        Some(held)
    } else {
        limits.append(&mut quiet);
        None
    };

    let outcome = counted(limits, settings, factor, refused, verify, failed, locked).await?;

    // A name that was refused stays so when the attempt goes through, and
    // says so when it fails: as a lockout, unless the quiet refusal already
    // said so where the proof would have been checked.
    match (outcome, held) {
        (Throttled::Failed, Some(retry)) if refused.is_none() => locked_out(factor, retry).await,
        (Throttled::Failed, Some(retry)) => Ok(Throttled::LockedOut(retry)),
        (outcome, _) => Ok(outcome),
    }
}

/// A refusal that says so: dispatched as a lockout for the factor.
async fn locked_out<T>(factor: &Factor, retry_after: Option<u64>) -> laravel::Result<Throttled<T>> {
    crate::events::dispatch(crate::events::Lockout {
        factor: factor.key().to_owned(),
        retry_after,
    })
    .await?;

    Ok(Throttled::LockedOut(retry_after))
}

/// Look at the proof, unless a limit refused the attempt (`refused`, with
/// its wait), and settle the limits by how it went.
async fn counted<T>(
    mut limits: Vec<Limit>,
    settings: &Limits,
    factor: &Factor,
    refused: Option<Option<u64>>,
    verify: impl AsyncFnOnce() -> laravel::Result<Check<T>>,
    failed: impl AsyncFnOnce() -> laravel::Result<()>,
    locked: impl AsyncFnOnce() -> laravel::Result<()>,
) -> laravel::Result<Throttled<T>> {
    // A refused attempt costs no hash here: the caller's timebox evens out
    // its answer with a wrong password's.
    let verified = match refused {
        Some(_) => Ok(Check::Failed),
        None => verify().await,
    };

    match verified {
        Ok(Check::Verified(value)) => {
            succeeded(&limits).await?;

            Ok(Throttled::Verified(value))
        }
        Ok(Check::Failed) => {
            let locked_now = count_failure(&mut limits, settings).await?;

            // A refusal's lockout is announced where a wrong proof's failure
            // would be, as in the PHP package. Whatever a listener does, the
            // account's lock is announced too.
            let announced = match refused {
                Some(retry_after) => {
                    crate::events::dispatch(crate::events::Lockout {
                        factor: factor.key().to_owned(),
                        retry_after,
                    })
                    .await
                }
                None => failed().await,
            };

            if locked_now {
                locked().await?;
            }
            announced?;

            Ok(Throttled::Failed)
        }
        // Locked out by a pipeline step: release any reserved consecutive
        // failure (as PHP's EnsureNotThrottled::counted() does) and dispatch
        // Lockout without counting a failure.
        Ok(Check::LockedOut(retry_after)) => {
            release(&mut limits).await?;

            locked_out(factor, retry_after).await
        }
        // Neither right nor wrong: a failure in a row counted going in is
        // given back. The per-minute counts keep it.
        Err(error) => {
            release(&mut limits).await?;

            Err(error)
        }
    }
}

/// Count an attempt against the limits before its proof is looked at, so
/// overlapping requests can't all slip under one while they're checked.
/// Returns the index of the limit that refuses it, if one does. One a limit
/// refuses is counted against none.
async fn hit(limits: &mut [Limit]) -> laravel::Result<Option<usize>> {
    for (index, limit) in limits.iter_mut().enumerate() {
        let refused = match &mut limit.kind {
            Kind::Consecutive(consecutive) => counts::refuses(consecutive).await?,
            Kind::Name => {
                too_many_attempts(&key(&limit.key), limit.max).await?
                    || too_many_attempts(&lock(&limit.key), 1).await?
            }
            _ => too_many_attempts(&lock(&limit.key), 1).await?,
        };

        if refused {
            return Ok(Some(index));
        }
    }

    for index in 0..limits.len() {
        let limit = &mut limits[index];
        let counted = match &mut limit.kind {
            Kind::Consecutive(consecutive) => counts::reserve(consecutive).await?,
            // Counted when it fails, so it's failures in a row: no window and
            // no lock of its own, just refused at the cap.
            Kind::Name => true,
            _ => rate::hit(&key(&limit.key), limit.decay).await? <= limit.max,
        };

        if !counted {
            release(limits).await?;

            return Ok(Some(index));
        }
    }

    Ok(None)
}

/// Seconds until a limit that refused an attempt would let one through.
/// `None` when waiting won't: the password is refused until its failures in
/// a row are cleared.
async fn retry_after(limit: &Limit) -> laravel::Result<Option<u64>> {
    if matches!(limit.kind, Kind::Consecutive(_)) {
        return Ok(None);
    }

    let locked = rate::available_in(&lock(&limit.key)).await?;
    let counting = rate::available_in(&key(&limit.key)).await?;

    Ok(Some(locked.max(counting)))
}

/// The attempt failed. A limit that has reached its count is locked, each
/// lock twice as long as the last up to `longest_lock` (`longest_ip_lock`
/// for an address), and the lockouts are counted for a day. The failure is
/// also one more in a row, and with `lock_after` that many lockouts in a
/// day hold the account as if it had used its failures in a row up. Returns
/// whether this failure got the factor refused for the account until its
/// limits are cleared.
async fn count_failure(limits: &mut [Limit], settings: &Limits) -> laravel::Result<bool> {
    // The account's hold, and the typed name's, each for its own lockouts.
    let (mut hold, mut named) = (false, false);

    for limit in limits.iter() {
        let key = key(&limit.key);

        match limit.kind {
            Kind::Consecutive(_) => continue,
            Kind::Name => {
                rate::hit(&key, limit.decay).await?;
                continue;
            }
            Kind::Shared | Kind::PerMinute { .. } => {}
        }

        if rate::attempts(&key).await? < limit.max {
            continue;
        }

        let lockouts = rate::hit(&format!("{key}:lockouts"), LOCKOUTS_FOR).await?;
        let longest = match limit.kind {
            Kind::Shared => settings.longest_ip_lock,
            _ => settings.longest_lock,
        };

        rate::hit(
            &lock(&limit.key),
            lock_length(limit.decay, lockouts, longest),
        )
        .await?;
        rate::clear(&key).await?;

        let reached = limit
            .hold_after
            .is_some_and(|after| lockouts >= u64::from(after));
        let typed = matches!(limit.kind, Kind::PerMinute { typed: true });

        hold |= reached && !typed;
        named |= reached && typed;
    }

    let mut refused = false;

    // After the locks, which decide whether to hold.
    for limit in limits.iter_mut() {
        match &mut limit.kind {
            Kind::Name if named => {
                rate::hit(&lock(&limit.key), limit.decay).await?;
            }
            Kind::Consecutive(consecutive) => {
                refused |= counts::failed(consecutive, hold).await?;
            }
            _ => {}
        }
    }

    Ok(refused)
}

/// How long the lock after `lockouts` lockouts in a day lasts: twice the
/// last, up to `longest`.
fn lock_length(decay: Duration, lockouts: u64, longest: Duration) -> Duration {
    let doublings = u32::try_from(lockouts.saturating_sub(1)).unwrap_or(u32::MAX);
    let factor = 2_u32.checked_pow(doublings).unwrap_or(u32::MAX);

    decay.saturating_mul(factor).min(longest)
}

/// The attempt succeeded. The account's counts are cleared. An address only
/// takes back its own attempt, so one account signing in can't reset it for
/// the others. A typed name keeps its failures, as clearing them would show
/// which names have an account, and only gives back the attempt that
/// succeeded.
async fn succeeded(limits: &[Limit]) -> laravel::Result<()> {
    for limit in limits {
        let key = key(&limit.key);

        match &limit.kind {
            Kind::Consecutive(consecutive) => counts::succeeded(consecutive).await?,
            Kind::Name => {}
            Kind::PerMinute { typed: true } if rate::attempts(&key).await? > 1 => {
                rate::decrement(&key).await?;
            }
            Kind::PerMinute { .. } => rate::clear(&key).await?,
            Kind::Shared => {
                if rate::attempts(&key).await? > 0 {
                    rate::decrement(&key).await?;
                }
            }
        }
    }

    Ok(())
}

/// The attempt ended without its proof found right or wrong. A failure in a
/// row counted going in is given back.
async fn release(limits: &mut [Limit]) -> laravel::Result<()> {
    for limit in limits {
        if let Kind::Consecutive(consecutive) = &mut limit.kind {
            counts::release(consecutive).await?;
        }
    }

    Ok(())
}

/// The cache key a limit counts under: a short prefix and a hash, as the
/// PHP package keys them, so it fits a store with short keys whatever the
/// username.
fn key(limit: &str) -> String {
    format!("keyring:{}", hex::encode(Sha1::digest(limit.as_bytes())))
}

fn lock(limit: &str) -> String {
    format!("{}:locked", key(limit))
}

async fn too_many_attempts(key: &str, max: u64) -> laravel::Result<bool> {
    rate::too_many_attempts(key, max).await
}

/// Laravel's `RateLimiter`, on Laravel for Rust's cache: a count that expires a
/// window after its first hit, and a timer that says when.
pub(crate) mod rate {
    use std::time::Duration;

    use super::cache;

    fn now() -> i64 {
        laravel::now().timestamp().as_second()
    }

    fn timer(key: &str) -> String {
        format!("{key}:timer")
    }

    pub(crate) async fn attempts(key: &str) -> laravel::Result<u64> {
        Ok(cache::get::<i64>(key)
            .await?
            .map_or(0, |count| u64::try_from(count).unwrap_or(0)))
    }

    pub(crate) async fn too_many_attempts(key: &str, max: u64) -> laravel::Result<bool> {
        if attempts(key).await? >= max {
            if cache::has(&timer(key)).await? {
                return Ok(true);
            }

            clear(key).await?;
        }

        Ok(false)
    }

    /// Count a hit, starting the window if there's none, and return the
    /// count.
    pub(crate) async fn hit(key: &str, decay: Duration) -> laravel::Result<u64> {
        let decay = decay.max(Duration::from_secs(1));
        let available_at = now().saturating_add(i64::try_from(decay.as_secs()).unwrap_or(i64::MAX));

        cache::add(&timer(key), available_at, decay).await?;
        let hits = cache::increment_or_add(key, 1, decay).await?;

        Ok(u64::try_from(hits).unwrap_or(0))
    }

    pub(crate) async fn decrement(key: &str) -> laravel::Result<()> {
        cache::decrement(key, 1).await?;

        Ok(())
    }

    /// Seconds until the window ends.
    pub(crate) async fn available_in(key: &str) -> laravel::Result<u64> {
        let at = cache::get::<i64>(&timer(key)).await?.unwrap_or(0);

        Ok(u64::try_from(at.saturating_sub(now())).unwrap_or(0))
    }

    pub(crate) async fn clear(key: &str) -> laravel::Result<()> {
        cache::forget(key).await?;
        cache::forget(&timer(key)).await?;

        Ok(())
    }
}

/// The failures in a row behind a [`Consecutive`] limit, in the
/// `keyring_failure_counts` table. Every change is one statement that
/// checks as it writes, so two requests can't both take the last failure
/// the cap allows, and nothing holds a lock while a password is checked.
///
/// A known browser counts in `known_failures` and is refused by
/// `known_locked_at`, everyone else in `failures` and `locked_at`. The
/// queries pick the columns with `known` as a value rather than building the
/// SQL, so each kind of browser runs the same statements.
mod counts {
    use laravel::db;

    use super::{Consecutive, Count};

    /// Whether the password is refused. Keeps the row it read, which says
    /// what there is to add to or to clear.
    pub(super) async fn refuses(limit: &mut Consecutive) -> laravel::Result<bool> {
        let (kind, id) = limit.owner();
        let authenticator = &limit.authenticator;

        let known = limit.known();

        limit.count = db::query!(
            "SELECT failures, known_failures,
                CASE WHEN {known} = 1 AND known_locked_at IS NOT NULL THEN 1
                    WHEN {known} = 0 AND locked_at IS NOT NULL THEN 1
                    ELSE 0 END AS locked
            FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND authenticator = {authenticator}"
        )
        .select_one_as::<Count>()
        .await?;

        let failures = limit.failures();

        Ok(limit.count.as_ref().is_some_and(|count| {
            count.locked == 1
                || limit.cap.is_some()
                    && (count.failures + count.known_failures >= limit.cap()
                        || failures >= limit.share())
        }))
    }

    /// Count the attempt before its password is looked at, and say whether
    /// it may go ahead. With no failures on record there's nothing to write:
    /// an ordinary sign in costs one read, and is counted if it fails.
    pub(super) async fn reserve(limit: &mut Consecutive) -> laravel::Result<bool> {
        if limit.failures() == 0 {
            return Ok(true);
        }

        limit.reserved = increment(limit).await?;
        if limit.reserved {
            return Ok(true);
        }

        // Nothing to add to: it's refused by now, or a success has cleared
        // the row since it was read.
        if exists(limit).await? {
            return Ok(false);
        }

        limit.count = None;

        Ok(true)
    }

    /// The attempt failed. Count it if it wasn't counted going in, then mark
    /// the password refused if that used up the cap, or `hold` says to.
    /// Returns whether this failure marked it.
    pub(super) async fn failed(limit: &mut Consecutive, hold: bool) -> laravel::Result<bool> {
        if !limit.reserved {
            count(limit).await?;
        }

        let (kind, id) = limit.owner();
        let (authenticator, cap, share, known, now) = (
            &limit.authenticator,
            limit.cap(),
            limit.share(),
            limit.known(),
            crate::time::now(),
        );

        let marked = db::query!(
            "UPDATE keyring_failure_counts
            SET locked_at = CASE WHEN {known} = 0 THEN {now} ELSE locked_at END,
                known_locked_at = CASE WHEN {known} = 1 THEN {now} ELSE known_locked_at END,
                updated_at = {now}
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND authenticator = {authenticator}
                AND CASE WHEN {known} = 1 THEN known_locked_at ELSE locked_at END IS NULL
                AND ({hold} OR failures + known_failures >= {cap}
                    OR CASE WHEN {known} = 1 THEN known_failures ELSE failures END >= {share})"
        )
        .update()
        .await?;

        Ok(marked > 0)
    }

    /// The attempt succeeded, which clears what its own kind of browser had
    /// failed: the owner signing in mustn't hand whoever is guessing
    /// elsewhere their guesses back. The whole row goes when nothing else is
    /// on it, so the table only holds authenticators someone is failing at.
    pub(super) async fn succeeded(limit: &Consecutive) -> laravel::Result<()> {
        if limit.failures() == 0 {
            return Ok(());
        }

        let (kind, id) = limit.owner();
        let (authenticator, known) = (&limit.authenticator, limit.known());

        let deleted = db::query!(
            "DELETE FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND authenticator = {authenticator}
                AND CASE WHEN {known} = 1 THEN failures ELSE known_failures END = 0
                AND locked_at IS NULL AND known_locked_at IS NULL"
        )
        .delete()
        .await?;

        if deleted == 0 {
            let now = crate::time::now();

            db::query!(
                "UPDATE keyring_failure_counts
                SET failures = CASE WHEN {known} = 1 THEN failures ELSE 0 END,
                    known_failures = CASE WHEN {known} = 1 THEN 0 ELSE known_failures END,
                    updated_at = {now}
                WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                    AND authenticator = {authenticator}"
            )
            .update()
            .await?;
        }

        Ok(())
    }

    /// Give back a count taken for an attempt that neither failed nor
    /// succeeded.
    pub(super) async fn release(limit: &mut Consecutive) -> laravel::Result<()> {
        if !limit.reserved {
            return Ok(());
        }

        let (kind, id) = limit.owner();
        let (authenticator, known) = (&limit.authenticator, limit.known());

        db::query!(
            "UPDATE keyring_failure_counts
            SET failures = failures - CASE WHEN {known} = 1 THEN 0 ELSE 1 END,
                known_failures = known_failures - CASE WHEN {known} = 1 THEN 1 ELSE 0 END
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND authenticator = {authenticator}
                AND CASE WHEN {known} = 1 THEN known_failures ELSE failures END > 0"
        )
        .update()
        .await?;

        limit.reserved = false;

        Ok(())
    }

    /// Count a failure that wasn't counted going in. The first of a run
    /// starts the row, and of two at once the second finds the first's and
    /// adds to it. Nobody's name has no row to start.
    async fn count(limit: &Consecutive) -> laravel::Result<()> {
        let Some(account) = limit.account.as_ref().filter(|_| limit.count.is_none()) else {
            increment(limit).await?;

            return Ok(());
        };

        let row = laravel::str::ulid().to_string().to_lowercase();
        let (kind, id, factor, authenticator, now) = (
            &account.kind,
            account.id,
            &limit.factor,
            &limit.authenticator,
            crate::time::now(),
        );
        let (failures, known_failures) = if limit.known { (0, 1) } else { (1, 0) };

        let inserted = db::query!(
            "INSERT INTO keyring_failure_counts
                (id, authenticatable_type, authenticatable_id, factor, authenticator,
                    failures, known_failures, created_at, updated_at)
            VALUES ({row}, {kind}, {id}, {factor}, {authenticator}, {failures}, {known_failures},
                {now}, {now})"
        )
        .insert()
        .await;

        match inserted {
            Ok(_) => Ok(()),
            Err(error) if db::is_unique_violation(&error) => {
                increment(limit).await?;

                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Add a failure, if there's one left to make.
    async fn increment(limit: &Consecutive) -> laravel::Result<bool> {
        let (kind, id) = limit.owner();
        let (authenticator, cap, share, known, now) = (
            &limit.authenticator,
            limit.cap(),
            limit.share(),
            limit.known(),
            crate::time::now(),
        );

        let updated = db::query!(
            "UPDATE keyring_failure_counts
            SET failures = failures + CASE WHEN {known} = 1 THEN 0 ELSE 1 END,
                known_failures = known_failures + CASE WHEN {known} = 1 THEN 1 ELSE 0 END,
                updated_at = {now}
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND authenticator = {authenticator}
                AND CASE WHEN {known} = 1 THEN known_locked_at ELSE locked_at END IS NULL
                AND failures + known_failures < {cap}
                AND CASE WHEN {known} = 1 THEN known_failures ELSE failures END < {share}"
        )
        .update()
        .await?;

        Ok(updated > 0)
    }

    async fn exists(limit: &Consecutive) -> laravel::Result<bool> {
        let (kind, id) = limit.owner();
        let authenticator = &limit.authenticator;

        Ok(db::query!(
            "SELECT 1 FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND authenticator = {authenticator}"
        )
        .select_one()
        .await?
        .is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyringConfig;

    fn keys(limits: &[Limit]) -> Vec<(&str, bool)> {
        limits
            .iter()
            .map(|limit| (limit.key.as_str(), limit.quiet))
            .collect()
    }

    #[test]
    fn a_name_with_an_account_counts_against_the_address_the_name_and_the_account() {
        let settings = KeyringConfig::default().limits;
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        let limits = limits_for(
            &settings,
            "taylor@example.com",
            "127.0.0.1".parse().unwrap(),
            Some(&account),
            false,
            "",
        );

        assert_eq!(
            keys(&limits),
            [
                ("password|ip|127.0.0.1", false),
                ("password|account|typed:taylor@example.com", false),
                ("password|consecutive|typed:taylor@example.com", false),
                ("password|account|user:App\\Models\\User:7|cleared|", true),
                ("password|consecutive", true),
            ]
        );
        assert!(limits.iter().all(|limit| !limit.unowned));
    }

    #[test]
    fn a_name_nobody_has_counts_under_the_name_and_stands_in_for_an_account() {
        let settings = KeyringConfig::default().limits;

        let limits = limits_for(
            &settings,
            "nobody@example.com",
            "127.0.0.1".parse().unwrap(),
            None,
            false,
            "",
        );

        assert_eq!(
            limits[3].key,
            "password|account|name:nobody@example.com|cleared|"
        );
        assert!(limits[3].unowned && limits[4].unowned);
    }

    #[test]
    fn without_a_cap_or_a_hold_nothing_counts_failures_in_a_row() {
        let mut settings = KeyringConfig::default().limits;
        settings.consecutive = None;
        settings.per_ip = None;

        let limits = limits_for(
            &settings,
            "a@b.test",
            "127.0.0.1".parse().unwrap(),
            None,
            false,
            "",
        );

        assert_eq!(limits.len(), 2);
    }

    #[test]
    fn a_second_factor_counts_against_the_address_the_account_and_its_authenticator() {
        let mut settings = KeyringConfig::default().limits;
        settings.lock_after = Some(3);
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        let limits = challenge_limits(
            &settings,
            &Factor::Totp,
            "127.0.0.1".parse().unwrap(),
            &account,
            Some("01jabc"),
            false,
            "",
        );

        assert_eq!(
            keys(&limits),
            [
                ("totp|ip|127.0.0.1", false),
                ("totp|account|user:App\\Models\\User:7", false),
                ("totp|consecutive", false),
            ]
        );
        // Only a factor that can start a sign in is held.
        assert!(limits.iter().all(|limit| limit.hold_after.is_none()));
        assert!(matches!(
            &limits[2].kind,
            Kind::Consecutive(consecutive) if consecutive.factor == "totp" && consecutive.authenticator == "01jabc"
        ));
    }

    #[test]
    fn a_known_browsers_answers_count_under_the_known_kind() {
        let settings = KeyringConfig::default().limits;
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        let limits = challenge_limits(
            &settings,
            &Factor::Totp,
            "127.0.0.1".parse().unwrap(),
            &account,
            Some("01jabc"),
            true,
            "",
        );

        assert_eq!(
            keys(&limits),
            [
                ("totp|ip|127.0.0.1|account|user:App\\Models\\User:7", false),
                ("totp|account-known|user:App\\Models\\User:7", false),
                ("totp|consecutive|known", false),
            ]
        );
    }

    #[test]
    fn an_answer_aimed_at_no_authenticator_counts_no_failure_in_a_row() {
        let settings = KeyringConfig::default().limits;
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        let limits = challenge_limits(
            &settings,
            &Factor::Totp,
            "127.0.0.1".parse().unwrap(),
            &account,
            None,
            false,
            "",
        );

        assert_eq!(limits.len(), 2);
    }

    #[test]
    fn a_known_browser_counts_apart_from_everyone_else() {
        let settings = KeyringConfig::default().limits;
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        let limits = limits_for(
            &settings,
            "taylor@example.com",
            "127.0.0.1".parse().unwrap(),
            Some(&account),
            true,
            "",
        );

        assert_eq!(
            keys(&limits),
            [
                (
                    "password|ip|127.0.0.1|account|user:App\\Models\\User:7",
                    false
                ),
                ("password|account-known|typed:taylor@example.com", false),
                ("password|consecutive-known|typed:taylor@example.com", false),
                (
                    "password|account-known|user:App\\Models\\User:7|cleared|",
                    true
                ),
                ("password|consecutive|known", true),
            ]
        );
        assert!(matches!(
            &limits[4].kind,
            Kind::Consecutive(consecutive) if consecutive.known && consecutive.share == Some(100)
        ));
    }

    #[test]
    fn a_stranger_may_only_make_part_of_the_failures_in_a_row() {
        let settings = KeyringConfig::default().limits;
        let account = Account {
            id: 7,
            kind: "App\\Models\\User".into(),
            session_kind: "sqlite:users".into(),
        };

        let limits = limits_for(
            &settings,
            "taylor@example.com",
            "127.0.0.1".parse().unwrap(),
            Some(&account),
            false,
            "",
        );

        assert!(matches!(
            &limits[4].kind,
            Kind::Consecutive(consecutive) if !consecutive.known && consecutive.share == Some(80)
        ));
        // A name nobody has has no browsers to know.
        let limits = limits_for(
            &settings,
            "nobody@example.com",
            "127.0.0.1".parse().unwrap(),
            None,
            true,
            "",
        );
        assert_eq!(limits[0].key, "password|ip|127.0.0.1");
    }

    #[test]
    fn each_lock_is_twice_the_last_up_to_the_longest() {
        let (minute, day) = (Duration::from_secs(60), Duration::from_secs(86_400));

        assert_eq!(lock_length(minute, 1, day), minute);
        assert_eq!(lock_length(minute, 2, day), minute * 2);
        assert_eq!(lock_length(minute, 5, day), minute * 16);
        assert_eq!(lock_length(minute, 40, day), day);
        assert_eq!(lock_length(minute, u64::MAX, day), day);
    }

    #[test]
    fn keys_are_a_short_prefix_and_a_hash() {
        assert_eq!(
            key("password|ip|127.0.0.1"),
            format!(
                "keyring:{}",
                hex::encode(Sha1::digest(b"password|ip|127.0.0.1"))
            )
        );
        assert!(lock("x").ends_with(":locked"));
    }
}
