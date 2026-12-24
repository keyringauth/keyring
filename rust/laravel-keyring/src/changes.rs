//! Adding, changing and removing a user's authenticators, and the rules that
//! keep what's left usable, as the PHP package's `AuthenticatorChanges`
//! has them. While an account is frozen (see [`frozen`]), whoever got into
//! a session can't add a sign-in method of their own and then take away
//! the owner's; [`skips`] lets the owner make one change anyway with a key
//! they've had for a while.

pub(crate) mod skips;

use std::future::Future;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::login::authenticators::{self, Authenticator};
use crate::login::keyring::{self, ADDED_WITHOUT_PASSWORD};
use crate::login::{Factor, Proof, RecoveryCodes, unix_now};
use crate::sessions;
use crate::user::IntegerId;

/// Why the account's established sign-in methods and recovery codes can't be
/// removed, replaced or renamed just now, and until when: the PHP package's
/// `Freeze`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Freeze {
    /// `new-authenticator` or `recent-change`, as `FreezeReason` names them.
    pub reason: &'static str,
    /// When it lifts, in seconds since the epoch.
    pub until: i64,
}

impl Freeze {
    /// What the user is told, with how long is left, rounded up, so it never
    /// says the wait is shorter than it is.
    pub fn message(&self) -> String {
        let left = human(self.until - unix_now());

        if self.reason == "new-authenticator" {
            format!(
                "A sign-in method was added recently. To keep your account safe, your other \
                 sign-in methods and your recovery codes can't be removed, replaced or renamed for \
                 another {left}. The new one can still be removed."
            )
        } else {
            format!(
                "A sign-in method or your recovery codes were removed or replaced recently. To \
                 keep your account safe, your other sign-in methods and recovery codes can't be \
                 removed, replaced or renamed for another {left}."
            )
        }
    }
}

/// A span as Carbon's `diffForHumans()` gives it with one part, rounded up:
/// "1 week", "6 days", "23 hours".
fn human(seconds: i64) -> String {
    const UNITS: [(i64, &str); 7] = [
        (365 * 24 * 60 * 60, "year"),
        (30 * 24 * 60 * 60, "month"),
        (7 * 24 * 60 * 60, "week"),
        (24 * 60 * 60, "day"),
        (60 * 60, "hour"),
        (60, "minute"),
        (1, "second"),
    ];

    let seconds = seconds.max(1);
    let mut index = UNITS
        .iter()
        .position(|(size, _)| seconds >= *size)
        .unwrap_or(UNITS.len() - 1);
    let mut count = (seconds + UNITS[index].0 - 1) / UNITS[index].0;

    // Rounding up can make a whole one of the unit above: 7 days is a week.
    // That unit is rounded up from the wait itself, as Carbon's CEIL does,
    // never from a count already rounded.
    while index > 0 && count * UNITS[index].0 >= UNITS[index - 1].0 {
        index -= 1;
        count = (seconds + UNITS[index].0 - 1) / UNITS[index].0;
    }

    let unit = UNITS[index].1;

    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

/// A change that was refused.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The account is frozen: a `422` on `authenticator` (or `password`)
    /// with the freeze and whether a freeze-skip proof is allowed.
    Frozen(Freeze, bool),
    /// Anything else, such as a validation error, as it's answered.
    Error(laravel::Error),
    /// Saved, and then something failed, such as a listener of the
    /// application's: the failure, with what was saved.
    AfterSaved(Box<Authenticator>, laravel::Error),
}

impl From<laravel::Error> for Refused {
    fn from(error: laravel::Error) -> Self {
        Self::Error(error)
    }
}

/// A `422` with one message on one field.
pub(crate) fn invalid(field: &str, message: &str) -> laravel::Error {
    InvalidInput::new().with(field, message).into()
}

/// The same, for a refusal Keyring decided, whose JSON also says why.
pub(crate) fn invalid_because(
    reason: crate::http::RefusalReason,
    field: &str,
    message: &str,
) -> laravel::Error {
    crate::http::refusal_because(reason, 422, InvalidInput::new().with(field, message))
}

/// The password, typed for adding a first second factor, wasn't given or
/// didn't stand: the PHP package's `PasswordRequired`.
pub(crate) const PASSWORD_TO_ADD: &str = "Enter your password to add this sign-in method.";
pub(crate) const PASSWORD_TO_REMOVE: &str =
    "Enter your password to remove your last second factor.";
pub(crate) const LAST_FACTOR: &str =
    "You need to keep at least one way to sign in that meets your account's security requirements.";

/// Run one change to the user's sign-in methods at a time, as the PHP
/// package's `RowLock::hold($user)`: the lock on the user that changes to
/// their sessions and their password take too, so two can't each find the
/// account unfrozen, or each count on the other's authenticator still being
/// there, and a password set meanwhile can't come between.
///
/// The change also runs in a transaction on the default connection that
/// locks the user's row `FOR UPDATE`, in the table `session_user_type`
/// names, as the PHP package's row lock does, so one made on the PHP side
/// can't come between either. The row is waited for 5 seconds at most, and
/// past that the change fails without running. On SQLite, or when that
/// table isn't there, the change runs without it
/// ([`sessions::holding_user_row`]).
pub(crate) async fn holding<T, F, Fut>(account: &Account, change: F) -> laravel::Result<T>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = laravel::Result<T>>,
{
    sessions::holding(account, || {
        sessions::holding_user_row(account, async move { change().await })
    })
    .await
}

/// Note when the account's password was set, as the PHP package's
/// `datePassword()`: now, for one set from a session without typing the one
/// before it, which isn't established until it's had `established_after`; or
/// nothing, once a reset proves whoever chose it has the address. With
/// `is_lost`, the password it replaced counted on the account, so `changed_at`
/// moves to `now` too.
pub(crate) async fn date_password(
    account: &Account,
    set_now: bool,
    is_lost: bool,
) -> laravel::Result<()> {
    let (kind, id, now) = (&account.kind, account.id, crate::time::now());

    if !set_now {
        db::query!(
            "UPDATE keyring_sign_in_changes SET password_set_at = NULL, updated_at = {now}
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .update()
        .await?;

        return Ok(());
    }

    let existing = db::query!(
        "SELECT id FROM keyring_sign_in_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .scalar::<String>()
    .await?;

    if let Some(row) = existing {
        if is_lost {
            db::query!(
                "UPDATE keyring_sign_in_changes
                SET password_set_at = {now}, changed_at = {now}, updated_at = {now}
                WHERE id = {row}"
            )
            .update()
            .await?;
        } else {
            db::query!(
                "UPDATE keyring_sign_in_changes SET password_set_at = {now}, updated_at = {now}
                WHERE id = {row}"
            )
            .update()
            .await?;
        }
    } else {
        let row = laravel::str::ulid().to_string().to_lowercase();
        let changed = is_lost.then_some(now);

        db::query!(
            "INSERT INTO keyring_sign_in_changes
                (id, authenticatable_type, authenticatable_id, changed_at, password_set_at,
                    created_at, updated_at)
            VALUES ({row}, {kind}, {id}, {changed}, {now}, {now}, {now})"
        )
        .insert()
        .await?;
    }

    Ok(())
}

/// The user's authenticators as they are now, the password among them.
pub(crate) async fn load<U>(user: &U, config: &KeyringConfig) -> laravel::Result<Vec<Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    authenticators::load(
        config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await
}

/// The user's unconfirmed authenticators, which only a forced removal takes.
async fn load_unconfirmed<U>(
    user: &U,
    config: &KeyringConfig,
) -> laravel::Result<Vec<Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    authenticators::load_unconfirmed(config, user.auth_id().to_i64()?).await
}

/// When the account last lost something it counted on, from
/// `keyring_sign_in_changes`.
pub(crate) async fn changed_at(account: &Account) -> laravel::Result<Option<i64>> {
    let (kind, id) = (&account.kind, account.id);

    Ok(db::query!(
        "SELECT changed_at FROM keyring_sign_in_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .scalar::<Option<laravel::time::Timestamp>>()
    .await?
    .flatten()
    .map(laravel::time::Timestamp::as_second))
}

/// Why the account is frozen, and until when, or `None` when it isn't, as
/// the PHP package's `AuthenticatorChanges::frozen()`: for
/// `established_after` after a factor that isn't established yet was
/// added, and after one it counted on was removed or replaced. The later of
/// the two stands.
pub(crate) async fn frozen(
    account: &Account,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> laravel::Result<Option<Freeze>> {
    let after =
        i64::try_from(config.authenticator_changes.established_after.as_secs()).unwrap_or(i64::MAX);
    let now = unix_now();

    let added = authenticators
        .iter()
        .filter(|authenticator| {
            authenticator.factor != Factor::Recovery
                && !keyring::is_established(authenticator, config)
        })
        .filter_map(|authenticator| authenticator.created_at)
        .max();
    let changed = changed_at(account).await?;

    Ok([
        added.map(|added| Freeze {
            reason: "new-authenticator",
            until: added.saturating_add(after),
        }),
        changed.map(|changed| Freeze {
            reason: "recent-change",
            until: changed.saturating_add(after),
        }),
    ]
    .into_iter()
    .flatten()
    .filter(|freeze| freeze.until > now)
    .max_by_key(|freeze| freeze.until))
}

/// Whether losing these takes something the account counts on, refused
/// while it's frozen unless `ignore_freeze` says otherwise, or `proved`
/// when the change doesn't leave the account resting on something new.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_may_lose(
    account: &Account,
    authenticators: &[Authenticator],
    changed_at: Option<i64>,
    lost: &[&Authenticator],
    ignore_freeze: bool,
    proved: bool,
    rests_on_new: impl FnOnce() -> bool,
    config: &KeyringConfig,
) -> laravel::Result<Result<bool, (Freeze, bool)>> {
    let destructive = lost.iter().any(|authenticator| {
        matches!(authenticator.factor, Factor::Other(_))
            || keyring::counts_on(authenticator, authenticators, changed_at, config)
    });

    if destructive
        && !ignore_freeze
        && let Some(freeze) = frozen(account, authenticators, config).await?
    {
        let provable = !rests_on_new();

        if !proved || !provable {
            return Ok(Err((freeze, provable)));
        }
    }

    Ok(Ok(destructive))
}

/// Start the freeze over: the account just lost something it counted on.
pub(crate) async fn record_change(account: &Account) -> laravel::Result<()> {
    let (kind, id, now) = (&account.kind, account.id, crate::time::now());

    let existing = db::query!(
        "SELECT id FROM keyring_sign_in_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .scalar::<String>()
    .await?;

    if let Some(row) = existing {
        db::query!(
            "UPDATE keyring_sign_in_changes SET changed_at = {now}, updated_at = {now}
            WHERE id = {row}"
        )
        .update()
        .await?;
    } else {
        let row = laravel::str::ulid().to_string().to_lowercase();

        db::query!(
            "INSERT INTO keyring_sign_in_changes
                (id, authenticatable_type, authenticatable_id, changed_at, created_at, updated_at)
            VALUES ({row}, {kind}, {id}, {now}, {now}, {now})"
        )
        .insert()
        .await?;
    }

    Ok(())
}

/// Whether the factor is one of its own, rather than recovery codes or a
/// step like an emailed code: what adding one takes the password for, and
/// what comes with recovery codes.
fn is_factor(factor: &Factor) -> bool {
    *factor != Factor::Recovery && Proof::new(factor.clone()).authenticates()
}

/// Whether adding it is guarded as adding a factor is, as the PHP package's
/// `addsLikeAFactor()`: it's a factor, or a step to an address of its own,
/// which whoever adds it chooses ([`Factor::brings_its_own_address`]).
fn adds_like_a_factor(factor: &Factor) -> bool {
    is_factor(factor) || factor.brings_its_own_address()
}

/// Whether adding the factor takes the user's password, typed for it, as
/// the PHP package's `needsPassword()`: it's a factor of its own, or a step
/// to an address of its own such as a text message, and the account has an
/// established password and no established second factor. A session alone
/// could otherwise give a password-only account a second factor its owner
/// doesn't have, or a step whose codes go to someone else.
pub(crate) fn needs_password(
    authenticators: &[Authenticator],
    factor: &Factor,
    config: &KeyringConfig,
) -> bool {
    adds_like_a_factor(factor) && keyring::adds_factors_with_password(authenticators, config)
}

/// Refuse to start adding a factor that would replace something the
/// account counts on while it's frozen, such as new recovery codes, so the
/// user isn't shown codes that can't be saved. [`add`] checks again.
pub(crate) async fn ensure_may_add(
    account: &Account,
    authenticators: &[Authenticator],
    factor: &Factor,
    config: &KeyringConfig,
) -> laravel::Result<Option<Freeze>> {
    let changed = changed_at(account).await?;

    if factor.multiple()
        || !authenticators.iter().any(|authenticator| {
            &authenticator.factor == factor
                && keyring::counts_on(authenticator, authenticators, changed, config)
        })
    {
        return Ok(None);
    }

    frozen(account, authenticators, config).await
}

/// A new authenticator, as an enrollment confirmed it, to be saved.
#[derive(Clone)]
pub(crate) struct Adding {
    pub factor: Factor,
    pub name: String,
    /// The secret, in plain text: it's encrypted as it's stored.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    pub credential_id: Option<String>,
    pub public_key: Option<String>,
    pub sign_count: i64,
    pub aaguid: Option<String>,
    pub attestation: Option<String>,
    pub transports: Vec<String>,
}

// By hand, so the secret never reaches a log through `{:?}`.
impl std::fmt::Debug for Adding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Adding")
            .field("factor", &self.factor)
            .field("name", &self.name)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("credential_id", &self.credential_id)
            .finish_non_exhaustive()
    }
}

impl Adding {
    pub fn new(factor: Factor, name: impl Into<String>) -> Self {
        Self {
            factor,
            name: name.into(),
            secret: None,
            meta: Map::new(),
            credential_id: None,
            public_key: None,
            sign_count: 0,
            aaguid: None,
            attestation: None,
            transports: Vec::new(),
        }
    }
}

/// What [`add`] saved.
#[derive(Debug)]
pub(crate) struct Added {
    pub authenticator: Authenticator,
    /// Recovery codes made with it, to show once.
    pub recovery_codes: Option<Vec<String>>,
}

/// Save a newly confirmed authenticator, as the PHP package's
/// `AuthenticatorChanges::add()`. A factor that allows one per user
/// replaces the old one, the first sign-in method becomes the default, and
/// the first extra factor comes with recovery codes (as does one added once
/// they've run out).
///
/// Replacing recovery codes or a factor the account has had for a while is
/// refused while the account is frozen, unless `ignore_freeze` says
/// otherwise, and freezes it in turn. A factor added to an account with no
/// established second factor needs the password, typed for this enrollment
/// (`password_confirmed`); one saved without it is marked
/// ([`ADDED_WITHOUT_PASSWORD`]).
///
/// With the session it came in, the session has to still be signed in when
/// it's saved.
#[expect(
    clippy::too_many_arguments,
    reason = "add()'s arguments, including ignore_freeze and proved"
)]
pub(crate) async fn add<U>(
    user: &U,
    adding: Adding,
    session: Option<&Session>,
    ignore_freeze: bool,
    proved: bool,
    password_confirmed: bool,
    config: &KeyringConfig,
    encrypter: &laravel::crypt::Encrypter,
) -> Result<Added, Refused>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    add_checked(
        user,
        adding,
        session,
        ignore_freeze,
        proved,
        password_confirmed,
        config,
        encrypter,
        || async { Ok(()) },
    )
    .await
}

/// [`add`], with `check` run first under the lock. An error from it
/// refuses the change before anything is written.
#[expect(
    clippy::too_many_arguments,
    reason = "add()'s arguments, and the check"
)]
pub(crate) async fn add_checked<U, C, Checked>(
    user: &U,
    adding: Adding,
    session: Option<&Session>,
    ignore_freeze: bool,
    proved: bool,
    password_confirmed: bool,
    config: &KeyringConfig,
    encrypter: &laravel::crypt::Encrypter,
    check: C,
) -> Result<Added, Refused>
where
    U: Authenticatable,
    U::Id: IntegerId,
    C: FnOnce() -> Checked,
    Checked: Future<Output = laravel::Result<()>>,
{
    let account = Account::of(user, config)?;
    let factor = adding.factor.clone();
    let is_recovery = factor == Factor::Recovery;

    let saved = holding(&account, || async {
        if let Some(session) = session {
            ensure_signed_in(session, &account).await?;
        }
        check().await?;

        // A refusal comes before anything is written, so the transaction
        // commits nothing then. A failure while writing rolls it all back.
        db::transaction(async |_| {
            save_adding(
                user,
                &account,
                &adding,
                ignore_freeze,
                proved,
                password_confirmed,
                config,
                encrypter,
            )
            .await
        })
        .await
    })
    .await;

    let (authenticator, recovery_set, recovery_codes) = match saved {
        Ok(Ok(saved)) => saved,
        Ok(Err(Refused::Frozen(freeze, provable))) => {
            refuse_enrollment(user, &factor, "frozen").await?;

            return Err(Refused::Frozen(freeze, provable));
        }
        Ok(Err(Refused::Error(error))) => {
            if error
                .downcast_ref::<InvalidInput>()
                .is_some_and(|invalid| invalid.errors().contains_key("password"))
            {
                refuse_enrollment(user, &factor, "password").await?;
            }

            return Err(Refused::Error(error));
        }
        Ok(Err(refused)) => return Err(refused),
        Err(error) => return Err(Refused::Error(error)),
    };

    // Saved, and then a listener of the application's may fail: the failure
    // is returned with what was saved, so the caller can still see to what
    // follows a new sign-in method.
    let announced = async {
        if is_recovery {
            events::dispatch(events::RecoveryCodesGenerated {
                user: user.clone(),
                authenticator: events::Authenticator::from(&authenticator),
            })
            .await?;
        } else {
            events::dispatch(events::AuthenticatorAdded {
                user: user.clone(),
                authenticator: events::Authenticator::from(&authenticator),
            })
            .await?;
        }

        if let Some(set) = &recovery_set {
            events::dispatch(events::RecoveryCodesGenerated {
                user: user.clone(),
                authenticator: events::Authenticator::from(set),
            })
            .await?;
        }

        laravel::Result::Ok(())
    }
    .await;

    if let Err(error) = announced {
        return Err(Refused::AfterSaved(Box::new(authenticator), error));
    }

    Ok(Added {
        authenticator,
        recovery_codes,
    })
}

/// [`add`]'s writes, under its lock and in one transaction. A refusal is
/// `Ok(Err(..))`, decided before anything is written.
#[expect(
    clippy::too_many_arguments,
    reason = "save_adding carries add()'s options"
)]
async fn save_adding<U>(
    user: &U,
    account: &Account,
    adding: &Adding,
    ignore_freeze: bool,
    proved: bool,
    password_confirmed: bool,
    config: &KeyringConfig,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<Result<(Authenticator, Option<Authenticator>, Option<Vec<String>>), Refused>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let factor = &adding.factor;
    let is_recovery = *factor == Factor::Recovery;
    let all = load(user, config).await?;
    let changed = changed_at(account).await?;

    // Checked again here, where no other change can come between: a factor
    // that was established when the enrollment began may have gone since.
    if !password_confirmed && needs_password(&all, factor, config) {
        return Ok(Err(invalid("password", PASSWORD_TO_ADD).into()));
    }

    // Only while the application has recovery codes, decided under the lock so
    // two concurrent enrollments cannot overwrite each other's generated set.
    let recovery = match &config.factors.recovery_codes {
        Some(settings)
            if !is_recovery
                && factor.answers_challenges()
                && is_factor(factor)
                && !keyring::has_recovery_codes(&all) =>
        {
            Some(RecoveryCodes::generate_count(settings.count, encrypter)?)
        }
        _ => None,
    };

    let replaced: Vec<&Authenticator> = if factor.multiple() {
        Vec::new()
    } else {
        all.iter()
            .filter(|authenticator| &authenticator.factor == factor)
            .collect()
    };
    let mut lost = replaced.clone();
    if recovery.is_some() {
        lost.extend(
            all.iter()
                .filter(|authenticator| authenticator.factor == Factor::Recovery),
        );
    }
    let replaced_owned: Vec<Authenticator> = replaced.iter().map(|a| (*a).clone()).collect();

    let destructive = match ensure_may_lose(
        account,
        &all,
        changed,
        &lost,
        ignore_freeze,
        proved,
        || {
            !is_recovery
                && keyring::would_rest_on_new(
                    &all,
                    &keyring::without(&all, &replaced_owned),
                    changed,
                    true,
                    config,
                )
        },
        config,
    )
    .await?
    {
        Ok(destructive) => {
            destructive
                && !is_recovery
                && !keyring::rests_on_what_it_began_with(&all, changed, &replaced_owned, config)
        }
        Err((freeze, provable)) => return Ok(Err(Refused::Frozen(freeze, provable))),
    };

    delete(account, &replaced).await?;

    // New recovery codes are upkeep, not a change of sign-in method. Any
    // other new one may be asked for at sign in, so browsers that signed in
    // without it stop counting as known for the rate limits, and get no
    // codes of their own, until they sign in again, as the PHP package's
    // `add()`. Devices stay trusted unless something was replaced.
    if !is_recovery && !replaced.is_empty() {
        crate::devices::distrust(account, None).await?;
    } else if !is_recovery {
        crate::login::throttle::forget_browsers(account).await?;
    }

    let mut meta = adding.meta.clone();
    if !password_confirmed && adds_like_a_factor(factor) {
        meta.insert(ADDED_WITHOUT_PASSWORD.to_owned(), Value::Bool(true));
    }

    let mut has_default = all.iter().any(|authenticator| {
        !replaced.iter().any(|old| old.id == authenticator.id)
            && (authenticator.is_default
                || (!authenticator.is_virtual() && authenticator.factor.answers_challenges()))
    });
    if !has_default && !is_recovery && factor.answers_challenges() {
        let (kind, id, yes) = (&account.kind, account.id, true);
        let stored_defaults = db::query!(
            "SELECT id FROM keyring_authenticators
             WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND is_default = {yes}"
        )
        .select()
        .await?;
        for row in &stored_defaults {
            let row_id: String = row.try_get("id")?;
            if !replaced.iter().any(|old| old.id == row_id) {
                has_default = true;
                break;
            }
        }
    }
    let default = !is_recovery && factor.answers_challenges() && !has_default;

    let saved = insert(
        account,
        &Adding {
            meta,
            ..adding.clone()
        },
        default,
    )
    .await?;

    let (set, codes) = match recovery {
        Some(set) => {
            let old: Vec<&Authenticator> = all
                .iter()
                .filter(|authenticator| authenticator.factor == Factor::Recovery)
                .collect();
            delete(account, &old).await?;

            let stored = insert(
                account,
                &Adding {
                    secret: Some(set.secret.clone()),
                    ..Adding::new(Factor::Recovery, "Recovery codes")
                },
                false,
            )
            .await?;

            (Some(stored), Some(set.codes))
        }
        None => (None, None),
    };

    if destructive {
        record_change(account).await?;
    }

    Ok(Ok((saved, set, codes)))
}

/// Store an authenticator, confirmed now.
async fn insert(
    account: &Account,
    adding: &Adding,
    default: bool,
) -> laravel::Result<Authenticator> {
    let id = laravel::str::ulid().to_string().to_lowercase();
    let now = crate::time::now();
    let (kind, user) = (&account.kind, account.id);
    let factor = adding.factor.key();
    let name = &adding.name;
    let secret = adding
        .secret
        .as_deref()
        .map(laravel::crypt::encrypt_string)
        .transpose()?;
    let meta = (!adding.meta.is_empty()).then(|| Value::Object(adding.meta.clone()));
    let transports = (!adding.transports.is_empty()).then(|| json!(adding.transports));
    // A UUID column on PostgreSQL, text elsewhere: bound as a UUID, which
    // Laravel for Rust writes as the column takes it.
    let aaguid: Option<laravel::str::Uuid> = adding
        .aaguid
        .as_deref()
        .and_then(|aaguid| laravel::str::Uuid::parse_str(aaguid).ok());
    let (credential_id, public_key, sign_count, attestation) = (
        &adding.credential_id,
        &adding.public_key,
        adding.sign_count,
        &adding.attestation,
    );

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, credential_id,
                public_key, sign_count, aaguid, attestation, transports, meta, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({id}, {kind}, {user}, {factor}, {name}, {secret}, {credential_id}, {public_key},
            {sign_count}, {aaguid}, {attestation}, {transports}, {meta}, {default}, {now}, {now},
            {now})"
    )
    .insert()
    .await?;

    Ok(Authenticator {
        id,
        factor: adding.factor.clone(),
        name: adding.name.clone(),
        is_default: default,
        secret: adding.secret.clone(),
        meta: adding.meta.clone(),
        credential_id: adding.credential_id.clone(),
        transports: adding.transports.clone(),
        created_at: Some(unix_now()),
        last_used_at: None,
        attestation: adding.attestation.clone(),
    })
}

/// Take authenticators off the account, with the failures in a row counted
/// against them, as the PHP package's model does when one is deleted.
pub(crate) async fn delete(
    account: &Account,
    authenticators: &[&Authenticator],
) -> laravel::Result<()> {
    let ids: Vec<&str> = authenticators
        .iter()
        .filter(|authenticator| !authenticator.is_virtual())
        .map(|authenticator| authenticator.id.as_str())
        .collect();

    if ids.is_empty() {
        return Ok(());
    }

    let (kind, user) = (&account.kind, account.id);

    db::query!(
        "DELETE FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {user} AND id IN ({...ids})"
    )
    .delete()
    .await?;

    // A link at a provider that revokes has its refresh token revoked, from
    // the queue, as the PHP package's model's `deleted` hook does.
    crate::sso::revocation::revoke(authenticators).await;

    db::query!(
        "DELETE FROM keyring_failure_counts
        WHERE authenticatable_type = {kind} AND authenticatable_id = {user}
            AND authenticator IN ({...ids})"
    )
    .delete()
    .await?;

    Ok(())
}

/// The session that asked has to still be signed in, as the PHP package's
/// `Sessions::whileSignedIn()` checks: one ended while the request ran adds
/// nothing. As there, a record that's still on (not ended, replaced or past
/// its expiry) counts: idling out is `AuthenticateSession`'s to decide,
/// before the request gets here, and a request that got this far was
/// active just now.
pub(crate) async fn ensure_signed_in(session: &Session, account: &Account) -> laravel::Result<()> {
    let Some(id) = session.get::<String>(sessions::KEY) else {
        return Ok(());
    };

    let active = sessions::find(&id).await?.is_some_and(|record| {
        record.revoked_at.is_none()
            && record.replaced_by.is_none()
            && record.expires_at > unix_now()
            && record.belongs_to(account)
    });

    if active {
        Ok(())
    } else {
        Err(laravel::abort_with(401, "Unauthenticated."))
    }
}

/// Say an enrollment was refused, and why.
pub(crate) async fn refuse_enrollment<U>(
    user: &U,
    factor: &Factor,
    reason: &str,
) -> laravel::Result<()>
where
    U: Authenticatable,
{
    events::dispatch(events::EnrollmentRefused {
        user: user.clone(),
        factor: factor.key().to_owned(),
        reason: reason.to_owned(),
    })
    .await
}

/// One of the user's authenticators, by its ID, or `None` for one that
/// isn't theirs. An unconfirmed one is theirs too, to rename or remove, as
/// the PHP package's `owned()` finds any they own.
pub(crate) async fn owned<U>(
    user: &U,
    id: &str,
    config: &KeyringConfig,
) -> laravel::Result<Option<Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let all = load(user, config).await?;

    owned_among(user, &all, id, config).await
}

/// The user's authenticator with this ID among `all`, their confirmed ones,
/// or else among their unconfirmed ones.
async fn owned_among<U>(
    user: &U,
    all: &[Authenticator],
    id: &str,
    config: &KeyringConfig,
) -> laravel::Result<Option<Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let found = all.iter().find(|authenticator| {
        !authenticator.is_virtual()
            && !matches!(authenticator.factor, Factor::Other(_))
            && authenticator.id == id
    });

    if let Some(found) = found {
        return Ok(Some(found.clone()));
    }

    Ok(load_unconfirmed(user, config)
        .await?
        .into_iter()
        .find(|authenticator| {
            !matches!(authenticator.factor, Factor::Other(_)) && authenticator.id == id
        }))
}

/// One of the user's authenticators, as the PHP package's `find()`: asking
/// for any other is a `404`, and goes on record.
pub(crate) async fn find<U>(
    user: &U,
    id: &str,
    config: &KeyringConfig,
) -> laravel::Result<Authenticator>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    match owned(user, id, config).await? {
        Some(authenticator) => Ok(authenticator),
        None => Err(refuse_access(user, id).await),
    }
}

/// An authenticator that isn't the user's: the `404` a missing one gets,
/// once the attempt is on record.
async fn refuse_access<U: Authenticatable>(user: &U, id: &str) -> laravel::Error {
    if let Err(error) = events::dispatch(events::AccessRefused {
        user: user.clone(),
        resource: "authenticator".to_owned(),
        id: id.to_owned(),
    })
    .await
    {
        return error;
    }

    laravel::abort(404)
}

/// Rename an authenticator, or make it (or stop it being) the default, as
/// the PHP package's `update()`. Renaming one the account counts on is
/// refused while the account is frozen, unless `ignore_freeze` says
/// otherwise: a session could give the owner's key a name that makes it
/// look like the one to remove. Choosing the default always works. The
/// authenticator is read again under the user's lock, as it is now: one
/// removed since it was loaded is a `404`.
pub(crate) async fn update<U>(
    user: &U,
    authenticator: &Authenticator,
    name: Option<String>,
    default: Option<bool>,
    ignore_freeze: bool,
    config: &KeyringConfig,
) -> Result<Authenticator, Refused>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, config)?;

    let updated = holding(&account, || async {
        let all = load(user, config).await?;

        // As it is now, under the lock: one removed since it was loaded
        // would otherwise take the default from the others and keep none.
        let Some(authenticator) = owned_among(user, &all, &authenticator.id, config).await? else {
            return Err(laravel::abort(404));
        };
        let authenticator = &authenticator;

        let changed = changed_at(&account).await?;

        if let Some(name) = &name
            && name != &authenticator.name
            && let Err((freeze, provable)) = ensure_may_lose(
                &account,
                &all,
                changed,
                &[authenticator],
                ignore_freeze,
                false,
                || false,
                config,
            )
            .await?
        {
            return Ok(Err(Refused::Frozen(freeze, provable)));
        }

        let (kind, id, row, now) = (
            &account.kind,
            account.id,
            &authenticator.id,
            crate::time::now(),
        );
        let (yes, no) = (true, false);

        db::transaction(async |_| {
            if default == Some(true) {
                db::query!(
                    "UPDATE keyring_authenticators SET is_default = {no}, updated_at = {now}
                    WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                        AND is_default = {yes} AND id != {row}"
                )
                .update()
                .await?;
            }

            if let Some(name) = &name {
                db::query!(
                    "UPDATE keyring_authenticators SET name = {name}, updated_at = {now}
                    WHERE id = {row}"
                )
                .update()
                .await?;
            }

            if let Some(default) = default {
                db::query!(
                    "UPDATE keyring_authenticators SET is_default = {default}, updated_at = {now}
                    WHERE id = {row}"
                )
                .update()
                .await?;
            }

            Ok(())
        })
        .await?;

        Ok(Ok(authenticator.clone()))
    })
    .await?;

    let authenticator = updated?;

    Ok(Authenticator {
        name: name.unwrap_or_else(|| authenticator.name.clone()),
        is_default: default.unwrap_or(authenticator.is_default),
        ..authenticator
    })
}

/// What's left once the authenticator is removed, and the recovery codes
/// that go with it: they're only useful while there's a second factor to
/// recover.
fn left_after<'a>(
    all: &'a [Authenticator],
    authenticator: &Authenticator,
) -> (Vec<Authenticator>, Vec<&'a Authenticator>) {
    let remaining: Vec<&Authenticator> = all
        .iter()
        .filter(|other| other.id != authenticator.id)
        .collect();
    let owned: Vec<Authenticator> = remaining.iter().map(|other| (*other).clone()).collect();
    let cascade: Vec<&Authenticator> = if keyring::has_factor_to_recover_or_unknown(&owned) {
        Vec::new()
    } else {
        remaining
            .into_iter()
            .filter(|other| other.factor == Factor::Recovery)
            .collect()
    };
    let left = owned
        .into_iter()
        .filter(|other| !cascade.iter().any(|gone| gone.id == other.id))
        .collect();

    (left, cascade)
}

/// Whether removing it takes the current password: the account counts on
/// its password and losing this authenticator leaves no second factor.
fn takes_password_to_lose(
    all: &[Authenticator],
    authenticator: &Authenticator,
    changed: Option<i64>,
    config: &KeyringConfig,
) -> bool {
    keyring::takes_current_password(all, changed, config)
        && keyring::has_second_factor(all, config)
        && !keyring::has_second_factor(&left_after(all, authenticator).0, config)
}

/// Remove an authenticator, unless that would leave the user unable to sign
/// in the way their policy requires, as the PHP package's `remove()`.
/// Removing the last second factor takes the password when the account
/// counts on it, which on its own has to be long enough
/// (`passwords.min_without_mfa`) when the removed factor counted. Removing
/// one the account counts on is refused while it's frozen, unless
/// `ignore_freeze` says otherwise or `proved` (when what's left wouldn't
/// rest on something new), and freezes it in turn.
#[expect(
    clippy::too_many_arguments,
    reason = "remove()'s arguments, including ignore_freeze and proved"
)]
pub(crate) async fn remove<P>(
    users: &P,
    user: &P::User,
    id: &str,
    password: Option<&str>,
    ignore_freeze: bool,
    proved: bool,
    request: &laravel::http::Request,
    config: &KeyringConfig,
) -> Result<Authenticator, Refused>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let account = Account::of(user, config)?;

    // A password given is checked before the lock, so a wrong one stays
    // counted whatever happens to the removal. One that's missing is asked
    // for once the removal is otherwise allowed. Keep the hash that passed so
    // a concurrent password change under lock forces a fresh check.
    let checked_hash = match password.filter(|password| !password.is_empty()) {
        Some(password) => {
            let all = load(user, config).await?;
            let changed = changed_at(&account).await?;

            match all.iter().find(|authenticator| {
                !authenticator.is_virtual()
                    && !matches!(authenticator.factor, Factor::Other(_))
                    && authenticator.id == id
            }) {
                Some(owned)
                    if takes_password_to_lose(&all, owned, changed, config)
                        && stands_alone(
                            user,
                            &all,
                            password,
                            keyring::counts(owned, &all, changed, config),
                            request,
                            config,
                        )
                        .await? =>
                {
                    user.auth_password().map(|hash| hash.as_str().to_owned())
                }
                _ => None,
            }
        }
        None => None,
    };

    let removed = holding(&account, || async {
        let Some(user) = users.find(&user.auth_id()).await? else {
            return Err(laravel::abort(401));
        };
        let user = &user;
        let all = load(user, config).await?;
        let changed = changed_at(&account).await?;
        // An unconfirmed one is the user's to remove too, gauged against
        // the confirmed ones.
        let Some(authenticator) = owned_among(user, &all, id, config).await? else {
            return Ok(Removal::NotOwned);
        };

        let (left, cascade) = left_after(&all, &authenticator);
        let destructive = match ensure_may_lose(
            &account,
            &all,
            changed,
            &[&authenticator],
            ignore_freeze,
            proved,
            || keyring::would_rest_on_new(&all, &left, changed, false, config),
            config,
        )
        .await?
        {
            Ok(destructive) => destructive,
            Err((freeze, provable)) => {
                return Ok(Removal::Frozen(authenticator, freeze, provable));
            }
        };

        // As the PHP package asks it, about a sign in Keyring knows
        // nothing of: no device and no risk.
        let policy = crate::policy::ask(
            user,
            &crate::policy::Attempt::unknown(crate::events::Purpose::Login),
        );

        if !keyring::can_sign_in(&left, config)
            || (!policy.if_enrolled && !keyring::can_meet(&left, &policy, config))
        {
            return Ok(Removal::LastFactor(authenticator));
        }

        // Without a password checked above against the hash still stored
        // now, removing what's now the last second factor asks for one.
        let password_still_checked = checked_hash.as_deref().is_some_and(|checked| {
            user.auth_password().is_some_and(|stored| {
                bool::from(checked.as_bytes().ct_eq(stored.as_str().as_bytes()))
            })
        });

        if !password_still_checked && takes_password_to_lose(&all, &authenticator, changed, config)
        {
            return Err(invalid("password", PASSWORD_TO_REMOVE));
        }

        let mut gone = vec![&authenticator];
        gone.extend(cascade);
        take(&account, &all, changed, &gone, destructive, config).await?;

        Ok(Removal::Removed(authenticator))
    })
    .await?;

    // Refused out here, once the lock is let go.
    match removed {
        Removal::Removed(authenticator) => {
            events::dispatch(events::AuthenticatorRemoved {
                user: user.clone(),
                authenticator: events::Authenticator::from(&authenticator),
            })
            .await?;

            Ok(authenticator)
        }
        Removal::NotOwned => Err(Refused::Error(refuse_access(user, id).await)),
        Removal::Frozen(authenticator, freeze, provable) => {
            refuse_removal(user, &authenticator, "frozen").await?;

            Err(Refused::Frozen(freeze, provable))
        }
        Removal::LastFactor(authenticator) => {
            refuse_removal(user, &authenticator, "last_factor").await?;

            Err(invalid("authenticator", LAST_FACTOR).into())
        }
    }
}

/// Take authenticators off the account, as removing one does: with their
/// failures in a row, the user's devices no longer trusted, and the freeze
/// started over when the account counted on what went (and doesn't rest on
/// what it began with). Under the account's lock, in one transaction.
async fn take(
    account: &Account,
    all: &[Authenticator],
    changed: Option<i64>,
    gone: &[&Authenticator],
    destructive: bool,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let gone_owned: Vec<Authenticator> = gone.iter().map(|a| (*a).clone()).collect();
    let record =
        destructive && !keyring::rests_on_what_it_began_with(all, changed, &gone_owned, config);

    db::transaction(async |_| {
        delete(account, gone).await?;
        crate::devices::distrust(account, None).await?;

        if record {
            record_change(account).await?;
        }

        Ok(())
    })
    .await
}

/// Remove one of the user's authenticators whatever the policy, the freeze
/// and the password would say, as the PHP package's
/// `AuthenticatorChanges::forceRemove()`, doing everything else Keyring's
/// own removal does: its failures in a row and the recovery codes that only
/// backed it up go with it, the user's devices stop being trusted, the
/// freeze starts over when it was established, and
/// [`AuthenticatorRemoved`](events::AuthenticatorRemoved) is dispatched for
/// it, once, which writes the security log and emails the user.
///
/// For your own code once it knows who it's dealing with, such as after a
/// password reset that should take away every other sign-in method: from a
/// [`PasswordReset`](events::PasswordReset) listener, or from your
/// [`ResetsUserPasswords`](crate::ResetsUserPasswords) action itself. Keyring
/// runs that action under the lock on the user, and a removal inside it runs
/// under that lock rather than waiting for it. Await it in the action's own
/// task, one at a time: removals run at once, as with `join!`, aren't kept
/// apart from each other, and one in a task the action spawns waits for the
/// lock the action holds. Inside the action, `AuthenticatorRemoved` is
/// dispatched while the reset or change still holds the lock, before it's
/// done. Never
/// for a user's say-so: Keyring's `DELETE /user/authenticators/{id}` is for
/// that.
///
/// Returns what was removed, the recovery codes that went with it included,
/// or nothing for an ID that isn't one of the user's.
///
/// # Errors
///
/// Fails when the database can't be read or written, or a listener fails.
pub async fn force_remove_authenticator<U>(
    user: &U,
    id: &str,
) -> laravel::Result<Vec<events::Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = crate::config::current();

    force_remove(user, id, &config).await
}

/// Remove every one of the user's authenticators of a factor, such as `sso`
/// for the accounts linked at identity providers, as
/// [`force_remove_authenticator`] removes each: one at a time, each under
/// the lock on its own. It may be called from the same places, the same
/// way. An empty factor is refused, as a mistake rather than every one:
/// [`force_remove_all_authenticators`] removes every one.
///
/// # Errors
///
/// Fails for an empty factor, when the database can't be read or written,
/// or a listener fails. What was removed before then stays removed.
pub async fn force_remove_authenticators<U>(
    user: &U,
    factor: &str,
) -> laravel::Result<Vec<events::Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if factor.is_empty() {
        return Err(laravel::Error::msg(
            "force_remove_authenticators() needs a factor; use force_remove_all_authenticators() to remove every one",
        ));
    }

    force_remove_each(user, Some(factor)).await
}

/// Remove every one of the user's authenticators, as
/// [`force_remove_authenticator`] removes each: one at a time, each under
/// the lock on its own. It may be called from the same places, the same
/// way.
///
/// # Errors
///
/// Fails when the database can't be read or written, or a listener fails.
/// What was removed before then stays removed.
pub async fn force_remove_all_authenticators<U>(
    user: &U,
) -> laravel::Result<Vec<events::Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    force_remove_each(user, None).await
}

/// Remove each of the user's authenticators, or each of a factor, as
/// [`force_remove_authenticator`] removes it.
async fn force_remove_each<U>(
    user: &U,
    factor: Option<&str>,
) -> laravel::Result<Vec<events::Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = crate::config::current();
    let mut chosen: Vec<Authenticator> =
        authenticators::load_all_stored(&config, user.auth_id().to_i64()?)
            .await?
            .into_iter()
            .filter(|authenticator| {
                factor.is_none_or(|factor| authenticator.factor.key() == factor)
            })
            .collect();
    // Recovery codes last, so they go with the last factor they back up, as
    // they would if the user removed it, rather than on their own.
    chosen.sort_by_key(|authenticator| authenticator.factor == Factor::Recovery);
    let ids: Vec<String> = chosen
        .into_iter()
        .map(|authenticator| authenticator.id)
        .collect();
    let mut removed = Vec::new();

    for id in ids {
        removed.extend(force_remove(user, &id, &config).await?);
    }

    Ok(removed)
}

async fn force_remove<U>(
    user: &U,
    id: &str,
    config: &KeyringConfig,
) -> laravel::Result<Vec<events::Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, config)?;

    let removed = holding(&account, || async {
        // As they're stored: a password saved since the caller loaded them
        // is one to count on too.
        let all = load(&crate::passwords::stored(user).await?, config).await?;
        // Every stored row (including unconfirmed and email-code rows while
        // emailed codes sign in), gauged against the confirmed ones.
        let stored = authenticators::load_all_stored(config, user.auth_id().to_i64()?).await?;
        let Some(authenticator) = stored.iter().find(|authenticator| authenticator.id == id) else {
            return Ok(Vec::new());
        };

        let changed = changed_at(&account).await?;

        // Ignoring the freeze, it only says whether this starts it over. One
        // of a factor the application doesn't have can't say whether it was
        // counted on, so it's taken to be, as the freeze fails closed.
        let destructive = matches!(authenticator.factor, Factor::Other(_))
            || ensure_may_lose(
                &account,
                &all,
                changed,
                &[authenticator],
                true,
                false,
                || false,
                config,
            )
            .await?
            .unwrap_or(true);
        let (_, cascade) = left_after(&all, authenticator);
        let mut gone = vec![authenticator];
        gone.extend(cascade);
        take(&account, &all, changed, &gone, destructive, config).await?;

        Ok(gone
            .into_iter()
            .map(events::Authenticator::from)
            .collect::<Vec<_>>())
    })
    .await?;

    // Announced once this removal's lock is let go, or, inside a password
    // action that holds the lock, while the action still holds it; and
    // once, as any removal is: the recovery codes that went with it go
    // unannounced, as they do when the user removes it.
    if let Some(authenticator) = removed.first() {
        events::dispatch(events::AuthenticatorRemoved {
            user: user.clone(),
            authenticator: authenticator.clone(),
        })
        .await?;
    }

    Ok(removed)
}

/// How a removal went, under the lock.
enum Removal {
    Removed(Authenticator),
    NotOwned,
    Frozen(Authenticator, Freeze, bool),
    LastFactor(Authenticator),
}

async fn refuse_removal<U: Authenticatable>(
    user: &U,
    authenticator: &Authenticator,
    reason: &str,
) -> laravel::Result<()> {
    events::dispatch(events::AuthenticatorRemovalRefused {
        user: user.clone(),
        authenticator: events::Authenticator::from(authenticator),
        reason: reason.to_owned(),
    })
    .await
}

/// The password, typed again to remove the last second factor, as the PHP
/// package's `ensurePasswordStandsAlone()`: checked under the password's
/// rate limits, and long enough to stand on its own. True once it's
/// checked, false when the user has none to sign in with.
async fn stands_alone<U>(
    user: &U,
    all: &[Authenticator],
    password: &str,
    counted: bool,
    request: &laravel::http::Request,
    config: &KeyringConfig,
) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(passwords) = all
        .iter()
        .find(|authenticator| authenticator.factor == Factor::Password)
    else {
        return Ok(false);
    };

    if !check_password(user, passwords, password, request, config).await? {
        return Err(invalid_because(
            crate::http::RefusalReason::InvalidProof,
            "password",
            PASSWORD_TO_REMOVE,
        ));
    }

    if counted {
        let min = config.passwords.min_without_mfa;

        if unicode_normalization::UnicodeNormalization::nfc(password).count() < min {
            return Err(invalid(
                "password",
                &format!(
                    "Without a second factor your password needs at least {min} characters. Change \
                     it first, then remove this."
                ),
            ));
        }
    }

    Ok(true)
}

/// Check the password under its rate limits, as a step-up would: a wrong
/// one counts as a failed password.
pub(crate) async fn check_password<U>(
    user: &U,
    passwords: &Authenticator,
    password: &str,
    request: &laravel::http::Request,
    config: &KeyringConfig,
) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let mut input = Map::new();
    input.insert("password".to_owned(), Value::String(password.to_owned()));

    Ok(crate::login::challenge::check(
        crate::login::challenge::Check {
            user,
            factor: &Factor::Password,
            candidates: std::slice::from_ref(passwords),
            input: &input,
            field: "password",
            options: None,
            request,
        },
        config,
    )
    .await?
    .is_some())
}

/// Check the password typed for adding the factor, as the PHP package's
/// `confirmPassword()`: missing or wrong, the enrollment is refused for
/// `password`.
pub(crate) async fn confirm_password<U>(
    user: &U,
    factor: &Factor,
    password: Option<&str>,
    request: &laravel::http::Request,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(password) = password.filter(|password| !password.is_empty()) else {
        refuse_enrollment(user, factor, "password").await?;

        return Err(invalid("password", PASSWORD_TO_ADD));
    };

    let checked = check_password(user, &Authenticator::password(), password, request, config).await;

    match checked {
        Ok(true) => Ok(()),
        Ok(false) => {
            refuse_enrollment(user, factor, "password").await?;

            Err(invalid_because(
                crate::http::RefusalReason::InvalidProof,
                "password",
                "The password is incorrect.",
            ))
        }
        // A lockout, or anything else that stopped the check, is answered as
        // it is: the password wasn't refused, as the PHP package's check
        // throws past its refusal.
        Err(error) => Err(error),
    }
}

/// What a settings page needs to show the user's sign-in methods, from
/// [`sign_in_methods`]. It serializes with camelCase keys, as a page's
/// props.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInMethods {
    /// The user's authenticators, the password left out, each as the
    /// authenticator routes present it (`factor`, `id`, `name`,
    /// `createdAt`, `lastUsedAt`, and `remaining`, `replace`, `hint`,
    /// `provider` or `email` for the factors that have them), with
    /// `isDefault`, and `frozen`: whether the freeze holds it just now.
    pub authenticators: Vec<Value>,
    /// The keys of the factors the user can add, such as `totp` and
    /// `passkey`. Recovery codes only once the account has a factor they
    /// can stand in for.
    pub enrollable: Vec<String>,
    /// The keys of those that take the current password to add, sent as
    /// `password` when beginning.
    pub password_to_add: Vec<String>,
    /// Why the account's established sign-in methods can't be removed,
    /// replaced or renamed just now (`reason`, `until` as ISO 8601, and
    /// `message`), or `None` when they can.
    pub frozen: Option<Value>,
    /// Whether the account has a second factor: recovery codes and emailed
    /// codes don't count.
    pub has_second_factor: bool,
}

/// The user's sign-in methods as a settings page shows them, the PHP
/// package's `$user->keyring->all()` with each factor's `present()`, the
/// enrollable factors, which take the password, and the freeze, as
/// `AuthenticatorChanges` decides them.
pub async fn sign_in_methods<U>(user: &U) -> laravel::Result<SignInMethods>
where
    U: Authenticatable + laravel::notification::ReceivesMail,
    U::Id: IntegerId,
{
    let config = crate::config::current();
    let account = Account::of(user, &config)?;
    let all = load(user, &config).await?;
    let changed = changed_at(&account).await?;
    let freeze = frozen(&account, &all, &config).await?;

    let address = user.mail_address();
    let email = address.as_ref().map(laravel::mail::Address::email);

    let authenticators = all
        .iter()
        .filter(|authenticator| {
            !authenticator.is_virtual() && !matches!(authenticator.factor, Factor::Other(_))
        })
        .map(|authenticator| {
            let mut presented = authenticator.present_managed(email, &config);
            presented["isDefault"] = json!(authenticator.is_default);
            presented["frozen"] = json!(
                freeze.is_some() && keyring::counts_on(authenticator, &all, changed, &config)
            );
            presented
        })
        .collect();

    let mut candidates = vec![Factor::Passkey];
    candidates.extend(
        config
            .webauthn
            .passkeys
            .iter()
            .map(|keys| Factor::Key(keys.key.clone())),
    );
    candidates.push(Factor::SecurityKey);
    candidates.extend(
        config
            .webauthn
            .keys
            .iter()
            .map(|keys| Factor::Key(keys.key.clone())),
    );
    candidates.extend([Factor::Totp, Factor::EmailCode]);
    candidates.extend(
        config
            .code_factors
            .iter()
            .map(|settings| Factor::Code(settings.key.clone())),
    );
    candidates.extend(
        config
            .primary_factors
            .iter()
            .map(|settings| Factor::Primary(settings.key.clone()))
            .chain(
                config
                    .second_factors
                    .iter()
                    .map(|settings| Factor::Second(settings.key.clone())),
            ),
    );
    candidates.extend([Factor::Recovery, Factor::Sso]);

    let enrollable: Vec<Factor> = candidates
        .into_iter()
        .filter(|factor| crate::enrollment::enrollable(factor, &config))
        // Recovery codes stand in for a factor, so they're only offered to
        // an account with one (or an existing set to replace), matching PHP
        // and Go.
        .filter(|factor| {
            *factor != Factor::Recovery
                || keyring::has_factor_to_recover(&all)
                || keyring::has_recovery_codes(&all)
        })
        .collect();

    Ok(SignInMethods {
        authenticators,
        password_to_add: enrollable
            .iter()
            .filter(|factor| needs_password(&all, factor, &config))
            .map(|factor| factor.key().to_owned())
            .collect(),
        enrollable: enrollable
            .iter()
            .map(|factor| factor.key().to_owned())
            .collect(),
        frozen: freeze.map(|freeze| {
            json!({
                "reason": freeze.reason,
                "until": crate::http::iso8601(freeze.until),
                "message": freeze.message(),
            })
        }),
        has_second_factor: keyring::has_second_factor(&all, &config),
    })
}

#[cfg(test)]
mod tests {
    use laravel::Application;

    use super::*;
    use crate::test_support::{self, Shared};

    fn shared() -> Application {
        test_support::shared(
            Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .with_migrations(crate::provider::migrations()),
        )
    }

    /// The same, with Keyring's default config, which asking the policy
    /// reads.
    fn configured() -> Application {
        test_support::shared(
            Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .with_config(|config, _| {
                    config.set(KeyringConfig::default());
                })
                .with_migrations(crate::provider::migrations()),
        )
    }

    // The PHP package changes sign-in methods under a row lock on the user
    // (`RowLock::hold()`), and a change here waits for it, so neither comes
    // between the other's check and its write.
    #[laravel::test(app = shared)]
    async fn a_change_waits_for_the_php_packages_row_lock_on_the_user(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;

        // SQLite has no row locks: its writers take turns anyway.
        if test_support::database::driver() == test_support::database::Driver::Sqlite {
            return Ok(());
        }

        let owner = test_support::user_with_row().await?;

        let (changed, (), waited) = test_support::behind_user_row(
            owner.id,
            holding(&owner, || async { Ok(()) }),
            async || Ok(()),
        )
        .await?;
        test_support::drop_users().await?;

        assert!(waited, "the change waited for the row lock on the user");
        changed?;

        Ok(())
    }

    /// A user of the test's own, with no password.
    #[derive(Clone)]
    struct Owner(i64);

    impl Authenticatable for Owner {
        type Id = i64;

        fn auth_id(&self) -> i64 {
            self.0
        }

        fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    /// Give the owner an authenticator app, the default or not. Returns its
    /// ID.
    async fn app_for(owner: &Owner, default: bool) -> laravel::Result<String> {
        let row = laravel::str::ulid().to_string().to_lowercase();
        let (id, kind, now) = (owner.0, "App\\Models\\User", laravel::now());
        let secret = laravel::crypt::encrypt_string("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")?;
        let meta = json!({ "algorithm": "sha1" });

        db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, secret, meta,
                    is_default, confirmed_at, created_at, updated_at)
            VALUES ({row}, {kind}, {id}, 'totp', 'Authenticator app', {secret}, {meta},
                {default}, {now}, {now}, {now})"
        )
        .insert()
        .await?;

        Ok(row)
    }

    async fn is_default(id: &str) -> laravel::Result<Option<bool>> {
        db::query!("SELECT is_default FROM keyring_authenticators WHERE id = {id}")
            .scalar::<bool>()
            .await
    }

    // As the PHP package's test of the same name: another request made the
    // second the default after this one loaded the first.
    #[laravel::test(app = shared)]
    async fn keeps_a_default_when_another_was_picked_after_the_authenticator_was_loaded(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let config = KeyringConfig::default();
        let owner = Owner(test_support::fresh_id());
        let first = app_for(&owner, true).await?;
        let second = app_for(&owner, false).await?;
        let stale = owned(&owner, &first, &config).await?.expect("the first");

        let fresh = owned(&owner, &second, &config).await?.expect("the second");
        update(&owner, &fresh, None, Some(true), false, &config)
            .await
            .map_err(|_| laravel::abort(500))?;
        let updated = update(&owner, &stale, None, Some(true), false, &config)
            .await
            .map_err(|_| laravel::abort(500))?;

        assert!(updated.is_default);
        assert_eq!(is_default(&first).await?, Some(true));
        assert_eq!(is_default(&second).await?, Some(false));

        Ok(())
    }

    // Removed by another request after this one loaded it: making it the
    // default would take the default from the one left and keep none.
    #[laravel::test(app = shared)]
    async fn a_default_is_kept_when_one_removed_since_it_was_loaded_is_picked(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let config = KeyringConfig::default();
        let owner = Owner(test_support::fresh_id());
        let first = app_for(&owner, true).await?;
        let second = app_for(&owner, false).await?;
        let stale = owned(&owner, &second, &config).await?.expect("the second");

        db::query!("DELETE FROM keyring_authenticators WHERE id = {second}")
            .delete()
            .await?;
        let refused = update(&owner, &stale, None, Some(true), false, &config).await;

        assert!(matches!(refused, Err(Refused::Error(_))));
        assert_eq!(is_default(&first).await?, Some(true));

        Ok(())
    }

    /// A user as a request found them, with a password.
    #[derive(Clone)]
    struct AsFound {
        id: i64,
        password: Option<laravel::hash::PasswordHash>,
    }

    impl Authenticatable for AsFound {
        type Id = i64;

        fn auth_id(&self) -> i64 {
            self.id
        }

        fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
            self.password.as_ref()
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    /// The users as they are now: none has a password any more, and the
    /// one `gone` names is no more.
    struct Now {
        gone: Option<i64>,
    }

    impl UserProvider for Now {
        type User = AsFound;

        async fn find(&self, id: &i64) -> laravel::Result<Option<AsFound>> {
            Ok((self.gone != Some(*id)).then_some(AsFound {
                id: *id,
                password: None,
            }))
        }

        async fn find_for_login(&self, _login: &str) -> laravel::Result<Option<AsFound>> {
            Ok(None)
        }

        async fn update_password(
            &self,
            _user: &AsFound,
            _password: &laravel::hash::PasswordHash,
        ) -> laravel::Result<()> {
            Ok(())
        }

        async fn update_remember_token(
            &self,
            _user: &AsFound,
            _token: &str,
        ) -> laravel::Result<()> {
            Ok(())
        }
    }

    fn request() -> laravel::http::Request {
        laravel::http::Request::from_http(laravel::axum::http::Request::new(
            laravel::axum::body::Body::empty(),
        ))
    }

    async fn as_found_with_an_app() -> laravel::Result<(AsFound, String)> {
        let id = test_support::fresh_id();
        let app = app_for(&Owner(id), true).await?;
        let password = laravel::hash::make("correct horse battery staple").await?;

        Ok((
            AsFound {
                id,
                password: Some(password),
            },
            app,
        ))
    }

    // Another session removed the password after this request found the
    // user: the app is all that signs in, so it stays.
    #[laravel::test(app = configured)]
    async fn removing_counts_the_password_as_it_is_now_not_as_the_request_found_it(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let config = KeyringConfig::default();
        let (user, totp) = as_found_with_an_app().await?;

        let refused = remove(
            &Now { gone: None },
            &user,
            &totp,
            None,
            false,
            false,
            &request(),
            &config,
        )
        .await
        .expect_err("the removal was refused");

        let Refused::Error(error) = refused else {
            panic!("refused for another reason");
        };
        let errors = error.downcast_ref::<InvalidInput>().expect("invalid input");
        assert_eq!(errors.errors()["authenticator"], [LAST_FACTOR]);
        assert!(owned(&user, &totp, &config).await?.is_some());

        Ok(())
    }

    #[laravel::test(app = configured)]
    async fn removing_for_a_user_gone_since_the_request_found_them_is_unauthenticated(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let config = KeyringConfig::default();
        let (user, totp) = as_found_with_an_app().await?;
        let now = Now {
            gone: Some(user.id),
        };

        let refused = remove(&now, &user, &totp, None, false, false, &request(), &config)
            .await
            .expect_err("the removal was refused");

        let Refused::Error(error) = refused else {
            panic!("refused for another reason");
        };
        assert_eq!(error.status(), 401);
        assert!(owned(&user, &totp, &config).await?.is_some());

        Ok(())
    }

    #[test]
    fn a_wait_is_rounded_up_to_the_unit_people_use() {
        assert_eq!(human(7 * 24 * 60 * 60), "1 week");
        assert_eq!(human(6 * 24 * 60 * 60 + 60), "1 week");
        assert_eq!(human(6 * 24 * 60 * 60 - 60), "6 days");
        assert_eq!(human(13 * 24 * 60 * 60 + 1), "2 weeks");
        assert_eq!(human(23 * 60 * 60 + 1), "1 day");
        assert_eq!(human(90 * 60), "2 hours");
        assert_eq!(human(59), "59 seconds");
        assert_eq!(human(0), "1 second");
        // Rounded up once, from the wait itself: 29 days and 23 hours is 5
        // weeks rounded up, but a month from the wait.
        assert_eq!(human(29 * 24 * 60 * 60 + 23 * 60 * 60), "1 month");
    }
}
