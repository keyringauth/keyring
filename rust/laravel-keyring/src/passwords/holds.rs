//! Users held until they choose a new password, as the PHP package's
//! `PasswordHolds`, in its `keyring_password_holds` table. NIST SP 800-63B-4
//! (Sec. 3.1.1.2) never has passwords changed on a schedule, and always has
//! one changed when there's evidence it was compromised.
//!
//! A hold is a row, not something in the session or the cache, so signing
//! out and in again doesn't shake it off. Only a new password does,
//! however it's set: a change, or a reset. Not the password it was placed
//! over, chosen again after another.

use laravel::auth::Authenticatable;
use laravel::db;
use laravel::session::Session;
use serde::{Deserialize, Serialize};

use crate::account::Account;
use crate::events;
use crate::time;
use crate::user::IntegerId;

/// Who a session last found without a hold, and when, as the PHP package's
/// `PasswordHolds::CLEAR`.
pub(crate) const CLEAR: &str = "keyring.password_hold_clear";

/// Seconds a session goes on trusting that there was no hold.
const RECHECK: i64 = 60;

/// Days a lifted hold keeps the password it was placed over, as the PHP
/// package's `PasswordHold::KEEP_LIFTED_FOR`.
const KEEP_LIFTED_FOR: i64 = 365;

#[derive(Serialize, Deserialize)]
struct Clear {
    user: serde_json::Value,
    at: i64,
}

/// Hold the user until their password changes, and return whether they're
/// held: an account with no password has nothing to change. Dispatches
/// [`PasswordChangeRequired`](events::PasswordChangeRequired) when the hold
/// is new, or a lifted one is put back in force.
pub(crate) async fn place<U>(
    user: &U,
    account: &Account,
    reason: Option<&str>,
    session: Option<&Session>,
) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(password) = user
        .auth_password()
        .filter(|_| super::has_password(user))
        .map(|hash| hash.as_str().to_owned())
    else {
        return Ok(false);
    };

    if let Some(session) = session {
        session.forget(CLEAR);
    }

    let (kind, id, now) = (&account.kind, account.id, time::now());
    let row = laravel::str::ulid().to_string().to_lowercase();

    // Looked for first, so a hold already there doesn't cost a refused
    // insert, which would end a transaction the caller has open on
    // PostgreSQL. Two requests that both find none still make one between
    // them: the second's insert is refused by the unique index.
    let existing = db::query!(
        "SELECT id FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .select_one()
    .await?;

    let inserted = match existing {
        Some(_) => false,
        None => match db::query!(
            "INSERT INTO keyring_password_holds
                (id, authenticatable_type, authenticatable_id, reason, password, created_at, updated_at)
            VALUES ({row}, {kind}, {id}, {reason}, {password}, {now}, {now})"
        )
        .insert()
        .await
        {
            Ok(_) => true,
            Err(error) if db::is_unique_violation(&error) => false,
            Err(error) => return Err(error),
        },
    };

    // One hold is enough, however often the evidence turns up. A lifted one
    // is put back in force over the password the account has now, once,
    // however many requests find it at once.
    let placed = inserted
        || db::query!(
            "UPDATE keyring_password_holds
            SET reason = {reason}, password = {password}, lifted_at = NULL,
                created_at = {now}, updated_at = {now}
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND lifted_at IS NOT NULL"
        )
        .update()
        .await?
            > 0;

    if placed {
        events::dispatch(events::PasswordChangeRequired {
            user: user.clone(),
            reason: reason.map(str::to_owned),
        })
        .await?;
    }

    Ok(true)
}

/// Whether the user is held: they have a password, and a hold in force.
pub(crate) async fn holds<U: Authenticatable>(
    user: &U,
    account: &Account,
) -> laravel::Result<bool> {
    if !super::has_password(user) {
        return Ok(false);
    }

    let (kind, id) = (&account.kind, account.id);

    Ok(db::query!(
        "SELECT id FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND lifted_at IS NULL"
    )
    .select_one()
    .await?
    .is_some())
}

/// Whether the signed-in user is held, asked on every request, as the PHP
/// package's `holdsSession()`. "No" is kept in the session for a minute, so
/// a hold placed from elsewhere reaches a session within that minute;
/// "yes" is asked again every time.
pub(crate) async fn holds_session<U>(
    user: &U,
    account: &Account,
    session: &Session,
) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    let now = laravel::now().timestamp().as_second();
    let me = serde_json::to_value(user.auth_id())?;

    if let Some(clear) = session.get::<Clear>(CLEAR)
        && clear.user == me
        && now - clear.at < RECHECK
    {
        return Ok(false);
    }

    if holds(user, account).await? {
        return Ok(true);
    }

    session.put(CLEAR, Clear { user: me, at: now });

    Ok(false)
}

/// The reason a hold was placed for, if one is in force and has one.
pub(crate) async fn reason(account: &Account) -> laravel::Result<Option<String>> {
    let (kind, id) = (&account.kind, account.id);

    let row = db::query!(
        "SELECT reason FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND lifted_at IS NULL"
    )
    .select()
    .await?;

    Ok(row
        .first()
        .and_then(|row| row.try_get::<Option<String>>("reason").ok().flatten()))
}

/// The hash of the password the user was held over, by a hold in force or
/// one lifted less than a year ago: choosing it again changes nothing.
pub(crate) async fn held_password(account: &Account) -> laravel::Result<Option<String>> {
    let (kind, id) = (&account.kind, account.id);
    let now = laravel::now().timestamp();
    let since = time::stored(
        laravel::time::Timestamp::from_second(now.as_second() - KEEP_LIFTED_FOR * 24 * 60 * 60)
            .unwrap_or(now),
    );

    let row = db::query!(
        "SELECT password FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
            AND (lifted_at IS NULL OR lifted_at >= {since})"
    )
    .select()
    .await?;

    Ok(row
        .first()
        .and_then(|row| row.try_get::<Option<String>>("password").ok().flatten()))
}

/// Let the user go: their password changed. The hold is kept, lifted, so
/// the password it was placed over is still known for a while. `before` is
/// the hash the password had until it changed, kept for a hold placed
/// before holds kept their password.
pub(crate) async fn lift(account: &Account, before: Option<&str>) -> laravel::Result<()> {
    let (kind, id, now) = (&account.kind, account.id, time::now());

    if let Some(before) = before.filter(|before| !before.is_empty()) {
        db::query!(
            "UPDATE keyring_password_holds SET password = {before}
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
                AND lifted_at IS NULL AND password IS NULL"
        )
        .update()
        .await?;
    }

    db::query!(
        "UPDATE keyring_password_holds SET lifted_at = {now}, updated_at = {now}
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND lifted_at IS NULL"
    )
    .update()
    .await?;

    Ok(())
}

/// Put a lifted hold back in force, as a reset to the password it was
/// placed over leaves the account where it was.
pub(crate) async fn restore<U>(user: &U, account: &Account) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let (kind, id, now) = (&account.kind, account.id, time::now());

    let rows = db::query!(
        "SELECT reason FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND lifted_at IS NOT NULL"
    )
    .select()
    .await?;

    let Some(row) = rows.first() else {
        return Ok(());
    };
    let reason = row.try_get::<Option<String>>("reason").ok().flatten();

    let restored = db::query!(
        "UPDATE keyring_password_holds SET lifted_at = NULL, updated_at = {now}
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND lifted_at IS NOT NULL"
    )
    .update()
    .await?;

    if restored > 0 {
        events::dispatch(events::PasswordChangeRequired {
            user: user.clone(),
            reason,
        })
        .await?;
    }

    Ok(())
}

/// Forget the hold altogether: it was a mistake.
pub(crate) async fn cancel(account: &Account) -> laravel::Result<()> {
    let (kind, id) = (&account.kind, account.id);

    db::query!(
        "DELETE FROM keyring_password_holds
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .delete()
    .await?;

    Ok(())
}
