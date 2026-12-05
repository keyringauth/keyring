//! A password the application's action may still save after Keyring has
//! looked ([`OutOfTime`](crate::sessions::OutOfTime)). Keyring takes away
//! what a saved password would there and then, but someone who still knew
//! the old password could sign in with it before the late write lands, and
//! link an identity provider, start an email change or trust a device. So
//! the account is marked with a fingerprint of the hash it had, and the
//! next time Keyring loads the user and finds another hash, it takes all of
//! that away once more.
//!
//! The mark is kept in the cache, beside the lock on the user it's settled
//! under, rather than in a table: a late write lands within seconds, so an
//! hour covers it many times over, and a store that drops it early only
//! loses the second pass, as the first one has run. A table would be a
//! migration the PHP package, which has no deadline, would have to carry.

use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::cache;
use laravel::notification::ReceivesMail;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Failures, hash_of};
use crate::account::Account;
use crate::events;
use crate::sessions::{self, EndReason};
use crate::user::IntegerId;

/// How long a mark waits for the password to change.
const KEEP_FOR: Duration = Duration::from_secs(60 * 60);

/// Which flow's action may still save.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Via {
    Reset,
    Change,
}

impl Via {
    /// Its name, as [`PasswordOutcomeUnknown`](crate::events::PasswordOutcomeUnknown)
    /// gives it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Change => "change",
        }
    }

    /// Why the sessions a settled mark ends end.
    pub(crate) fn reason(self) -> EndReason {
        match self {
            Self::Reset => EndReason::PasswordReset,
            Self::Change => EndReason::PasswordChanged,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Mark {
    /// The fingerprint of the hash the password had.
    before: String,
    via: Via,
}

/// Mark the account: its password, `before` until now, may still change.
pub(crate) async fn mark(account: &Account, before: &str, via: Via) -> laravel::Result<()> {
    let mark = Mark {
        before: fingerprint(before),
        via,
    };

    cache::put(&key(account), mark, KEEP_FOR).await
}

/// Whether the account is marked, the one read a signed-in user's every
/// request makes here.
pub(crate) async fn marked(account: &Account) -> laravel::Result<bool> {
    cache::has(&key(account)).await
}

/// Once the password of a marked account has changed, take away again what
/// whoever knew the old one may have started since: every session ends,
/// with the remember token, a reset's identity providers are unlinked, and
/// the reset links, an email change and the devices' trust go. Returns
/// which flow's it was, when it did. Only the stored hash decides it, read
/// under the lock on the user, and the mark goes before anything is taken,
/// so it happens once.
pub(crate) async fn settle<P>(
    users: &P,
    user: &P::User,
    account: &Account,
) -> laravel::Result<Option<Via>>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let Some(mark) = cache::get::<Mark>(&key(account)).await? else {
        return Ok(None);
    };
    if fingerprint(&hash_of(user)) == mark.before {
        return Ok(None);
    }

    let settled = sessions::holding(account, || async {
        let Some(mark) = cache::get::<Mark>(&key(account)).await? else {
            return Ok(None);
        };
        let Some(stored) = users.find(&user.auth_id()).await? else {
            return Ok(None);
        };
        if fingerprint(&hash_of(&stored)) == mark.before {
            return Ok(None);
        }
        cache::forget(&key(account)).await?;

        // This request's session ends too: it may be one signed in with
        // the old password.
        let mut failures = Failures::default();
        if mark.via == Via::Reset {
            failures.note(super::unlink_identity_providers(&stored, account).await);
        }
        super::take_from_old_password(
            users,
            &stored,
            account,
            None,
            true,
            mark.via.reason(),
            &mut failures,
        )
        .await;
        if mark.via == Via::Reset {
            failures.note(super::unlink_identity_providers(&stored, account).await);
        }
        if let Err(error) = failures.into_result() {
            laravel::report(error);
        }

        laravel::Result::Ok(Some((mark.via, stored)))
    })
    .await?;
    let Some((via, saved)) = settled else {
        return Ok(None);
    };

    // The password did change: said as the flow that changed it would have,
    // so its email, log entry and the application's listeners run, once.
    match via {
        Via::Reset => events::dispatch(events::PasswordReset { user: saved }).await?,
        Via::Change => events::dispatch(events::PasswordChanged { user: saved }).await?,
    }

    Ok(Some(via))
}

/// The record's user, for a session whose user the guard let go of, as it
/// does once the password changed: so a marked account is settled even when
/// the only request to come is one of a session signed in with the old one.
pub(crate) async fn settle_for_record<P>(
    users: &P,
    record: &sessions::Record,
) -> laravel::Result<()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = laravel::config()
        .section::<crate::config::KeyringConfig>()
        .clone();
    let Ok(id) = record.user_id.parse::<i64>() else {
        return Ok(());
    };
    if record.user_type != config.session_user_type {
        return Ok(());
    }
    let Some(user) = users
        .find(&<P::User as Authenticatable>::Id::from_i64(id)?)
        .await?
    else {
        return Ok(());
    };

    settle(users, &user, &Account::of(&user, &config)?)
        .await
        .map(drop)
}

/// The fingerprint a mark keeps of a hash, so the cache never holds one.
fn fingerprint(hash: &str) -> String {
    hex::encode(Sha256::digest(hash.as_bytes()))
}

/// By the user's type as well as the ID, as the risk locks key theirs, and
/// hashed, so it stays short.
fn key(account: &Account) -> String {
    format!("keyring:password-unsettled:{}", fingerprint(&account.key()))
}
