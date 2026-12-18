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
//! under, rather than in a table: a table would be a migration the PHP
//! package, which has no deadline, would have to carry, and a store that
//! drops a mark early only loses the second pass, as the first one has run.
//! It lasts as long as a session can (`sessions.absolute`, an hour at
//! least), so a session signed in with the old password before the late
//! write landed can't outlive it. It's looked at whenever Keyring loads the
//! user: on each of their requests, a session of theirs the guard let go
//! of, a sign in, a reset and a reset link asked for. Like the lock on the
//! user, it trusts the cache: give each application its own store, or its
//! own prefix.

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
fn keep_for() -> Duration {
    let config = laravel::config()
        .section::<crate::config::KeyringConfig>()
        .clone();

    config.sessions.absolute.max(Duration::from_secs(60 * 60))
}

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
    /// For a reset, the fingerprint of the address its link went to.
    #[serde(default)]
    proven: Option<String>,
    /// When it goes, as a Unix time: kept as it was first set, whatever is
    /// added to it later.
    #[serde(default)]
    expires_at: i64,
}

/// The account's mark, unless it has run out: a store that keeps it longer
/// than it was meant to last doesn't make it last.
async fn held(account: &Account) -> laravel::Result<Option<Mark>> {
    Ok(cache::get::<Mark>(&key(account))
        .await?
        .filter(|mark| mark.expires_at > crate::login::unix_now()))
}

impl Mark {
    /// Keep it until it was first meant to go.
    async fn keep(self, account: &Account) -> laravel::Result<()> {
        let left = self.expires_at - crate::login::unix_now();
        if left <= 0 {
            return cache::forget(&key(account)).await.map(drop);
        }

        cache::put(
            &key(account),
            &self,
            Duration::from_secs(left.unsigned_abs()),
        )
        .await
    }
}

/// Mark the account: its password, `before` until now, may still change. A
/// reset's `proven` is the address its link went to. Run under the lock on
/// the user, it adds to a mark the account has: the oldest hash stays, so a
/// write of either action still counts, the later expiry while no write has
/// landed and the first one once one has, and a reset's stays a reset, so
/// its identity providers still go. A change after it means the reset's link
/// no longer proves the address.
pub(crate) async fn mark(
    account: &Account,
    before: &str,
    via: Via,
    proven: Option<&str>,
) -> laravel::Result<()> {
    let mut mark = Mark {
        before: fingerprint(before),
        via,
        proven: proven.filter(|_| via == Via::Reset).map(fingerprint),
        expires_at: crate::login::unix_now()
            + i64::try_from(keep_for().as_secs()).unwrap_or(i64::MAX / 2),
    };

    if let Some(held) = held(account).await? {
        // A mark whose hash is still the password's is one this stop renews,
        // as nothing has landed since: it lasts from now. One a write has
        // landed on since keeps its expiry.
        if held.before != mark.before {
            mark.expires_at = held.expires_at;
        }
        mark.expires_at = mark.expires_at.max(held.expires_at);
        mark.before = held.before;
        if held.via == Via::Reset {
            mark.via = Via::Reset;
        }
    }

    mark.keep(account).await
}

/// Point the account's mark, if it has one, at the hash a reset or change
/// that went through just saved, under the lock on the user: it took away
/// all a saved password does, so only a late write of the action stopped
/// before it, which would replace that hash, still counts, and nothing
/// proves an address any more. After a reset that went through, `by`, that
/// write is said as a change, and the identity providers linked since stay.
/// A change that went through doesn't take a reset's place: it unlinks
/// nothing, so a reset's late write still does.
pub(crate) async fn settled_by(account: &Account, saved: &str, by: Via) -> laravel::Result<()> {
    let Some(mut mark) = held(account).await? else {
        return Ok(());
    };
    mark.before = fingerprint(saved);
    mark.proven = None;
    if by == Via::Reset {
        mark.via = Via::Change;
    }

    mark.keep(account).await
}

/// Point the account's mark, if it's on the hash `from`, at `to`: the same
/// password hashed again as it signed in, which isn't a change. Under the
/// lock on the user.
pub(crate) async fn rehashed(account: &Account, from: &str, to: &str) -> laravel::Result<()> {
    if !marked(account).await? {
        return Ok(());
    }

    sessions::holding(account, || async {
        let Some(mut mark) = held(account).await? else {
            return Ok(());
        };
        if mark.before != fingerprint(from) {
            return Ok(());
        }
        mark.before = fingerprint(to);

        mark.keep(account).await
    })
    .await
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
    let Some(mark) = held(account).await? else {
        return Ok(None);
    };
    if fingerprint(&hash_of(user)) == mark.before {
        return Ok(None);
    }

    let settled = sessions::holding(account, || async {
        let Some(mark) = held(account).await? else {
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
        let config = crate::config::current();
        if mark.via == Via::Reset {
            failures.note(super::remove_after_reset(&stored, account, &config).await);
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
            failures.note(super::remove_after_reset(&stored, account, &config).await);
        }
        if let Err(error) = failures.into_result() {
            laravel::report(error);
        }

        laravel::Result::Ok(Some((mark, stored)))
    })
    .await?;
    let Some((mark, saved)) = settled else {
        return Ok(None);
    };

    // The password did change: said as the flow that changed it would have,
    // so its email, log entry and the application's listeners run, once. A
    // reset proves the address its link went to, and only while the account
    // still has it: otherwise its email goes only to an address that already
    // was verified.
    match mark.via {
        Via::Reset => {
            let address = super::address_of(&saved)
                .await?
                .map(|address| fingerprint(&address));

            if address.is_some() && address == mark.proven {
                events::dispatch(events::PasswordReset::new(saved)).await?;
            } else {
                events::dispatch(events::PasswordReset::unproven(saved)).await?;
            }
        }
        Via::Change => events::dispatch(events::PasswordChanged { user: saved }).await?,
    }

    Ok(Some(mark.via))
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

/// [`settle`] for the users `U`, through the user provider that finds them,
/// which the provider registers for its user type, so a step that only
/// knows the user type, as signing in does, can settle a mark.
pub(crate) struct Settler<U: Authenticatable> {
    settle: for<'a> fn(&'a U) -> Settling<'a>,
}

type Settling<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = laravel::Result<()>> + Send + 'a>>;

impl<U: Authenticatable> Clone for Settler<U> {
    fn clone(&self) -> Self {
        Self {
            settle: self.settle,
        }
    }
}

impl<U> Settler<U>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    pub(crate) fn of<P: UserProvider<User = U>>() -> Self {
        Self {
            settle: settle_with::<P>,
        }
    }
}

fn settle_with<P>(user: &P::User) -> Settling<'_>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let users = laravel::container::resolve::<P>().await?;
        let config = laravel::config()
            .section::<crate::config::KeyringConfig>()
            .clone();

        settle(&*users, user, &Account::of(user, &config)?)
            .await
            .map(drop)
    })
}

/// Settle the user's mark, if they have one, where only the user type is
/// known. A failure is reported: it doesn't keep anyone from signing in.
pub(crate) async fn settle_user<U: Authenticatable>(user: &U) {
    let Ok(settler) = laravel::container::resolve::<Settler<U>>().await else {
        return;
    };

    if let Err(error) = (settler.settle)(user).await {
        laravel::report(error);
    }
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
