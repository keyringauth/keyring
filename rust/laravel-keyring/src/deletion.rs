//! What deleting a user ends, as the PHP package's `HasKeyring` trait does
//! from the model's `deleted` event. Laravel for Rust has no model events, so
//! the application calls [`user_soft_deleted`] or [`user_deleted`] where
//! it deletes a user.

use std::marker::PhantomData;
use std::pin::Pin;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::notification::ReceivesMail;

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::login::unix_now;
use crate::sessions::{self, EndReason};
use crate::user::IntegerId;

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// [`user_soft_deleted`] through the user provider that finds the users
/// `U`, which gives them new remember tokens. The provider registers it for
/// its user type.
pub(crate) struct Deletions<U> {
    soft: for<'a> fn(&'a U) -> Boxed<'a, ()>,
    users: PhantomData<fn() -> U>,
}

impl<U> Clone for Deletions<U> {
    fn clone(&self) -> Self {
        Self {
            soft: self.soft,
            users: PhantomData,
        }
    }
}

impl<U> Deletions<U>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    pub(crate) fn of<P: UserProvider<User = U>>() -> Self {
        Self {
            soft: soft_deleted::<P>,
            users: PhantomData,
        }
    }
}

fn soft_deleted<P>(user: &P::User) -> Boxed<'_, ()>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let users = laravel::container::resolve::<P>().await?;
        let config = config();
        let account = Account::of(user, &config)?;

        let forgotten = forget_reset_links(user, &config).await;
        // Their sessions end, they get a new remember token, their devices
        // stop being trusted and an email change waiting for confirmation is
        // cancelled, all under the lock on the user, as signing out
        // everywhere does.
        let signed_out = crate::http::sign_out_everywhere(
            &*users,
            user,
            &account,
            None,
            EndReason::AccountDeleted,
            unix_now(),
        )
        .await;

        signed_out?;
        forgotten
    })
}

/// Sign a user who was soft deleted out everywhere, as the PHP package's
/// `HasKeyring` trait does when a model that soft deletes is deleted. Call
/// it once the user is soft deleted.
///
/// Every session of theirs ends, announced with the reason
/// `account_deleted`
/// ([`RegisteredSessionEnded`](crate::events::RegisteredSessionEnded)),
/// their remember token is changed so no "remember me" cookie brings one
/// back, their devices stop being trusted, an email change waiting for
/// confirmation is cancelled, and their password reset links stop working.
/// Their sign-in methods, devices and security log are kept, in case
/// they're restored. A user deleted for good goes through
/// [`user_deleted`] instead.
///
/// It takes the lock on the user's sessions, as signing out everywhere
/// does, so it can't be called from code Keyring runs under it, such as
/// [`ChangesEmails::update`](crate::ChangesEmails::update) or the password
/// actions.
///
/// ```no_run
/// # async fn deactivate<U>(user: &U) -> laravel::Result<()>
/// # where U: laravel::auth::Authenticatable + laravel::notification::ReceivesMail,
/// #       U::Id: laravel_keyring::IntegerId {
/// // Once the user's `deleted_at` is set.
/// laravel_keyring::user_soft_deleted(user).await?;
/// # Ok(()) }
/// ```
///
/// # Errors
///
/// When the user's type isn't the one the
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) was given,
/// or the database, the cache or the user provider fails. Everything is
/// tried whatever fails first; the sign-out's failure is the one returned.
pub async fn user_soft_deleted<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let deletions = laravel::container::resolve::<Deletions<U>>().await?;

    (deletions.soft)(user).await
}

/// Forget everything Keyring keeps for a user deleted for good, as the PHP
/// package's `HasKeyring` trait does when a model is deleted (or force
/// deleted). Call it once the user's row is gone.
///
/// Every session of theirs ends, announced with the reason
/// `account_deleted`
/// ([`RegisteredSessionEnded`](crate::events::RegisteredSessionEnded)),
/// and their password reset links stop working. Then their sign-in methods
/// (`keyring_authenticators`), devices, pending changes, failure counts,
/// security log entries (which hold the IP addresses and browsers they
/// used), password holds and sign-in changes are deleted, so a passkey can
/// be registered again on a new account. A user who was only soft deleted
/// goes through [`user_soft_deleted`] instead.
///
/// It takes the lock on the user's sessions while it ends them, so it
/// can't be called from code Keyring runs under it.
///
/// ```no_run
/// # async fn delete<U>(user: &U) -> laravel::Result<()>
/// # where U: laravel::auth::Authenticatable + laravel::notification::ReceivesMail,
/// #       U::Id: laravel_keyring::IntegerId {
/// // Once `DELETE FROM users WHERE id = ...` has run.
/// laravel_keyring::user_deleted(user).await?;
/// # Ok(()) }
/// ```
///
/// # Errors
///
/// When the user's type isn't the one the
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) was given,
/// before anything is touched, or the database or the cache fails.
/// Everything is tried whatever fails first, and the first failure is
/// returned, so calling it again finishes what was left.
pub async fn user_deleted<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    // Keyring's rows are kept under the provider's user type, as the PHP
    // package's are under the model's own morph class. A user of any other
    // type has none here, and their ID is someone else's.
    laravel::container::resolve::<Deletions<U>>().await?;

    let config = config();
    let account = Account::of(user, &config)?;

    let forgotten = forget_reset_links(user, &config).await;
    let revoked =
        sessions::revoke_others(&account, None, EndReason::AccountDeleted, unix_now()).await;
    let deleted = forget_everything(&account).await;

    forgotten.and(revoked.map(|_| ())).and(deleted)
}

/// Delete the user's rows from each of Keyring's tables that keeps them by
/// owner, every one whatever fails, returning the first failure.
async fn forget_everything(account: &Account) -> laravel::Result<()> {
    let (kind, id) = (&account.kind, account.id);
    let mut first = Ok(());

    // Deleted in one query below, so a link's refresh token is revoked
    // once it's gone, as the PHP package does.
    let links = crate::sso::revocation::kept_by_account(kind, id).await;

    // In the PHP package's order.
    for deleted in [
        db::query!(
            "DELETE FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
        db::query!(
            "DELETE FROM keyring_devices
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
        db::query!(
            "DELETE FROM keyring_pending_changes
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
        db::query!(
            "DELETE FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
        db::query!(
            "DELETE FROM keyring_events
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
        db::query!(
            "DELETE FROM keyring_password_holds
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
        db::query!(
            "DELETE FROM keyring_sign_in_changes
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .delete()
        .await,
    ] {
        if first.is_ok()
            && let Err(error) = deleted
        {
            first = Err(error);
        }
    }

    crate::sso::revocation::revoke(&links.iter().collect::<Vec<_>>()).await;

    first
}

/// Forget the reset links sent to the user's address, as the PHP package's
/// `ResetTokens::forget()`: without the feature there may be no token
/// table, and nothing to forget.
async fn forget_reset_links<U>(user: &U, config: &KeyringConfig) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
{
    if !config.features.reset_passwords {
        return Ok(());
    }

    match crate::passwords::address_of(user).await? {
        Some(address) => crate::passwords::tokens::forget(&address).await,
        None => Ok(()),
    }
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}
