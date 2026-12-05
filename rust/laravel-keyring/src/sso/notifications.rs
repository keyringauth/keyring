//! What an identity provider tells the application about its users, server
//! to server, as the PHP package's `ProviderNotification` and
//! `ProviderNotifications`: Apple's notifications, taken at
//! `POST /auth/{provider}/notifications`.

use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::account::Account;
use crate::events;
use crate::login::authenticators::Authenticator;
use crate::login::unix_now;
use crate::security_log::{Entry, record};
use crate::sessions::EndReason;
use crate::user::IntegerId;

/// What a provider told the application about one of its users, once it's
/// checked to be the provider's. The issuer and subject name the account,
/// as an [`Identity`](super::Identity)'s do.
///
/// Keyring acts on four types: [`CONSENT_REVOKED`](Self::CONSENT_REVOKED)
/// signs the user out and forgets the link's refresh token,
/// [`ACCOUNT_DELETED`](Self::ACCOUNT_DELETED) signs them out and unlinks
/// them, and [`EMAIL_DISABLED`](Self::EMAIL_DISABLED) and
/// [`EMAIL_ENABLED`](Self::EMAIL_ENABLED) say whether their private relay
/// address forwards mail. Any other is acknowledged and left alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderNotification {
    pub provider: String,
    pub issuer: String,
    pub subject: String,
    pub kind: String,
    /// Its own ID, the same each time the provider sends it again.
    pub id: String,
    pub email: Option<String>,
    /// Everything the provider said, as it said it.
    pub event: Map<String, Value>,
    /// When it happened, in seconds since the epoch, or failing that when
    /// the provider sent it.
    pub time: Option<i64>,
}

impl ProviderNotification {
    pub const CONSENT_REVOKED: &str = "consent-revoked";
    pub const ACCOUNT_DELETED: &str = "account-delete";
    pub const EMAIL_DISABLED: &str = "email-disabled";
    pub const EMAIL_ENABLED: &str = "email-enabled";

    /// Whether the user is gone from the provider for the application:
    /// they stopped using it with the application, or deleted their account
    /// there. Either way Keyring signs them out.
    pub fn signs_out(&self) -> bool {
        self.kind == Self::CONSENT_REVOKED || self.kind == Self::ACCOUNT_DELETED
    }

    /// Whether the account at the provider is gone for good, and the link
    /// with it: they deleted it there.
    pub fn unlinks(&self) -> bool {
        self.kind == Self::ACCOUNT_DELETED
    }

    /// Whether it happened before the moment given, in seconds since the
    /// epoch: about a link made since, it's stale. One that doesn't say
    /// when it happened isn't.
    pub fn happened_before(&self, time: i64) -> bool {
        self.time.is_some_and(|happened| happened < time)
    }

    fn about_email(&self) -> bool {
        self.kind == Self::EMAIL_DISABLED || self.kind == Self::EMAIL_ENABLED
    }
}

/// How long a notification's ID is remembered: longer than providers keep
/// sending one again, and than one is taken for.
pub const REMEMBER_FOR: Duration = Duration::from_secs(2 * 86400);

/// How long a notification being acted on holds its ID, as the PHP
/// package's `ProviderNotifications::WORKING_FOR`, so a copy that comes
/// meanwhile is answered `503` and sent again, rather than taken for done
/// when the work may still fail. Longer than the work takes, and short
/// enough that one whose process died partway is acted on when the
/// provider next sends it.
pub const WORKING_FOR: Duration = Duration::from_secs(300);

/// What came of a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handled {
    Acted,
    /// It was acted on before.
    Copy,
    /// A copy of it is being acted on now, so the provider has to send it
    /// again.
    Working,
}

/// Act on the notification, once: a provider sends one again until it's
/// answered, and a copy acts on nothing. Its ID is held while it's acted
/// on, so a copy that comes meanwhile is [`Handled::Working`], and only
/// remembered once that succeeds: one whose work fails is forgotten, so
/// the provider's next try acts on it. Both are keys that are there or
/// not, whatever their value, as the PHP package keeps them, so the
/// packages read each other's in a shared cache.
///
/// A user who stopped using the provider with the application is signed
/// out of every session (`provider_signed_out`), as the provider asks, and
/// the link's refresh token, which no longer works, is forgotten without
/// revoking it; the link stays, so they can sign in with the provider
/// again. A user who deleted their account there is signed out and
/// unlinked, even when the link was their only way in, and logged as
/// `provider_unlinked`. Neither touches a link made, or signed in with,
/// after the event happened, which a late copy could otherwise end: then
/// only the sessions that started before the event end. A
/// relay address that stopped or started forwarding is kept on the link as
/// `email_forwarding`. Each dispatches
/// [`ProviderNotified`](events::ProviderNotified). One for an account
/// nobody linked does nothing.
///
/// Laravel for Rust runs listeners once a transaction commits, so one that
/// fails can't roll the link back: the event goes out before the link is
/// deleted, and a listener that fails leaves it for the provider's next
/// try.
pub(crate) async fn handle<P>(
    users: &P,
    notification: &ProviderNotification,
) -> laravel::Result<Handled>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let id = hex::encode(Sha256::digest(
        format!("{}\0{}", notification.provider, notification.id).as_bytes(),
    ));
    let (done, working) = (
        format!("keyring:sso:notification:{id}"),
        format!("keyring:sso:notification-working:{id}"),
    );

    if !laravel::cache::add(&working, true, WORKING_FOR).await? {
        return Ok(Handled::Working);
    }

    let handled = match laravel::cache::has(&done).await {
        Ok(true) => Ok(Handled::Copy),
        Ok(false) => match act(users, notification).await {
            Ok(()) => laravel::cache::put(&done, true, REMEMBER_FOR)
                .await
                .map(|()| Handled::Acted),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };

    if let Err(error) = laravel::cache::forget(&working).await {
        laravel::report(error);
    }

    handled
}

async fn act<P>(users: &P, notification: &ProviderNotification) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if !notification.signs_out() && !notification.about_email() {
        return Ok(());
    }

    let credential = super::credential_id(&notification.issuer, &notification.subject);
    let config = laravel::config();
    let keyring = config.section::<crate::config::KeyringConfig>();
    let kind = keyring.authenticatable_type.clone();
    let rows = laravel::db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
            credential_id, transports, created_at, last_used_at, attestation
        FROM keyring_authenticators
        WHERE factor = 'sso' AND credential_id = {credential} AND authenticatable_type = {kind}"
    )
    .select()
    .await?;

    let Some(row) = rows.into_iter().next() else {
        return Ok(());
    };
    let link = Authenticator::from_row(&row)?;
    let owner: i64 = row.try_get("authenticatable_id")?;

    let Some(user) = users.find(&IntegerId::from_i64(owner)?).await? else {
        return Ok(());
    };

    if notification.signs_out() && predates(notification, &link) {
        return sign_out_earlier(&user, &Account::of(&user, keyring)?, notification).await;
    }

    let id = &link.id;

    if notification.signs_out() {
        if !notification.unlinks() {
            // The provider already let the token go: forgotten, not revoked.
            laravel::db::query!("UPDATE keyring_authenticators SET secret = NULL WHERE id = {id}")
                .update()
                .await?;
        }

        let count = crate::http::sign_out_everywhere(
            users,
            &user,
            &Account::of(&user, keyring)?,
            None,
            EndReason::ProviderSignedOut,
            unix_now(),
        )
        .await?;

        events::dispatch(events::SessionsRevoked {
            user: user.clone(),
            count,
        })
        .await?;
    } else {
        let mut meta = link.meta.clone();
        meta.insert(
            "email_forwarding".to_owned(),
            Value::Bool(notification.kind == ProviderNotification::EMAIL_ENABLED),
        );
        let (meta, now) = (Value::Object(meta), crate::time::now());

        laravel::db::query!(
            "UPDATE keyring_authenticators SET meta = {meta}, updated_at = {now} WHERE id = {id}"
        )
        .update()
        .await?;
    }

    events::dispatch(events::ProviderNotified {
        user: user.clone(),
        authenticator: (&link).into(),
        notification: notification.clone(),
    })
    .await?;

    if notification.unlinks() {
        laravel::db::query!("DELETE FROM keyring_authenticators WHERE id = {id}")
            .delete()
            .await?;
        laravel::db::query!("DELETE FROM keyring_failure_counts WHERE authenticator = {id}")
            .delete()
            .await?;

        record(
            Entry::new("provider_unlinked")
                .user(&user)
                .factor("sso")
                .meta("name", json!(link.name))
                .meta("provider", json!(notification.provider))
                .meta("reason", json!(notification.kind)),
        )
        .await;
    }

    Ok(())
}

/// For a sign-out older than the link's latest sign in, as the PHP
/// package's `ProviderNotifications::signOutEarlier()`: end only the
/// sessions that started before it happened, give or take
/// [`LEEWAY`](super::LEEWAY), which the provider's sign-out was about. The
/// ones the user has signed in to since, the link and its new refresh token
/// stay.
async fn sign_out_earlier<U: Authenticatable>(
    user: &U,
    account: &Account,
    notification: &ProviderNotification,
) -> laravel::Result<()> {
    // `predates` only says yes to a notification that says when.
    let before = notification.time.unwrap_or(0) - super::LEEWAY;
    let count = crate::sessions::end_started_before(
        account,
        before,
        EndReason::ProviderSignedOut,
        unix_now(),
    )
    .await?;

    if count > 0 {
        events::dispatch(events::SessionsRevoked {
            user: user.clone(),
            count,
        })
        .await?;
    }

    Ok(())
}

/// Whether the sign-out happened before the link was last made or signed
/// in with, as the PHP package's `ProviderNotifications::predates()`: a late
/// copy of one about an earlier grant, which would sign the user out of the
/// new one and forget its refresh token. A sign in with the provider stamps
/// `last_used_at`, so a user who stopped using it and then signed in with it
/// again keeps the new sign in.
///
/// The provider's clock and the application's can disagree, so the event
/// has to be more than [`LEEWAY`](super::LEEWAY) older than that to be left
/// alone. Erring that way means a copy that's only just late still signs
/// the user out, which they undo by signing in again, while one made
/// seconds after a sign in, by a clock running behind, is never dropped.
fn predates(notification: &ProviderNotification, link: &Authenticator) -> bool {
    let latest = link.created_at.max(link.last_used_at);

    latest.is_some_and(|latest| notification.happened_before(latest - super::LEEWAY))
}
