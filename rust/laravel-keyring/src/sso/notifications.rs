//! What an identity provider tells the application about its users, server
//! to server, as the PHP package's `ProviderNotification` and
//! `ProviderNotifications`: Apple's notifications, taken at
//! `POST /auth/{provider}/notifications`.

use std::time::Duration;

use laravel::auth::{Authenticatable, UserProvider};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::events;
use crate::login::authenticators::Authenticator;
use crate::security_log::{Entry, record};
use crate::user::IntegerId;

/// What a provider told the application about one of its users, once it's
/// checked to be the provider's. The issuer and subject name the account,
/// as an [`Identity`](super::Identity)'s do.
///
/// Keyring acts on four types: [`CONSENT_REVOKED`](Self::CONSENT_REVOKED)
/// and [`ACCOUNT_DELETED`](Self::ACCOUNT_DELETED) unlink the user, and
/// [`EMAIL_DISABLED`](Self::EMAIL_DISABLED) and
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
}

impl ProviderNotification {
    pub const CONSENT_REVOKED: &str = "consent-revoked";
    pub const ACCOUNT_DELETED: &str = "account-delete";
    pub const EMAIL_DISABLED: &str = "email-disabled";
    pub const EMAIL_ENABLED: &str = "email-enabled";

    /// Whether the user is gone: they stopped using the provider with the
    /// application, or deleted their account there.
    pub fn unlinks(&self) -> bool {
        self.kind == Self::CONSENT_REVOKED || self.kind == Self::ACCOUNT_DELETED
    }

    fn about_email(&self) -> bool {
        self.kind == Self::EMAIL_DISABLED || self.kind == Self::EMAIL_ENABLED
    }
}

/// How long a notification's ID is remembered: longer than providers keep
/// sending one again, and than one is taken for.
pub const REMEMBER_FOR: Duration = Duration::from_secs(2 * 86400);

/// Act on the notification, once: a provider sends one again until it's
/// answered, and a copy acts on nothing. A user who left is unlinked
/// without revoking anything (the provider already let go), and logged as
/// `provider_unlinked`; a relay address that stopped or started forwarding
/// is kept on the link as `email_forwarding`. Either way
/// [`ProviderNotified`](events::ProviderNotified) says so. One for an
/// account nobody linked does nothing. `false` for a copy.
pub(crate) async fn handle<P>(
    users: &P,
    notification: &ProviderNotification,
) -> laravel::Result<bool>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let key = format!(
        "keyring:sso:notification:{}",
        hex::encode(Sha256::digest(
            format!("{}\0{}", notification.provider, notification.id).as_bytes()
        ))
    );

    if !laravel::cache::add(&key, true, REMEMBER_FOR).await? {
        return Ok(false);
    }

    if !notification.unlinks() && !notification.about_email() {
        return Ok(true);
    }

    let credential = super::credential_id(&notification.issuer, &notification.subject);
    let kind = laravel::config()
        .section::<crate::config::KeyringConfig>()
        .authenticatable_type
        .clone();
    let rows = laravel::db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
            credential_id, transports, created_at, last_used_at, attestation
        FROM keyring_authenticators
        WHERE factor = 'sso' AND credential_id = {credential} AND authenticatable_type = {kind}"
    )
    .select()
    .await?;

    let Some(row) = rows.into_iter().next() else {
        return Ok(true);
    };
    let link = Authenticator::from_row(&row)?;
    let owner: i64 = row.try_get("authenticatable_id")?;

    let Some(user) = users.find(&IntegerId::from_i64(owner)?).await? else {
        return Ok(true);
    };

    let id = &link.id;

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
        user,
        authenticator: (&link).into(),
        notification: notification.clone(),
    })
    .await?;

    Ok(true)
}
