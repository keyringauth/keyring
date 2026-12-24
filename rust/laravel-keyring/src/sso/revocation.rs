//! Revoking a provider's refresh token when a link goes, as the PHP
//! package's `TokenRevocations` and `RevokeProviderToken`: for a provider
//! that [revokes](super::IdentityProvider::revokes) (Apple), the refresh
//! token each sign in brings is kept on the link as its secret, encrypted
//! with the application's key and never shown, and revoked from the queue
//! once the link is removed, unlinked or deleted with the account. A
//! provider that's down never holds up the user: the removal happens
//! whatever the provider says, and a failure to queue the revocation is
//! reported.

use laravel::queue::{Queueable, job};

use super::Identity;
use crate::config::KeyringConfig;
use crate::login::authenticators::Authenticator;

/// Revoke a refresh token at the provider that gave it, for a link that's
/// gone. The token is in the queue encrypted with the application's key,
/// and it's retried five times in all, further apart each time, while the
/// provider can't be reached or refuses. A provider no longer configured,
/// or that no longer revokes, has nothing to retry.
///
/// Revoking a refresh token ends everything the user authorized the
/// application to have (Apple's revocation does), so a token whose account
/// the user has linked again since isn't revoked: that would end the new
/// link's grant too, and a retry can come hours after the link went.
#[derive(Queueable)]
pub struct RevokeProviderToken {
    pub provider: String,
    /// The refresh token, encrypted as `laravel::crypt::encrypt_string`
    /// encrypts it.
    pub token: String,
    /// The link's `credential_id`, which names the account at the provider.
    pub credential_id: Option<String>,
}

#[job(
    name = "keyring.sso.revoke",
    tries = 5,
    backoff = [60.seconds(), 5.minutes(), 30.minutes(), 2.hours()],
)]
impl RevokeProviderToken {
    async fn handle(self) -> laravel::Result<()> {
        if self.linked_again().await? {
            return Ok(());
        }

        let token = laravel::crypt::decrypt_string(&self.token)?;
        let provider = super::provider_of(&crate::config::current(), &self.provider)
            .ok()
            .flatten();

        match provider {
            Some(provider) if provider.revokes() => provider.revoke(&token).await,
            _ => Ok(()),
        }
    }
}

impl RevokeProviderToken {
    /// Whether the account the token was for is linked again: the link it
    /// came from is gone, so any link to it is newer.
    async fn linked_again(&self) -> laravel::Result<bool> {
        let Some(credential) = &self.credential_id else {
            return Ok(false);
        };

        Ok(!laravel::db::query!(
            "SELECT id FROM keyring_authenticators WHERE factor = 'sso' AND credential_id = {credential}"
        )
        .use_write_connection()
        .select()
        .await?
        .is_empty())
    }
}

/// The refresh token to keep on the identity's link, when its provider
/// revokes one.
pub(crate) fn to_keep(config: &KeyringConfig, identity: &Identity) -> Option<String> {
    let token = identity
        .refresh_token
        .clone()
        .filter(|token| !token.is_empty())?;
    let revokes = super::provider_of(config, &identity.provider)
        .ok()
        .flatten()
        .is_some_and(|provider| provider.revokes());

    revokes.then_some(token)
}

/// The links of an account's that kept a token, read before they're
/// deleted in one query, to [`revoke`] once they're gone.
pub(crate) async fn kept_by_account(kind: &str, id: i64) -> Vec<Authenticator> {
    let rows = laravel::db::query!(
        "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
            credential_id, transports, created_at, last_used_at, attestation
        FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND factor = 'sso'
            AND secret IS NOT NULL"
    )
    .use_write_connection()
    .select()
    .await;

    match rows {
        Ok(rows) => rows
            .iter()
            .filter_map(|row| Authenticator::from_row(row).ok())
            .collect(),
        Err(error) => {
            laravel::report(error);

            Vec::new()
        }
    }
}

/// Revoke what the links that are gone kept, from the queue.
pub(crate) async fn revoke(links: &[&Authenticator]) {
    let config = crate::config::current();

    for link in links {
        let (Some(token), Some(provider)) = (
            link.secret.as_deref().filter(|token| !token.is_empty()),
            link.link_provider(),
        ) else {
            continue;
        };

        if link.factor != crate::login::Factor::Sso {
            continue;
        }

        let revokes = super::provider_of(&config, provider)
            .ok()
            .flatten()
            .is_some_and(|provider| provider.revokes());

        if !revokes {
            continue;
        }

        let token = match laravel::crypt::encrypt_string(token) {
            Ok(token) => token,
            Err(error) => {
                laravel::report(error);
                continue;
            }
        };
        let provider = provider.to_owned();
        let credential_id = link.credential_id.clone();

        // Once the removal is committed, and never failing it: queued then,
        // a failure to push it (or on the sync connection, to revoke) is
        // reported, and the link is gone whatever the provider says.
        let queued = laravel::db::after_commit(move || async move {
            let job = RevokeProviderToken {
                provider,
                token,
                credential_id,
            };

            if let Err(error) = job.dispatch().await {
                laravel::report(error);
            }

            Ok(())
        })
        .await;

        if let Err(error) = queued {
            laravel::report(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use laravel::{Application, db};

    use super::RevokeProviderToken;

    fn with_replica() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs([
                ("DB_CONNECTION", "sqlite"),
                ("DATABASE_URL", "sqlite://:memory:"),
                ("DB_READ_HOSTS", "sqlite://:memory:"),
                ("DB_STICKY", "false"),
            ])
            .create()
    }

    #[laravel::test(app = with_replica)]
    async fn the_job_checks_for_a_new_link_on_the_writer(_app: Application) -> laravel::Result<()> {
        // The read pool is a separate in-memory database with no tables.
        db::query!(
            "CREATE TABLE keyring_authenticators (id TEXT, factor TEXT, credential_id TEXT)"
        )
        .statement()
        .await?;
        let job = RevokeProviderToken {
            provider: "apple".to_owned(),
            token: "unused".to_owned(),
            credential_id: Some("same-account".to_owned()),
        };
        assert!(!job.linked_again().await?);

        db::query!("INSERT INTO keyring_authenticators VALUES ('new', 'sso', 'same-account')")
            .insert()
            .await?;
        assert!(job.linked_again().await?);

        Ok(())
    }
}
