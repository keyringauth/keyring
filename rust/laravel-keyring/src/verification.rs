//! Email verification links, and who may sign in while an address isn't
//! verified, as the PHP package's `VerificationLink` and
//! `KeyringManager::allowsSignIn()`.
//!
//! Where registration hides who has an account, a new user can't sign in
//! until their address is verified: a password that worked straight away
//! would tell whoever just registered an address that it was free. The link
//! alone verifies nothing. Followed while signed out, it lets that one
//! browser sign in to that one account, and signing in is what verifies the
//! address, so it takes the mailbox and the password together.

use laravel::auth::Authenticatable;
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

use crate::actions::{self, Emails};
use crate::config::KeyringConfig;
use crate::user::IntegerId;

/// Where a followed link is kept, as the PHP package's `VerificationLink::KEY`.
pub(crate) const KEY: &str = "keyring.verifying";

#[derive(Serialize, Deserialize)]
struct Followed {
    id: String,
    hash: String,
    expires: i64,
}

/// The `{hash}` of a verification link: the SHA-1 of the address, in hex.
pub(crate) fn hash(address: &str) -> String {
    hex::encode(Sha1::digest(address.as_bytes()))
}

/// The path a user's verification link opens, without its signature.
fn path<U: Authenticatable>(user: &U, emails: &Emails<U>) -> laravel::Result<String> {
    let id = serde_json::to_value(user.auth_id())?;
    let id = id.as_str().map_or_else(|| id.to_string(), str::to_owned);

    Ok(crate::urls::path(&format!(
        "/email/verify/{id}/{}",
        hash(&emails.address(user))
    )))
}

/// The user's verification link, signed relative to the site for
/// `verification_expire`, as the PHP package builds Laravel's `VerifyEmail`
/// link, and started from `APP_URL`.
pub(crate) fn url<U: Authenticatable>(
    user: &U,
    emails: &Emails<U>,
    config: &KeyringConfig,
) -> laravel::Result<String> {
    let expires = laravel::now().timestamp().as_second()
        + i64::try_from(config.verification_expire.as_secs()).unwrap_or(i64::MAX / 2);

    Ok(crate::emails::link(&crate::signed::sign(
        &path(user, emails)?,
        &[],
        expires,
    )?))
}

/// Email the user a verification link, unless their address is verified.
pub(crate) async fn send_link<U>(user: &U, config: &KeyringConfig) -> laravel::Result<()>
where
    U: Authenticatable,
{
    let actions = actions::of::<U>().await?;
    let Some(emails) = actions.emails() else {
        return Ok(());
    };

    if emails.verified(user) {
        return Ok(());
    }

    let url = url(user, emails, config)?;

    crate::emails::send(
        &emails.address(user),
        crate::emails::verification_link(&url),
    )
    .await
}

/// Keep a link whose signature has been checked, for as long as it's good,
/// under a new session ID: one only the browser that followed it holds.
pub(crate) fn remember(
    session: &Session,
    id: &str,
    hash: &str,
    expires: i64,
) -> laravel::Result<()> {
    session.regenerate()?;
    session.put(
        KEY,
        Followed {
            id: id.to_owned(),
            hash: hash.to_owned(),
            expires,
        },
    );

    Ok(())
}

/// Whether this browser followed the link sent to the user's address.
fn followed_for<U: Authenticatable>(session: &Session, user: &U, emails: &Emails<U>) -> bool {
    let Some(link) = session.get::<Followed>(KEY) else {
        return false;
    };
    let Ok(id) = serde_json::to_value(user.auth_id()) else {
        return false;
    };
    let id = id.as_str().map_or_else(|| id.to_string(), str::to_owned);

    bool::from(id.as_bytes().ct_eq(link.id.as_bytes()))
        & bool::from(
            hash(&emails.address(user))
                .as_bytes()
                .ct_eq(link.hash.as_bytes()),
        )
        && link.expires >= laravel::now().timestamp().as_second()
}

/// Whether this user may be signed in, as the PHP package's
/// `allowsSignIn()`: they've verified their address, where registration
/// hides who has an account, or this browser followed their link. A user
/// type that doesn't verify addresses always may.
pub(crate) async fn allows_sign_in<U>(user: &U, session: Option<&Session>) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    if !config.registration.verified_before_sign_in {
        return Ok(true);
    }

    let actions = actions::of::<U>().await?;
    let Some(emails) = actions.emails() else {
        return Ok(true);
    };

    Ok(emails.verified(user) || session.is_some_and(|session| followed_for(session, user, emails)))
}

/// Signing in from a browser that followed the link verifies the address,
/// as the PHP package's `VerificationLink::signedIn()`.
pub(crate) async fn signed_in<U>(user: &U, session: &Session) -> laravel::Result<()>
where
    U: Authenticatable,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    if !config.registration.verified_before_sign_in {
        return Ok(());
    }

    let actions = actions::of::<U>().await?;
    let Some(emails) = actions.emails() else {
        return Ok(());
    };

    if followed_for(session, user, emails) {
        if !emails.verified(user) {
            emails.mark_verified(user.clone()).await?;
        }

        session.forget(KEY);
    }

    Ok(())
}

/// A reset link went to the address too, so finishing one proves it like
/// the verification link does, where registration hides who has an
/// account, as the PHP package's `VerificationLink::passwordReset()`.
pub(crate) async fn password_reset<U>(user: &U) -> laravel::Result<()>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    if !config.registration.verified_before_sign_in {
        return Ok(());
    }

    let actions = actions::of::<U>().await?;

    if let Some(emails) = actions.emails()
        && !emails.verified(user)
    {
        emails.mark_verified(user.clone()).await?;
    }

    Ok(())
}
