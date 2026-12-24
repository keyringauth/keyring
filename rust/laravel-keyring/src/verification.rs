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

    let email = crate::notifications::VerificationLink {
        url: url(user, emails, config)?,
        address: emails.address(user),
        minutes: config.verification_expire.as_secs() / 60,
        greeting: config
            .notifications
            .greeting(crate::notifications::Notifiable::User(user)),
        user: std::sync::Arc::new(user.clone()),
    };

    crate::emails::send(
        &email.address,
        config.notifications.verification_link_message(&email),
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
/// `Keyring::allowsSignIn()`: the application's
/// [`allow_sign_in_when()`](crate::KeyringServiceProvider::allow_sign_in_when)
/// lets them, and they've verified their address where registration hides
/// who has an account (a user type that doesn't verify addresses always
/// has). Give the browser's session to count the verification link it
/// followed, as Keyring's own sign ins do.
///
/// # Errors
///
/// When the application's [`AuthorizesSignIn`](crate::AuthorizesSignIn)
/// fails, or Keyring's service provider wasn't added for the user type.
pub async fn allows_sign_in<U>(user: &U, session: Option<&Session>) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    let config = laravel::config().section::<KeyringConfig>().clone();
    let actions = actions::of::<U>().await?;

    if config.registration.verified_before_sign_in
        && let Some(emails) = actions.emails()
        && !emails.verified(user)
        && !session.is_some_and(|session| followed_for(session, user, emails))
    {
        return Ok(false);
    }

    actions.allows_sign_in(user).await
}

/// Whether this user may sign in with an emailed code
/// ([`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in)), as
/// the PHP package's `Keyring::allowsSignIn($user, provesAddress: true)`:
/// the application's [`allow_sign_in_when()`](crate::KeyringServiceProvider::allow_sign_in_when)
/// lets them, and the code proves the inbox, so an unverified address is
/// let in, which the code then verifies, but never on an account with any
/// stored sign-in method: a password, one the application lets it have or
/// not, whatever registration hides, or any confirmed authenticator (a
/// linked identity provider, a passkey, an authenticator app), stored
/// emailed codes aside, as nothing signs in with them while the codes sign
/// in on their own. Whoever registered the address set that method up, and
/// the owner signing in by email would leave it working.
pub(crate) async fn allows_sign_in_by_email<U>(
    user: &U,
    _session: Option<&Session>,
) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let actions = actions::of::<U>().await?;
    let unverified = actions
        .emails()
        .is_some_and(|emails| !emails.verified(user));

    if unverified && has_sign_in_method(user).await? {
        return Ok(false);
    }

    actions.allows_sign_in(user).await
}

/// Whether the user has a password stored, or a confirmed authenticator of
/// any factor but the emailed code.
pub(crate) async fn has_sign_in_method<U>(user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if user
        .auth_password()
        .is_some_and(|hash| !hash.as_str().is_empty())
    {
        return Ok(true);
    }

    let config = laravel::config().section::<KeyringConfig>().clone();
    let account = crate::account::Account::of(user, &config)?;
    let (kind, id) = (&account.kind, account.id);
    let email_code = crate::login::Factor::EmailCode;
    let email_code = email_code.key();

    let stored = laravel::db::query!(
        "SELECT 1 FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
            AND confirmed_at IS NOT NULL AND factor <> {email_code}
        LIMIT 1"
    )
    .scalar::<i64>()
    .await?;

    Ok(stored.is_some())
}

/// Whether registering signs this user in, as the PHP package's
/// `Keyring::signsInAfterRegistering()`, for a registration flow of the
/// application's own that should follow the same rule: never where
/// registration hides who has an account, nor for a user
/// [`allows_sign_in()`] turns away, and otherwise what the application's
/// [`sign_in_after_registering()`](crate::KeyringServiceProvider::sign_in_after_registering)
/// says (yes without it).
///
/// # Errors
///
/// When the application's answer fails, or Keyring's service provider
/// wasn't added for the user type.
pub async fn signs_in_after_registering<U>(
    user: &U,
    request: &laravel::http::Request,
) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    if config.hides_registered_addresses() || !allows_sign_in(user, None).await? {
        return Ok(false);
    }

    actions::of::<U>()
        .await?
        .signs_in_after_registering(user, request)
        .await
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
            crate::auth_events::announce(laravel::auth::events::EmailVerified {
                user: user.clone(),
            })
            .await;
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
        crate::auth_events::announce(laravel::auth::events::EmailVerified { user: user.clone() })
            .await;
    }

    Ok(())
}
