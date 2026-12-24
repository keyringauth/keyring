//! Keeping a user who has to choose a new password on the page where they
//! do, as the PHP package's `RequirePasswordChange` middleware, and where
//! they were going when it stopped them, as its `Detours` (see
//! [`detours`](super::detours)).

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;

use super::config;
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::passwords::holds;
use crate::user::IntegerId;

/// Keeps a user held until they choose a new password
/// ([`require_password_change`](crate::require_password_change)) to the
/// page where they do, `password_change_url`, until they have: a JSON
/// request is the `403` `change-password`, with that page as its
/// `redirect`, and a page visit is sent there.
///
/// Guests are let through, and so are the routes a held user still needs:
/// changing the password, confirming, signing out and verifying their
/// email, the `password_change_url` page itself, and the paths in
/// `password_change_except`.
///
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) adds it to the
/// end of the `web` group, after [`AuthenticateSession`](super::AuthenticateSession),
/// unless `sessions.middleware` is off
/// ([`Sessions::middleware`](crate::config::Sessions::middleware)): then
/// the application adds both itself.
pub struct RequirePasswordChange<P>(PhantomData<fn() -> P>);

impl<P> RequirePasswordChange<P> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Default for RequirePasswordChange<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Clone for RequirePasswordChange<P> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<P> std::fmt::Debug for RequirePasswordChange<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RequirePasswordChange")
    }
}

impl<P> Middleware for RequirePasswordChange<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        let Some(session) = request.extension::<Session>().cloned() else {
            return Ok(next.run(request).await);
        };

        if excepted(&request, &config) {
            return Ok(next.run(request).await);
        }

        let (request, auth) = super::session::auth_of::<P::User>(request).await?;

        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };

        // Only the user can choose their password, so whoever is
        // impersonating them isn't held to it.
        if crate::impersonation::active(&session) {
            return Ok(next.run(request).await);
        }

        let account = Account::of(&user, &config)?;

        if confirms_at_provider::<P>(&request, &session, &config, &user).await?
            || !holds::holds_session(&user, &account, &session).await?
        {
            return Ok(next.run(request).await);
        }

        // Saved here rather than in the answer, so the new password carries
        // them on to it.
        super::detours::remember(
            &session,
            &request,
            &user,
            &config,
            super::detours::PASSWORD_CHANGE,
            None,
            None,
        )?;

        required(&request, &config)
    }
}

/// Whether the request is an identity provider's callback for a confirm,
/// which a held user may finish as they may the confirm page's own
/// factors, as the PHP package's `confirmsAtProvider()`: its state names a
/// confirm, expired or not, or names nothing while a confirm is in
/// progress. A callback for a new link isn't let through.
async fn confirms_at_provider<P>(
    request: &Request,
    session: &Session,
    config: &KeyringConfig,
    user: &P::User,
) -> laravel::Result<bool>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    // Only single sign-on's own callback, for a provider that's configured:
    // an application's route of the same shape isn't let through, wherever
    // `prefix` and `domain` put Keyring's.
    let name = super::sso::provider_name(request);
    let callback = crate::sso::enabled(config)
        && super::keyrings_route(request) == Some("sso::callback")
        && config
            .sso
            .providers
            .iter()
            .any(|provider| provider.name == name);

    if !callback {
        return Ok(false);
    }

    // Read as the callback reads it: a provider that posts back has its
    // state in what the one-time key holds, not the query string.
    let query = crate::sso::flow::received(request, session, config, &name).await?;

    let Some(state) = query
        .get("state")
        .and_then(serde_json::Value::as_str)
        .filter(|state| !state.is_empty())
        .map(str::to_owned)
    else {
        return Ok(false);
    };

    if let Some(pending) = crate::sso::pending::peek(session, &state) {
        return Ok(pending.purpose == crate::sso::CONFIRM);
    }

    let users = laravel::container::resolve::<P>().await?;

    Ok(crate::login::attempts::current_for(
        session,
        crate::login::Purpose::Confirm,
        Some(user.auth_id().to_i64()?),
        &*users,
        config,
        crate::login::unix_now(),
    )
    .await?
    .is_some())
}

/// The routes a held user still needs, as the PHP package's `$except`:
/// `user-password.update`, `user-password.destroy` (removing the password
/// ends the hold too), `keyring.confirm.*`, `keyring.sso.confirm`, `logout` and
/// `verification.*`, known by the route the request matched, so only ones
/// Keyring registered; the page they're sent to for every method, and the
/// application's own `password_change_except`.
fn excepted(request: &Request, config: &KeyringConfig) -> bool {
    let path = request_path(request);

    let keyrings = super::keyrings_route(request).is_some_and(|handler| {
        handler == "passwords::change"
            || handler == "passwords::destroy"
            || handler == "destroy"
            || handler.starts_with("challenge::confirm_")
            || handler == "sso::reauthenticate"
            || handler.starts_with("verification::")
    });

    keyrings
        || config
            .password_change_url
            .as_deref()
            .is_some_and(|url| path == path_of(url))
        || config
            .password_change_except
            .iter()
            .any(|except| match except.strip_suffix('*') {
                Some(prefix) => path.starts_with(prefix),
                None => path == path_of(except),
            })
}

use super::respond::{path_of, request_path};

/// The PHP package's `PasswordChangeRequiredResponse`: a JSON request is a
/// `403` naming `password_change_url` as the setting has it, and a page
/// visit is sent there, or answered `403` when there's no such page, or
/// it's this one.
fn required(request: &Request, config: &KeyringConfig) -> laravel::Result<Response> {
    super::respond(
        request,
        &super::KeyringResponse::PasswordChangeRequired {
            redirect: config.password_change_url.clone(),
        },
    )
}
