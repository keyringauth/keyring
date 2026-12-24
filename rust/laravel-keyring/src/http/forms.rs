//! The rate limits on Keyring's form routes and on the pages emailed links
//! open, as the PHP package's `keyring` and `keyring-pages` limiters.

use laravel::auth::Authenticatable;
use laravel::http::Request;
use laravel::rate_limit::{self, Limit};

use crate::config::KeyringConfig;
use crate::events;
use crate::user::IntegerId;

/// The PHP package's `keyring` limiter, as `keyring.throttle` runs it: once
/// the route's other checks have passed. Six a minute, counted against the
/// signed-in user (`limits.forms`), or against the address for a guest
/// (`limits.guest_forms`). A refusal is Laravel's `429`, after saying so
/// ([`RateLimited`](events::RateLimited)) for the security log.
pub(super) async fn limit<U>(
    config: &KeyringConfig,
    request: &Request,
    user: Option<&U>,
    route: &str,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let (key, limit) = match user {
        Some(user) => (
            format!(
                "user:{}:{}",
                config.authenticatable_type,
                user.auth_id().to_i64()?
            ),
            config.limits.forms,
        ),
        None => (
            config.client_ip(request).to_string(),
            config.limits.guest_forms,
        ),
    };

    run("keyring", &key, limit, user, route).await
}

/// The PHP package's `keyring-pages` limiter, on the pages emailed links
/// open: sixty a minute from one address (`limits.pages`), so opening them
/// doesn't use up the few tries their buttons get.
pub(super) async fn limit_pages<U>(
    config: &KeyringConfig,
    request: &Request,
    user: Option<&U>,
    route: &str,
) -> laravel::Result<()>
where
    U: Authenticatable,
{
    run(
        "keyring-pages",
        &config.client_ip(request).to_string(),
        config.limits.pages,
        user,
        route,
    )
    .await
}

async fn run<U: Authenticatable>(
    limiter: &str,
    key: &str,
    limit: Option<u32>,
    user: Option<&U>,
    route: &str,
) -> laravel::Result<()> {
    let Some(limit) = limit.filter(|limit| *limit > 0).map(Limit::per_minute) else {
        return Ok(());
    };
    let key = format!("{limiter}|{key}");

    if let Err(refused) = rate_limit::check(&key, limit).await? {
        events::dispatch(events::RateLimited {
            user: user.cloned(),
            limiter: limiter.to_owned(),
            route: Some(route.to_owned()),
            retry_after: super::retry_after(&refused),
        })
        .await?;

        return Err(super::throttled(refused));
    }

    rate_limit::hit(&key, limit).await?;

    Ok(())
}

/// The PHP package's `keyring-provider-notifications` limiter:
/// `limits.provider_notifications` a minute from one IP address.
pub(super) async fn limit_provider_notifications<U: Authenticatable>(
    request: &Request,
    config: &KeyringConfig,
) -> laravel::Result<()> {
    let Some(per_minute) = config
        .limits
        .provider_notifications
        .filter(|limit| *limit > 0)
    else {
        return Ok(());
    };
    let key = format!(
        "keyring-provider-notifications|{}",
        config.client_ip(request)
    );

    if let Err(refused) = rate_limit::attempt(&key, Limit::per_minute(per_minute)).await? {
        events::dispatch(events::RateLimited::<U> {
            user: None,
            limiter: "keyring-provider-notifications".to_owned(),
            route: Some("keyring.sso.notifications".to_owned()),
            retry_after: super::retry_after(&refused),
        })
        .await?;

        return Err(super::throttled(refused));
    }

    Ok(())
}

/// The PHP package's `keyring-login-options` limiter: `limits.login_options`
/// (sixty) a minute from one address, on passkey options and every trip to
/// an identity provider and back. A refusal is Laravel's `429`, after
/// saying so ([`RateLimited`](events::RateLimited)).
pub(super) async fn limit_login_options<U: Authenticatable>(
    request: &Request,
    config: &KeyringConfig,
    user: Option<&U>,
    route: &str,
) -> laravel::Result<()> {
    let Some(per_minute) = config.limits.login_options.filter(|limit| *limit > 0) else {
        return Ok(());
    };
    let key = format!("keyring-login-options|{}", config.client_ip(request));

    if let Err(refused) = rate_limit::attempt(&key, Limit::per_minute(per_minute)).await? {
        events::dispatch(events::RateLimited {
            user: user.cloned(),
            limiter: "keyring-login-options".to_owned(),
            route: Some(route.to_owned()),
            retry_after: super::retry_after(&refused),
        })
        .await?;

        return Err(super::throttled(refused));
    }

    Ok(())
}
