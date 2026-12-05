//! The method a browser last signed in with, with
//! `features.last_login_method`, as the PHP package's `LastLoginMethod`:
//! the factor key that started the sign in, or `sso:` and the provider's
//! name. It's kept in a cookie rather than on the account, since the login
//! page that shows it doesn't know who's there yet, and the page gets it as
//! its `lastLoginMethod` prop. Every value is checked against what the login
//! page offers before it's used.
//!
//! The cookie is never encrypted, so the page's scripts can read it. The
//! PHP package leaves it out of `EncryptCookies` itself; Laravel for Rust
//! only takes the application's own list, so the application adds
//! [`unencrypted_cookies`] to it:
//!
//! ```no_run
//! # fn configure() -> laravel::foundation::ApplicationBuilder {
//! use laravel::cookie::EncryptCookies;
//! use laravel_keyring::KeyringConfig;
//!
//! laravel::Application::configure().with_middleware(|middleware, config| {
//!     middleware.replace(EncryptCookies::except(
//!         laravel_keyring::last_login_method::unencrypted_cookies(config.section::<KeyringConfig>()),
//!     ));
//! })
//! # }
//! ```
//!
//! Without it the cookie is encrypted like any other: the login page's prop
//! still has the method, and only the page's scripts can't read it.

use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::http::Request;

use crate::config::KeyringConfig;
use crate::cookies::{self, Sent};
use crate::login::{Factor, Proof};
use crate::user::IntegerId;

/// The cookie's name, before any prefix.
pub const COOKIE: &str = "last_login_method";

/// The names `EncryptCookies` has to leave as they are for the cookie, as
/// the PHP package lists them in `EncryptCookies::except()`: the name the
/// application gave it in `last_login_method.cookie`, or else
/// `last_login_method` and its `__Host-` and `__Secure-` forms. None with
/// the feature off.
pub fn unencrypted_cookies(config: &KeyringConfig) -> Vec<String> {
    if !config.features.last_login_method {
        return Vec::new();
    }

    match &config.last_login_method.cookie {
        Some(name) => vec![name.clone()],
        None => vec![
            COOKIE.to_owned(),
            format!("__Host-{COOKIE}"),
            format!("__Secure-{COOKIE}"),
        ],
    }
}

/// The method the browser last signed in with, such as `passkey` or
/// `sso:google`, as the PHP package's `Keyring::lastLoginMethod()`: `None`
/// when it has none the login page still offers, and with the feature off.
/// Nor is the cookie from before the app was served over HTTPS read, under
/// the name without its prefix: another subdomain could have set that one,
/// and all that's lost is the hint until the next sign in.
pub fn of(request: &Request) -> Option<String> {
    let config = laravel::config().section::<KeyringConfig>().clone();

    if !config.features.last_login_method {
        return None;
    }

    request
        .cookie(&cookie(&config))
        .filter(|method| offered(&config, method))
}

/// Have the browser drop the cookie with the response, such as when the
/// user declines consent, as the PHP package's
/// `Keyring::forgetLastLoginMethod()`. It fails on a route without
/// [`AuthenticateSession`](crate::http::AuthenticateSession), which gives
/// the browser Keyring's cookies, unless there's nothing to drop.
pub fn forget(request: &Request) -> laravel::Result<()> {
    let config = laravel::config().section::<KeyringConfig>().clone();
    let name = cookie(&config);
    let sent = Sent::of(request);

    if !sent.has(&name) && request.extension::<cookies::QueuedCookies>().is_none() {
        return Ok(());
    }

    cookies::forget(&cookies::queued(request)?, &sent, &name);

    Ok(())
}

/// Once a sign in completes, remember what started it, unless the
/// application says not to, in which case the browser's cookie goes too.
/// Anything that fails on the way, the application's callback included, is
/// reported and sets nothing: the user is already signed in, and that
/// mustn't fail over a hint.
pub(crate) async fn signed_in<U>(
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    proved: &[Proof],
) where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if !config.features.last_login_method {
        return;
    }

    if let Err(error) = remember(request, config, user, proved).await {
        laravel::report(error);
    }
}

async fn remember<U>(
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    proved: &[Proof],
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(method) = method_of(config, user, proved).await? else {
        return Ok(());
    };

    if !offered(config, &method) {
        return Ok(());
    }

    let name = cookie(config);
    // As the PHP package's cookie refuses a name that's empty.
    if name.is_empty() {
        return Err(laravel::Error::msg(
            "Keyring: last_login_method.cookie is empty, so the last login method can't be remembered. Set it to a name, or to None for last_login_method.",
        ));
    }

    let queued = cookies::queued(request)?;
    let sent = Sent::of(request);

    // A callback that fails counts as a no, and is reported.
    let remembers = match crate::actions::of::<U>()
        .await?
        .remembers_last_login_method(request, user, &method)
        .await
    {
        Ok(remembers) => remembers,
        Err(error) => {
            laravel::report(error);
            false
        }
    };

    if !remembers {
        cookies::forget(&queued, &sent, &name);

        return Ok(());
    }

    // In whole minutes, as the PHP package queues it.
    let lifetime =
        Duration::from_secs(config.last_login_method.cookie_lifetime.as_secs() / 60 * 60);

    cookies::queue(
        &queued,
        &sent,
        &name,
        method,
        lifetime,
        config.last_login_method.http_only,
    );

    Ok(())
}

/// What started the sign in: the first factor proved, or for single
/// sign-on, `sso:` and the provider the user's link was made with. `None`
/// for a sign in that proved nothing, or a link that's gone.
async fn method_of<U>(
    config: &KeyringConfig,
    user: &U,
    proved: &[Proof],
) -> laravel::Result<Option<String>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(first) = proved.first() else {
        return Ok(None);
    };

    if first.factor != Factor::Sso {
        return Ok(Some(first.factor.key().to_owned()));
    }

    let held = crate::login::authenticators::load(
        config,
        user.auth_id().to_i64()?,
        user.auth_password().is_some(),
    )
    .await?;

    Ok(held
        .iter()
        .find(|authenticator| Some(&authenticator.id) == first.authenticator.as_ref())
        .and_then(|authenticator| authenticator.link_provider())
        .map(|provider| format!("{}:{provider}", Factor::Sso.key())))
}

/// Refuse a `last_login_method.cookie` another cookie has, as the PHP
/// package checks it at boot: the session cookie's, the device cookie's,
/// "remember me"'s or the known-browser cookie's, under its plain or
/// prefixed name. Left unencrypted, it would send that cookie unencrypted
/// too, and set over its value.
pub(crate) fn check_settings(
    config: &KeyringConfig,
    app: &laravel::config::Config,
) -> laravel::Result<()> {
    let Some(name) = config
        .last_login_method
        .cookie
        .as_deref()
        .filter(|_| config.features.last_login_method)
    else {
        return Ok(());
    };

    let taken = [
        Some(app.session.cookie.as_str()),
        config.devices.cookie.as_deref(),
        Some(crate::devices::COOKIE),
        config.sessions.remember_cookie.as_deref(),
        Some(crate::remember::COOKIE),
        Some(crate::devices::BROWSER_COOKIE),
    ];
    let collides = taken.into_iter().flatten().any(|taken| {
        name == taken || name == format!("__Host-{taken}") || name == format!("__Secure-{taken}")
    });

    if collides {
        return Err(laravel::Error::msg(format!(
            "Keyring: last_login_method.cookie is {name:?}, which another cookie has: the session's, the device's or \"remember me\"'s. Set it to a name of its own, or to None for last_login_method."
        )));
    }

    Ok(())
}

/// `last_login_method.cookie`, or `last_login_method` with the prefix the
/// application's setup allows: `__Host-last_login_method` over HTTPS.
fn cookie(config: &KeyringConfig) -> String {
    cookies::name(config.last_login_method.cookie.as_deref(), COOKIE)
}

/// Whether the login page offers the method: a factor the application has
/// that can start a sign in, or a provider single sign-on has a button for,
/// one that can be built. Anything else, such as a value someone planted
/// in the browser, counts for nothing. Every first factor of the
/// application's own counts as one that starts a sign in, since that's all
/// one does.
fn offered(config: &KeyringConfig, method: &str) -> bool {
    if let Some(provider) = method.strip_prefix("sso:") {
        return crate::sso::enabled(config)
            && matches!(crate::sso::provider_of(config, provider), Ok(Some(_)));
    }

    let factor = Factor::from_key(method);

    factor != Factor::Sso && factor.starts_sign_in() && config.registers(&factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cookie_is_left_unencrypted_under_every_name_it_can_have() {
        let mut config = KeyringConfig::default();
        assert!(unencrypted_cookies(&config).is_empty());

        config.features.last_login_method = true;
        assert_eq!(
            unencrypted_cookies(&config),
            [
                "last_login_method",
                "__Host-last_login_method",
                "__Secure-last_login_method"
            ]
        );

        config.last_login_method.cookie = Some("signed_in_with".to_owned());
        assert_eq!(unencrypted_cookies(&config), ["signed_in_with"]);
    }

    #[test]
    fn a_cookie_name_another_cookie_has_is_refused() {
        let mut config = KeyringConfig::default();
        config.features.last_login_method = true;
        let mut app = laravel::config::Config::default();
        app.session.cookie = "app_session".to_owned();
        config.devices.cookie = Some("my_device".to_owned());

        for name in [
            "app_session",
            "my_device",
            "__Host-known_device",
            "remembered_session",
            "__Secure-remembered_session",
            "known_browser",
        ] {
            config.last_login_method.cookie = Some(name.to_owned());
            assert!(check_settings(&config, &app).is_err(), "{name}");
        }

        config.last_login_method.cookie = Some("signed_in_with".to_owned());
        assert!(check_settings(&config, &app).is_ok());

        config.features.last_login_method = false;
        config.last_login_method.cookie = Some("app_session".to_owned());
        assert!(check_settings(&config, &app).is_ok());
    }

    #[test]
    fn only_a_method_the_login_page_offers_counts() {
        let config = KeyringConfig::default();

        assert!(offered(&config, "password"));
        assert!(offered(&config, "passkey"));
        for method in [
            "nope",
            "totp",
            "recovery",
            "sso",
            "sso:",
            "sso:gone",
            "<script>alert(1)</script>",
        ] {
            assert!(!offered(&config, method), "{method}");
        }
    }
}
