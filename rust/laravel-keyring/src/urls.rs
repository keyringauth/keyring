//! Where Keyring's own routes are, from [`KeyringConfig::prefix`] and
//! [`KeyringConfig::domain`], as the PHP package's `keyring.prefix` and
//! `keyring.domain` place them, and the URLs of its pages that follow:
//! the PHP package names its routes and asks Laravel for their URLs, so a
//! prefix and a domain carry through to every redirect, JSON answer and
//! emailed link; the crate builds them from these two settings.
//!
//! Emailed links take the prefix, but not the domain: they start from
//! `APP_URL` (see [`emails::link`](crate::emails::link)), as the PHP
//! package's `Url::route()` makes the route's path relative and puts it
//! after the link root.

use crate::config::KeyringConfig;

/// The path of one of Keyring's routes, as it's registered: under
/// [`KeyringConfig::prefix`]. A query string is kept.
pub(crate) fn path(path: &str) -> String {
    path_in(&laravel::config().section::<KeyringConfig>().prefix, path)
}

/// The path under a prefix, as Laravel for Rust's router joins a group's
/// prefix and a route's URI: one slash between them, none at the end, and
/// `/` for nothing at all.
pub(crate) fn path_in(prefix: &str, path: &str) -> String {
    let joined = format!(
        "{}/{}",
        prefix.trim_matches('/'),
        path.trim_start_matches('/')
    );
    let joined = joined.trim_matches('/');

    format!("/{joined}")
}

/// Whether a route, by its URI pattern and handler, is Keyring's own at
/// `path` (as [`path`] gives it): registered there, or by this crate under
/// a group of the application's own with a prefix of its own. Keyring's
/// URLs don't follow a group's prefix, so it's no way to move the routes
/// (set [`KeyringConfig::prefix`]), but the session lock and the emailed
/// links' headers still hold for them there rather than quietly going.
pub(crate) fn is_route(uri: &str, handler: &str, path: &str) -> bool {
    uri == path
        || (handler.starts_with(concat!(env!("CARGO_CRATE_NAME"), "::"))
            && path != "/"
            && uri.ends_with(path))
}

/// The full URL of one of Keyring's own pages, for a redirect or a JSON
/// answer, as the PHP package's `route()`: on [`KeyringConfig::domain`]
/// with the request's scheme and port when it's set, and otherwise on the
/// request's origin (or `APP_URL`'s outside a request).
pub(crate) fn url(path: &str) -> String {
    let path = self::path(path);

    match origin() {
        Some(origin) => format!("{origin}{}", if path == "/" { "" } else { &path }),
        None => laravel::url::to(&path),
    }
}

/// The origin of [`KeyringConfig::domain`]: its host, with the current
/// request's scheme and port, as Laravel makes the URL of a route on a
/// domain. `None` without one.
pub(crate) fn origin() -> Option<String> {
    let host = host(laravel::config().section::<KeyringConfig>())?;

    on_host(&laravel::url::to("/"), &host)
}

/// The origin with its host replaced, without a default port.
fn on_host(origin: &str, host: &str) -> Option<String> {
    let mut url = url::Url::parse(origin).ok()?;
    url.set_host(Some(host)).ok()?;

    Some(url.origin().ascii_serialization())
}

/// [`KeyringConfig::domain`] as the host the routes answer on: lowercase,
/// without a scheme. `None` without one, or an empty one.
pub(crate) fn host(config: &KeyringConfig) -> Option<String> {
    let domain = config.domain.as_deref()?.trim();
    let lower = domain.to_ascii_lowercase();
    let host = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower)
        .trim_end_matches('/');

    (!host.is_empty()).then(|| host.to_owned())
}

/// Refuse a domain that names no single host, which the crate couldn't
/// make URLs on: one with `{parameters}`, a port, a path, userinfo or
/// anything else that isn't a host's labels. The PHP package lets one with
/// parameters route, and then fails to make a URL to it; this says so at
/// startup.
pub(crate) fn check(config: &KeyringConfig) -> laravel::Result<()> {
    // Keyring makes its URLs from the prefix as it's written, so it has to
    // be a plain path: a `{parameter}` there would be sent as it is.
    if config.prefix.chars().any(|character| {
        matches!(character, '{' | '}' | '?' | '#')
            || character.is_whitespace()
            || character.is_control()
    }) {
        return Err(laravel::Error::msg(format!(
            "Keyring: prefix {:?} isn't a plain path. Set it to the path Keyring's routes are under, such as account, without {{parameters}}, a query or a fragment.",
            config.prefix
        )));
    }

    let Some(host) = host(config) else {
        return Ok(());
    };
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };

    if host.len() > 253 || !host.split('.').all(label) {
        return Err(laravel::Error::msg(format!(
            "Keyring: domain {:?} isn't a plain host. Set it to the host Keyring's routes answer on, such as auth.example.com, without a port, a path or {{parameters}}.",
            config.domain.as_deref().unwrap_or_default()
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_go_under_the_prefix() {
        assert_eq!(path_in("", "/login"), "/login");
        assert_eq!(path_in("/account", "/login"), "/account/login");
        assert_eq!(path_in("account/", "/login"), "/account/login");
        assert_eq!(path_in("/account", "/"), "/account");
        assert_eq!(path_in("", "/"), "/");
        assert_eq!(
            path_in("/account", "/reset-password/a?email=b"),
            "/account/reset-password/a?email=b"
        );
    }

    #[test]
    fn the_domain_keeps_the_requests_scheme_and_port() {
        assert_eq!(
            on_host("http://localhost:8000", "auth.example.test").as_deref(),
            Some("http://auth.example.test:8000")
        );
        assert_eq!(
            on_host("https://example.test", "auth.example.test").as_deref(),
            Some("https://auth.example.test")
        );
    }

    #[test]
    fn only_a_plain_path_is_a_prefix() {
        let with = |prefix: &str| KeyringConfig {
            prefix: prefix.to_owned(),
            ..KeyringConfig::default()
        };

        assert!(check(&with("/account")).is_ok());
        // A word Keyring's own paths use is a path like any other.
        assert!(check(&with("/revert/account")).is_ok());

        for prefix in ["/{team}", "/account?x=1", "/account#top", "/my account"] {
            assert!(check(&with(prefix)).is_err(), "{prefix}");
        }
    }

    #[test]
    fn keyrings_own_route_is_known_under_a_group_of_the_applications() {
        let keyring = "laravel_keyring::http::login::store<app::Users>";

        assert!(is_route("/login", keyring, "/login"));
        assert!(is_route("/login", "app::login", "/login"));
        assert!(is_route("/nested/login", keyring, "/login"));
        assert!(!is_route("/nested/login", "app::login", "/login"));
        assert!(!is_route("/nested/xlogin", keyring, "/login"));
    }

    #[test]
    fn only_a_plain_host_is_a_domain() {
        let with = |domain: &str| KeyringConfig {
            domain: Some(domain.to_owned()),
            ..KeyringConfig::default()
        };

        assert!(check(&KeyringConfig::default()).is_ok());
        assert!(check(&with("auth.example.test")).is_ok());
        assert!(check(&with("https://Auth.Example.test")).is_ok());
        assert_eq!(
            host(&with("https://Auth.Example.test")).as_deref(),
            Some("auth.example.test")
        );

        for domain in [
            "{account}.example.test",
            "auth.example.test:8000",
            "auth.example.test/path",
            "user@auth.example.test",
            "-auth.example.test",
            "auth..example.test",
        ] {
            assert!(check(&with(domain)).is_err(), "{domain}");
        }
    }
}
