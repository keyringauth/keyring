//! Keyring's own cookies, as the PHP package's `Cookies` makes them: the
//! device cookie, the one that ties "remember me" to its session, the
//! known-browser cookie, and the last login method's. They are
//! `SameSite=Lax`, with the session cookie's path and domain, and
//! `HttpOnly` unless queued otherwise. Wherever the app is served over HTTPS they are `Secure` too, and
//! named with the prefix that has the browser hold them to it.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::cookie::{Cookie, Removal, SameSite};
use laravel::http::{Request, Response};

use crate::sso::bindings::BindingCookie;

/// The cookies Keyring gives the browser during a request, for
/// [`AuthenticateSession`](crate::http::AuthenticateSession) to attach to
/// the response: Laravel for Rust only lets its own code queue a cookie from
/// outside the handler that returns the response.
#[derive(Debug, Clone, Default)]
pub(crate) struct QueuedCookies(Arc<Mutex<Vec<(String, Queued)>>>);

/// A cookie queued as Laravel for Rust's, or a binding cookie, which is
/// written as its own header to keep it to this host.
#[derive(Debug, Clone)]
enum Queued {
    Cookie(Cookie),
    Binding(BindingCookie),
}

impl QueuedCookies {
    /// Queue the cookie named `name`, in place of one queued before under
    /// that name.
    pub fn queue(&self, name: &str, cookie: Cookie) {
        let mut queued = self.0.lock().unwrap_or_else(PoisonError::into_inner);

        queued.retain(|(held, _)| held != name);
        queued.push((name.to_owned(), Queued::Cookie(cookie)));
    }

    /// Queue a provider's binding cookie, in place of one queued before
    /// under its name.
    pub fn queue_binding(&self, cookie: BindingCookie) {
        let mut queued = self.0.lock().unwrap_or_else(PoisonError::into_inner);

        queued.retain(|(held, _)| held != cookie.name());
        queued.push((cookie.name().to_owned(), Queued::Binding(cookie)));
    }

    /// Whether a cookie is queued under this name, removals included.
    pub fn has(&self, name: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(held, _)| held == name)
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Give the browser the cookies queued.
    pub fn attach_to(&self, response: Response) -> Response {
        let queued = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));

        queued
            .into_iter()
            .fold(response, |response, (_, cookie)| match cookie {
                Queued::Cookie(cookie) => response.with_cookie(cookie),
                Queued::Binding(cookie) => cookie.attach(response),
            })
    }
}

/// Where a cookie goes, for [`AuthenticateSession`](crate::http::AuthenticateSession)
/// to give the browser. Without it on the request the browser would keep a
/// value the tables no longer have, so that's an error rather than a cookie
/// dropped.
pub(crate) fn queued(request: &Request) -> laravel::Result<QueuedCookies> {
    request.extension::<QueuedCookies>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "Keyring's cookies can't be given to the browser: AuthenticateSession isn't running \
            on this route, so add it to the route's middleware",
        )
    })
}

/// A cookie's name: the app's own, exactly as it set it, or else Keyring's
/// with the prefix the app's setup allows, as the PHP package's
/// `Cookies::name()` gives it. A browser only takes a `__Host-` cookie
/// that's `Secure`, for the whole site and from this host alone; one shared
/// with subdomains, or kept to a path, can only be `__Secure-`. Over plain
/// HTTP it keeps its plain name.
pub(crate) fn name(configured: Option<&str>, default: &str) -> String {
    name_for(configured, default, &laravel::config())
}

pub(crate) fn name_for(
    configured: Option<&str>,
    default: &str,
    app: &laravel::config::Config,
) -> String {
    if let Some(name) = configured {
        return name.to_owned();
    }

    if !secure(app) {
        default.to_owned()
    } else if domain(app).is_none() && path(app) == "/" {
        format!("__Host-{default}")
    } else {
        format!("__Secure-{default}")
    }
}

/// Whether the app is served over HTTPS, as the PHP package's
/// `Cookies::secure()` says, for a cookie of Keyring's that isn't made here.
pub(crate) fn served_securely(app: &laravel::config::Config) -> bool {
    secure(app)
}

/// Whether the app is served over HTTPS, as the settings say rather than the
/// request: the name depends on it, so it has to be the same every time.
fn secure(app: &laravel::config::Config) -> bool {
    app.session.secure == Some(true) || app.app.url.to_lowercase().starts_with("https://")
}

/// The path the session cookie is kept to, `/` when it's left empty, as the
/// PHP package's `Cookies::path()`.
fn path(app: &laravel::config::Config) -> &str {
    match app.session.path.as_str() {
        "" => "/",
        path => path,
    }
}

/// The domain the session cookie is shared with, if any: an empty one is
/// none, as the PHP package's `blank()` takes it.
fn domain(app: &laravel::config::Config) -> Option<&str> {
    app.session
        .domain
        .as_deref()
        .filter(|domain| !domain.is_empty())
}

/// A cookie as the PHP package's `Cookies::make()` makes it: `HttpOnly`
/// when `http_only` says so, `SameSite=Lax`, with the session cookie's path and domain, and `Secure`
/// wherever the app is served over HTTPS. Where the settings don't say so,
/// `Secure` is left to the session's setting, as Laravel leaves it.
pub(crate) fn make(
    name: &str,
    value: String,
    lifetime: Duration,
    http_only: bool,
    app: &laravel::config::Config,
) -> Cookie {
    let cookie = Cookie::new(name.to_owned(), value)
        .max_age(lifetime)
        .path(path(app).to_owned())
        .http_only(http_only)
        .same_site(SameSite::Lax);
    let cookie = match domain(app) {
        Some(domain) => cookie.domain(domain.to_owned()),
        None => cookie,
    };

    if secure(app) {
        cookie.secure(true)
    } else {
        cookie
    }
}

/// The cookie's name without its prefix: the name it had before the app
/// was served over HTTPS.
pub(crate) fn unprefixed(name: &str) -> Option<&str> {
    name.strip_prefix("__Host-")
        .or_else(|| name.strip_prefix("__Secure-"))
}

/// The names of the cookies a request came with, kept so the response can
/// take back what the browser holds once the request itself has been
/// handed on.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sent(Vec<String>);

impl Sent {
    pub fn of(request: &Request) -> Self {
        Self(
            request
                .headers()
                .get_all(laravel::http::header::COOKIE)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(';'))
                .filter_map(|pair| pair.split_once('=').map(|(name, _)| name.trim().to_owned()))
                .collect(),
        )
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.iter().any(|sent| sent == name)
    }
}

/// What the browser holds under the name without its prefix, when it holds
/// nothing under the name itself: the cookie it was given before the app
/// was served over HTTPS, as the PHP package's `Cookies::earlier()`.
/// Another subdomain, or anyone on the network back then, could have set
/// that one, so it only finds what's already there, and whatever it finds
/// moves to today's name.
pub(crate) fn earlier(request: &Request, name: &str) -> Option<String> {
    let earlier = unprefixed(name)?;

    if request.cookie(name).is_some() {
        return None;
    }

    request.cookie(earlier)
}

/// Give the browser a cookie, and take back the one it held under the
/// name's earlier form, as the PHP package's `Cookies::queue()`.
pub(crate) fn queue(
    queued: &QueuedCookies,
    sent: &Sent,
    name: &str,
    value: String,
    lifetime: Duration,
    http_only: bool,
) {
    let app = laravel::config();

    queued.queue(name, make(name, value, lifetime, http_only, &app));
    forget_earlier(queued, sent, name, &app);
}

/// Have the browser drop a cookie, under whichever names it sent it, as
/// the PHP package's `Cookies::forget()`. A prefixed cookie is only dropped
/// by a response that's `Secure` the way the one that set it was, so the
/// removal is made like that one.
pub(crate) fn forget(queued: &QueuedCookies, sent: &Sent, name: &str) {
    let app = laravel::config();

    if sent.has(name) || queued.has(name) {
        queued.queue(name, removal(name, &app));
    }

    forget_earlier(queued, sent, name, &app);
}

fn forget_earlier(queued: &QueuedCookies, sent: &Sent, name: &str, app: &laravel::config::Config) {
    if let Some(earlier) = unprefixed(name).filter(|earlier| sent.has(earlier)) {
        queued.queue(earlier, removal(earlier, app));
    }
}

fn removal(name: &str, app: &laravel::config::Config) -> Cookie {
    Removal::from(make(name, String::new(), Duration::ZERO, true, app)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An app served from `url`, with the session cookie kept to `domain`
    /// and `path`.
    pub(crate) fn served(url: &str, domain: Option<&str>, path: &str) -> laravel::config::Config {
        let mut app = laravel::config::Config::default();
        app.app.url = url.to_owned();
        app.session.secure = None;
        app.session.domain = domain.map(str::to_owned);
        app.session.path = path.to_owned();
        app
    }

    #[test]
    fn names_are_prefixed_for_what_the_browser_will_hold_them_to() {
        let name = |app: &laravel::config::Config| name_for(None, "remembered_session", app);

        assert_eq!(
            name(&served("http://example.test", None, "/")),
            "remembered_session"
        );
        assert_eq!(
            name(&served("https://example.test", None, "/")),
            "__Host-remembered_session"
        );
        assert_eq!(
            name(&served("https://example.test", Some("example.test"), "/")),
            "__Secure-remembered_session"
        );
        assert_eq!(
            name_for(
                Some("mine"),
                "remembered_session",
                &served("https://example.test", None, "/")
            ),
            "mine"
        );
    }

    #[test]
    fn a_prefixed_name_had_its_plain_name_before() {
        assert_eq!(unprefixed("__Host-known_device"), Some("known_device"));
        assert_eq!(unprefixed("__Secure-known_device"), Some("known_device"));
        assert_eq!(unprefixed("known_device"), None);
    }

    #[test]
    fn a_cookie_queued_again_replaces_the_first() {
        let queued = QueuedCookies::default();
        queued.queue("a", Cookie::new("a", "1"));
        queued.queue("b", Cookie::new("b", "2"));
        queued.queue("a", Cookie::new("a", "3"));

        let held = queued.0.lock().unwrap();
        let values: Vec<(String, String)> = held
            .iter()
            .filter_map(|(_, cookie)| match cookie {
                Queued::Cookie(cookie) => {
                    let cookie = cookie::Cookie::from(cookie.clone());
                    Some((cookie.name().to_owned(), cookie.value().to_owned()))
                }
                Queued::Binding(_) => None,
            })
            .collect();

        assert_eq!(values, [("b".into(), "2".into()), ("a".into(), "3".into())]);
    }
}
