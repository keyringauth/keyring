//! Where a user was going when Keyring sent them off to enroll or to choose
//! a new password, to carry on there once they have, as the PHP package's
//! `Detours`.
//!
//! Kept as `{ url, user, at }` under Keyring's own keys, never
//! `url.intended`: the sign in just used that up, and the application
//! writes to it too. It's saved only for a page the browser navigated to,
//! so an image, a `fetch()` or a prefetch can't take its place, and it's
//! only handed back on the application's own origin, to the user it was
//! saved for, within the hour.
//!
//! A page saved with the requirement that sent the user away keeps it as
//! `requirement`, and is only handed back once the account can meet it.

use laravel::auth::Authenticatable;
use laravel::http::{Method, Request};
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::respond::{is_own_origin, path_of};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::login::{Requirement, authenticators, keyring};
use crate::user::IntegerId;

/// Where a user was going when sent to enroll: the PHP package's
/// `Detours::ENROLLMENT`.
pub(crate) const ENROLLMENT: &str = "keyring.continue_after_enrollment";

/// Where a user was going when held to choose a new password: the PHP
/// package's `Detours::PASSWORD_CHANGE`.
pub(crate) const PASSWORD_CHANGE: &str = "keyring.continue_after_password_change";

/// Seconds a saved page stays worth going back to.
const LIFETIME: i64 = 3600;

#[derive(Serialize, Deserialize)]
struct Detour {
    url: String,
    user: Owner,
    at: i64,
    /// What the page needs the account to meet, as it was saved. Kept as it
    /// came, so one that can't be read is refused rather than an error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requirement: Option<Value>,
}

/// Who a page was saved for, as the session registry tells users apart:
/// the user type as `keyring_sessions` keeps it, and the ID.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Owner {
    #[serde(rename = "type")]
    kind: String,
    id: String,
}

impl Owner {
    fn of<U>(user: &U, config: &KeyringConfig) -> laravel::Result<Self>
    where
        U: Authenticatable,
        U::Id: IntegerId,
    {
        let account = Account::of(user, config)?;

        Ok(Self {
            kind: account.session_kind.clone(),
            id: account.session_user_id(),
        })
    }
}

/// Save where this request was going, as the PHP package's
/// `Detours::remember()`: the page itself, or for one of Keyring's own pages
/// only the `url` it says it was there for. Anything but a navigation, and
/// anything off the application's origins or on the detour's own page,
/// leaves what's saved alone.
///
/// With a `requirement`, the page is only handed back once the account can
/// meet it: what sent the user away, so meeting less would only send them
/// back.
pub(crate) fn remember<U>(
    session: &Session,
    request: &Request,
    user: &U,
    config: &KeyringConfig,
    key: &str,
    url: Option<String>,
    requirement: Option<&Requirement>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if !is_navigation(request) {
        return Ok(());
    }

    let url = match url {
        Some(url) => url,
        None if is_keyrings_own(request.path()) => return Ok(()),
        None => request.full_url(),
    };

    if !is_own_origin(request, &url) || is_destination(key, &url, config) {
        return Ok(());
    }

    session.put(
        key,
        Detour {
            url,
            user: Owner::of(user, config)?,
            at: laravel::now().timestamp().as_second(),
            requirement: requirement.map(serde_json::to_value).transpose()?,
        },
    );

    Ok(())
}

/// The page saved under `key`, if it's still one to go to for the signed-in
/// user, as the PHP package's `Detours::pull()`. One whose requirement a
/// confirm can't meet yet stays saved, for the sign-in method that lets it.
/// Anything else is forgotten either way. A page saved without a
/// requirement is handed back as it is.
pub(crate) async fn pull<U>(
    session: &Session,
    request: &Request,
    user: &U,
    config: &KeyringConfig,
    key: &str,
) -> laravel::Result<Option<String>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    // Pulled as it is, so something that isn't a saved page goes too.
    let Some(saved) = session
        .pull::<Value>(key)
        .and_then(|saved| serde_json::from_value::<Detour>(saved).ok())
    else {
        return Ok(None);
    };

    let age = laravel::now().timestamp().as_second() - saved.at;

    if saved.user != Owner::of(user, config)?
        || !(0..=LIFETIME).contains(&age)
        || !is_own_origin(request, &saved.url)
    {
        return Ok(None);
    }

    let Some(requirement) = &saved.requirement else {
        return Ok(Some(saved.url));
    };

    let Ok(requirement) = serde_json::from_value::<Requirement>(requirement.clone()) else {
        return Ok(None);
    };

    // As a step-up asks, so a page handed back sends the user to confirm,
    // not back to enroll. Recovery codes aren't counted on: a way back in
    // isn't what enrolling was for.
    let all = authenticators::load(
        config,
        user.auth_id().to_i64()?,
        user.auth_password().is_some(),
    )
    .await?;

    if requirement.can_confirm(&keyring::without_fallbacks(&all), config) {
        return Ok(Some(saved.url));
    }

    session.put(key, saved);

    Ok(None)
}

/// Forget both, as a new sign in does: what one account saved has no
/// business reaching another.
pub(crate) fn forget(session: &Session) {
    session.forget(ENROLLMENT);
    session.forget(PASSWORD_CHANGE);
}

/// Whether the browser is going to this page, as the PHP package's
/// `isNavigation()`: a `GET` it says is a top-level navigation, or an
/// Inertia visit that isn't a prefetch or a partial reload. Without either
/// header nothing tells it from an image or a background request.
fn is_navigation(request: &Request) -> bool {
    if request.method() != Method::GET || super::wants_json(request) || is_prefetch(request) {
        return false;
    }

    if request.header("x-inertia").is_some() {
        return !request
            .header("purpose")
            .is_some_and(|purpose| purpose.eq_ignore_ascii_case("prefetch"))
            && request.header("x-inertia-partial-component").is_none()
            && request.header("x-inertia-partial-data").is_none();
    }

    request.header("sec-fetch-mode") == Some("navigate")
        && matches!(request.header("sec-fetch-dest"), None | Some("document"))
}

/// Whether the browser is only fetching the page ahead of time, or
/// rendering it out of sight, as Laravel's `prefetch()` and Chrome's
/// `prefetch;prerender` say.
fn is_prefetch(request: &Request) -> bool {
    ["purpose", "x-moz"].iter().any(|name| {
        request
            .header(*name)
            .is_some_and(|value| value.eq_ignore_ascii_case("prefetch"))
    }) || request
        .header("sec-purpose")
        .is_some_and(|purpose| purpose.to_ascii_lowercase().starts_with("prefetch"))
}

/// Keyring's own pages, and the ones its emailed links open, as the PHP
/// package's `$own` names their routes: none is a place to come back to.
/// Pages opened from emailed links hold the link's token in their URL.
fn is_keyrings_own(path: &str) -> bool {
    [
        "/login",
        "/register",
        "/forgot-password",
        "/reset-password",
        "/email/verify",
        "/email/verification-notification",
        "/email-changes",
        "/devices",
        "/logout",
        "/confirm",
        "/auth",
        "/impersonate",
        "/user/sessions",
        "/user/password",
        "/user/authenticators",
        "/user/devices",
        "/user/email",
    ]
    .iter()
    .any(|own| path == *own || path.starts_with(&format!("{own}/")))
}

/// Whether a URL is the page this detour sends users to, matched by path,
/// as the PHP package's `isDestination()` does with `Str::is()`: coming back
/// to it would only leave them where they already are.
fn is_destination(key: &str, url: &str, config: &KeyringConfig) -> bool {
    let destination = if key == ENROLLMENT {
        &config.enrollment_url
    } else {
        &config.password_change_url
    };

    destination.as_deref().is_some_and(|destination| {
        matches_pattern(&path_of(destination), &raw_url_decode(&path_of(url)))
    })
}

/// A path with its `%XX` escapes decoded, as PHP's `rawurldecode()`.
fn raw_url_decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;

    while at < bytes.len() {
        let escape = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());

        match escape {
            Some(byte) => {
                decoded.push(byte);
                at += 3;
            }
            None => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

/// Whether `value` matches `pattern`, where a `*` stands for anything, as
/// Laravel's `Str::is()`.
pub(crate) fn matches_pattern(pattern: &str, value: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();

    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();

    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };

    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }

    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_as_str_is_does() {
        assert!(matches_pattern("/settings/security", "/settings/security"));
        assert!(!matches_pattern(
            "/settings/security",
            "/settings/security/keys"
        ));
        assert!(matches_pattern("/settings/*", "/settings/security/keys"));
        assert!(matches_pattern(
            "/settings/*/keys",
            "/settings/security/keys"
        ));
        assert!(!matches_pattern("/settings/*/keys", "/settings/security"));
        assert!(matches_pattern("*", "/anything"));
    }

    #[test]
    fn escapes_are_decoded_before_matching() {
        assert_eq!(raw_url_decode("/settings/%73ecurity"), "/settings/security");
        assert_eq!(raw_url_decode("/100%"), "/100%");
        assert_eq!(raw_url_decode("/a%2"), "/a%2");
    }

    #[test]
    fn keyrings_own_pages_are_no_place_to_come_back_to() {
        assert!(is_keyrings_own("/login"));
        assert!(is_keyrings_own("/confirm/totp"));
        assert!(is_keyrings_own("/email-changes/1/confirm/abc"));
        assert!(!is_keyrings_own("/dashboard"));
        assert!(!is_keyrings_own("/login-help"));
    }
}
