//! Bearer session tokens, `features.bearer_tokens`, as the PHP package's
//! `BearerTokens`: the session cookie, carried in a header by a client that
//! can't keep the app's cookies, such as a frontend on another site or a
//! mobile app.
//!
//! A token is the session's ID, encrypted with the app's key and signed
//! with a keyed hash of its own (`bearer-tokens`), so it names the same
//! session a cookie would, and everything Keyring does with
//! sessions works on it as it is: the registry record, rotating the ID,
//! signing out and the session lock. The server keeps nothing new.
//!
//! Laravel for Rust's `EncryptCookies` decrypts the cookies on the way in
//! and adds the ones queued for the response (its remember cookie) on the
//! way out, so the work is split three ways around it:
//!
//! - [`BearerTokens`], ahead of `EncryptCookies`, reads the token, takes the
//!   request's session cookies away and, on the way out, every session
//!   cookie the answer sets, and gives the client a new token when the
//!   session has a new ID.
//! - [`BearerSession`], between `EncryptCookies` and the session lock, puts
//!   the token's session ID where `StartSession` and the lock read the
//!   session cookie.
//! - [`BearerCsrf`], between `StartSession` and `PreventRequestForgery`,
//!   lets the request through the CSRF check.
//!
//! [`KeyringServiceProvider`](crate::KeyringServiceProvider) puts all three
//! in the `web` group while the feature is on.

use laravel::config::session::Driver;
use laravel::crypt::Encrypter;
use laravel::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;
use subtle::ConstantTimeEq;

use crate::config::KeyringConfig;
use crate::sessions::keyed_hash;

/// The request header a client without a token yet sends, as
/// `Keyring-Session: bearer`, to be given one.
const ASK: &str = "keyring-session";

/// The response header a new token comes back in, `Keyring-Session-Token`.
const HEADER: HeaderName = HeaderName::from_static("keyring-session-token");

/// The keyed hash a token signs its session ID with, as the PHP package's
/// `KeyedHash::BEARER_TOKENS`.
const PURPOSE: &str = "bearer-tokens";

/// The cookies Laravel for Rust names itself: the CSRF token's and "remember
/// me"'s.
const XSRF_COOKIE: &str = "XSRF-TOKEN";
const RECALLER_COOKIE: &str = "remember_web";

/// On a request's extensions when it came with a token or asked for one, as
/// the PHP package's `keyring.bearer` request attribute: the session ID the
/// token named, if it named one of the app's.
#[derive(Debug, Clone)]
pub(crate) struct Bearer {
    named: Option<String>,
}

/// Whether the request came with a bearer token or asked for one.
pub(crate) fn carries(request: &Request) -> bool {
    request.extension::<Bearer>().is_some()
}

/// The outer half of bearer tokens, ahead of `EncryptCookies`: see the
/// [module](self).
///
/// On a request with `Authorization: Bearer <token>`, or
/// `Keyring-Session: bearer`, it takes away the cookies that would put the
/// request in another session: the session's, `XSRF-TOKEN`, "remember me"
/// and Keyring's `remembered_session`. The device cookie stays, so a client
/// that keeps cookies keeps device trust. On the way out it takes the same
/// cookies off the answer, queued ones too, and when the session the answer
/// leaves has another ID than the token named, sends its token in
/// `Keyring-Session-Token`, with `Cache-Control: no-store, private`.
///
/// It fails a bearer request on the `cookie` session driver: that keeps the
/// session in the cookie a bearer client doesn't send.
#[derive(Debug, Clone, Copy, Default)]
pub struct BearerTokens;

impl Middleware for BearerTokens {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let config = laravel::config();
        let keyring = config.section::<KeyringConfig>();

        if !keyring.features.bearer_tokens || !wanted(&request) {
            return Ok(next.run(request).await);
        }

        if matches!(config.session.driver, Driver::Cookie) {
            return Err(laravel::Error::msg(
                "Keyring's bearer session tokens need a session driver that keeps sessions on the \
                 server: the cookie driver keeps them in the cookie a bearer client doesn't send. \
                 Set SESSION_DRIVER to database, redis or another server-side store.",
            ));
        }

        let encrypter = request.encrypter()?.clone();
        let named = token(&request).and_then(|token| session_id(&encrypter, token));
        let cookies = session_cookies(&config.session.cookie, keyring);

        strip_cookies(request.headers_mut(), &cookies);
        request.extensions_mut().insert(Bearer {
            named: named.clone(),
        });

        let mut response = next.run(request).await;

        strip_set_cookies(response.headers_mut(), &cookies);

        // StartSession leaves the session on the answer once it's saved.
        let saved = response.extensions().get::<Session>().map(Session::id);
        if let Some(id) = saved.filter(|id| Some(id) != named.as_ref()) {
            let headers = response.headers_mut();
            headers.insert(HEADER, HeaderValue::try_from(issue(&encrypter, &id)?)?);
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            );
        }

        Ok(response)
    }
}

/// The middle part of bearer tokens, after `EncryptCookies` has decrypted
/// the cookies and before [`BlockSession`](super::BlockSession): it puts the
/// token's session ID where `StartSession` reads the session cookie, so
/// the session lock is keyed on it too. A token that isn't one of the app's
/// leaves no session ID, and the request starts a new session, as one with
/// no cookie does.
#[derive(Debug, Clone, Copy, Default)]
pub struct BearerSession;

impl Middleware for BearerSession {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if let Some(id) = request
            .extension::<Bearer>()
            .and_then(|bearer| bearer.named.clone())
        {
            let name = laravel::config().session.cookie.clone();
            let headers = request.headers_mut();
            let held = headers
                .get_all(header::COOKIE)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_owned)
                .chain([format!("{name}={id}")])
                .collect::<Vec<_>>()
                .join("; ");

            headers.insert(header::COOKIE, HeaderValue::try_from(held)?);
        }

        Ok(next.run(request).await)
    }
}

/// The last part of bearer tokens, after `StartSession` and before
/// `PreventRequestForgery`: a bearer request proved its session with the
/// token, and a browser can't add the header to another site's request
/// without asking first (CORS), so it passes the CSRF check, as the PHP
/// package sets `X-CSRF-TOKEN` to the session's token. Requests with
/// cookies are checked as ever.
#[derive(Debug, Clone, Copy, Default)]
pub struct BearerCsrf;

impl Middleware for BearerCsrf {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if carries(&request)
            && let Some(session) = request.extension::<Session>().cloned()
        {
            request
                .headers_mut()
                .insert("x-csrf-token", HeaderValue::try_from(session.token())?);
        }

        Ok(next.run(request).await)
    }
}

/// Whether the request came with a token or asked for one.
fn wanted(request: &Request) -> bool {
    token(request).is_some()
        || request
            .header(ASK)
            .is_some_and(|ask| ask.eq_ignore_ascii_case("bearer"))
}

/// The token in the `Authorization` header, the only place one is read
/// from: never the query string, the body or a cookie.
fn token(request: &Request) -> Option<&str> {
    let (scheme, token) = request.header(header::AUTHORIZATION)?.split_once(' ')?;
    let token = token.trim_start_matches(' ').trim_end();

    (scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && !token.contains(char::is_whitespace))
    .then_some(token)
}

/// The token for a session ID.
fn issue(encrypter: &Encrypter, id: &str) -> laravel::Result<String> {
    let mac = keyed_hash(encrypter.key(), PURPOSE, id);

    Ok(encrypter.encrypt_string(&format!("{mac}|{id}"))?)
}

/// The session ID a token names, or `None` for one that isn't the app's.
fn session_id(encrypter: &Encrypter, token: &str) -> Option<String> {
    let plain = encrypter.decrypt_string(token).ok()?;
    let (mac, id) = plain.split_once('|')?;

    // Signed with a key of its own, so a value the app encrypts for anyone
    // who asks, such as one put in a form, is never a token. Any of the
    // app's keys, so a token given out before a key rotated still works.
    let signed = encrypter.keys().any(|key| {
        bool::from(
            keyed_hash(key, PURPOSE, id)
                .as_bytes()
                .ct_eq(mac.as_bytes()),
        )
    });

    (super::lock::is_session_id(id) && signed).then(|| id.to_owned())
}

/// The cookies that carry a session, with the names they had before the
/// app was served over HTTPS, as the PHP package's
/// `ReplacedSessions::cookies()`.
fn session_cookies(session: &str, keyring: &KeyringConfig) -> Vec<String> {
    let names = [
        session.to_owned(),
        XSRF_COOKIE.to_owned(),
        RECALLER_COOKIE.to_owned(),
        crate::remember::cookie_name(keyring),
    ];
    let earlier = names
        .iter()
        .filter_map(|name| crate::cookies::unprefixed(name).map(str::to_owned))
        .collect::<Vec<_>>();

    names.into_iter().chain(earlier).collect()
}

/// Take these cookies out of the request's `Cookie` headers.
fn strip_cookies(headers: &mut HeaderMap, names: &[String]) {
    let kept = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && !names.iter().any(|name| *name == cookie_name(pair)))
        .collect::<Vec<_>>()
        .join("; ");

    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::try_from(kept)
    {
        headers.insert(header::COOKIE, value);
    }
}

/// Take these cookies off the answer, whoever set them.
fn strip_set_cookies(headers: &mut HeaderMap, names: &[String]) {
    let kept = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|value| {
            let set = value.to_str().unwrap_or_default();

            !names.iter().any(|name| *name == cookie_name(set))
        })
        .cloned()
        .collect::<Vec<_>>();

    headers.remove(header::SET_COOKIE);
    for value in kept {
        headers.append(header::SET_COOKIE, value);
    }
}

/// The name in a `name=value` pair, or a `Set-Cookie` header.
fn cookie_name(pair: &str) -> &str {
    pair.split_once('=').map_or(pair, |(name, _)| name).trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_cookies_named_are_taken_off() {
        let names = ["laravel_session".to_owned(), "XSRF-TOKEN".to_owned()];
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("laravel_session=a; known_device=b;XSRF-TOKEN=c"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("laravel_session=a; Path=/; HttpOnly"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("known_device=b; Path=/"),
        );

        strip_cookies(&mut headers, &names);
        strip_set_cookies(&mut headers, &names);

        assert_eq!(headers[header::COOKIE], "known_device=b");
        assert_eq!(
            headers
                .get_all(header::SET_COOKIE)
                .iter()
                .collect::<Vec<_>>(),
            ["known_device=b; Path=/"]
        );
    }
}
