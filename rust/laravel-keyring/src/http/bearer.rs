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
//!
//! An `Authorization` header that holds no token of the app's, such as a
//! gateway's JWT, leaves the request alone: its cookies, the CSRF check and
//! its answer are a cookie request's, unless it also asks for a token with
//! `Keyring-Session: bearer`.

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
pub(super) const RECALLER_COOKIE: &str = "remember_web";

/// On a request's extensions when it came with one of the app's tokens or
/// asked for one, as the PHP package's `keyring.bearer` request attribute:
/// the session ID the token named, if it named one of the app's.
#[derive(Debug, Clone)]
pub(crate) struct Bearer {
    named: Option<String>,
}

/// Whether the request came with one of the app's bearer tokens or asked
/// for one.
pub(crate) fn carries(request: &Request) -> bool {
    request.extension::<Bearer>().is_some()
}

/// The outer half of bearer tokens, ahead of `EncryptCookies`: see the
/// [module](self).
///
/// On a request with `Authorization: Bearer <token>` and a token of the
/// app's, or with `Keyring-Session: bearer`, it takes away the cookies that would put the
/// request in another session: the session's, `XSRF-TOKEN`, "remember me"
/// and Keyring's `remembered_session`, by the names the app reads them
/// under, percent-decoded. The device cookie stays, so a client
/// that keeps cookies keeps device trust. On the way out it takes the same
/// cookies off the answer, queued ones too, and when the session the answer
/// leaves has another ID than the token named, sends its token in
/// `Keyring-Session-Token`, with `Cache-Control: no-store, private`. A
/// token that isn't the app's, sent without `Keyring-Session: bearer`,
/// leaves the request to its cookies.
///
/// It fails a bearer request on the `cookie` session driver: that keeps the
/// session in the cookie a bearer client doesn't send.
#[derive(Debug, Clone, Copy, Default)]
pub struct BearerTokens;

impl Middleware for BearerTokens {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let config = laravel::config();
        let keyring = config.section::<KeyringConfig>();

        if !keyring.features.bearer_tokens {
            return Ok(next.run(request).await);
        }

        // Only a token of the app's makes a bearer request on its own:
        // another `Authorization` header, a gateway's or another package's,
        // leaves the request to its cookies.
        let named = match token(&request) {
            Some(token) => session_id(request.encrypter()?, token),
            None => None,
        };
        if named.is_none() && !asked(&request) {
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
        let cookies = session_cookies(&config.session.cookie, keyring);

        keep_cookies(request.headers_mut(), &cookies, None);
        request.extensions_mut().insert(Bearer {
            named: named.clone(),
        });

        let mut response = next.run(request).await;

        strip_set_cookies(response.headers_mut(), &cookies);

        // StartSession leaves the session on the answer once it's saved,
        // and `EndUnsavedSignIns` takes it off one that left the session to
        // another request, which nothing sends, as the PHP package's
        // `saved: false`.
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
/// token's session ID where `StartSession` reads the session cookie, first
/// and with no other session cookie beside it, so the session lock is keyed
/// on it too. A request that asked for a token and sent one that isn't the
/// app's has no session ID left, and starts a new session, as one with no
/// cookie does.
#[derive(Debug, Clone, Copy, Default)]
pub struct BearerSession;

impl Middleware for BearerSession {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if let Some(bearer) = request.extension::<Bearer>().cloned() {
            let config = laravel::config();
            let name = &config.session.cookie;
            let cookies = session_cookies(name, config.section::<KeyringConfig>());
            let token = bearer.named.as_deref().map(|id| (name.as_str(), id));

            // Once more now `EncryptCookies` has decrypted them, so the
            // token's session cookie is the only one, and the first.
            keep_cookies(request.headers_mut(), &cookies, token);
        }

        Ok(next.run(request).await)
    }
}

/// The last part of bearer tokens, after `StartSession` and before
/// `PreventRequestForgery`: a bearer request proved its session with the
/// token, carries none of the cookies a forged request would ride on, and a
/// browser can't add the header to another site's request without asking
/// first (CORS), so it passes the CSRF check, as the PHP package does: the
/// token check with the session's token in `X-CSRF-TOKEN`, and
/// `origin_only()` with `Sec-Fetch-Site: same-origin`, which a client on
/// another site or an app never sends. Requests with cookies, a foreign
/// `Authorization` header's included, are checked as ever.
#[derive(Debug, Clone, Copy, Default)]
pub struct BearerCsrf;

impl Middleware for BearerCsrf {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if carries(&request)
            && let Some(session) = request.extension::<Session>().cloned()
        {
            let headers = request.headers_mut();
            headers.insert("x-csrf-token", HeaderValue::try_from(session.token())?);
            headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        }

        Ok(next.run(request).await)
    }
}

/// Whether the request asked for a token, with `Keyring-Session: bearer`.
fn asked(request: &Request) -> bool {
    request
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

/// Take these cookies out of the request's `Cookie` headers, and put
/// `first` ahead of the rest.
///
/// The cookies are read as Laravel for Rust reads them, with their names
/// percent-decoded and pairs that don't parse dropped, and written back
/// encoded in one header, so a name spelled another way, such as
/// `laravel%5Fsession`, is taken out as the name it's read as. A request
/// reads the first cookie with a name, so `first` wins over any other.
fn keep_cookies(headers: &mut HeaderMap, names: &[String], first: Option<(&str, &str)>) {
    let sent = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| std::str::from_utf8(value.as_bytes()).ok())
        .flat_map(cookie::Cookie::split_parse_encoded)
        .filter_map(Result::ok)
        .filter(|pair| !names.iter().any(|name| name == pair.name()))
        .map(|pair| pair.encoded().to_string());
    let kept = first
        .map(|(name, value)| cookie::Cookie::new(name, value).encoded().to_string())
        .into_iter()
        .chain(sent)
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

        keep_cookies(&mut headers, &names, None);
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

    #[test]
    fn a_cookie_is_taken_off_by_the_name_it_is_read_as() {
        let names = ["laravel_session".to_owned(), "remember_web".to_owned()];
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("laravel%5Fsession=a; remember%5fweb=b; theme=d%3Bark"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static(" laravel_session =c; broken; known_device=e"),
        );

        keep_cookies(&mut headers, &names, Some(("laravel_session", "token")));

        assert_eq!(
            headers.get_all(header::COOKIE).iter().collect::<Vec<_>>(),
            ["laravel_session=token; theme=d%3Bark; known_device=e"]
        );
    }
}
