//! Signed links as Laravel signs them relative to the site, the PHP
//! package's `Url::signed()` and its `keyring.signed:relative` check, so a
//! link either side emails is one the other accepts.
//!
//! Laravel for Rust's own signed URLs can't be used: they sign the whole URL,
//! origin included, and normalise it first (a lowercase origin, no default
//! port, no trailing slash), so their signatures are never Laravel's. A
//! relative one, which the PHP package uses so a link can open on a
//! frontend's host, isn't there at all.
//!
//! Laravel's signature is HMAC-SHA256, in hex, of the path and query the
//! link has without its `signature`, such as `/email/verify/1/abc?expires=1`,
//! keyed with `APP_KEY` as the text it is, `base64:` and all, or one of
//! `APP_PREVIOUS_KEYS`. `expires` is in seconds since the epoch, and a
//! link is good up to that second.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Why a link was turned away, as the PHP package's `LinkRefused` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The signature isn't one of the keys', for what the link holds.
    Signature,
    /// The signature is right, and the link has run out.
    Expired,
}

impl Refused {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Expired => "expired",
        }
    }
}

/// Sign `path` (with any query it has) to work until `expires`, and return
/// it with `expires` and `signature` added, relative to the site, as
/// Laravel's `temporarySignedRoute(..., absolute: false)`: the expiry goes
/// among the query's parameters in order of name, and the signature last.
pub(crate) fn sign(path: &str, query: &[(&str, String)], expires: i64) -> laravel::Result<String> {
    let mut parameters: Vec<(String, String)> = query
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()))
        .collect();
    parameters.push(("expires".to_owned(), expires.to_string()));
    parameters.sort_by(|a, b| a.0.cmp(&b.0));

    let unsigned = with_query(path, &parameters);
    let key = keys()
        .into_iter()
        .next()
        .ok_or_else(|| laravel::Error::msg("links can't be signed without an `APP_KEY`"))?;
    let signature = signature(&key, &unsigned);

    parameters.push(("signature".to_owned(), signature));

    Ok(with_query(path, &parameters))
}

/// Sign a link to a route of the application's own relative to the site,
/// as Laravel's `URL::temporarySignedRoute(..., absolute: false)` signs one,
/// for [`ValidateSignature::relative()`](crate::http::ValidateSignature::relative)
/// to check: `path` with `query`'s parameters, good until `expires` (seconds
/// since the epoch), returned as the path and query with `expires` and
/// `signature` added. A link either side signs opens on the other. Put
/// [`link_root()`](crate::link_root) in front of it for an email.
///
/// # Errors
///
/// When there's no `APP_KEY` to sign with.
pub fn sign_link(path: &str, query: &[(&str, String)], expires: i64) -> laravel::Result<String> {
    sign(path, query, expires)
}

/// Check a link relative to the site, as Laravel's `hasValidSignature($request,
/// absolute: false)`: `query` is the query string exactly as it came, whose
/// parameters but `signature` are what was signed, in the order they came.
pub(crate) fn check(path: &str, query: Option<&str>, now: i64) -> Result<(), Refused> {
    check_with(&keys(), path, query, now)
}

fn check_with(keys: &[Vec<u8>], path: &str, query: Option<&str>, now: i64) -> Result<(), Refused> {
    let mut signature = String::new();
    let mut expires = None;
    let mut signed = Vec::new();

    for part in query.unwrap_or_default().split('&') {
        let name = part.split_once('=').map_or(part, |(name, _)| name);

        if name == "signature" {
            signature = decoded(part);
        } else {
            if name == "expires" {
                expires = Some(decoded(part));
            }
            signed.push(part);
        }
    }

    let signed = signed.join("&");
    let original = format!("{path}?{signed}");
    let original = original.trim_end_matches('?');

    let correct = keys.iter().any(|key| {
        bool::from(
            signature
                .as_bytes()
                .ct_eq(self::signature(key, original).as_bytes()),
        )
    });

    if !correct {
        return Err(Refused::Signature);
    }

    // Laravel lets an expiry it can't read through as never expiring, but
    // only one it signed: none can come from anyone else.
    match expires.map(|expires| expires.parse::<i64>()) {
        Some(Ok(expires)) if now > expires => Err(Refused::Expired),
        _ => Ok(()),
    }
}

/// Check a link whose page posted `expires` and `signature` back in its
/// body, as the PHP package's `ValidatePostedSignature`: as if they'd come
/// in the path's query, in that order.
pub(crate) fn check_posted(
    path: &str,
    expires: &str,
    signature: &str,
    now: i64,
) -> Result<(), Refused> {
    let query = form_urlencoded(&[("expires", expires), ("signature", signature)]);

    check(path, Some(&query), now)
}

/// HMAC-SHA256 in hex, as Laravel uses for links and guard fingerprints.
pub(crate) fn signature(key: &[u8], value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(value.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

/// `APP_KEY` as Laravel signs with it, as the text it is, then the previous
/// keys.
fn keys() -> Vec<Vec<u8>> {
    let config = laravel::config();

    config
        .app
        .key
        .iter()
        .chain(&config.app.previous_keys)
        .filter(|key| !key.is_empty())
        .map(|key| key.as_bytes().to_vec())
        .collect()
}

fn with_query(path: &str, parameters: &[(String, String)]) -> String {
    if parameters.is_empty() {
        return path.to_owned();
    }

    let pairs: Vec<(&str, &str)> = parameters
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();

    format!("{path}?{}", form_urlencoded(&pairs))
}

/// The query as PHP's `http_build_query()` writes it, which Laravel's links
/// use: spaces as `+`, and everything but letters, digits and `-_.` encoded.
fn form_urlencoded(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());

    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                encoded.push(char::from(byte));
            }
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }

    encoded
}

/// A parameter's value, as PHP reads it from the query.
fn decoded(part: &str) -> String {
    let value = part.split_once('=').map_or("", |(_, value)| value);

    url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Laravel signs, worked out with PHP:
    /// `hash_hmac('sha256', '/email/verify/1/abc?expires=1767225600', 'base64:a2V5')`.
    #[test]
    fn the_signature_is_laravels_over_the_path_and_query() {
        assert_eq!(
            signature(b"base64:a2V5", "/email/verify/1/abc?expires=1767225600"),
            "a9bf1ebc67ad861e292ff5228fd72b685eaed2dad101edce5352c74098f43a76"
        );
    }

    /// A link Laravel signed for `/email/verify/7/abc`, worked out with PHP
    /// for the key `base64:a2V5`.
    const PHP_LINK: &str = "expires=1767225600&signature=b7a30261cea96a382340c817eee20b278c9f03ca2db59dfc938394dbb55277f0";

    fn keys() -> Vec<Vec<u8>> {
        vec![b"base64:a2V5".to_vec()]
    }

    #[test]
    fn a_link_laravel_signed_is_good_until_it_runs_out() {
        let path = "/email/verify/7/abc";

        assert_eq!(
            check_with(&keys(), path, Some(PHP_LINK), 1_767_225_600),
            Ok(())
        );
        assert_eq!(
            check_with(&keys(), path, Some(PHP_LINK), 1_767_225_601),
            Err(Refused::Expired)
        );
        // Another key's, as after it's rotated out, or another path's.
        assert_eq!(
            check_with(&[b"base64:b3RoZXI=".to_vec()], path, Some(PHP_LINK), 0),
            Err(Refused::Signature)
        );
        assert_eq!(
            check_with(&keys(), "/email/verify/8/abc", Some(PHP_LINK), 0),
            Err(Refused::Signature)
        );
        // A later expiry than the one signed.
        let extended = PHP_LINK.replace("1767225600", "1767229200");
        assert_eq!(
            check_with(&keys(), path, Some(&extended), 0),
            Err(Refused::Signature)
        );
        assert_eq!(check_with(&keys(), path, None, 0), Err(Refused::Signature));
    }

    #[test]
    fn queries_are_written_as_php_writes_them() {
        assert_eq!(
            form_urlencoded(&[("email", "a b+c@example.test")]),
            "email=a+b%2Bc%40example.test"
        );
    }
}
