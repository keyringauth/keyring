//! The headers every Keyring answer is sent with, as the PHP package's
//! AddSecurityHeaders sets them.

use laravel::http::header::{self, HeaderValue};
use laravel::http::{Middleware, Next, Request, Response};

/// Auth pages and answers are never cached, are only read as the type they
/// say they are, never pass their URL on to another site as a Referer, and
/// are never shown in a frame, since several act on one press of a button.
///
/// An answer that already says how it may be framed keeps its say. Global
/// middleware runs outside this one, so only a handler's own headers count:
/// laravel-rust's global `SecurityHeaders` adds `SAMEORIGIN` only where this
/// left none, so it never weakens `DENY`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecurityHeaders;

impl Middleware for SecurityHeaders {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let mut response = next.run(request).await;
        let headers = response.headers_mut();

        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, private"),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );

        if !says_who_may_frame_it(headers) {
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        }

        headers
            .entry("cross-origin-opener-policy")
            .or_insert(HeaderValue::from_static("same-origin-allow-popups"));

        Ok(response)
    }
}

/// Whether the answer has an `X-Frame-Options` of its own, or a
/// `Content-Security-Policy` with a `frame-ancestors` directive.
fn says_who_may_frame_it(headers: &laravel::http::HeaderMap) -> bool {
    headers.contains_key(header::X_FRAME_OPTIONS)
        || headers
            .get_all(header::CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|policy| policy.to_str().ok())
            .flat_map(|policy| policy.split([';', ',']))
            .any(|directive| {
                directive
                    .split_whitespace()
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors"))
            })
}

#[cfg(test)]
mod tests {
    use laravel::http::HeaderMap;

    use super::*;

    fn with(name: header::HeaderName, value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_static(value));
        headers
    }

    #[test]
    fn an_answer_with_no_say_on_framing_gets_deny() {
        assert!(!says_who_may_frame_it(&HeaderMap::new()));
        assert!(!says_who_may_frame_it(&with(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'"
        )));
    }

    #[test]
    fn an_answer_that_says_how_it_may_be_framed_keeps_its_say() {
        assert!(says_who_may_frame_it(&with(
            header::X_FRAME_OPTIONS,
            "SAMEORIGIN"
        )));
        assert!(says_who_may_frame_it(&with(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; Frame-Ancestors https://example.com"
        )));
    }
}
