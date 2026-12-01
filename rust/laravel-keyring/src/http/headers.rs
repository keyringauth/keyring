//! The headers every Keyring answer is sent with, as the PHP package's
//! AddSecurityHeaders sets them.

use laravel::http::header::{self, HeaderValue};
use laravel::http::{Method, Middleware, Next, Request, Response};

/// The pages emailed links open, and the route each one's form posts to,
/// as the PHP package's `AddSecurityHeaders::EMAILED_LINKS`.
/// A route, by its method and URI.
type Route = (Method, &'static str);

const EMAILED_LINKS: &[(Route, Route)] = &[
    (
        (Method::GET, "/reset-password/{token}"),
        (Method::POST, "/reset-password"),
    ),
    (
        (Method::GET, "/email/verify/{id}/{hash}"),
        (Method::POST, "/email/verify/{id}/{hash}"),
    ),
    (
        (Method::GET, "/email-changes/{change}/confirm/{token}"),
        (Method::POST, "/email-changes/{change}/confirm"),
    ),
    (
        (Method::GET, "/email-changes/{change}/revert/{token}"),
        (Method::POST, "/email-changes/{change}/revert"),
    ),
    (
        (Method::GET, "/devices/{device}/report"),
        (Method::POST, "/devices/{device}/report"),
    ),
];

/// Auth pages and answers are never cached, are only read as the type they
/// say they are, never pass their URL on to another site as a Referer, and
/// are never shown in a frame, since several act on one press of a button.
/// A page an emailed link opens has the link's token in its URL, so that one
/// sends no Referer to anyone.
///
/// An Inertia visit sent on from an emailed link's page, its form done,
/// loads the next page in full: the app is still running in the page the
/// link opened, and swapping the next page in would leave it sending no
/// Referer from every page after.
///
/// An answer that already says how it may be framed keeps its say. Global
/// middleware runs outside this one, so only a handler's own headers count:
/// laravel-rust's global `SecurityHeaders` adds `SAMEORIGIN` only where this
/// left none, so it never weakens `DENY`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecurityHeaders;

impl Middleware for SecurityHeaders {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        // Whether a refusal on fields is a browser's, to be redirected back
        // with its errors whatever its status (see `invalid`).
        if laravel::context::Context::current().is_some() {
            laravel::context::add_hidden(super::BROWSER, !super::wants_json(&request));
        }

        let route = request
            .current_route()
            .map(|route| (request.method().clone(), route.uri().to_owned()));
        let is = |(method, uri): &Route| {
            route
                .as_ref()
                .is_some_and(|(at, path)| at == method && path == uri)
        };
        let emailed_link = EMAILED_LINKS.iter().any(|(page, _)| is(page));
        let leaving =
            request.header("x-inertia").is_some() && EMAILED_LINKS.iter().any(|(_, form)| is(form));
        let previous = leaving
            .then(|| {
                request
                    .extension::<laravel::session::Session>()
                    .and_then(|session| super::previous_url(&request, session))
            })
            .flatten();

        let mut response = next.run(request).await;

        // A form that failed goes back to the page it's on. Anything
        // flashed for the next page is in the session already.
        if leaving && response.status().is_redirection() {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|location| location.to_str().ok())
                .map(str::to_owned);

            // The redirect itself, so what it flashes still goes in the
            // session.
            if let Some(location) = location
                && Some(&location) != previous.as_ref()
            {
                response.headers_mut().remove(header::LOCATION);
                response = response
                    .with_status(laravel::http::StatusCode::CONFLICT)
                    .with_header("x-inertia-location", location);
            }
        }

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
            HeaderValue::from_static(if emailed_link {
                "no-referrer"
            } else {
                "same-origin"
            }),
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
