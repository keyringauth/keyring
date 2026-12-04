//! The headers every Keyring answer is sent with, as the PHP package's
//! AddSecurityHeaders sets them.

use laravel::http::header::{self, HeaderValue};
use laravel::http::{Method, Middleware, Next, Request, Response, StatusCode};

/// The routes of the pages emailed links open, and of the forms on them,
/// which Keyring's routes are registered with, so the two can't drift.
pub(super) const RESET_PAGE: &str = "/reset-password/{token}";
pub(super) const RESET_FORM: &str = "/reset-password";
pub(super) const VERIFY_LINK: &str = "/email/verify/{id}/{hash}";
pub(super) const EMAIL_CONFIRM_PAGE: &str = "/email-changes/{change}/confirm/{token}";
pub(super) const EMAIL_CONFIRM_FORM: &str = "/email-changes/{change}/confirm";
pub(super) const EMAIL_REVERT_PAGE: &str = "/email-changes/{change}/revert/{token}";
pub(super) const EMAIL_REVERT_FORM: &str = "/email-changes/{change}/revert";
pub(super) const DEVICE_REPORT: &str = "/devices/{device}/report";
pub(super) const SIGN_IN_LINK: &str = crate::codes::LINK_PATH;

/// A route, by its method and URI.
type Route = (Method, &'static str);

/// The pages emailed links open, and the route each one's form posts to,
/// as the PHP package's `AddSecurityHeaders::EMAILED_LINKS`.
const EMAILED_LINKS: &[(Route, Route)] = &[
    ((Method::GET, RESET_PAGE), (Method::POST, RESET_FORM)),
    ((Method::GET, VERIFY_LINK), (Method::POST, VERIFY_LINK)),
    (
        (Method::GET, EMAIL_CONFIRM_PAGE),
        (Method::POST, EMAIL_CONFIRM_FORM),
    ),
    (
        (Method::GET, EMAIL_REVERT_PAGE),
        (Method::POST, EMAIL_REVERT_FORM),
    ),
    ((Method::GET, DEVICE_REPORT), (Method::POST, DEVICE_REPORT)),
    ((Method::GET, SIGN_IN_LINK), (Method::POST, SIGN_IN_LINK)),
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
/// An Inertia `GET` to one of Keyring's routes (the ones registered with
/// this middleware) that's refused with a `403` or a `404`, such as someone
/// else's verification link followed once signed in, or a link whose
/// signature ran out, loads that URL in full as well, so the browser shows
/// the error page rather than Inertia showing it in its debug modal. An
/// emailed link's form refused that way loads the link's page in full,
/// when the page it was sent from is that page, for the same link: the page
/// checks the link as the form does, so it shows the error too, unless the
/// form was refused for something the page doesn't check, such as the
/// verification button while impersonating, which keeps its `403`. Anything
/// else, an Inertia form elsewhere included, and JSON clients and page
/// loads, gets the error as it is.
///
/// An answer that already says how it may be framed keeps its say. Global
/// middleware runs outside this one, so only a handler's own headers count:
/// Laravel for Rust's global `SecurityHeaders` adds `SAMEORIGIN` only where this
/// left none, so it never weakens `DENY`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecurityHeaders;

impl Middleware for SecurityHeaders {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        // Whether a refusal on fields is a browser's, to be redirected back
        // with its errors whatever its status (see `invalid`): what
        // Laravel for Rust's renderer goes by to redirect one, so an Inertia
        // visit that asks for JSON is told its `429` as JSON, as in Laravel.
        if laravel::context::Context::current().is_some() {
            laravel::context::add_hidden(super::BROWSER, !request.expects_json());
        }

        let route = request.current_route().map(|route| {
            (
                request.method().clone(),
                route.uri().to_owned(),
                route.handler().to_owned(),
            )
        });
        // Keyring's routes, as they're registered under `prefix`, or in a
        // group of the application's own with a prefix of its own.
        let is = |(method, uri): &Route| {
            route.as_ref().is_some_and(|(at, path, handler)| {
                at == method && crate::urls::is_route(path, handler, &crate::urls::path(uri))
            })
        };
        let emailed_link = EMAILED_LINKS.iter().any(|(page, _)| is(page));
        let leaving =
            request.header("x-inertia").is_some() && EMAILED_LINKS.iter().any(|(_, form)| is(form));
        // Where an Inertia visit refused here loads in full: a page visit,
        // itself, and an emailed link's form, its link's page.
        let reload = if request.header("x-inertia").is_some()
            && request.method() == Method::GET
            && !request.expects_json()
        {
            Some(request.full_url())
        } else if leaving {
            route.as_ref().and_then(|(_, uri, _)| {
                let (page, form) = EMAILED_LINKS.iter().find(|(_, form)| is(form))?;

                link_page(&request, uri, page.1, form.1)
            })
        } else {
            None
        };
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
                    .with_status(StatusCode::CONFLICT)
                    .with_header("x-inertia-location", location);
            }
        }

        if let Some(url) = reload
            && refused(&response)
        {
            response = super::respond::load_in_full(&url);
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

/// The link's page an emailed link's form was sent from, to load in full
/// when the form is refused: the page it came from ([`previous_url`](super::previous_url)),
/// on this site, when that's the form's paired page (`page`) with the same
/// route parameters the form has, such as an email change's ID. Not while
/// impersonating: the verification button is refused then, and its page
/// isn't, as in the PHP package.
fn link_page(request: &Request, uri: &str, page: &str, form: &str) -> Option<String> {
    let session = request.extension::<laravel::session::Session>()?;

    if crate::impersonation::active(session) {
        return None;
    }

    let previous = super::previous_url(request, session)?;

    if !super::respond::is_own_origin(request, &previous) {
        return None;
    }

    // The page's path under the prefix the form's route was registered
    // with.
    let prefix = uri.strip_suffix(crate::urls::path(form).as_str())?;
    let pattern = format!("{prefix}{}", crate::urls::path(page));
    let path = super::respond::path_of(&previous);
    let (mut wanted, mut given) = (
        pattern.trim_matches('/').split('/'),
        path.trim_matches('/').split('/'),
    );

    loop {
        match (wanted.next(), given.next()) {
            (None, None) => return Some(previous),
            (Some(wanted), Some(given)) if !given.is_empty() => {
                let same = match wanted
                    .strip_prefix('{')
                    .and_then(|name| name.strip_suffix('}'))
                {
                    Some(name) => request
                        .route(name.trim_end_matches('?'))
                        .is_none_or(|value| value == given),
                    None => wanted == given,
                };

                if !same {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// Whether the answer is a `403` or a `404` that isn't an Inertia page.
fn refused(response: &Response) -> bool {
    matches!(
        response.status(),
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ) && !response.headers().contains_key("x-inertia")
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
