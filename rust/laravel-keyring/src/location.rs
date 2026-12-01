//! Where a request seems to come from, as the PHP package's `LocatesIps`,
//! `HeaderLocator` and `Location` have it: a locator the application sets
//! in `devices.locator` gives a request's country, region, city, latitude
//! and longitude, as far as it knows them. Devices keep the location they
//! were last seen at, and the location risk signals
//! ([`NewCountry`](crate::risk::signals::NewCountry) and
//! [`ImpossibleTravel`](crate::risk::signals::ImpossibleTravel)) go by it.
//! Without a locator every location is unknown.
//!
//! ```no_run
//! use std::sync::Arc;
//! use laravel_keyring::location::HeaderLocator;
//!
//! laravel::Application::configure().with_config(|config, _| {
//!     config.section_mut::<laravel_keyring::KeyringConfig>().devices.locator =
//!         Some(Arc::new(HeaderLocator::cloudflare()));
//! });
//! ```

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::http::Request;
use serde_json::{Map, Value};

use crate::config::KeyringConfig;

/// A location: whichever of `country`, `region`, `city`, and `latitude` and
/// `longitude` (as numbers) are known.
pub type Location = Map<String, Value>;

/// What [`LocatesIps::locate`] returns: a future, so a locator can call an
/// API.
pub type Locating<'a> =
    Pin<Box<dyn Future<Output = laravel::Result<Option<Location>>> + Send + 'a>>;

/// Works out roughly where a request came from, as the PHP package's
/// `LocatesIps`. Give one to `devices.locator`: MaxMind, an API, or the
/// [`HeaderLocator`] for a proxy that says.
pub trait LocatesIps: Debug + Send + Sync + 'static {
    /// Whichever of these is known: `country`, `region`, `city`, and
    /// `latitude` and `longitude` as numbers. `None` when nothing is. An
    /// error is reported, and the location is unknown for the request.
    fn locate<'a>(&'a self, request: &'a Request) -> Locating<'a>;
}

/// Reads the location headers a proxy adds, Cloudflare's by default, as the
/// PHP package's `HeaderLocator`. Only trust these when requests can't
/// reach the application without going through the proxy. Without such
/// headers, locations are simply unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderLocator {
    /// Location field, header name.
    pub headers: Vec<(String, String)>,
}

impl HeaderLocator {
    /// Cloudflare's headers: `CF-IPCountry`, `CF-Region`, `CF-IPCity`,
    /// `CF-IPLatitude` and `CF-IPLongitude`.
    pub fn cloudflare() -> Self {
        Self::new([
            ("country", "CF-IPCountry"),
            ("region", "CF-Region"),
            ("city", "CF-IPCity"),
            ("latitude", "CF-IPLatitude"),
            ("longitude", "CF-IPLongitude"),
        ])
    }

    /// Headers of your own, by location field, such as
    /// `HeaderLocator::new([("country", "X-Country-Code")])`.
    pub fn new<F: Into<String>, H: Into<String>>(
        headers: impl IntoIterator<Item = (F, H)>,
    ) -> Self {
        Self {
            headers: headers
                .into_iter()
                .map(|(field, header)| (field.into(), header.into()))
                .collect(),
        }
    }

    /// The location the headers give, as [`LocatesIps::locate`] would.
    pub fn read(&self, request: &Request) -> Option<Location> {
        let mut location = Location::new();

        for (field, header) in &self.headers {
            // The first value, as Laravel's `header()` gives it.
            let Some(value) = request.headers().get(header.as_str()) else {
                continue;
            };
            // Text that isn't UTF-8 can't be kept as JSON, so the PHP
            // package's `Location` drops the whole location for it.
            let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
                return None;
            };

            // "XX" is Cloudflare's "unknown".
            if value.is_empty() || value == "XX" {
                continue;
            }

            let value = if field == "latitude" || field == "longitude" {
                // As PHP's `(float)` reads it. One too large for a number
                // JSON has can't be kept either.
                serde_json::Number::from_f64(php_float(value)).map(Value::Number)?
            } else {
                Value::String(value.to_owned())
            };

            location.insert(field.clone(), value);
        }

        (!location.is_empty()).then_some(location)
    }
}

impl Default for HeaderLocator {
    fn default() -> Self {
        Self::cloudflare()
    }
}

impl LocatesIps for HeaderLocator {
    fn locate<'a>(&'a self, request: &'a Request) -> Locating<'a> {
        Box::pin(async move { Ok(self.read(request)) })
    }
}

/// A string as PHP's `(float)` cast reads it: the number it starts with,
/// after any leading whitespace, or 0 when it starts with none.
fn php_float(value: &str) -> f64 {
    let text = value.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let bytes = text.as_bytes();
    let mut end = 0;

    if matches!(bytes.first(), Some(b'+' | b'-')) {
        end = 1;
    }

    let digits_from = end;
    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    let mut digits = end - digits_from;

    if bytes.get(end) == Some(&b'.') {
        let mut fraction = end + 1;
        while bytes.get(fraction).is_some_and(u8::is_ascii_digit) {
            fraction += 1;
        }
        digits += fraction - end - 1;
        if fraction - end - 1 > 0 || digits > 0 {
            end = fraction;
        }
    }

    if digits == 0 {
        return 0.0;
    }

    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let mut exponent = end + 1;
        if matches!(bytes.get(exponent), Some(b'+' | b'-')) {
            exponent += 1;
        }
        let start = exponent;
        while bytes.get(exponent).is_some_and(u8::is_ascii_digit) {
            exponent += 1;
        }
        if exponent > start {
            end = exponent;
        }
    }

    text[..end].parse().unwrap_or(0.0)
}

#[derive(Debug, Default)]
struct Looked(Mutex<Option<Option<Location>>>);

async fn looked() -> Arc<Looked> {
    laravel::once(|| async { Arc::new(Looked::default()) }).await
}

/// Where the request seems to come from, looked up once per request (the
/// locator may call an API), whoever asks first, as the PHP package's
/// `Location::of()`. A locator that fails is reported, and the location is
/// unknown for the request. Without a locator, it's always unknown.
pub(crate) async fn of(request: &Request, config: &KeyringConfig) -> Option<Location> {
    let locator = config.devices.locator.as_ref()?;
    let cell = looked().await;

    if let Some(location) = cell
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
    {
        return location;
    }

    let location = match locator.locate(request).await {
        Ok(location) => location,
        Err(error) => {
            laravel::report(error);

            None
        }
    };

    cell.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert(location)
        .clone()
}

/// Whether a location's latitude and longitude are both numbers, and what
/// they are. A locator may hand them over as it read them, as text.
pub(crate) fn coordinates(location: Option<&Value>) -> Option<(f64, f64)> {
    let location = location?;
    let number = |key: &str| match location.get(key)? {
        Value::Number(number) => number.as_f64(),
        // PHP's `is_numeric()`, roughly: a number written out, with spaces
        // around it allowed.
        Value::String(text) => text
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite()),
        _ => None,
    };

    Some((number("latitude")?, number("longitude")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(headers: &[(&str, &[u8])]) -> Request {
        let mut builder = laravel::axum::http::Request::builder().uri("/");
        for (name, value) in headers {
            builder = builder.header(
                *name,
                laravel::http::HeaderValue::from_bytes(value).unwrap(),
            );
        }

        Request::from_http(builder.body(laravel::axum::body::Body::empty()).unwrap())
    }

    #[test]
    fn cloudflares_headers_give_the_location() {
        let request = request(&[
            ("CF-IPCountry", b"GB"),
            ("CF-IPCity", b"London"),
            ("CF-IPLatitude", b"51.5072"),
            ("CF-IPLongitude", b"-0.1276"),
        ]);

        let location = HeaderLocator::cloudflare().read(&request).unwrap();

        assert_eq!(
            Value::Object(location),
            serde_json::json!({ "country": "GB", "city": "London", "latitude": 51.5072, "longitude": -0.1276 })
        );
    }

    #[test]
    fn unknown_and_empty_headers_are_left_out() {
        let request = request(&[("CF-IPCountry", b"XX"), ("CF-IPCity", b"")]);

        assert_eq!(HeaderLocator::cloudflare().read(&request), None);
    }

    #[test]
    fn a_header_that_isnt_utf8_leaves_the_location_unknown() {
        let request = request(&[("CF-IPCountry", b"GB"), ("CF-IPCity", b"Z\xfcrich")]);

        assert_eq!(HeaderLocator::cloudflare().read(&request), None);
    }

    #[test]
    fn headers_of_your_own_name_the_fields() {
        let request = request(&[("X-Country-Code", b"NZ")]);

        let location = HeaderLocator::new([("country", "X-Country-Code")]).read(&request);

        assert_eq!(location.unwrap().get("country"), Some(&Value::from("NZ")));
    }

    #[test]
    fn coordinates_are_read_as_php_casts_them() {
        assert_eq!(php_float("51.5"), 51.5);
        assert_eq!(php_float("  -0.12abc"), -0.12);
        assert_eq!(php_float("1e3"), 1000.0);
        assert_eq!(php_float(".5"), 0.5);
        assert_eq!(php_float("abc"), 0.0);
        assert_eq!(php_float("-"), 0.0);
    }

    #[test]
    fn coordinates_need_both_numbers() {
        assert_eq!(
            coordinates(Some(
                &serde_json::json!({ "latitude": 1.5, "longitude": "2" })
            )),
            Some((1.5, 2.0))
        );
        assert_eq!(
            coordinates(Some(&serde_json::json!({ "latitude": 1.5 }))),
            None
        );
        assert_eq!(
            coordinates(Some(
                &serde_json::json!({ "latitude": "north", "longitude": 2 })
            )),
            None
        );
        assert_eq!(coordinates(None), None);
    }
}
