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
use std::sync::atomic::{AtomicUsize, Ordering};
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
/// PHP package's `HeaderLocator`, and only from a request that came through
/// one of the application's trusted proxies (`trust_proxies`): anyone can
/// send these headers, so a request from anywhere else is placed nowhere.
/// The kernel removes `X-Forwarded-For` from a request whose peer isn't a
/// trusted proxy, so a request that still has one came through one;
/// Cloudflare always sends it. Even then, only trust the headers when
/// requests can't reach the application without going through the proxy,
/// and when the proxy sets them itself rather than passing on what a
/// client sent. Without such headers, locations are simply unknown.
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

    /// The location the headers give, as [`LocatesIps::locate`] would:
    /// `None` for a request that didn't come through a trusted proxy.
    pub fn read(&self, request: &Request) -> Option<Location> {
        if !request.headers().contains_key("x-forwarded-for") {
            return None;
        }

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

/// The fields a [`FakeLocator`] location may have, in the order its
/// refusals list them.
const FAKE_FIELDS: [&str; 5] = ["city", "region", "country", "latitude", "longitude"];

/// Places every request where you say, for tests and local development,
/// where no real locator knows anything, as the PHP package's
/// `Keyring\Testing\FakeLocator`. Given several places, it takes them in
/// turn, one for each request Keyring locates (at most once per request,
/// and only when something needs a location), or at random after
/// [`randomly`](Self::randomly). It sits beside [`HeaderLocator`] rather
/// than in the `testing` helpers, so a local application doesn't need that
/// feature.
///
/// ```
/// use std::sync::Arc;
/// use laravel_keyring::location::FakeLocator;
/// use serde_json::json;
///
/// let leeds = FakeLocator::new([json!({ "city": "Leeds", "country": "GB" })])?;
/// let in_turn = FakeLocator::new([json!({ "country": "GB" }), json!({ "country": "BR" })])?;
/// let at_random = FakeLocator::from_string("city=Leeds,country=GB;country=BR")?.randomly();
/// # let _: Vec<Arc<FakeLocator>> = vec![Arc::new(leeds), Arc::new(in_turn), Arc::new(at_random)];
/// # Ok::<(), laravel_keyring::location::InvalidFakeLocation>(())
/// ```
///
/// Never use it in production: anyone would be wherever it says, and the
/// location risk signals would mean nothing. As a safeguard, it only places
/// requests in the `local` and `testing` environments, in any case. Anywhere
/// else (production, staging, an `APP_ENV` spelled another way, or outside
/// an application) it locates nothing and fails with
/// [`FakeLocatorInProduction`], which is reported. The PHP package asks the
/// locator `devices.locator` names there instead, and fails the same way
/// when that's a fake too, which is where this one always is.
#[derive(Debug)]
pub struct FakeLocator {
    locations: Vec<Location>,
    next: AtomicUsize,
    random: bool,
}

impl FakeLocator {
    /// A locator for these locations, each an object with a `country`, and
    /// any of `city`, `region`, `latitude` and `longitude`. A latitude and
    /// longitude may be numbers or text that is one, and are kept as
    /// numbers.
    ///
    /// # Errors
    ///
    /// [`InvalidFakeLocation`], saying what's wrong: no locations, one that
    /// isn't an object, an unknown field, no country, a coordinate without
    /// the other, or one that isn't a number.
    pub fn new(locations: impl IntoIterator<Item = Value>) -> Result<Self, InvalidFakeLocation> {
        let locations = locations
            .into_iter()
            .map(fake_location)
            .collect::<Result<Vec<_>, _>>()?;

        if locations.is_empty() {
            return Err(InvalidFakeLocation::new(
                r#"A FakeLocator needs at least one location, such as {"country": "GB"}."#,
            ));
        }

        Ok(Self {
            locations,
            next: AtomicUsize::new(0),
            random: false,
        })
    }

    /// Locations from text, for an environment variable: `field=value`
    /// pairs split by commas, and locations by semicolons, as the PHP
    /// package's `FakeLocator::fromString()`.
    /// `"city=Leeds,country=GB;country=BR"` is Leeds, and somewhere in
    /// Brazil.
    ///
    /// # Errors
    ///
    /// [`InvalidFakeLocation`], as for [`new`](Self::new), and for a field
    /// given twice in one location, such as `country=GB,country=BR` with a
    /// comma for the semicolon.
    pub fn from_string(locations: &str) -> Result<Self, InvalidFakeLocation> {
        let locations = php_filtered(locations.split(';'))
            .map(|location| {
                let mut fields = Map::new();

                for pair in php_filtered(location.split(',')) {
                    let (field, value) = pair.split_once('=').unwrap_or((pair, ""));
                    let field = field.trim();

                    // A comma for a semicolon would otherwise keep only the last.
                    if fields.contains_key(field) {
                        return Err(InvalidFakeLocation(format!(
                            "A FakeLocator location has {field} twice, in [{location}]. Separate \
                            locations with a semicolon."
                        )));
                    }
                    fields.insert(field.to_owned(), Value::from(value.trim()));
                }

                Ok(Value::Object(fields))
            })
            .collect::<Result<Vec<_>, _>>()?;

        Self::new(locations)
    }

    /// Pick one of the locations at random for each request Keyring
    /// locates, rather than in turn, so a local application moves between
    /// places with no order to them.
    #[must_use]
    pub fn randomly(mut self) -> Self {
        self.random = true;
        self
    }

    /// The next location, in turn or at random.
    fn next_location(&self) -> Location {
        let index = if self.random {
            getrandom::u32().map_or(0, |random| random as usize)
        } else {
            self.next.fetch_add(1, Ordering::Relaxed)
        };

        self.locations[index % self.locations.len()].clone()
    }
}

impl LocatesIps for FakeLocator {
    fn locate<'a>(&'a self, _request: &'a Request) -> Locating<'a> {
        Box::pin(async move {
            if !allowed() {
                return Err(laravel::Error::from(FakeLocatorInProduction));
            }

            Ok(Some(self.next_location()))
        })
    }
}

/// Whether a [`FakeLocator`] may place requests here: only in the `local`
/// and `testing` environments, in any case, so a production spelled `prod`
/// or `Production` fails closed, and so does code outside an application,
/// as the testing fake treats it.
fn allowed() -> bool {
    laravel::context::Context::current().is_some() && {
        let config = laravel::config();

        ["local", "testing"]
            .iter()
            .any(|allowed| config.app.env.as_str().eq_ignore_ascii_case(allowed))
    }
}

/// One of a [`FakeLocator`]'s locations, checked, with its coordinates as
/// numbers.
fn fake_location(location: Value) -> Result<Location, InvalidFakeLocation> {
    let Value::Object(mut location) = location else {
        return Err(InvalidFakeLocation(format!(
            r#"A FakeLocator location is an object of fields, such as {{"country": "GB"}}, not [{location}]."#
        )));
    };

    let unknown: Vec<&str> = location
        .keys()
        .map(String::as_str)
        .filter(|field| !FAKE_FIELDS.contains(field))
        .collect();
    if !unknown.is_empty() {
        return Err(InvalidFakeLocation(format!(
            "A FakeLocator location can't have {}. It takes: {}.",
            unknown.join(", "),
            FAKE_FIELDS.join(", ")
        )));
    }

    if !matches!(location.get("country"), Some(Value::String(country)) if !country.is_empty()) {
        return Err(InvalidFakeLocation::new(
            r#"Each FakeLocator location needs a country, such as {"country": "GB"}."#,
        ));
    }

    // As PHP's `isset()`: a null is no coordinate.
    let given = |field: &str| location.get(field).is_some_and(|value| !value.is_null());
    if given("latitude") != given("longitude") {
        return Err(InvalidFakeLocation::new(
            "A FakeLocator location needs both a latitude and a longitude, or neither.",
        ));
    }

    for coordinate in ["latitude", "longitude"] {
        let Some(value) = location
            .get_mut(coordinate)
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        let number = numeric(value)
            .and_then(serde_json::Number::from_f64)
            .ok_or_else(|| {
                let written = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);

                InvalidFakeLocation(format!(
                    "A FakeLocator {coordinate} must be a number, not [{written}]."
                ))
            })?;
        *value = Value::Number(number);
    }

    Ok(location)
}

/// The parts, trimmed, leaving out the ones PHP's `array_filter()` drops:
/// empty, and `"0"`.
fn php_filtered<'a>(parts: impl Iterator<Item = &'a str>) -> impl Iterator<Item = &'a str> {
    parts
        .map(str::trim)
        .filter(|part| !part.is_empty() && *part != "0")
}

/// A [`FakeLocator`]'s locations can't be used, as the PHP package's
/// `InvalidArgumentException` says: the message says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidFakeLocation(String);

impl InvalidFakeLocation {
    fn new(message: &str) -> Self {
        Self(message.to_owned())
    }
}

impl std::fmt::Display for InvalidFakeLocation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for InvalidFakeLocation {}

/// What a [`FakeLocator`] fails with outside the `local` and `testing`
/// environments, such as in production, where it would place anyone
/// wherever it says, as the PHP package's `LogicException`.
/// Keyring reports it, and the location is unknown for the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeLocatorInProduction;

impl std::fmt::Display for FakeLocatorInProduction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "A FakeLocator is devices.locator outside the local and testing environments, where \
            it is no real locator. Set devices.locator to one, and only use FakeLocator in local \
            and testing.",
        )
    }
}

impl std::error::Error for FakeLocatorInProduction {}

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
    let number = |key: &str| numeric(location.get(key)?);

    Some((number("latitude")?, number("longitude")?))
}

/// A number, or text that PHP's `is_numeric()` takes for one, roughly: a
/// number written out, with spaces around it allowed.
fn numeric(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request with these headers, as one through a trusted proxy is,
    /// with the `X-Forwarded-For` the kernel only leaves on those.
    fn request(headers: &[(&str, &[u8])]) -> Request {
        let mut forwarded = vec![("X-Forwarded-For", b"203.0.113.9".as_slice())];
        forwarded.extend_from_slice(headers);

        unproxied(&forwarded)
    }

    /// A request with these headers alone.
    fn unproxied(headers: &[(&str, &[u8])]) -> Request {
        let mut builder = laravel::axum::http::Request::builder().uri("/");
        for (name, value) in headers {
            builder = builder.header(
                *name,
                laravel::http::HeaderValue::from_bytes(value).unwrap(),
            );
        }

        Request::from_http(builder.body(laravel::axum::body::Body::empty()).unwrap())
    }

    /// Ask the locator `times` times, in an application in the environment.
    fn locate_in(
        env: &str,
        locator: &FakeLocator,
        times: usize,
    ) -> Vec<laravel::Result<Option<Location>>> {
        let app = laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_env("APP_ENV", env)
            .create();

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(app.scope(async || {
                let mut located = Vec::new();
                for _ in 0..times {
                    located.push(locator.locate(&request(&[])).await);
                }
                located
            }))
    }

    /// Where the locator places `times` requests in the `testing`
    /// environment.
    fn locate(locator: &FakeLocator, times: usize) -> Vec<Value> {
        locate_in("testing", locator, times)
            .into_iter()
            .map(|located| Value::Object(located.unwrap().unwrap()))
            .collect()
    }

    #[test]
    fn a_fake_locator_places_every_request_where_it_says_in_turn_or_at_random() {
        let leeds = serde_json::json!({ "city": "Leeds", "country": "GB", "latitude": 53.8, "longitude": -1.55 });
        let brazil = serde_json::json!({ "country": "BR" });

        let one = FakeLocator::new([leeds.clone()]).unwrap();
        let several = FakeLocator::new([leeds.clone(), brazil.clone()]).unwrap();
        let random = FakeLocator::new([leeds.clone(), brazil.clone()])
            .unwrap()
            .randomly();

        assert_eq!(locate(&one, 2), [leeds.clone(), leeds.clone()]);
        assert_eq!(locate(&several, 3), [leeds.clone(), brazil, leeds]);
        let mut countries: Vec<Value> = locate(&random, 64)
            .into_iter()
            .map(|location| location["country"].clone())
            .collect();
        countries.sort_by_key(ToString::to_string);
        countries.dedup();
        assert_eq!(countries, [Value::from("BR"), Value::from("GB")]);
    }

    #[test]
    fn a_fake_locator_reads_its_locations_from_text() {
        let locator = FakeLocator::from_string(
            " city = Leeds , country=GB, latitude=53.8,longitude=-1.55 ;; country=BR; ",
        )
        .unwrap();
        assert_eq!(
            locate(&locator, 1)[0],
            serde_json::json!({ "city": "Leeds", "country": "GB", "latitude": 53.8, "longitude": -1.55 })
        );

        let locator = FakeLocator::from_string("country=GB;region=Bahia,country=BR").unwrap();
        let bahia = locate(&locator, 2).remove(1);
        assert_eq!(
            bahia,
            serde_json::json!({ "region": "Bahia", "country": "BR" })
        );
        // In the order the text gives them.
        assert_eq!(
            bahia.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["region", "country"]
        );
    }

    #[test]
    fn a_fake_locator_only_places_requests_in_local_and_testing() {
        let locator = FakeLocator::new([serde_json::json!({ "country": "GB" })]).unwrap();

        for env in ["local", "Local", "testing", "TESTING"] {
            assert!(
                matches!(locate_in(env, &locator, 1).remove(0), Ok(Some(_))),
                "{env}"
            );
        }

        for env in ["production", "Production", "prod", "staging", "preview"] {
            let refused = locate_in(env, &locator, 1).remove(0).unwrap_err();
            assert!(
                refused.downcast_ref::<FakeLocatorInProduction>().is_some(),
                "{env}: {refused}"
            );
        }

        // Outside an application, as the testing fake treats it.
        let outside = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(locator.locate(&request(&[])));
        assert!(outside.is_err());
    }

    #[test]
    fn a_fake_locator_says_what_is_wrong_with_its_locations() {
        let refusals: [(&str, Result<FakeLocator, InvalidFakeLocation>, &str); 10] = [
            ("none", FakeLocator::new([]), "needs at least one location"),
            (
                "nothing in the text",
                FakeLocator::from_string(" ; "),
                "needs at least one location",
            ),
            (
                "no country",
                FakeLocator::new([serde_json::json!({ "city": "Leeds" })]),
                "needs a country",
            ),
            (
                "an empty country",
                FakeLocator::from_string("city=Leeds,country"),
                "needs a country",
            ),
            (
                "an unknown field",
                FakeLocator::from_string("country=GB,town=Leeds"),
                "can't have town. It takes: city, region, country, latitude, longitude.",
            ),
            (
                "a coordinate that isn't a number",
                FakeLocator::from_string("country=GB,latitude=north,longitude=0"),
                "latitude must be a number, not [north]",
            ),
            (
                "a field twice",
                FakeLocator::from_string("country=GB,country=BR"),
                "has country twice, in [country=GB,country=BR]. Separate locations with a semicolon.",
            ),
            (
                "a latitude alone",
                FakeLocator::from_string("country=GB,latitude=53.8"),
                "needs both a latitude and a longitude, or neither",
            ),
            (
                "a longitude alone",
                FakeLocator::new([serde_json::json!({ "country": "GB", "longitude": -1.55 })]),
                "needs both a latitude and a longitude, or neither",
            ),
            (
                "a location that isn't an object",
                FakeLocator::new([Value::from("GB")]),
                "is an object of fields",
            ),
        ];

        for (case, made, message) in refusals {
            let refused = made.map(|_| ()).unwrap_err().to_string();
            assert!(refused.contains(message), "{case}: {refused}");
        }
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
    fn a_request_that_didnt_come_through_a_trusted_proxy_is_placed_nowhere() {
        let request = unproxied(&[("CF-IPCountry", b"GB"), ("CF-IPCity", b"London")]);

        assert_eq!(HeaderLocator::cloudflare().read(&request), None);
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
