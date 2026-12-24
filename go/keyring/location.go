package keyring

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"

	"keyringauth.com/go/internal/geo"
)

// Locations, as the PHP package's LocatesIps, HeaderLocator and Location
// have them: a locator the application sets in [Devices.Locator] says
// roughly where a request came from, its country, region, city, latitude
// and longitude, as far as it knows them. A device keeps where it was last
// seen (keyring_devices.location), the devices list says "near" it, and
// the location risk signals ([NewCountry] and [ImpossibleTravel]) go by
// it. Without a locator every location is unknown.

// Location is where a request seems to come from: whichever of country,
// region, city, and latitude and longitude (as numbers) are known, in the
// order the locator gives them, which is the order keyring_devices keeps
// them in, as the PHP package's array keeps its keys. A field given twice
// keeps its first place and its last value, as a PHP array does.
//
//	keyring.Location{{Key: "country", Value: "GB"}, {Key: "city", Value: "London"}}
type Location []MetaField

// Get is the field's value, and whether the location has it.
func (l Location) Get(field string) (any, bool) {
	for i := len(l) - 1; i >= 0; i-- {
		if l[i].Key == field {
			return l[i].Value, true
		}
	}

	return nil, false
}

// Coordinates are the location's latitude and longitude, when it has both
// as numbers, as the PHP package's ImpossibleTravel reads them: a number,
// or text PHP's is_numeric() takes, since a locator may hand them over as
// it read them.
func (l Location) Coordinates() (latitude, longitude float64, ok bool) {
	latitude, ok = coordinate(l.Get("latitude"))
	if !ok {
		return 0, 0, false
	}
	longitude, ok = coordinate(l.Get("longitude"))
	if !ok {
		return 0, 0, false
	}

	return latitude, longitude, true
}

func coordinate(value any, found bool) (float64, bool) {
	if !found {
		return 0, false
	}

	switch value := value.(type) {
	case string:
		return geo.Numeric(value)
	case float64:
		return value, true
	case float32:
		return float64(value), true
	}

	if number := reflect.ValueOf(value); number.CanInt() {
		return float64(number.Int()), true
	} else if number.CanUint() {
		return float64(number.Uint()), true
	}

	return 0, false
}

// fields is the location as [Device.Location] has it, or nil for none.
func (l Location) fields() map[string]any {
	if len(l) == 0 {
		return nil
	}
	fields := make(map[string]any, len(l))
	for _, field := range l {
		fields[field.Key] = field.Value
	}

	return fields
}

// json is the location as keyring_devices.location keeps it: the JSON
// PHP's json_encode() writes for the array.
func (l Location) json() (string, error) {
	return phpJSON(Meta(l))
}

// locationOf reads a location keyring_devices kept, or nil for none, or
// for one that isn't a JSON object.
func locationOf(raw string) Location {
	decoded, err := decodePHPJSON(raw)
	if err != nil {
		return nil
	}
	fields, ok := decoded.(Meta)
	if !ok || len(fields) == 0 {
		return nil
	}

	return Location(fields)
}

// LocatesIPs works out roughly where a request came from, as the PHP
// package's LocatesIps: MaxMind, an API, or the [HeaderLocator] for a
// proxy that says. Give one to [Devices.Locator].
type LocatesIPs interface {
	// Locate is whichever of country, region, city, and latitude and
	// longitude as numbers are known, or nil when nothing is. An error is
	// reported, and the location is unknown for the request.
	Locate(r *web.Request) (Location, error)
}

// LocationHeader is one field a [HeaderLocator] reads, and the header it
// reads it from.
type LocationHeader struct {
	Field  string
	Header string
}

// HeaderLocator reads the location headers a proxy adds, as the PHP
// package's HeaderLocator: Cloudflare's with [CloudflareLocator], or
// headers of your own by field. It only reads them from a request that
// came through one of the application's trusted proxies (the Middleware's
// Proxies): anyone can send these headers, so a request from anywhere else
// is placed nowhere. The kernel removes X-Forwarded-For from a request
// whose peer isn't a trusted proxy, so a request that still has one came
// through one; Cloudflare always sends it. Even then, only trust the
// headers when requests can't reach the application without going through
// the proxy, and when the proxy sets them itself rather than passing on
// what a client sent. Without such headers, locations are simply unknown.
//
//	cfg.Devices.Locator = keyring.HeaderLocator{Headers: []keyring.LocationHeader{{Field: "country", Header: "X-Country-Code"}}}
type HeaderLocator struct {
	Headers []LocationHeader
}

// CloudflareLocator reads Cloudflare's headers, as the PHP package's
// HeaderLocator does by default: CF-IPCountry, CF-Region, CF-IPCity,
// CF-IPLatitude and CF-IPLongitude.
func CloudflareLocator() HeaderLocator {
	return HeaderLocator{Headers: []LocationHeader{
		{"country", "CF-IPCountry"},
		{"region", "CF-Region"},
		{"city", "CF-IPCity"},
		{"latitude", "CF-IPLatitude"},
		{"longitude", "CF-IPLongitude"},
	}}
}

// Locate is what the headers say, in the order of Headers: each header's
// first value, as Laravel's header() gives it, leaving out one that's
// missing, empty or Cloudflare's "XX" for unknown, with latitude and
// longitude read as PHP's (float) cast reads them. Nil when there's none,
// or when the request didn't come through a trusted proxy.
func (h HeaderLocator) Locate(r *web.Request) (Location, error) {
	if r.Header.Get("X-Forwarded-For") == "" {
		return nil, nil
	}

	var location Location
	for _, header := range h.Headers {
		values := r.Header.Values(header.Header)
		if len(values) == 0 || values[0] == "" || values[0] == "XX" {
			continue
		}

		var value any = values[0]
		if header.Field == "latitude" || header.Field == "longitude" {
			value = geo.Cast(values[0])
		}
		location = append(location, MetaField{Key: header.Field, Value: value})
	}

	return location, nil
}

// locatedKey is where a request keeps its location once it's been looked
// for.
type locatedKey struct{}

// located is a request's location, looked for once, and the request, so
// a security notice written further down its context can ask for it.
type located struct {
	once     sync.Once
	location Location
	request  *web.Request
}

// withLocation gives the request somewhere to keep its location, so the
// locator is asked once per request whoever asks first.
func withLocation(ctx context.Context) context.Context {
	return context.WithValue(ctx, locatedKey{}, &located{})
}

// locationOf is where the request ctx is about seems to come from, as
// locationOfRequest says, or nil outside a request.
func (k *Keyring[U]) locationOf(ctx context.Context) Location {
	if r, ok := ctx.(*web.Request); ok {
		return k.locationOfRequest(r)
	}
	if memo, _ := ctx.Value(locatedKey{}).(*located); memo != nil && memo.request != nil {
		return k.locationOfRequest(memo.request.WithContext(ctx))
	}

	return nil
}

// locationOfRequest is where the request seems to come from, as the PHP
// package's Location::of(): asked of the locator once per request (it may
// call an API), whoever asks first. A locator that fails or panics is
// reported, and the location is unknown for the request, as it is for one
// that can't be kept (text that isn't UTF-8, a number JSON can't hold),
// since a header can carry what JSON can't. Without a locator it's always
// unknown.
func (k *Keyring[U]) locationOfRequest(r *web.Request) Location {
	locator := k.config.Devices.Locator
	if locator == nil {
		return nil
	}

	memo, _ := r.Context().Value(locatedKey{}).(*located)
	if memo == nil {
		return locate(r, locator)
	}
	memo.once.Do(func() { memo.location = locate(r, locator) })

	return memo.location
}

// errLocatorPanicked is reported when Devices.Locator panics.
var errLocatorPanicked = errors.New("keyring: Devices.Locator panicked")

func locate(r *web.Request, locator LocatesIPs) (location Location) {
	defer func() {
		if recovered := recover(); recovered != nil {
			laravel.Report(r.Context(), fmt.Errorf("%w: %v", errLocatorPanicked, recovered))
			location = nil
		}
	}()

	found, err := locator.Locate(r)
	if err != nil {
		laravel.Report(r.Context(), err)

		return nil
	}
	if len(found) == 0 || !storable(Meta(found)) {
		return nil
	}

	return found
}

// storable reports whether PHP's json_encode() would write value, which
// keyring_devices keeps the location as: no text that isn't UTF-8 (which
// it refuses, where phpJSON scrubs it), no NaN or infinity, and nothing
// but the types phpJSON writes.
func storable(value any) bool {
	switch value := value.(type) {
	case nil, bool:
		return true
	case string:
		return utf8.ValidString(value)
	case float64:
		return !math.IsNaN(value) && !math.IsInf(value, 0)
	case float32:
		return storable(float64(value))
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case Meta:
		for _, field := range value {
			if !utf8.ValidString(field.Key) || !storable(field.Value) {
				return false
			}
		}

		return true
	case Location:
		return storable(Meta(value))
	case []any:
		for _, item := range value {
			if !storable(item) {
				return false
			}
		}

		return true
	}

	_, err := phpJSON(value)

	return err == nil
}

// fakeFields are the fields a [FakeLocator] location may have, in the
// order its refusals list them.
var fakeFields = []string{"city", "region", "country", "latitude", "longitude"}

// ErrInvalidFakeLocation is what [NewFakeLocator] and
// [FakeLocatorFromString] refuse locations they can't use with, as the PHP
// package's InvalidArgumentException. The error wrapping it says what's
// wrong.
var ErrInvalidFakeLocation = errors.New("keyring: invalid FakeLocator location")

// ErrFakeLocatorInProduction is what a [FakeLocator] fails with outside
// the local and testing environments, such as in production, where it
// would place anyone wherever it says, as the PHP package's
// LogicException. Keyring reports it, and the location is
// unknown for the request.
var ErrFakeLocatorInProduction = errors.New("keyring: a FakeLocator is Devices.Locator outside the local and testing environments, where it is no real locator. Set Devices.Locator to one, and only use FakeLocator in local and testing")

// FakeLocator places every request where you say, for tests and local
// development, where no real locator knows anything, as the PHP package's
// Keyring\Testing\FakeLocator. Given several places, it takes them in
// turn, one for each request Keyring locates (at most once per request,
// and only when something needs a location), or at random after
// [FakeLocator.Randomly]. It sits beside [HeaderLocator] rather than in
// keyringtest, so a local application can use it without the test
// helpers.
//
//	leeds, err := keyring.NewFakeLocator(keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}})
//	inTurn, err := keyring.FakeLocatorFromString("country=GB;country=BR")
//	cfg.Devices.Locator = inTurn.Randomly()
//
// Never use it in production: anyone would be wherever it says, and the
// location risk signals would mean nothing. As a safeguard, it only places
// requests in the local and testing environments, in any case. Anywhere
// else (production, staging, or an APP_ENV spelled another way) it
// locates nothing and fails with [ErrFakeLocatorInProduction], which is
// reported. The PHP package asks
// the locator devices.locator names there instead, and fails the same way
// when that's a fake too, which is where this one always is.
//
// It's safe for concurrent use.
type FakeLocator struct {
	locations []Location
	next      atomic.Uint64
	random    bool
}

// NewFakeLocator is a locator for these locations, each with a country,
// and any of city, region, latitude and longitude. A latitude and
// longitude may be numbers or text that is one, and are kept as float64.
// It refuses, wrapping [ErrInvalidFakeLocation] with what's wrong: no
// locations, an unknown field, no country, a coordinate without the
// other, or one that isn't a number.
func NewFakeLocator(locations ...Location) (*FakeLocator, error) {
	if len(locations) == 0 {
		return nil, invalidFakeLocation(`a FakeLocator needs at least one location, such as keyring.Location{{Key: "country", Value: "GB"}}`)
	}

	checked := make([]Location, len(locations))
	for i, location := range locations {
		location, err := fakeLocation(location)
		if err != nil {
			return nil, err
		}
		checked[i] = location
	}

	return &FakeLocator{locations: checked}, nil
}

// FakeLocatorFromString reads locations from text, for an environment
// variable: field=value pairs split by commas, and locations by
// semicolons, as the PHP package's FakeLocator::fromString().
// "city=Leeds,country=GB;country=BR" is Leeds, and somewhere in Brazil. It
// refuses as [NewFakeLocator] does, and a field given twice in one
// location, such as "country=GB,country=BR" with a comma for the
// semicolon.
func FakeLocatorFromString(text string) (*FakeLocator, error) {
	var locations []Location
	for _, location := range phpFiltered(strings.Split(text, ";")) {
		var fields Location
		for _, pair := range phpFiltered(strings.Split(location, ",")) {
			field, value, _ := strings.Cut(pair, "=")
			field = strings.TrimSpace(field)

			// A comma for a semicolon would otherwise keep only the last.
			if _, twice := fields.Get(field); twice {
				return nil, invalidFakeLocation(fmt.Sprintf("a FakeLocator location has %s twice, in [%s]. Separate locations with a semicolon", field, location))
			}
			fields = append(fields, MetaField{Key: field, Value: strings.TrimSpace(value)})
		}
		locations = append(locations, fields)
	}

	return NewFakeLocator(locations...)
}

// Randomly has the locator pick one of its locations at random for each
// request Keyring locates, rather than in turn, so a local application
// moves between places with no order to them. It returns the locator.
func (f *FakeLocator) Randomly() *FakeLocator {
	f.random = true

	return f
}

// Locate is the next location, in turn or at random, in the local and
// testing environments.
func (f *FakeLocator) Locate(r *web.Request) (Location, error) {
	if env := string(config.From(r.Context()).App.Env); !strings.EqualFold(env, string(config.Local)) && !strings.EqualFold(env, string(config.Testing)) {
		return nil, ErrFakeLocatorInProduction
	}

	index := f.next.Add(1) - 1
	if f.random {
		index = rand.Uint64()
	}

	return slices.Clone(f.locations[index%uint64(len(f.locations))]), nil
}

// fakeLocation is one of a FakeLocator's locations, checked, with its
// coordinates as float64.
func fakeLocation(location Location) (Location, error) {
	var unknown []string
	for _, field := range location {
		if !slices.Contains(fakeFields, field.Key) {
			unknown = append(unknown, field.Key)
		}
	}
	if len(unknown) > 0 {
		return nil, invalidFakeLocation(fmt.Sprintf("a FakeLocator location can't have %s. It takes: %s", strings.Join(unknown, ", "), strings.Join(fakeFields, ", ")))
	}

	country, _ := location.Get("country")
	if text, ok := country.(string); !ok || text == "" {
		return nil, invalidFakeLocation(`each FakeLocator location needs a country, such as keyring.Location{{Key: "country", Value: "GB"}}`)
	}

	// As PHP's isset(): a nil is no coordinate.
	given := func(field string) bool {
		value, found := location.Get(field)

		return found && value != nil
	}
	if given("latitude") != given("longitude") {
		return nil, invalidFakeLocation("a FakeLocator location needs both a latitude and a longitude, or neither")
	}

	checked := slices.Clone(location)
	for i, field := range checked {
		if (field.Key != "latitude" && field.Key != "longitude") || field.Value == nil {
			continue
		}
		number, ok := coordinate(field.Value, true)
		if !ok {
			return nil, invalidFakeLocation(fmt.Sprintf("a FakeLocator %s must be a number, not [%v]", field.Key, field.Value))
		}
		checked[i].Value = number
	}

	return checked, nil
}

func invalidFakeLocation(why string) error {
	return fmt.Errorf("%w: %s", ErrInvalidFakeLocation, why)
}

// phpFiltered is parts, trimmed, leaving out the ones PHP's array_filter()
// drops: empty, and "0".
func phpFiltered(parts []string) []string {
	var kept []string
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" && part != "0" {
			kept = append(kept, part)
		}
	}

	return kept
}
