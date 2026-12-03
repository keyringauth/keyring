package keyring

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring/geo"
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
// headers of your own by field. Only trust these when requests can't reach
// the application without going through the proxy. Without such headers,
// locations are simply unknown.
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
// longitude read as PHP's (float) cast reads them. Nil when there's none.
func (h HeaderLocator) Locate(r *web.Request) (Location, error) {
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

// located is a request's location, looked for once.
type located struct {
	once     sync.Once
	location Location
}

// withLocation gives the request somewhere to keep its location, so the
// locator is asked once per request whoever asks first.
func withLocation(ctx context.Context) context.Context {
	return context.WithValue(ctx, locatedKey{}, &located{})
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
			laravel.Report(r, fmt.Errorf("%w: %v", errLocatorPanicked, recovered))
			location = nil
		}
	}()

	found, err := locator.Locate(r)
	if err != nil {
		laravel.Report(r, err)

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
