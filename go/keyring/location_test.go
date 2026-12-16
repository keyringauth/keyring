package keyring_test

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Locations: where a locator places a request, which a device keeps and
// the location signals read, as the PHP package's LocatesIps,
// HeaderLocator and Location have them.

func TestADeviceKeepsWhereTheLocatorPlacesTheSignInAsThePHPPackageWritesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, locating))
	createUser(t, client, "taylor@example.test")
	b := from(browser(client, "Browser 1"), london)

	signIn(b, "taylor@example.test", password).AssertOK()

	stored, err := db.Table("keyring_devices").Pluck[string](client.Context(), "location")
	if err != nil || len(stored) != 1 || !sameJSON(client.Context(), stored[0], `{"country":"GB","city":"London","latitude":51.5072,"longitude":-0.1276}`) {
		t.Fatalf("%q, %v", stored, err)
	}
	b.GetJSON("/user/devices").AssertOK().
		AssertJSONPath("devices.0.location.city", "London").
		AssertJSONPath("devices.0.location.latitude", 51.5072).
		AssertJSONPath("devices.0.description", "Unknown device near London")
	// The log names it as the devices list does.
	logged := events(t, client)
	if logged[1].Type != "new_device" || text(logged[1].Meta) != `{"device":"Unknown device near London"}` {
		t.Errorf("%+v", logged[1])
	}
}

func TestASignInTheLocatorCantPlaceKeepsTheLastPlaceItKnew(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, locating))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	signIn(from(b, london), "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()

	signIn(from(b, map[string]string{"CF-IPCountry": "XX"}), "taylor@example.test", password).AssertOK()
	b.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.location.city", "London")

	// And somewhere new replaces it.
	b.PostJSON("/logout", nil).AssertNoContent()
	signIn(from(b, newYork), "taylor@example.test", password).AssertOK()
	b.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.location.city", "New York")
}

// failingLocator fails, or panics.
type failingLocator struct{ panics bool }

var errNowhere = errors.New("the locator is down")

func (l failingLocator) Locate(*web.Request) (keyring.Location, error) {
	if l.panics {
		panic("no map")
	}

	return nil, errNowhere
}

func TestALocatorThatFailsIsReportedAndPlacesNothing(t *testing.T) {
	parallel(t)

	for _, panics := range []bool{false, true} {
		t.Run(fmt.Sprint("panics ", panics), func(t *testing.T) {
			client := newApp(t, quick(withDevices, func(cfg *keyring.Config) { cfg.Devices.Locator = failingLocator{panics} }))
			createUser(t, client, "taylor@example.test")
			b := browser(client, "Browser 1")

			signIn(b, "taylor@example.test", password).AssertOK()
			b.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.location", nil)

			if panics {
				client.AssertReported(keyring.ErrLocatorPanickedForTest)
			} else {
				client.AssertReported(errNowhere)
			}
		})
	}
}

func TestALocationJSONCantHoldIsUnknown(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, locating))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// Text that isn't UTF-8, which json_encode() refuses, and a latitude
	// past what a float holds.
	signIn(from(b, map[string]string{"CF-IPCity": "Z\xfcrich"}), "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()
	signIn(from(b, map[string]string{"CF-IPLatitude": "1e999"}), "taylor@example.test", password).AssertOK()

	b.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.location", nil)
}

// countingLocator counts how often it's asked.
type countingLocator struct{ asked *atomic.Int32 }

func (l countingLocator) Locate(r *web.Request) (keyring.Location, error) {
	l.asked.Add(1)

	return keyring.CloudflareLocator().Locate(r)
}

func TestTheLocatorIsAskedOncePerRequest(t *testing.T) {
	parallel(t)

	var asked atomic.Int32
	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) { cfg.Devices.Locator = countingLocator{&asked} }).
		RiskSignals(keyring.NewCountry{}, keyring.ImpossibleTravel{}))
	createUser(t, client, "taylor@example.test")

	// Both signals, and the device, read it.
	signIn(from(browser(client, "Browser 1"), london), "taylor@example.test", password).AssertOK()

	if got := asked.Load(); got != 1 {
		t.Errorf("asked %d times", got)
	}
}

func TestHeaderLocatorsReadTheHeadersTheyreGiven(t *testing.T) {
	parallel(t)

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Country-Code", "NZ")
	req.Header.Set("X-Lat", " -41.29abc")
	req.Header.Add("X-Lat", "0")
	req.Header.Set("CF-IPCountry", "GB")

	located, err := keyring.HeaderLocator{Headers: []keyring.LocationHeader{
		{Field: "latitude", Header: "X-Lat"}, {Field: "country", Header: "X-Country-Code"}, {Field: "city", Header: "X-City"},
	}}.Locate(&web.Request{Request: req})
	if err != nil {
		t.Fatal(err)
	}

	// In the order given, the first value, the latitude as PHP's (float)
	// reads it, and nothing for a header that isn't there.
	if len(located) != 2 || located[0].Key != "latitude" || located[0].Value != -41.29 || located[1].Key != "country" || located[1].Value != "NZ" {
		t.Errorf("%+v", located)
	}

	none, err := keyring.CloudflareLocator().Locate(&web.Request{Request: httptest.NewRequest("GET", "/", nil)})
	if err != nil || none != nil {
		t.Errorf("%+v, %v", none, err)
	}
}

func TestCoordinatesAreNumbersOrTextPHPTakesForThem(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		location keyring.Location
		ok       bool
	}{
		{keyring.Location{{Key: "latitude", Value: 1.5}, {Key: "longitude", Value: "2"}}, true},
		{keyring.Location{{Key: "latitude", Value: int64(1)}, {Key: "longitude", Value: " 2.5 "}}, true},
		{keyring.Location{{Key: "latitude", Value: 1.5}}, false},
		{keyring.Location{{Key: "latitude", Value: "north"}, {Key: "longitude", Value: 2}}, false},
		{keyring.Location{{Key: "latitude", Value: nil}, {Key: "longitude", Value: 2}}, false},
		{nil, false},
	} {
		if _, _, ok := c.location.Coordinates(); ok != c.ok {
			t.Errorf("%+v: %v", c.location, ok)
		}
	}

	// A field given twice keeps its last value, as a PHP array does.
	twice := keyring.Location{{Key: "country", Value: "GB"}, {Key: "country", Value: "FR"}}
	if got, _ := twice.Get("country"); got != "FR" {
		t.Errorf("%v", got)
	}
}

func TestTheSecurityLogCountsAUsersEntries(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	taylor := createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "other@example.test")
	k := keyring.From[user](client.Context())
	ctx := client.Context()

	logFor(t, client, taylor, "factor_failed", 2)
	logFor(t, client, taylor, "signed_in", 1)
	logFor(t, client, taylor, "factor_failed", 3)
	logFor(t, client, other, "factor_failed", 1)

	if got := k.CountEntries(ctx, &user{ID: taylor}, "factor_failed", time.Hour, ""); got != 5 {
		t.Errorf("all %d", got)
	}
	if got := k.CountEntries(ctx, &user{ID: taylor}, "factor_failed", time.Hour, "signed_in"); got != 3 {
		t.Errorf("since signing in %d", got)
	}
	client.Travel(2 * time.Hour)
	if got := k.CountEntries(ctx, &user{ID: taylor}, "factor_failed", time.Hour, ""); got != 0 {
		t.Errorf("an hour on %d", got)
	}
}

// accountsFromHere is a route answering how many accounts failed a factor
// from the request's address in the last hour, all of them and all but the
// user's the query names.
func accountsFromHere(route *routing.Router) {
	route.Get("/accounts-from-here", func(r *web.Request) *web.Response {
		k := keyring.From[user](r)

		return web.JSON(map[string]int{
			"all":    k.AccountsFrom(r, "factor_failed", time.Hour, nil),
			"others": k.AccountsFrom(r, "factor_failed", time.Hour, &user{ID: int64(must(strconv.Atoi(r.URL.Query().Get("except"))))}),
		})
	})
}

func TestTheSecurityLogCountsTheAccountsThatFailedFromAnAddress(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(accountsFromHere))
	taylor := createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	here := browser(client, "Browser 1").WithIP("203.0.113.7")
	asking := fmt.Sprint("/accounts-from-here?except=", taylor)

	for _, email := range []string{"taylor@example.test", "taylor@example.test", "other@example.test", "nobody@example.test", "nobody-else@example.test"} {
		signIn(here, email, wrong).AssertStatus(422)
	}
	signIn(browser(client, "Browser 2").WithIP("198.51.100.1"), "other@example.test", wrong).AssertStatus(422)

	// Taylor, the other user, and the names nobody has as one.
	here.GetJSON(asking).AssertOK().AssertExactJSON(map[string]any{"all": 3, "others": 2})
	browser(client, "Browser 3").WithIP("192.0.2.200").GetJSON(asking).AssertExactJSON(map[string]any{"all": 0, "others": 0})
}

// must is a value whose error can't happen in a test.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}

	return value
}

// located is where the locator places a request to the test's app.
func located(t *testing.T, client *laraveltest.Client, locator keyring.LocatesIPs) keyring.Location {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil).WithContext(client.Context())
	location, err := locator.Locate(&web.Request{Request: req})
	if err != nil {
		t.Fatal(err)
	}

	return location
}

// mustFakeLocator is the locator made, failing the test on an error.
func mustFakeLocator(t *testing.T) func(*keyring.FakeLocator, error) *keyring.FakeLocator {
	return func(locator *keyring.FakeLocator, err error) *keyring.FakeLocator {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}

		return locator
	}
}

func TestAFakeLocatorPlacesEveryRequestWhereItSaysInTurnOrAtRandom(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	leeds := keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}, {Key: "latitude", Value: 53.8}, {Key: "longitude", Value: -1.55}}
	brazil := keyring.Location{{Key: "country", Value: "BR"}}

	one := mustFakeLocator(t)(keyring.NewFakeLocator(leeds))
	several := mustFakeLocator(t)(keyring.NewFakeLocator(leeds, brazil))
	random := mustFakeLocator(t)(keyring.NewFakeLocator(leeds, brazil)).Randomly()

	if got := []keyring.Location{located(t, client, one), located(t, client, one)}; !reflect.DeepEqual(got, []keyring.Location{leeds, leeds}) {
		t.Errorf("one: %+v", got)
	}
	if got := []keyring.Location{located(t, client, several), located(t, client, several), located(t, client, several)}; !reflect.DeepEqual(got, []keyring.Location{leeds, brazil, leeds}) {
		t.Errorf("several: %+v", got)
	}
	countries := map[any]bool{}
	for range 64 {
		country, _ := located(t, client, random).Get("country")
		countries[country] = true
	}
	if len(countries) != 2 || !countries["GB"] || !countries["BR"] {
		t.Errorf("random: %v", countries)
	}
}

func TestAFakeLocatorReadsItsLocationsFromText(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	locator := mustFakeLocator(t)(keyring.FakeLocatorFromString(" city = Leeds , country=GB, latitude=53.8,longitude=-1.55 ;; country=BR; "))
	if got := located(t, client, locator); !reflect.DeepEqual(got, keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}, {Key: "latitude", Value: 53.8}, {Key: "longitude", Value: -1.55}}) {
		t.Errorf("%+v", got)
	}

	locator = mustFakeLocator(t)(keyring.FakeLocatorFromString("country=GB;region=Bahia,country=BR"))
	located(t, client, locator)
	if got := located(t, client, locator); !reflect.DeepEqual(got, keyring.Location{{Key: "region", Value: "Bahia"}, {Key: "country", Value: "BR"}}) {
		t.Errorf("%+v", got)
	}
}

func TestAFakeLocatorSaysWhatIsWrongWithItsLocations(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name    string
		make    func() (*keyring.FakeLocator, error)
		message string
	}{
		{"none", func() (*keyring.FakeLocator, error) { return keyring.NewFakeLocator() }, "needs at least one location"},
		{"nothing in the text", func() (*keyring.FakeLocator, error) { return keyring.FakeLocatorFromString(" ; ") }, "needs at least one location"},
		{"no country", func() (*keyring.FakeLocator, error) {
			return keyring.NewFakeLocator(keyring.Location{{Key: "city", Value: "Leeds"}})
		}, "needs a country"},
		{"an empty country", func() (*keyring.FakeLocator, error) { return keyring.FakeLocatorFromString("city=Leeds,country") }, "needs a country"},
		{"an unknown field", func() (*keyring.FakeLocator, error) { return keyring.FakeLocatorFromString("country=GB,town=Leeds") }, "can't have town. It takes: city, region, country, latitude, longitude"},
		{"a coordinate that isn't a number", func() (*keyring.FakeLocator, error) {
			return keyring.FakeLocatorFromString("country=GB,latitude=north,longitude=0")
		}, "latitude must be a number, not [north]"},
		{"a field twice", func() (*keyring.FakeLocator, error) { return keyring.FakeLocatorFromString("country=GB,country=BR") }, "has country twice, in [country=GB,country=BR]. Separate locations with a semicolon"},
		{"a latitude alone", func() (*keyring.FakeLocator, error) { return keyring.FakeLocatorFromString("country=GB,latitude=53.8") }, "needs both a latitude and a longitude, or neither"},
		{"a longitude alone", func() (*keyring.FakeLocator, error) {
			return keyring.NewFakeLocator(keyring.Location{{Key: "country", Value: "GB"}, {Key: "longitude", Value: -1.55}})
		}, "needs both a latitude and a longitude, or neither"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := c.make()
			if !errors.Is(err, keyring.ErrInvalidFakeLocation) || !strings.Contains(err.Error(), c.message) {
				t.Errorf("%v", err)
			}
		})
	}
}

// fakeLocations has Keyring place sign ins in Leeds, then in São Paulo.
func fakeLocations(t *testing.T) func(cfg *keyring.Config) {
	locator := mustFakeLocator(t)(keyring.FakeLocatorFromString("city=Leeds,country=GB,latitude=53.8,longitude=-1.55;city=São Paulo,country=BR,latitude=-23.55,longitude=-46.63"))

	return func(cfg *keyring.Config) { cfg.Devices.Locator = locator }
}

func TestAFakeLocatorPlacesEachLocatedRequestInTurn(t *testing.T) {
	parallel(t)

	seen := &seenRisks{}
	client := newApp(t, quick(withDevices, fakeLocations(t)).RiskSignals(keyring.NewCountry{}, keyring.ImpossibleTravel{}).RespondToRisk(seen.respond))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.description", "Unknown device near Leeds")

	// Signing out isn't located, so the next sign in is in Brazil.
	b.PostJSON("/logout", nil).AssertNoContent()
	client.Travel(2 * time.Hour)
	signIn(b, "taylor@example.test", password).AssertStatus(422)
	if got := seen.reasons(); len(got) == 0 || got[0] != "Signing in from a new country (BR)." {
		t.Errorf("%q", got)
	}
}

func TestAFakeLocatorInProductionIsReportedAndPlacesNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Devices.Locator = mustFakeLocator(t)(keyring.NewFakeLocator(keyring.Location{{Key: "country", Value: "GB"}}))
	}), laraveltest.Env(map[string]string{"APP_ENV": "production", "APP_URL": "http://example.com"}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()

	b.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.location", nil)
	client.AssertReported(keyring.ErrFakeLocatorInProduction)
}

func TestAHeaderLocatorOnlyTrustsHeadersThatCameThroughATrustedProxy(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, locating))
	createUser(t, client, "taylor@example.test")

	// Straight from a client, with no trusted proxy in the way: the
	// kernel drops its X-Forwarded-For, and the headers place nothing. The
	// device and the session both keep the address that connected.
	stranger := browser(client, "Browser 1").WithIP("203.0.113.9").WithHeader("X-Forwarded-For", "198.51.100.7")
	for name, value := range london {
		stranger = stranger.WithHeader(name, value)
	}
	signIn(stranger, "taylor@example.test", password).AssertOK()
	stranger.GetJSON("/user/devices").AssertOK().
		AssertJSONPath("devices.0.location", nil).
		AssertJSONPath("devices.0.ip", "203.0.113.9")
	stranger.GetJSON("/user/sessions").AssertOK().
		AssertJSONCount("sessions", 1).
		AssertJSONPath("sessions.0.ip", "203.0.113.9")

	// From the trusted proxy, they do. Later, so its device is listed
	// first.
	client.Travel(time.Minute)
	proxied := from(browser(client, "Browser 2"), london)
	signIn(proxied, "taylor@example.test", password).AssertOK()
	proxied.GetJSON("/user/devices").AssertOK().AssertJSONPath("devices.0.location.city", "London")
}

func TestAHeaderLocatorPlacesNothingWithoutAForwardedFor(t *testing.T) {
	parallel(t)

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("CF-IPCountry", "GB")

	located, err := keyring.CloudflareLocator().Locate(&web.Request{Request: req})
	if err != nil || located != nil {
		t.Errorf("%+v, %v", located, err)
	}
}

func TestAFakeLocatorOnlyPlacesRequestsInLocalAndTesting(t *testing.T) {
	parallel(t)

	locator := mustFakeLocator(t)(keyring.NewFakeLocator(keyring.Location{{Key: "country", Value: "GB"}}))

	for env, places := range map[string]bool{
		"local": true, "Local": true, "testing": true, "TESTING": true,
		"production": false, "Production": false, "prod": false, "staging": false, "preview": false,
	} {
		t.Run(env, func(t *testing.T) {
			client := newApp(t, quick(), laraveltest.Env(map[string]string{"APP_ENV": env, "APP_URL": "http://example.com"}))
			req := httptest.NewRequest("GET", "/", nil).WithContext(client.Context())

			location, err := locator.Locate(&web.Request{Request: req})
			if places && (err != nil || len(location) != 1) {
				t.Errorf("%+v, %v", location, err)
			}
			if !places && (!errors.Is(err, keyring.ErrFakeLocatorInProduction) || location != nil) {
				t.Errorf("%+v, %v", location, err)
			}
		})
	}
}
