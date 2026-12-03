package geo_test

import (
	"math"
	"testing"

	"github.com/keyringphp/keyring/go/keyring/geo"
)

func TestDistancesAreTheOnesPHPWorksOut(t *testing.T) {
	// Each as PHP 8.5 prints the PHP package's distance() with %.17g.
	for _, tc := range []struct {
		name                   string
		lat1, lon1, lat2, lon2 float64
		want                   float64
	}{
		{"London to New York", 51.5072, -0.1276, 40.7128, -74.0060, 5570.2423131725764},
		{"Sydney to Tokyo", -33.8688, 151.2093, 35.6762, 139.6503, 7825.8186165161578},
		{"halfway round the equator", 0, 0, 0, 180, 20015.086796020572},
		{"nowhere", 51.5072, -0.1276, 51.5072, -0.1276, 0},
	} {
		// Go's sine and cosine aren't the C library's, so the last bit
		// may differ.
		if got := geo.Distance(tc.lat1, tc.lon1, tc.lat2, tc.lon2); math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("%s: %.17g km, want %.17g", tc.name, got, tc.want)
		}
	}
}

func TestTextIsCastAsPHPCastsIt(t *testing.T) {
	for text, want := range map[string]float64{
		"51.5": 51.5, " -0.12abc": -0.12, "1e3": 1000, ".5": 0.5, "abc": 0, "-": 0,
		"0x1A": 0, "inf": 0, "1.": 1, "+.5e": 0.5, "1e+": 1, "  7  ": 7, "": 0,
	} {
		if got := geo.Cast(text); got != want {
			t.Errorf("Cast(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestNumbersAreThoseIsNumericTakes(t *testing.T) {
	for text, want := range map[string]bool{
		"51.5": true, " -0.12abc": false, "1e3": true, ".5": true, "abc": false, "-": false,
		"0x1A": false, "inf": false, "NaN": false, "1.": true, "+.5e": false, "1e+": false,
		"  7  ": true, "": false, ".": false, "1_000": false, "\t-40.7128\n": true,
	} {
		value, got := geo.Numeric(text)
		if got != want {
			t.Errorf("Numeric(%q) = %v, want %v", text, got, want)
		}
		if got && value != geo.Cast(text) {
			t.Errorf("Numeric(%q) read %v, where the cast reads %v", text, value, geo.Cast(text))
		}
	}

	// Past what a float holds, as PHP reads it: a number, infinitely big.
	if value, ok := geo.Numeric("1e999"); !ok || !math.IsInf(value, 1) {
		t.Errorf("Numeric(1e999) = %v, %v", value, ok)
	}
}
