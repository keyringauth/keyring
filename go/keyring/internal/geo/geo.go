// Package geo is the arithmetic Keyring's location risk signals do, as its
// PHP package does it: how far apart two places are, and reading a
// latitude or longitude the way PHP reads one, whether a locator handed it
// over as a number or as the text a header carried. It knows nothing of
// Keyring.
package geo

import (
	"math"
	"strconv"
	"strings"
)

// EarthRadius is the radius Distance takes the Earth to have, in
// kilometres.
const EarthRadius = 6371

// Distance is how far apart two places are along the Earth's surface, in
// kilometres, by the haversine formula on a sphere of EarthRadius, worked
// out step by step as the PHP package's ImpossibleTravel::distance() does.
// Go's sine and cosine can differ from the C library's PHP calls in the
// last bit, so the two can be a few trillionths of a kilometre apart,
// which the whole kilometres a finding gives show only for a distance a
// hair from a whole number. Latitudes and
// longitudes are in degrees.
func Distance(lat1, lon1, lat2, lon2 float64) float64 {
	dLat := radians(lat2 - lat1)
	dLon := radians(lon2 - lon1)
	sinLat, sinLon := math.Sin(dLat/2), math.Sin(dLon/2)
	a := sinLat*sinLat + math.Cos(radians(lat1))*math.Cos(radians(lat2))*sinLon*sinLon

	return EarthRadius * 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
}

// radians is degrees as PHP's deg2rad() turns them: divided by 180, then
// times pi.
func radians(degrees float64) float64 {
	return degrees / 180 * math.Pi
}

// whitespace is what PHP skips around a number in text: space, tab,
// newline, carriage return, vertical tab and form feed.
const whitespace = " \t\n\r\v\f"

// Cast is text as PHP's (float) cast reads it: the number it starts with,
// after any leading whitespace, and 0 when it starts with none. "51.5"
// is 51.5, "-0.12abc" is -0.12, "1e3" is 1000, and "abc", "inf" or "0x1A"
// are 0, where Go's strconv would refuse the first and read the others.
func Cast(text string) float64 {
	text = strings.TrimLeft(text, whitespace)
	value, _ := strconv.ParseFloat(text[:numberLength(text)], 64)

	return value
}

// Numeric reports whether text is a number as PHP's is_numeric() takes
// one, and what number: an optional sign, digits with a decimal point
// anywhere among them or none, and an optional exponent, with whitespace
// allowed before and after (PHP 8). Not hexadecimal, not "inf" or "nan",
// not "1_000", and not a number with anything else after it.
func Numeric(text string) (float64, bool) {
	trimmed := strings.Trim(text, whitespace)
	length := numberLength(trimmed)
	if length == 0 || length != len(trimmed) {
		return 0, false
	}

	value, err := strconv.ParseFloat(trimmed, 64)
	if err != nil && !math.IsInf(value, 0) {
		return 0, false
	}

	// Past what a float holds, PHP reads it as infinity, as ParseFloat
	// does with its range error.
	return value, true
}

// numberLength is how many bytes at the start of text make the longest
// number PHP's strtod reads there: an optional sign, digits with at most
// one decimal point (at least one digit), then an exponent only if it has
// digits of its own. 0 when there's none.
func numberLength(text string) int {
	end := 0
	if end < len(text) && (text[end] == '+' || text[end] == '-') {
		end++
	}

	digits := 0
	for end < len(text) && isDigit(text[end]) {
		end++
		digits++
	}
	if end < len(text) && text[end] == '.' {
		fraction := end + 1
		for fraction < len(text) && isDigit(text[fraction]) {
			fraction++
		}
		if fraction-end-1 > 0 || digits > 0 {
			digits += fraction - end - 1
			end = fraction
		}
	}
	if digits == 0 {
		return 0
	}

	if end < len(text) && (text[end] == 'e' || text[end] == 'E') {
		exponent := end + 1
		if exponent < len(text) && (text[exponent] == '+' || text[exponent] == '-') {
			exponent++
		}
		start := exponent
		for exponent < len(text) && isDigit(text[exponent]) {
			exponent++
		}
		if exponent > start {
			end = exponent
		}
	}

	return end
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
