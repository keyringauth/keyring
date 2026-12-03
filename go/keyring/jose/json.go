package jose

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// tokenDepth is the depth Parse reads a header and claims to, as the PHP
// package gives json_decode().
const tokenDepth = 32

var errNotJSON = errors.New("It does not hold JSON.")

// DecodeJSON reads data as PHP's json_decode($data, true, $depth) does, and
// refuses what it refuses: Go's own decoder would take invalid UTF-8 or an
// unpaired UTF-16 surrogate escape and put U+FFFD in its place. PHP counts
// the value inside the innermost array or object as a level of its own, so
// at a depth of 32, 31 nested arrays and objects are read and 32 aren't. A
// depth below 1, which PHP throws a ValueError for, reads nothing.
//
// What it gives back is what PHP would hold, in Go's terms. An object
// whose keys are "0", "1" and so on in that order, which PHP's
// array_is_list() would say of the array it becomes (an empty object too),
// is a []any like any JSON array, and every other object a map[string]any,
// with the last value for a key given more than once. So IsList tells them
// apart as array_is_list() would, though a map has no order. Numbers are
// json.Number, so an integer can be told from a float: see NumericDate.
// The error, when there is one, is ErrNotJSON.
func DecodeJSON(data []byte, depth int) (any, error) {
	if depth < 1 || !utf8.Valid(data) || !json.Valid(data) || !phpReadable(data, depth-1) {
		return nil, errNotJSON
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	token, err := decoder.Token()
	if err != nil {
		return nil, errNotJSON
	}

	value, err := readValue(decoder, token)
	if err != nil {
		return nil, errNotJSON
	}

	return value, nil
}

// phpReadable reports whether valid JSON nests no more than deepest arrays
// and objects inside each other, and has no \u escape for half a surrogate
// pair without the other half.
func phpReadable(data []byte, deepest int) bool {
	depth := 0

	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '"':
			end, ok := endOfString(data, i+1)
			if !ok {
				return false
			}
			i = end
		case '[', '{':
			depth++
			if depth > deepest {
				return false
			}
		case ']', '}':
			depth--
		}
	}

	return true
}

// endOfString is where the string starting at from ends, at its closing
// quote, and false when it escapes a lone surrogate or never ends.
func endOfString(data []byte, from int) (int, bool) {
	for i := from; i < len(data); i++ {
		switch data[i] {
		case '"':
			return i, true
		case '\\':
			// A backslash that ends the data escapes nothing and leaves the
			// string open: valid JSON never has one, but this doesn't read
			// past the end of what isn't.
			if i+1 >= len(data) {
				return 0, false
			}
			if data[i+1] != 'u' {
				i++

				continue
			}

			unit := hexUnit(data, i+2)

			switch {
			case unit >= 0xDC00 && unit <= 0xDFFF:
				return 0, false
			case unit >= 0xD800 && unit <= 0xDBFF:
				if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
					return 0, false
				}
				if low := hexUnit(data, i+8); low < 0xDC00 || low > 0xDFFF {
					return 0, false
				}
				i += 11
			default:
				i += 5
			}
		}
	}

	return 0, false
}

// hexUnit is the four hex digits at from, as a UTF-16 code unit, or -1.
func hexUnit(data []byte, from int) int {
	if from+4 > len(data) {
		return -1
	}

	unit, err := strconv.ParseUint(string(data[from:from+4]), 16, 16)
	if err != nil {
		return -1
	}

	return int(unit)
}

// readValue reads the value token starts.
func readValue(decoder *json.Decoder, token json.Token) (any, error) {
	delimiter, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}

	switch delimiter {
	case '[':
		list := []any{}
		for decoder.More() {
			item, err := next(decoder)
			if err != nil {
				return nil, err
			}
			list = append(list, item)
		}
		_, err := decoder.Token()

		return list, err
	case '{':
		var keys []string
		object := map[string]any{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			name, _ := key.(string)
			value, err := next(decoder)
			if err != nil {
				return nil, err
			}
			if _, seen := object[name]; !seen {
				keys = append(keys, name)
			}
			object[name] = value
		}
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}

		if isList(keys) {
			list := make([]any, len(keys))
			for i, key := range keys {
				list[i] = object[key]
			}

			return list, nil
		}

		return object, nil
	}

	return nil, errNotJSON
}

func next(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}

	return readValue(decoder, token)
}

// IsList is PHP's array_is_list() for a value DecodeJSON gave back: true
// for a []any, which is how a JSON array and a list-shaped object come
// back, and false for a map[string]any, which is an object whose keys PHP
// wouldn't read as a list in their order ({"1":"a","0":"b"} is one). Only
// an empty map, which DecodeJSON never makes, is a list, as an empty PHP
// array is. A value that isn't an array in PHP is no list.
func IsList(value any) bool {
	switch value := value.(type) {
	case []any:
		return true
	case map[string]any:
		return len(value) == 0
	}

	return false
}

// isList reports whether keys, in the order each first came, are 0, 1 and
// so on, as PHP's array_is_list() says of the array they key. PHP turns
// only a key written as a plain decimal integer into a number, so "00" or
// "-0" is a string and makes no list.
func isList(keys []string) bool {
	for i, key := range keys {
		if key != strconv.Itoa(i) {
			return false
		}
	}

	return true
}

// NumericDate is a claim such as exp, iat or nbf as a number of seconds, as
// the PHP package's OidcProvider::time() reads one: an integer as it is,
// and a float, floored, only while it's smaller than 1e15 either way.
// PHP's json_decode() gives a float for a number with a fraction or an
// exponent, and for an integer too big for 64 bits, so those are floats
// here too. Anything that isn't a number (a string, a bool, null) is no
// date at all.
//
// It takes the json.Number a Token holds, and Go's own integers and
// floats.
func NumericDate(value any) (int64, bool) {
	switch number := value.(type) {
	case json.Number:
		literal := string(number)
		if !strings.ContainsAny(literal, ".eE") {
			if integer, err := strconv.ParseInt(literal, 10, 64); err == nil {
				return integer, true
			}
		}

		float, err := strconv.ParseFloat(literal, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return 0, false
		}

		return floored(float)
	case int:
		return int64(number), true
	case int8:
		return int64(number), true
	case int16:
		return int64(number), true
	case int32:
		return int64(number), true
	case int64:
		return number, true
	case float32:
		return floored(float64(number))
	case float64:
		return floored(number)
	}

	return 0, false
}

// floored is a float as a date: floored while it's smaller than 1e15
// either way, which NaN and infinity never are.
func floored(value float64) (int64, bool) {
	if !(math.Abs(value) < 1e15) {
		return 0, false
	}

	return int64(math.Floor(value)), true
}
