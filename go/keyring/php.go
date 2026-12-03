package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// What PHP does to text and JSON that Keyring's stored data has to match
// byte for byte, so a row either side writes is the same row.

// laravelTrimmed is text as Laravel's TrimStrings middleware leaves it
// (Str::trim()): without the whitespace, NUL and invisible characters
// around it, such as a zero-width space pasted with a code.
func laravelTrimmed(text string) string {
	return strings.TrimFunc(text, func(r rune) bool {
		return r == 0 || unicode.IsSpace(r) || invisible[r]
	})
}

// invisible are the characters of Laravel's Str::INVISIBLE_CHARACTERS.
var invisible = func() map[rune]bool {
	set := map[rune]bool{}
	for _, r := range []rune{
		0x0009, 0x0020, 0x00A0, 0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E,
		0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
		0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202F, 0x205F, 0x2060, 0x2061, 0x2062, 0x2063,
		0x2064, 0x2065, 0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F, 0x3000, 0x2800, 0x3164,
		0xFEFF, 0xFFA0, 0x1D159, 0x1D173, 0x1D174, 0x1D175, 0x1D176, 0x1D177, 0x1D178, 0x1D179,
		0x1D17A, 0xE0020,
	} {
		set[r] = true
	}

	return set
}()

// untrimmed are the fields Laravel's TrimStrings leaves as they were sent.
var untrimmed = []string{"current_password", "password", "password_confirmation"}

// scrubbed is text made valid UTF-8 as PHP's mb_scrub() makes it: each
// invalid sequence becomes one "?". mbstring takes a sequence as long as it
// could still be the start of a character (the Unicode standard's "maximal
// subpart"), so a character cut short is one "?", and a byte that can't
// start or carry on one is one each. Go's strings.ToValidUTF8 would make a
// whole run of bad bytes one replacement, and a different one.
func scrubbed(text string) string {
	if utf8.ValidString(text) {
		return text
	}

	var out strings.Builder
	for i := 0; i < len(text); {
		if r, size := utf8.DecodeRuneInString(text[i:]); r != utf8.RuneError || size > 1 {
			out.WriteString(text[i : i+size])
			i += size

			continue
		}

		out.WriteByte('?')
		i += invalidLength(text[i:])
	}

	return out.String()
}

// invalidLength is how many bytes at the start of text, which doesn't start
// with a whole character, are one invalid sequence: its first byte, and as
// many after it as carry on a character that byte could start.
func invalidLength(text string) int {
	lead := text[0]
	var need int
	low, high := byte(0x80), byte(0xBF)
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		need = 1
	case lead == 0xE0:
		need, low = 2, 0xA0
	case lead == 0xED:
		need, high = 2, 0x9F
	case lead >= 0xE1 && lead <= 0xEF:
		need = 2
	case lead == 0xF0:
		need, low = 3, 0x90
	case lead == 0xF4:
		need, high = 3, 0x8F
	case lead >= 0xF1 && lead <= 0xF3:
		need = 3
	default:
		return 1
	}

	n := 1
	for ; n <= need && n < len(text); n++ {
		if c := text[n]; c < low || c > high {
			break
		}
		// Only the byte after the lead has a narrower range.
		low, high = 0x80, 0xBF
	}

	return n
}

// limited is text cut to at most limit columns, as Laravel's
// Str::limit() cuts it with no ending: wide characters (most CJK) take two
// columns, as mb_strwidth() counts them, and once cut, the whitespace PHP's
// rtrim() takes off the end goes. Text that fits is left as it is.
func limited(text string, limit int) string {
	total := 0
	for _, r := range text {
		total += columns(r)
	}
	if total <= limit {
		return text
	}

	used, end := 0, 0
	for i, r := range text {
		if used+columns(r) > limit {
			break
		}
		used += columns(r)
		end = i + utf8.RuneLen(r)
	}

	return strings.TrimRight(text[:end], " \t\n\r\x00\x0B")
}

// columns is how many columns mb_strwidth() gives a character.
func columns(r rune) int {
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}

	return 1
}

// MetaField is one detail of a security log entry.
type MetaField struct {
	Key   string
	Value any
}

// Meta is a security log entry's details, kept in the order given, as the
// PHP package's arrays keep them: keyring_events stores them as the JSON
// PHP's json_encode() writes. A value is nil, a bool, a number, a string,
// a Meta, a map with string keys (in the order of its keys), or a slice or
// array of those, or a pointer to one. A key given twice keeps its first
// place and its last value, as a PHP array does, and a Meta whose keys are
// "0", "1" and so on, in that order, is a list, as PHP has it.
type Meta []MetaField

// phpJSON is value as PHP's json_encode() writes it without flags: "/"
// escaped, every character outside ASCII escaped as \u with lowercase hex
// (characters past U+FFFF as their surrogate pair), and an empty Meta, map
// or slice as []. A float is written as PHP writes one with its default
// serialize_precision. Strings are scrubbed first, as the PHP package
// scrubs its details, so invalid UTF-8 is a "?" rather than an error; a key
// with invalid UTF-8, a NaN or an infinity, or a value of any other type is
// an error, as json_encode() refuses them.
func phpJSON(value any) (string, error) {
	var out strings.Builder
	if err := writePHPJSON(&out, reflect.ValueOf(value)); err != nil {
		return "", err
	}

	return out.String(), nil
}

var metaType = reflect.TypeFor[Meta]()

func writePHPJSON(out *strings.Builder, v reflect.Value) error {
	if !v.IsValid() {
		out.WriteString("null")

		return nil
	}
	if v.Type() == metaType {
		return writeMeta(out, v.Interface().(Meta))
	}

	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			out.WriteString("null")

			return nil
		}

		return writePHPJSON(out, v.Elem())
	case reflect.Bool:
		out.WriteString(strconv.FormatBool(v.Bool()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		out.WriteString(strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		out.WriteString(strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		number, err := phpFloat(v.Float())
		if err != nil {
			return err
		}
		out.WriteString(number)
	case reflect.String:
		writePHPString(out, scrubbed(v.String()))
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			out.WriteString("[]")

			return nil
		}
		out.WriteByte('[')
		for i := range v.Len() {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writePHPJSON(out, v.Index(i)); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("keyring: a map with %s keys can't be kept as JSON: use string keys", v.Type().Key())
		}
		keys := v.MapKeys()
		slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
		meta := make(Meta, 0, len(keys))
		for _, key := range keys {
			meta = append(meta, MetaField{Key: key.String(), Value: v.MapIndex(key).Interface()})
		}

		return writeMeta(out, meta)
	default:
		return fmt.Errorf("keyring: a %s can't be kept as JSON", v.Type())
	}

	return nil
}

// writeMeta writes details as a JSON object, or as a list when PHP would
// have one: no keys, or "0", "1" and so on in order.
func writeMeta(out *strings.Builder, meta Meta) error {
	var fields Meta
	for _, field := range meta {
		if !utf8.ValidString(field.Key) {
			return fmt.Errorf("keyring: the key %q isn't valid UTF-8, so it can't be kept as JSON", field.Key)
		}
		if at := slices.IndexFunc(fields, func(kept MetaField) bool { return kept.Key == field.Key }); at >= 0 {
			fields[at].Value = field.Value

			continue
		}
		fields = append(fields, field)
	}

	list := true
	for i, field := range fields {
		if field.Key != strconv.Itoa(i) {
			list = false

			break
		}
	}

	open, closing := byte('{'), byte('}')
	if list {
		open, closing = '[', ']'
	}

	out.WriteByte(open)
	for i, field := range fields {
		if i > 0 {
			out.WriteByte(',')
		}
		if !list {
			writePHPString(out, field.Key)
			out.WriteByte(':')
		}
		if err := writePHPJSON(out, reflect.ValueOf(field.Value)); err != nil {
			return err
		}
	}
	out.WriteByte(closing)

	return nil
}

// writePHPString writes valid UTF-8 text as a JSON string, escaped as
// json_encode() escapes it by default.
func writePHPString(out *strings.Builder, text string) {
	const hex = "0123456789abcdef"
	unicode := func(unit uint16) {
		out.WriteString(`\u`)
		out.WriteByte(hex[unit>>12&0xF])
		out.WriteByte(hex[unit>>8&0xF])
		out.WriteByte(hex[unit>>4&0xF])
		out.WriteByte(hex[unit&0xF])
	}

	out.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '/':
			out.WriteString(`\/`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r < 0x20:
			unicode(uint16(r))
		case r < 0x80:
			out.WriteRune(r)
		case r > 0xFFFF:
			r -= 0x10000
			unicode(uint16(0xD800 + r>>10))
			unicode(uint16(0xDC00 + r&0x3FF))
		default:
			unicode(uint16(r))
		}
	}
	out.WriteByte('"')
}

// phpFloat is a float as json_encode() writes it with PHP's default
// serialize_precision of -1: the fewest digits that read back as the same
// float, in plain notation unless the exponent is under -4 or 17 and up,
// where it's 1.0e+17, and a whole number without ".0".
func phpFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("keyring: NaN and infinities can't be kept as JSON")
	}

	scientific := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(scientific, "e")
	power, _ := strconv.Atoi(exponent)
	if power >= -4 && power < 17 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}

	if !strings.Contains(mantissa, ".") {
		mantissa += ".0"
	}
	sign := "+"
	if power < 0 {
		sign, power = "-", -power
	}

	return mantissa + "e" + sign + strconv.Itoa(power), nil
}

// decodePHPJSON reads JSON as PHP's json_decode($json, true) does, keeping
// what writing it back needs to come out the same: an object is a Meta,
// its keys in their order, an array a []any, a number without a fraction
// or exponent that fits an int64 an int64 (any other a float64), and
// strings, booleans and null as themselves.
func decodePHPJSON(raw string) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()

	value, err := decodePHPValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("keyring: JSON with more after its value")
	}

	return value, nil
}

func decodePHPValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}

	switch token := token.(type) {
	case json.Delim:
		switch token {
		case '{':
			fields := Meta{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				value, err := decodePHPValue(decoder)
				if err != nil {
					return nil, err
				}
				fields = append(fields, MetaField{Key: key.(string), Value: value})
			}
			_, err := decoder.Token()

			return fields, err
		case '[':
			items := []any{}
			for decoder.More() {
				value, err := decodePHPValue(decoder)
				if err != nil {
					return nil, err
				}
				items = append(items, value)
			}
			_, err := decoder.Token()

			return items, err
		}

		return nil, fmt.Errorf("keyring: JSON with %v where a value goes", token)
	case json.Number:
		if whole, err := strconv.ParseInt(token.String(), 10, 64); err == nil {
			return whole, nil
		}

		return token.Float64()
	}

	return token, nil
}
