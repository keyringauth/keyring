package webauthn

import (
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"strconv"
)

// The little of CBOR (RFC 8949) WebAuthn needs: COSE keys, attestation
// objects and the extensions in authenticator data. A value decodes to an
// int64 (or a uint64 past it), a negative int64 (or a bigNegative past it),
// []byte, string, []any, cborMap, bool, nil, a float64, or a tagged
// value's content (a cborTag, where the decoder keeps tags).

// errCBOR is CBOR that isn't well formed, or nests too deep.
var errCBOR = errors.New("webauthn: CBOR that isn't well formed")

// cborMap is a CBOR map, its pairs in the order they came.
type cborMap []cborPair

type cborPair struct {
	key   any
	value any
}

// bigNegative is a negative integer past what an int64 holds: -1 - n.
type bigNegative uint64

// cborUndefined is CBOR's undefined, which isn't null.
type cborUndefined struct{}

// maxDepth is how deep arrays, maps and tags may nest. A COSE key or an
// attestation object needs a handful.
const maxDepth = 16

// decodeCBOR decodes one value from the start of data, and returns it and
// what's left after it.
func decodeCBOR(data []byte) (any, []byte, error) {
	d := cborDecoder{data: data}
	value, err := d.value(0)
	if err != nil {
		return nil, nil, err
	}

	return value, d.data[d.at:], nil
}

// decodeAllCBOR decodes data as exactly one value, with nothing after it.
func decodeAllCBOR(data []byte) (any, error) {
	return (&cborDecoder{data: data}).all()
}

// decodeAllCBORKeepingTags is decodeAllCBOR with each tagged value kept as
// a cborTag, for a reader that refuses a tag where cbor-php's caller
// checks a value's type before normalizing it.
func decodeAllCBORKeepingTags(data []byte) (any, error) {
	return (&cborDecoder{data: data, keepTags: true}).all()
}

// cborTag is a tagged value, where the decoder keeps tags.
type cborTag struct {
	number  uint64
	content any
}

type cborDecoder struct {
	data     []byte
	at       int
	keepTags bool
}

func (d *cborDecoder) all() (any, error) {
	value, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if d.at != len(d.data) {
		return nil, errors.New("webauthn: CBOR with more after its value")
	}

	return value, nil
}

func (d *cborDecoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.data)-d.at) {
		return nil, errCBOR
	}
	taken := d.data[d.at : d.at+int(n)]
	d.at += int(n)

	return taken, nil
}

// head reads an item's initial byte, its additional information and its
// argument. The information 31 is an indefinite length (or a break).
func (d *cborDecoder) head() (major, info byte, argument uint64, err error) {
	first, err := d.take(1)
	if err != nil {
		return 0, 0, 0, err
	}
	major, info = first[0]>>5, first[0]&0x1f

	switch {
	case info < 24:
		return major, info, uint64(info), nil
	case info == 31:
		return major, info, 0, nil
	case info > 27:
		return 0, 0, 0, errCBOR
	}

	raw, err := d.take(1 << (info - 24))
	if err != nil {
		return 0, 0, 0, err
	}
	switch len(raw) {
	case 1:
		argument = uint64(raw[0])
	case 2:
		argument = uint64(binary.BigEndian.Uint16(raw))
	case 4:
		argument = uint64(binary.BigEndian.Uint32(raw))
	default:
		argument = binary.BigEndian.Uint64(raw)
	}

	return major, info, argument, nil
}

// isBreak reports whether the next byte ends an indefinite-length item, and
// takes it if so.
func (d *cborDecoder) isBreak() (bool, error) {
	if d.at >= len(d.data) {
		return false, errCBOR
	}
	if d.data[d.at] == 0xff {
		d.at++

		return true, nil
	}

	return false, nil
}

func (d *cborDecoder) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, errCBOR
	}

	major, info, argument, err := d.head()
	if err != nil {
		return nil, err
	}
	indefinite := info == 31
	if indefinite && (major < 2 || major == 6) {
		return nil, errCBOR
	}

	switch major {
	case 0:
		if argument > math.MaxInt64 {
			return argument, nil
		}

		return int64(argument), nil
	case 1:
		if argument > math.MaxInt64 {
			return bigNegative(argument), nil
		}

		return -1 - int64(argument), nil
	case 2, 3:
		var bytes []byte
		if indefinite {
			// Chunks of the same major type, each of a definite length.
			for {
				done, err := d.isBreak()
				if err != nil {
					return nil, err
				}
				if done {
					break
				}
				chunkMajor, chunkInfo, length, err := d.head()
				if err != nil {
					return nil, err
				}
				if chunkMajor != major || chunkInfo == 31 {
					return nil, errCBOR
				}
				chunk, err := d.take(length)
				if err != nil {
					return nil, err
				}
				bytes = append(bytes, chunk...)
			}
		} else {
			taken, err := d.take(argument)
			if err != nil {
				return nil, err
			}
			bytes = append([]byte{}, taken...)
		}
		if major == 3 {
			return string(bytes), nil
		}
		if bytes == nil {
			bytes = []byte{}
		}

		return bytes, nil
	case 4:
		items := []any{}
		for i := uint64(0); indefinite || i < argument; i++ {
			if indefinite {
				done, err := d.isBreak()
				if err != nil {
					return nil, err
				}
				if done {
					break
				}
			} else if argument-i > uint64(len(d.data)-d.at) {
				// Each item left takes a byte at least.
				return nil, errCBOR
			}
			item, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}

		return items, nil
	case 5:
		pairs := cborMap{}
		seen := map[string]bool{}
		for i := uint64(0); indefinite || i < argument; i++ {
			if indefinite {
				done, err := d.isBreak()
				if err != nil {
					return nil, err
				}
				if done {
					break
				}
			} else if argument-i > uint64(len(d.data)-d.at) {
				return nil, errCBOR
			}
			start := d.at
			key, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			identity := keyIdentity(key, d.data[start:d.at])
			if seen[identity] {
				return nil, errDuplicateKey
			}
			seen[identity] = true
			value, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, cborPair{key, value})
		}

		return pairs, nil
	case 6:
		// The tag says how to read its content, which is kept as it is.
		content, err := d.value(depth + 1)
		if err != nil || !d.keepTags {
			return content, err
		}

		return cborTag{number: argument, content: content}, nil
	}

	// Major type 7: simple values and floats. False, true, null and
	// undefined are 20 to 23 in the initial byte alone; a simple value in
	// the byte after it is 32 or over, as RFC 8949 and spomky-labs/cbor-php
	// have it, so f8 14 isn't false but CBOR that isn't well formed.
	switch info {
	case 20:
		return false, nil
	case 21:
		return true, nil
	case 22:
		return nil, nil
	case 23:
		return cborUndefined{}, nil
	case 24:
		if argument < 32 {
			return nil, errCBOR
		}
	case 25:
		return halfFloat(uint16(argument)), nil
	case 26:
		return float64(math.Float32frombits(uint32(argument))), nil
	case 27:
		return math.Float64frombits(argument), nil
	case 31:
		// A break where a value should be.
		return nil, errCBOR
	}

	// Another simple value, which nothing here gives a meaning to.
	return argument, nil
}

// errDuplicateKey is a CBOR map with a key in it twice, which
// spomky-labs/cbor-php refuses.
var errDuplicateKey = errors.New("webauthn: a CBOR map with a key in it twice")

// keyIdentity is where a map key lands in the PHP array cbor-php turns the
// map into: an integer, text or bytes by what they normalize to (an
// integer as its digits, which PHP keeps as an integer offset, as it does
// text of the same digits), anything else by how it was encoded, after a
// NUL no normalized key starts with. cbor-php refuses two keys that land
// together: the same key twice when they're of one major type, and the
// pair as ambiguous when the map is normalized, which WebAuthn does with
// every map it reads, when they aren't.
func keyIdentity(key any, encoded []byte) string {
	switch key := key.(type) {
	case int64:
		return strconv.FormatInt(key, 10)
	case uint64:
		return strconv.FormatUint(key, 10)
	case bigNegative:
		return "-" + new(big.Int).Add(new(big.Int).SetUint64(uint64(key)), big.NewInt(1)).String()
	case string:
		return key
	case []byte:
		return string(key)
	}

	return "\x00" + string(encoded)
}

// halfFloat is an IEEE 754 half-precision float as a float64.
func halfFloat(bits uint16) float64 {
	sign := 1.0
	if bits&0x8000 != 0 {
		sign = -1
	}
	exponent, fraction := int(bits>>10&0x1f), float64(bits&0x3ff)

	switch exponent {
	case 0:
		return sign * math.Ldexp(fraction, -24)
	case 31:
		if fraction == 0 {
			return sign * math.Inf(1)
		}

		return math.NaN()
	}

	return sign * math.Ldexp(fraction+1024, exponent-25)
}

// get is the value under an integer key, or under the same number written
// as text, as cose-lib reads a label.
func (m cborMap) get(label int64) (any, bool) {
	for _, pair := range m {
		if key, ok := asInt(pair.key); ok && key == label {
			return pair.value, true
		}
	}

	return nil, false
}

// text is the value under a text key.
func (m cborMap) text(key string) (any, bool) {
	for _, pair := range m {
		if name, ok := pair.key.(string); ok && name == key {
			return pair.value, true
		}
	}

	return nil, false
}

// asInt reads an integer, or an integer written as text, as cose-lib
// accepts one for a key's type, curve and algorithm.
func asInt(value any) (int64, bool) {
	switch value := value.(type) {
	case int64:
		return value, true
	case string:
		var n int64
		negative := false
		digits := value
		if len(digits) > 0 && (digits[0] == '-' || digits[0] == '+') {
			negative = digits[0] == '-'
			digits = digits[1:]
		}
		if digits == "" || len(digits) > 1 && digits[0] == '0' {
			return 0, false
		}
		for _, c := range digits {
			if c < '0' || c > '9' || n > (math.MaxInt64-int64(c-'0'))/10 {
				return 0, false
			}
			n = n*10 + int64(c-'0')
		}
		if negative {
			n = -n
		}

		return n, true
	}

	return 0, false
}
