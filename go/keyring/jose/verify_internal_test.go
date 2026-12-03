package jose

import (
	"bytes"
	"testing"
)

func point(first byte, middle byte, last byte) []byte {
	p := bytes.Repeat([]byte{middle}, 32)
	p[0] = first
	p[31] = last

	return p
}

func TestCanonicalPointsAreThoseLibsodiumTakes(t *testing.T) {
	for name, test := range map[string]struct {
		point     []byte
		canonical bool
	}{
		"zero":                   {point(0, 0, 0), true},
		"p - 1":                  {point(0xec, 0xff, 0x7f), true},
		"p - 1 with its sign":    {point(0xec, 0xff, 0xff), true},
		"p":                      {point(0xed, 0xff, 0x7f), false},
		"p with its sign":        {point(0xed, 0xff, 0xff), false},
		"p + 18":                 {point(0xff, 0xff, 0x7f), false},
		"p with a lower byte":    {append(append([]byte{0xed}, append(bytes.Repeat([]byte{0xff}, 29), 0xfe)...), 0x7f), true},
		"top byte short of 0x7f": {point(0xff, 0xff, 0x7e), true},
	} {
		if isCanonicalPoint(test.point) != test.canonical {
			t.Errorf("%s: canonical = %v", name, !test.canonical)
		}
	}
}

func TestSmallOrderPointsAreLibsodiumsWithEitherSign(t *testing.T) {
	for _, listed := range smallOrder {
		signed := listed
		signed[31] |= 0x80

		if !hasSmallOrder(listed[:]) || !hasSmallOrder(signed[:]) {
			t.Errorf("%x isn't of small order", listed)
		}
	}

	almost := smallOrder[2]
	almost[0] ^= 1
	if hasSmallOrder(almost[:]) || hasSmallOrder(point(2, 0, 0)) {
		t.Error("a point of large order is of small order")
	}
}

func TestValidRSAKeysAreCoseLibs(t *testing.T) {
	modulus := func(size int) []byte {
		n := bytes.Repeat([]byte{0xff}, size)
		n[size-1] = 0x01

		return n
	}
	exponent := []byte{1, 0, 1}

	for name, test := range map[string]struct {
		n, e  []byte
		valid bool
	}{
		"2048 bits":             {modulus(256), exponent, true},
		"16384 bits":            {modulus(2048), exponent, true},
		"e of 3":                {modulus(256), []byte{3}, true},
		"e of 256 bits":         {modulus(256), bytes.Repeat([]byte{0xff}, 32), true},
		"2047 bits":             {append([]byte{0x7f}, modulus(255)...), exponent, false},
		"1024 bits":             {modulus(128), exponent, false},
		"16385 bits":            {append([]byte{1}, modulus(2048)...), exponent, false},
		"an even modulus":       {append(modulus(255), 2), exponent, false},
		"an even exponent":      {modulus(256), []byte{1, 0, 0}, false},
		"e of 1":                {modulus(256), []byte{1}, false},
		"no e":                  {modulus(256), nil, false},
		"e of zeros":            {modulus(256), []byte{0, 0}, false},
		"e of 257 bits":         {modulus(256), append([]byte{1}, bytes.Repeat([]byte{0xff}, 32)...), false},
		"e equal to n":          {modulus(256), modulus(256), false},
		"e with leading zeroes": {modulus(256), []byte{0, 0, 1, 0, 1}, true},
	} {
		if validRSAKey(test.n, test.e) != test.valid {
			t.Errorf("%s: valid = %v", name, !test.valid)
		}
	}
}
