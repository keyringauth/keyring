package jose

import (
	"bytes"
	"testing"
)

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
