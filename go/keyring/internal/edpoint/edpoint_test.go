package edpoint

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
		"too short":              {point(0, 0, 0)[:31], false},
	} {
		if IsCanonical(test.point) != test.canonical {
			t.Errorf("%s: canonical = %v", name, !test.canonical)
		}
	}
}

func TestSmallOrderPointsAreLibsodiumsWithEitherSign(t *testing.T) {
	for _, listed := range smallOrder {
		signed := listed
		signed[31] |= 0x80

		if !HasSmallOrder(listed[:]) || !HasSmallOrder(signed[:]) {
			t.Errorf("%x isn't of small order", listed)
		}
	}

	almost := smallOrder[2]
	almost[0] ^= 1
	if HasSmallOrder(almost[:]) || HasSmallOrder(point(2, 0, 0)) {
		t.Error("a point of large order is of small order")
	}
}
