package webauthn

import (
	"errors"
	"math"
	"slices"
	"testing"
)

func TestCBORIsDecoded(t *testing.T) {
	for name, c := range map[string]struct {
		data []byte
		want any
	}{
		"a small int":         {[]byte{0x17}, int64(23)},
		"a two-byte int":      {[]byte{0x19, 0x01, 0x00}, int64(256)},
		"a huge int":          {[]byte{0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, uint64(math.MaxUint64)},
		"a negative":          {[]byte{0x26}, int64(-7)},
		"a huge negative":     {[]byte{0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, bigNegative(math.MaxUint64)},
		"text":                {[]byte{0x63, 'a', 'b', 'c'}, "abc"},
		"chunked text":        {[]byte{0x7f, 0x61, 'a', 0x62, 'b', 'c', 0xff}, "abc"},
		"true":                {[]byte{0xf5}, true},
		"null":                {[]byte{0xf6}, nil},
		"undefined":           {[]byte{0xf7}, cborUndefined{}},
		"a half float":        {[]byte{0xf9, 0x3c, 0x00}, 1.0},
		"a tiny half float":   {[]byte{0xf9, 0x00, 0x01}, math.Ldexp(1, -24)},
		"a single float":      {[]byte{0xfa, 0x3f, 0xc0, 0x00, 0x00}, 1.5},
		"a double float":      {[]byte{0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0}, 1.5},
		"a tagged value":      {[]byte{0xc1, 0x01}, int64(1)},
		"another simple type": {[]byte{0xf8, 0x20}, uint64(32)},
	} {
		got, err := decodeAllCBOR(c.data)
		if err != nil || got != c.want {
			t.Errorf("%s: %#v, %v", name, got, err)
		}
	}

	got, err := decodeAllCBOR([]byte{0x9f, 0x01, 0x82, 0x02, 0x03, 0xff})
	if items, ok := got.([]any); err != nil || !ok || len(items) != 2 || len(items[1].([]any)) != 2 {
		t.Errorf("an indefinite array: %#v, %v", got, err)
	}
	got, err = decodeAllCBOR([]byte{0xbf, 0x01, 0x42, 0xaa, 0xbb, 0x61, 'x', 0xf4, 0xff})
	if fields, ok := got.(cborMap); err != nil || !ok || len(fields) != 2 {
		t.Errorf("an indefinite map: %#v, %v", got, err)
	} else if value, _ := fields.get(1); !slices.Equal(value.([]byte), []byte{0xaa, 0xbb}) {
		t.Errorf("its first value is %#v", value)
	} else if value, _ := fields.text("x"); value != false {
		t.Errorf("its second value is %#v", value)
	}
	if got, _ := decodeAllCBOR([]byte{0x5f, 0xff}); !slices.Equal(got.([]byte), []byte{}) {
		t.Errorf("empty chunked bytes are %#v", got)
	}
}

func TestCBORThatIsntWellFormedIsRefused(t *testing.T) {
	deep := slices.Repeat([]byte{0x81}, maxDepth+2)
	for name, data := range map[string][]byte{
		"nothing":                 {},
		"a cut-off int":           {0x19, 0x01},
		"a cut-off string":        {0x63, 'a'},
		"reserved information":    {0x1c},
		"an indefinite int":       {0x1f},
		"a mixed chunk":           {0x7f, 0x41, 'a', 0xff},
		"an unfinished chunk":     {0x5f, 0x41, 'a'},
		"a long count, no items":  {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a map missing its value": {0xa1, 0x01},
		"too deep":                deep,
		"a break on its own":      {0xff},
		"more after the value":    {0x01, 0x02},
	} {
		if got, err := decodeAllCBOR(data); err == nil {
			t.Errorf("%s: %#v", name, got)
		}
	}
}

func TestAnES256KeyReadsBackAsCOSE(t *testing.T) {
	key := newKey(t, ES256)
	cose := key.cose(t)

	parsed, err := ParsePublicKey(cose)
	if err != nil || parsed.Algorithm != ES256 {
		t.Fatalf("%#v, %v", parsed, err)
	}

	fields, _ := decodeAllCBOR(cose)
	if alg, _ := fields.(cborMap).get(3); alg != ES256 {
		t.Errorf("the algorithm is %#v", alg)
	}
}

func TestKeysThatCantBeReadAreRefused(t *testing.T) {
	es256 := newKey(t, ES256).cose(t)
	x := es256[10:42]

	for name, cose := range map[string][]byte{
		"not CBOR":            []byte("not a key"),
		"not a map":           {0x01},
		"more after it":       append(slices.Clone(es256), 0x00),
		"no type":             slices.Concat([]byte{0xa4, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x, []byte{0x22, 0x58, 0x20}, x),
		"no algorithm":        slices.Concat([]byte{0xa4, 0x01, 0x02, 0x20, 0x01, 0x21, 0x58, 0x20}, x, []byte{0x22, 0x58, 0x20}, x),
		"another curve":       slices.Concat([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x02, 0x21, 0x58, 0x20}, x, []byte{0x22, 0x58, 0x20}, x),
		"a point off it":      slices.Concat([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x, []byte{0x22, 0x58, 0x20}, x),
		"an RSA ES256 key":    slices.Concat([]byte{0xa5, 0x01, 0x03, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x, []byte{0x22, 0x58, 0x20}, x),
		"a short x":           slices.Concat([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x1f}, x[:31], []byte{0x22, 0x58, 0x20}, x),
		"an Ed448 key":        slices.Concat([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x07, 0x21, 0x58, 0x20}, x),
		"an RSA zero n":       {0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x41, 0x00, 0x21, 0x43, 1, 0, 1},
		"an RSA with no e":    {0xa3, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x41, 0x05},
		"an unknown type":     {0xa2, 0x01, 0x09, 0x03, 0x26},
		"a U2F key off P-256": slices.Concat([]byte{0x04}, x, x),
	} {
		if parsed, err := ParsePublicKey(cose); !errors.Is(err, errKey) {
			t.Errorf("%s: %#v, %v", name, parsed, err)
		}
	}
}

func TestLabelsWrittenAsTextAreRead(t *testing.T) {
	x := newKey(t, EdDSA).cose(t)[10:]
	// kty "OKP", alg "-8", crv "Ed25519" as cose-lib takes them.
	cose := slices.Concat([]byte{0xa4, 0x01, 0x63, 'O', 'K', 'P', 0x03, 0x62, '-', '8', 0x20, 0x67, 'E', 'd', '2', '5', '5', '1', '9', 0x21, 0x58, 0x20}, x)

	parsed, err := ParsePublicKey(cose)
	if err != nil || parsed.Algorithm != EdDSA {
		t.Fatalf("%#v, %v", parsed, err)
	}
}

func TestAKeyOfAnotherAlgorithmIsReadButChecksNothing(t *testing.T) {
	// An ES384 key, which the PHP package names but doesn't take.
	parsed, err := ParsePublicKey([]byte{0xa2, 0x01, 0x02, 0x03, 0x38, 0x22})
	if err != nil || parsed.Algorithm != -35 || AlgorithmName(parsed.Algorithm) != "COSE algorithm -35" {
		t.Fatalf("%#v, %v", parsed, err)
	}

	rp := testParty()
	rp.Algorithms = append(rp.Algorithms, -35)
	if rp.Takes(parsed) || parsed.verify([]byte("data"), []byte("signature")) {
		t.Fatal("it checks something")
	}
}

func TestAlgorithmsAreNamedAsThePHPPackageNamesThem(t *testing.T) {
	for _, name := range []string{"ES256", "EdDSA", "RS256"} {
		number, ok := AlgorithmNamed(name)
		if !ok || AlgorithmName(number) != name {
			t.Errorf("%s is %d, named %s", name, number, AlgorithmName(number))
		}
	}
	if _, ok := AlgorithmNamed("ES384"); ok {
		t.Error("ES384 is named")
	}
}

func TestBase64IsReadAsWebauthnLibReadsIt(t *testing.T) {
	if got, ok := DecodeAny("-_8"); !ok || !slices.Equal(got, []byte{0xfb, 0xff}) {
		t.Errorf("base64url is %v", got)
	}
	if got, ok := DecodeAny("+/8="); !ok || !slices.Equal(got, []byte{0xfb, 0xff}) {
		t.Errorf("base64 is %v", got)
	}
	if _, ok := DecodeAny("not base64!"); ok {
		t.Error("anything is read")
	}
	if _, ok := DecodeNoPadding("AQ=="); ok {
		t.Error("padding is read where there mustn't be any")
	}
	if _, ok := DecodeNoPadding("AR"); ok {
		t.Error("bits past the last byte are read")
	}
	if got, ok := decodeStrict("AQ=="); !ok || !slices.Equal(got, []byte{1}) {
		t.Error("padding isn't read where it may be")
	}
	if _, ok := decodeStrict("AQ="); ok {
		t.Error("short padding is read")
	}
}
