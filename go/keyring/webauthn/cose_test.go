package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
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
		"a low simple type":   {[]byte{0xf3}, uint64(19)},
		// 20 as a half float's bits is a number, not false.
		"a half float of 20's bits": {[]byte{0xf9, 0x00, 0x14}, math.Ldexp(20, -24)},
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
	// The last items are a byte each, as many as the bytes left.
	if got, err := decodeAllCBOR([]byte{0x82, 0x00, 0x00}); err != nil || len(got.([]any)) != 2 {
		t.Errorf("[0, 0]: %#v, %v", got, err)
	}
	if got, err := decodeAllCBOR([]byte{0xa3, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03}); err != nil || len(got.(cborMap)) != 3 {
		t.Errorf("{1: 1, 2: 2, 3: 3}: %#v, %v", got, err)
	}
	if _, err := decodeAllCBOR([]byte{0x83, 0x00, 0x00}); err == nil {
		t.Error("an array with more items than bytes left was read")
	}
	if got, _ := decodeAllCBOR([]byte{0x5f, 0xff}); !slices.Equal(got.([]byte), []byte{}) {
		t.Errorf("empty chunked bytes are %#v", got)
	}
}

func TestCBORNestedDeeperThanThePHPPackageAndRustCrateReadIsRefused(t *testing.T) {
	// An array in an array, levels deep, with 0 in the innermost.
	nested := func(levels int) []byte {
		return append(slices.Repeat([]byte{0x81}, levels), 0x00)
	}
	if maxDepth != 16 {
		t.Fatalf("maxDepth is %d", maxDepth)
	}

	for name, test := range map[string]struct {
		data  []byte
		taken bool
	}{
		"16 levels": {nested(16), true},
		"17 levels": {nested(17), false},
		// A map's keys and values, and a tag's content, are a level down.
		"a map's value 16 levels down":   {slices.Concat([]byte{0xa1, 0x00}, nested(15)), true},
		"a map's value 17 levels down":   {slices.Concat([]byte{0xa1, 0x00}, nested(16)), false},
		"a map's key 17 levels down":     {slices.Concat([]byte{0xa1}, nested(16), []byte{0x00}), false},
		"a tag's content 17 levels down": {slices.Concat([]byte{0xc6}, nested(16)), false},
		// An indefinite string's chunks aren't a level down.
		"a chunked string 16 levels down": {slices.Concat(slices.Repeat([]byte{0x9f}, 16), []byte{0x5f, 0x41, 'a', 0xff}, slices.Repeat([]byte{0xff}, 16)), true},
	} {
		if _, err := decodeAllCBOR(test.data); (err == nil) != test.taken {
			t.Errorf("%s: %v", name, err)
		}
	}

	// An ES256 key with -5 holding arrays 15 deep is read; 16 deep isn't.
	x, y := make([]byte, 32), make([]byte, 32)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	es256 := ES256Key(x, y)
	withNested := func(levels int) []byte {
		return slices.Concat([]byte{0xa6}, es256[1:], []byte{0x24}, nested(levels))
	}
	if _, err := ParsePublicKey(withNested(15)); err != nil {
		t.Errorf("15 deep: %v", err)
	}
	if _, err := ParsePublicKey(withNested(16)); !errors.Is(err, errKey) {
		t.Errorf("16 deep: %v", err)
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
		"false in a second byte":  {0xf8, 0x14},
		"a simple value under 32": {0xf8, 0x1f},
		"a break as a value":      {0x81, 0xff},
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

func TestKeyTypesAreNamedAsCoseLibNamesThem(t *testing.T) {
	point := newKey(t, ES256).cose(t)
	x, y := point[10:42], point[45:]
	named := func(kty string) []byte {
		return slices.Concat([]byte{0xa5, 0x01, 0x60 | byte(len(kty))}, []byte(kty), []byte{0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, x, []byte{0x22, 0x58, 0x20}, y)
	}

	// cose-lib's TYPE_NAME_EC2 is "EC".
	if parsed, err := ParsePublicKey(named("EC")); err != nil || parsed.Algorithm != ES256 {
		t.Errorf("EC: %#v, %v", parsed, err)
	}
	if parsed, err := ParsePublicKey(named("EC2")); !errors.Is(err, errKey) {
		t.Errorf("EC2: %#v, %v", parsed, err)
	}
	// And with an algorithm nothing here checks.
	if _, err := ParsePublicKey([]byte{0xa2, 0x01, 0x62, 'E', 'C', 0x03, 0x38, 0x22}); err != nil {
		t.Errorf("an EC ES384 key: %v", err)
	}
	if _, err := ParsePublicKey([]byte{0xa2, 0x01, 0x63, 'E', 'C', '2', 0x03, 0x38, 0x22}); !errors.Is(err, errKey) {
		t.Errorf("an EC2 ES384 key: %v", err)
	}
}

// cose-lib's RsaKeyValidator refuses a modulus over 16384 bits before it
// computes anything with it.
func TestAnRSAKeyLongerThanCoseLibTakesIsRefused(t *testing.T) {
	rsaKey := func(bits int) []byte {
		n := make([]byte, bits/8)
		n[0], n[len(n)-1] = 0x80, 0x01

		return slices.Concat([]byte{0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, byte(len(n) >> 8), byte(len(n))}, n, []byte{0x21, 0x43, 1, 0, 1})
	}

	if parsed, err := ParsePublicKey(rsaKey(LongestRSAKey)); err != nil || parsed.RSABits() != LongestRSAKey {
		t.Errorf("a %d bit key: %v", LongestRSAKey, err)
	}
	if parsed, err := ParsePublicKey(rsaKey(LongestRSAKey + 8)); !errors.Is(err, errKey) {
		t.Errorf("a %d bit key: %#v, %v", LongestRSAKey+8, parsed, err)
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
	for _, name := range []string{"ES256", "EdDSA", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		number, ok := AlgorithmNamed(name)
		if !ok || AlgorithmName(number) != name {
			t.Errorf("%s is %d, named %s", name, number, AlgorithmName(number))
		}
	}
	if _, ok := AlgorithmNamed("ES384"); ok {
		t.Error("ES384 is named")
	}
	for name, number := range map[string]int64{"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50} {
		if got, _ := AlgorithmNamed(name); got != number {
			t.Errorf("%s is %d, not %d", name, got, number)
		}
	}
}

func TestAnMLDSAKeyIsReadAtEachLevel(t *testing.T) {
	for _, level := range []struct {
		algorithm int64
		pub, sig  int
	}{{MLDSA44, 1312, 2420}, {MLDSA65, 1952, 3309}, {MLDSA87, 2592, 4627}} {
		key := newKey(t, level.algorithm)
		cose := key.cose(t)

		parsed, err := ParsePublicKey(cose)
		if err != nil || parsed.Algorithm != level.algorithm {
			t.Fatalf("%s: %#v, %v", AlgorithmName(level.algorithm), parsed, err)
		}
		fields, _ := decodeAllCBOR(cose)
		if kty, _ := fields.(cborMap).get(1); kty != int64(7) {
			t.Errorf("%s: the key type is %#v", AlgorithmName(level.algorithm), kty)
		}
		if pub, _ := fields.(cborMap).get(-1); len(pub.([]byte)) != level.pub {
			t.Errorf("%s: pub is %d bytes", AlgorithmName(level.algorithm), len(pub.([]byte)))
		}
		if signature := key.sign(t, []byte("data")); len(signature) != level.sig || !parsed.verify([]byte("data"), signature) {
			t.Errorf("%s: a %d byte signature doesn't check", AlgorithmName(level.algorithm), len(signature))
		}
	}
}

func TestAnMLDSAKeyWhosePubIsntItsLevelsLengthIsRefused(t *testing.T) {
	pub44 := newKey(t, MLDSA44).signer.Public().(*mldsa.PublicKey).Bytes()
	pub65 := newKey(t, MLDSA65).signer.Public().(*mldsa.PublicKey).Bytes()

	for name, cose := range map[string][]byte{
		"an ML-DSA-65 key with a 44 pub": mldsaKey(mldsa.MLDSA65(), pub44),
		"an ML-DSA-44 key with a 65 pub": mldsaKey(mldsa.MLDSA44(), pub65),
		"an ML-DSA-87 key with a 65 pub": mldsaKey(mldsa.MLDSA87(), pub65),
		"a short pub":                    mldsaKey(mldsa.MLDSA44(), pub44[:1311]),
		"a long pub":                     mldsaKey(mldsa.MLDSA44(), append(slices.Clone(pub44), 0)),
		"no pub":                         {0xa2, 0x01, 0x07, 0x03, 0x38, 0x2f},
		"an OKP ML-DSA-44 key":           slices.Concat([]byte{0xa3, 0x01, 0x01, 0x03, 0x38, 0x2f, 0x20, 0x59, 0x05, 0x20}, pub44),
	} {
		if parsed, err := ParsePublicKey(cose); !errors.Is(err, errKey) {
			t.Errorf("%s: %#v, %v", name, parsed, err)
		}
	}
}

func TestAnMLDSAKeyWhoseTypeOrAlgorithmIsTextIsRefused(t *testing.T) {
	pub := newKey(t, MLDSA44).signer.Public().(*mldsa.PublicKey).Bytes()
	header := []byte{0x59, byte(len(pub) >> 8), byte(len(pub))}

	for name, cose := range map[string][]byte{
		// kty "AKP", alg -48.
		"kty as text": slices.Concat([]byte{0xa3, 0x01, 0x63, 'A', 'K', 'P', 0x03, 0x38, 0x2f, 0x20}, header, pub),
		// kty "7", alg -48.
		"kty as a number in text": slices.Concat([]byte{0xa3, 0x01, 0x61, '7', 0x03, 0x38, 0x2f, 0x20}, header, pub),
		// kty 7, alg "-48".
		"alg as text": slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, 0x63, '-', '4', '8', 0x20}, header, pub),
		// Labels "1", "3" and "-1", which other keys may use.
		"labels as text": slices.Concat([]byte{0xa3, 0x61, '1', 0x07, 0x61, '3', 0x38, 0x2f, 0x62, '-', '1'}, header, pub),
		// pub as text, not bytes.
		"pub as text": slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20, 0x79, byte(len(pub) >> 8), byte(len(pub))}, pub),
	} {
		if parsed, err := ParsePublicKey(cose); !errors.Is(err, errKey) {
			t.Errorf("%s: %#v, %v", name, parsed, err)
		}
	}
}

func TestAnMLDSAKeyWithATagInItIsRefused(t *testing.T) {
	pub := newKey(t, MLDSA44).signer.Public().(*mldsa.PublicKey).Bytes()
	header := []byte{0x59, byte(len(pub) >> 8), byte(len(pub))}
	// Tag 6, which no one gives a meaning to.
	const tag = 0xc6

	for name, cose := range map[string][]byte{
		"kty tagged":     slices.Concat([]byte{0xa3, 0x01, tag, 0x07, 0x03, 0x38, 0x2f, 0x20}, header, pub),
		"alg tagged":     slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, tag, 0x38, 0x2f, 0x20}, header, pub),
		"pub tagged":     slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20, tag}, header, pub),
		"a label tagged": slices.Concat([]byte{0xa3, tag, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20}, header, pub),
		"the key tagged": slices.Concat([]byte{tag, 0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20}, header, pub),
	} {
		if parsed, err := ParsePublicKey(cose); !errors.Is(err, errKey) {
			t.Errorf("%s: %#v, %v", name, parsed, err)
		}
	}

	// The same key untagged is read.
	if _, err := ParsePublicKey(slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20}, header, pub)); err != nil {
		t.Fatal(err)
	}
}

func TestAnMLDSAKeyIsReadButChecksNothingWhereThisBuildHasNoMLDSA(t *testing.T) {
	key := newKey(t, MLDSA65)
	signature := key.sign(t, []byte("data"))
	previous := mlDSAAvailable
	mlDSAAvailable = func() bool { return false }
	t.Cleanup(func() { mlDSAAvailable = previous })

	parsed, err := ParsePublicKey(key.cose(t))
	if err != nil || parsed.Algorithm != MLDSA65 {
		t.Fatalf("%#v, %v", parsed, err)
	}
	if parsed.verify([]byte("data"), signature) {
		t.Error("it checks a signature")
	}
	if (RelyingParty{Algorithms: []int64{MLDSA65}}).Takes(parsed) {
		t.Error("it's taken")
	}
}

func TestAnAKPKeyOfAnotherAlgorithmIsReadButChecksNothing(t *testing.T) {
	// kty 7 with ES384's algorithm.
	parsed, err := ParsePublicKey([]byte{0xa2, 0x01, 0x07, 0x03, 0x38, 0x22})
	if err != nil || parsed.Algorithm != -35 {
		t.Fatalf("%#v, %v", parsed, err)
	}
	if parsed.verify([]byte("data"), []byte("signature")) {
		t.Fatal("it checks something")
	}
}

func TestAnMLDSASignatureThatIsntPureWithAnEmptyContextIsRefused(t *testing.T) {
	key := newKey(t, MLDSA65)
	parsed, err := ParsePublicKey(key.cose(t))
	if err != nil {
		t.Fatal(err)
	}
	signer := key.signer.(*mldsa.PrivateKey)

	withContext, err := signer.Sign(nil, []byte("data"), &mldsa.Options{Context: "webauthn"})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.verify([]byte("data"), withContext) {
		t.Error("a signature with a context checks")
	}
	// An ML-DSA-44 signature, by another key, isn't one of this level's.
	if parsed.verify([]byte("data"), newKey(t, MLDSA44).sign(t, []byte("data"))) {
		t.Error("another level's signature checks")
	}
	if parsed.verify([]byte("other data"), key.sign(t, []byte("data"))) {
		t.Error("a signature over other data checks")
	}
}

func TestAnMLDSAKeyIsntTakenUnlessListed(t *testing.T) {
	parsed, err := ParsePublicKey(newKey(t, MLDSA44).cose(t))
	if err != nil {
		t.Fatal(err)
	}

	rp := testParty()
	if rp.Takes(parsed) {
		t.Error("ES256 and EdDSA take ML-DSA-44")
	}
	rp.Algorithms = append(rp.Algorithms, MLDSA65)
	if rp.Takes(parsed) {
		t.Error("ML-DSA-65 takes ML-DSA-44")
	}
	rp.Algorithms = append(rp.Algorithms, MLDSA44)
	if !rp.Takes(parsed) {
		t.Error("ML-DSA-44 isn't taken where it's listed")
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

	// ParagonIE refuses a line break as any character outside the
	// alphabet, where Go's decoders skip it.
	for _, encoded := range []string{"AQID\nBA", "AQID\r\nBA", "\nAQID", "AQID\r"} {
		if got, ok := DecodeNoPadding(encoded); ok {
			t.Errorf("DecodeNoPadding read %q as %v", encoded, got)
		}
		if got, ok := decodeStrict(encoded); ok {
			t.Errorf("decodeStrict read %q as %v", encoded, got)
		}
		if got, ok := DecodeAny(encoded); ok {
			t.Errorf("DecodeAny read %q as %v", encoded, got)
		}
	}
	if _, ok := decodeStrict("AQ==\n"); ok {
		t.Error("decodeStrict read padding before a line break")
	}
}

// spomky-labs/cbor-php refuses a map with a key in it twice, and two keys
// that land on one PHP array offset (1 and "1"), which WebAuthn's maps
// would otherwise let a sender use to show one reader one value and
// another reader another.
func TestAMapWithAKeyInItTwiceIsRefused(t *testing.T) {
	es256 := newKey(t, ES256).cose(t)
	if _, err := ParsePublicKey(slices.Concat([]byte{0xa6, 0x03, 0x26}, es256[1:])); !errors.Is(err, errKey) {
		t.Errorf("a COSE key with its alg twice: %v", err)
	}

	for name, data := range map[string][]byte{
		"an int twice":                 {0xa2, 0x01, 0x01, 0x01, 0x02},
		"a negative twice":             {0xa2, 0x20, 0x01, 0x20, 0x02},
		"text twice":                   {0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02},
		"an int and its digits":        {0xa2, 0x01, 0x01, 0x61, '1', 0x02},
		"a negative and its text":      {0xa2, 0x20, 0x01, 0x62, '-', '1', 0x02},
		"bytes and the same text":      {0xa2, 0x41, 'a', 0x01, 0x61, 'a', 0x02},
		"an int twice, written longer": {0xa2, 0x01, 0x01, 0x18, 0x01, 0x02},
		"false twice":                  {0xa2, 0xf4, 0x01, 0xf4, 0x02},
		"twice in an indefinite map":   {0xbf, 0x01, 0x01, 0x01, 0x02, 0xff},
		"twice in a nested map":        {0xa1, 0x01, 0xa2, 0x01, 0x01, 0x01, 0x02},
		// The same alg twice, as the COSE key's sixth pair.
		"a COSE key's alg twice": slices.Concat([]byte{0xa6, 0x03, 0x26}, es256[1:]),
	} {
		if got, err := decodeAllCBOR(data); err == nil {
			t.Errorf("%s: %#v", name, got)
		}
	}

	// Keys that only look alike are different keys.
	for name, data := range map[string][]byte{
		"1 and 01":        {0xa2, 0x01, 0x01, 0x62, '0', '1', 0x02},
		"1 and -1":        {0xa2, 0x01, 0x01, 0x20, 0x02},
		"false and true":  {0xa2, 0xf4, 0x01, 0xf5, 0x02},
		"one key per map": {0x82, 0xa1, 0x01, 0x01, 0xa1, 0x01, 0x02},
	} {
		if _, err := decodeAllCBOR(data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
