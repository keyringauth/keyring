package jose_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/keyringphp/keyring/go/keyring/jose"
)

var b64 = base64.RawURLEncoding.EncodeToString

// signed is a token with this header, claims {"sub":"taylor"}, and the
// signature sign makes of its signed input.
func signed(t *testing.T, header string, sign func(input []byte) []byte) *jose.Token {
	t.Helper()

	input := b64([]byte(header)) + "." + b64([]byte(`{"sub":"taylor"}`))
	token, err := jose.Parse(input + "." + b64(sign([]byte(input))))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	return token
}

func alg(name string) string {
	return `{"alg":"` + name + `"}`
}

func with(jwk map[string]any, name string, value any) map[string]any {
	jwk = maps.Clone(jwk)
	jwk[name] = value

	return jwk
}

func without(jwk map[string]any, name string) map[string]any {
	jwk = maps.Clone(jwk)
	delete(jwk, name)

	return jwk
}

// rsaVectors are tokens openssl signed with a 2048-bit and a 1024-bit RSA
// key, and the keys' public halves, as the Rust port tests with.
func rsaVectors(t *testing.T) map[string]any {
	t.Helper()

	data, err := os.ReadFile("testdata/rsa.json")
	if err != nil {
		t.Fatal(err)
	}

	var vectors map[string]any
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	return vectors
}

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

func rsaPrivate(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	rsaOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})

	return rsaKey
}

func rsaJWK(key *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"n":   b64(key.N.Bytes()),
		"e":   b64(big.NewInt(int64(key.E)).Bytes()),
	}
}

func rs256(key *rsa.PrivateKey) func([]byte) []byte {
	return func(input []byte) []byte {
		digest := sha256.Sum256(input)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			panic(err)
		}

		return signature
	}
}

func ps256(key *rsa.PrivateKey, salt int) func([]byte) []byte {
	return func(input []byte) []byte {
		digest := sha256.Sum256(input)
		signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: salt})
		if err != nil {
			panic(err)
		}

		return signature
	}
}

func TestTheRustPortsRSAVectorsAreCheckedWithTheirKeys(t *testing.T) {
	vectors := rsaVectors(t)
	key := vectors["jwk2048"].(map[string]any)

	rs, err := jose.Parse(vectors["rs256"].(string))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := jose.Parse(vectors["ps256"].(string))
	if err != nil {
		t.Fatal(err)
	}

	if !rs.SignedBy(key) || !ps.SignedBy(key) {
		t.Fatal("the vectors aren't signed by their key")
	}
	if id, ok := rs.KeyID(); !ok || id != "rsa" {
		t.Fatalf("kid = %q, %v", id, ok)
	}
	if !rs.SignedBy(with(key, "key_ops", []any{"verify"})) {
		t.Fatal("a key for verifying doesn't verify")
	}

	// A key that says it's for something else, or another algorithm.
	for name, jwk := range map[string]map[string]any{
		"use enc":          with(key, "use", "enc"),
		"alg PS256":        with(key, "alg", "PS256"),
		"key_ops sign":     with(key, "key_ops", []any{"sign"}),
		"key_ops a string": with(key, "key_ops", "verify"),
		"kty EC":           with(key, "kty", "EC"),
	} {
		if rs.SignedBy(jwk) {
			t.Errorf("%s: signed", name)
		}
	}

	// A changed token isn't signed by its key.
	parts := strings.Split(vectors["rs256"].(string), ".")
	changed, err := jose.Parse(parts[0] + "." + b64([]byte(`{"sub":"someone-else"}`)) + "." + parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if changed.SignedBy(key) {
		t.Fatal("a changed token is signed")
	}

	// An RSA key shorter than 2048 bits signs nothing.
	short, err := jose.Parse(vectors["rs256_1024"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if short.SignedBy(vectors["jwk1024"].(map[string]any)) {
		t.Fatal("a 1024-bit key signed")
	}
}

func TestRS256AndPS256AreCheckedWithAnRSAKey(t *testing.T) {
	key := rsaPrivate(t)
	jwk := rsaJWK(&key.PublicKey)

	for name, token := range map[string]*jose.Token{
		"RS256":                  signed(t, alg("RS256"), rs256(key)),
		"PS256 with a hash salt": signed(t, alg("PS256"), ps256(key, rsa.PSSSaltLengthEqualsHash)),
		"PS256 with no salt":     signed(t, alg("PS256"), ps256(key, 0)),
		"PS256 with a long salt": signed(t, alg("PS256"), ps256(key, rsa.PSSSaltLengthAuto)),
	} {
		if !token.SignedBy(jwk) {
			t.Errorf("%s isn't signed", name)
		}
	}

	// Signed one way, checked the other.
	if signed(t, alg("PS256"), rs256(key)).SignedBy(jwk) || signed(t, alg("RS256"), ps256(key, 32)).SignedBy(jwk) {
		t.Fatal("a signature was checked with the wrong padding")
	}
}

func TestAPS256SignatureWithoutItsLeadingZerosIsStillTheSignature(t *testing.T) {
	key := rsaPrivate(t)
	jwk := rsaJWK(&key.PublicKey)
	input := []byte(b64([]byte(alg("PS256"))) + "." + b64([]byte(`{"sub":"taylor"}`)))

	// OpenSSL reads it as a number. One in 256 signatures starts with a
	// zero byte, and PSS signs with a random salt.
	for range 4096 {
		signature := ps256(key, 32)(input)
		if signature[0] != 0 {
			continue
		}

		short := signed(t, alg("PS256"), func([]byte) []byte { return signature[1:] })
		if !short.SignedBy(jwk) {
			t.Fatal("the shortened PS256 signature isn't signed")
		}

		return
	}

	t.Fatal("no PS256 signature started with a zero byte")
}

func TestAnRSASignatureOfTheWrongLengthIsRefused(t *testing.T) {
	key := rsaPrivate(t)
	jwk := rsaJWK(&key.PublicKey)

	for name, token := range map[string]*jose.Token{
		"RS256 a byte short": signed(t, alg("RS256"), func(input []byte) []byte { return rs256(key)(input)[1:] }),
		"RS256 a byte long":  signed(t, alg("RS256"), func(input []byte) []byte { return append([]byte{0}, rs256(key)(input)...) }),
		"PS256 a byte long":  signed(t, alg("PS256"), func(input []byte) []byte { return append([]byte{0}, ps256(key, 32)(input)...) }),
		"PS256 empty":        signed(t, alg("PS256"), func([]byte) []byte { return nil }),
	} {
		if token.SignedBy(jwk) {
			t.Errorf("%s is signed", name)
		}
	}
}

func TestRSAKeysAreHeldToCoseLibsRules(t *testing.T) {
	key := rsaPrivate(t)
	jwk := rsaJWK(&key.PublicKey)
	token := signed(t, alg("RS256"), rs256(key))

	n := key.N.Bytes()

	for name, test := range map[string]struct {
		jwk    map[string]any
		signed bool
	}{
		"leading zeros on n and e": {with(with(jwk, "n", b64(append([]byte{0, 0}, n...))), "e", b64([]byte{0, 1, 0, 1})), true},
		"padded n":                 {with(jwk, "n", base64.URLEncoding.EncodeToString(append(n, 0))), false},
		"n not a string":           {with(jwk, "n", 5), false},
		"no n":                     {without(jwk, "n"), false},
		"no e":                     {without(jwk, "e"), false},
		"no kty":                   {without(jwk, "kty"), false},
		"empty n":                  {with(jwk, "n", ""), false},
		"zero n":                   {with(jwk, "n", b64(make([]byte, 256))), false},
		"empty e":                  {with(jwk, "e", ""), false},
		"zero e":                   {with(jwk, "e", "AA"), false},
		"e of 1":                   {with(jwk, "e", "AQ"), false},
		"even e":                   {with(jwk, "e", b64([]byte{1, 0, 0})), false},
		"e as long as n":           {with(jwk, "e", b64(n)), false},
		"e longer than 256 bits":   {with(jwk, "e", b64(append([]byte{1}, make([]byte, 32)...))), false},
		"n not base64url":          {with(jwk, "n", "+/"), false},
	} {
		if got := token.SignedBy(test.jwk); got != test.signed {
			t.Errorf("%s: signed = %v", name, got)
		}
	}
}

func p256JWK(key *ecdsa.PublicKey) map[string]any {
	point, _ := key.Bytes()

	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])}
}

func es256(key *ecdsa.PrivateKey) func([]byte) []byte {
	return func(input []byte) []byte {
		digest := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			panic(err)
		}

		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
}

func TestES256IsCheckedWithAP256Key(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := p256JWK(&key.PublicKey)
	sign := es256(key)

	if !signed(t, alg("ES256"), sign).SignedBy(jwk) {
		t.Fatal("ES256 isn't signed")
	}

	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	point, _ := other.PublicKey.Bytes()
	p384 := map[string]any{"kty": "EC", "crv": "P-384", "x": b64(point[1:49]), "y": b64(point[49:])}

	x, _ := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	y, _ := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
	offCurve := slices.Clone(y)
	offCurve[31] ^= 1

	for name, test := range map[string]struct {
		header string
		sign   func([]byte) []byte
		jwk    map[string]any
	}{
		"a P-384 key":                {alg("ES256"), sign, p384},
		"a P-256 key called P-384":   {alg("ES256"), sign, with(jwk, "crv", "P-384")},
		"kty OKP":                    {alg("ES256"), sign, with(jwk, "kty", "OKP")},
		"RS256 named":                {alg("RS256"), sign, jwk},
		"no signature":               {alg("ES256"), func([]byte) []byte { return nil }, jwk},
		"all zeros":                  {alg("ES256"), func([]byte) []byte { return make([]byte, 64) }, jwk},
		"a zero r":                   {alg("ES256"), func(input []byte) []byte { s := sign(input); clear(s[:32]); return s }, jwk},
		"a zero s":                   {alg("ES256"), func(input []byte) []byte { s := sign(input); clear(s[32:]); return s }, jwk},
		"a DER signature":            {alg("ES256"), derSign(key), jwk},
		"an x with a leading zero":   {alg("ES256"), sign, with(jwk, "x", b64(append([]byte{0}, x...)))},
		"a point off the curve":      {alg("ES256"), sign, with(jwk, "y", b64(offCurve))},
		"a coordinate past p":        {alg("ES256"), sign, with(jwk, "x", b64(slices.Repeat([]byte{0xff}, 32)))},
		"padded x":                   {alg("ES256"), sign, with(jwk, "x", base64.URLEncoding.EncodeToString(x[:31]))},
		"no y":                       {alg("ES256"), sign, without(jwk, "y")},
		"a signature for other text": {alg("ES256"), func([]byte) []byte { return sign([]byte("other")) }, jwk},
	} {
		if signed(t, test.header, test.sign).SignedBy(test.jwk) {
			t.Errorf("%s: signed", name)
		}
	}
}

func derSign(key *ecdsa.PrivateKey) func([]byte) []byte {
	return func(input []byte) []byte {
		digest := sha256.Sum256(input)
		signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			panic(err)
		}

		return signature
	}
}

func ed25519JWK(key []byte) map[string]any {
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(key)}
}

func TestEdDSAIsCheckedWithAnEd25519Key(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := ed25519JWK(public)
	sign := func(input []byte) []byte { return ed25519.Sign(private, input) }

	if !signed(t, alg("EdDSA"), sign).SignedBy(jwk) || !signed(t, alg("Ed25519"), sign).SignedBy(jwk) {
		t.Fatal("EdDSA isn't signed")
	}

	for name, test := range map[string]struct {
		sign func([]byte) []byte
		jwk  map[string]any
	}{
		"crv X25519":        {sign, with(jwk, "crv", "X25519")},
		"kty EC":            {sign, with(jwk, "kty", "EC")},
		"a short key":       {sign, with(jwk, "x", b64(public[:31]))},
		"a short signature": {func(input []byte) []byte { return sign(input)[:63] }, jwk},
		"a tampered one":    {func(input []byte) []byte { s := sign(input); s[0] ^= 1; return s }, jwk},
	} {
		if signed(t, alg("EdDSA"), test.sign).SignedBy(test.jwk) {
			t.Errorf("%s: signed", name)
		}
	}
}

// The order of Ed25519's base point, and the scalar a seed signs with.
var order, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func littleEndian(b []byte) *big.Int {
	b = slices.Clone(b)
	slices.Reverse(b)

	return new(big.Int).SetBytes(b)
}

func toLittleEndian(n *big.Int) []byte {
	b := n.FillBytes(make([]byte, 32))
	slices.Reverse(b)

	return b
}

func scalar(seed []byte) *big.Int {
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64

	return new(big.Int).Mod(littleEndian(h[:32]), order)
}

// Go's crypto/ed25519 takes these; libsodium, which the PHP package
// checks with, doesn't.
func TestEd25519SignaturesLibsodiumRefusesAreRefused(t *testing.T) {
	seed := slices.Repeat([]byte{7}, 32)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	a := scalar(seed)

	// With the identity as the public key, [S]B = R checks any message:
	// R is a key's point and S its scalar.
	identity := append([]byte{1}, make([]byte, 31)...)
	smallKey := func([]byte) []byte { return append(slices.Clone(public), toLittleEndian(a)...) }

	// With the identity as R, S = k * a, k = H(R || A || M).
	smallR := func(input []byte) []byte {
		h := sha512.Sum512(slices.Concat(identity, public, input))
		k := new(big.Int).Mod(littleEndian(h[:]), order)

		return append(slices.Clone(identity), toLittleEndian(new(big.Int).Mod(new(big.Int).Mul(k, a), order))...)
	}

	// S + L for S: the same signature in Go's arithmetic, not canonical.
	nonCanonicalS := func(input []byte) []byte {
		s := ed25519.Sign(private, input)

		return append(s[:32:32], toLittleEndian(new(big.Int).Add(littleEndian(s[32:]), order))...)
	}

	input := []byte(b64([]byte(alg("EdDSA"))) + "." + b64([]byte(`{"sub":"taylor"}`)))
	if !ed25519.Verify(ed25519.PublicKey(identity), input, smallKey(input)) || !ed25519.Verify(public, input, smallR(input)) {
		t.Fatal("Go doesn't take the vectors, so they test nothing")
	}

	for name, test := range map[string]struct {
		sign func([]byte) []byte
		key  []byte
	}{
		"a small-order key": {smallKey, identity},
		"a small-order R":   {smallR, public},
		"a non-canonical S": {nonCanonicalS, public},
	} {
		if signed(t, alg("EdDSA"), test.sign).SignedBy(ed25519JWK(test.key)) {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestOnlyTheAsymmetricAlgorithmsAreTaken(t *testing.T) {
	key := rsaPrivate(t)
	jwk := rsaJWK(&key.PublicKey)
	oct := map[string]any{"kty": "oct", "k": "c2VjcmV0"}

	for _, header := range []string{alg("none"), alg("HS256"), alg("RS384"), alg("ES512"), alg("rs256"), `{"alg":null}`, `{"alg":["RS256"]}`, `{"typ":"JWT"}`} {
		token := signed(t, header, rs256(key))
		if token.SignedBy(jwk) || token.SignedBy(oct) {
			t.Errorf("%s: signed", header)
		}
	}
}

func TestAKeyThatNamesItsUseOrAlgorithmHasToAllowThisOne(t *testing.T) {
	key := rsaPrivate(t)
	jwk := rsaJWK(&key.PublicKey)
	token := signed(t, alg("RS256"), rs256(key))

	for name, test := range map[string]struct {
		jwk    map[string]any
		signed bool
	}{
		"alg RS256":                   {with(jwk, "alg", "RS256"), true},
		"use sig":                     {with(jwk, "use", "sig"), true},
		"null alg, as isset() reads":  {with(jwk, "alg", nil), true},
		"null use":                    {with(jwk, "use", nil), true},
		"null key_ops":                {with(jwk, "key_ops", nil), true},
		"key_ops verify among others": {with(jwk, "key_ops", []any{"sign", "verify"}), true},
		"key_ops as an object":        {with(jwk, "key_ops", map[string]any{"a": "verify"}), true},
		"key_ops as Go strings":       {with(jwk, "key_ops", []string{"verify"}), true},
		"alg PS256":                   {with(jwk, "alg", "PS256"), false},
		"alg not a string":            {with(jwk, "alg", 1), false},
		"alg false":                   {with(jwk, "alg", false), false},
		"use enc":                     {with(jwk, "use", "enc"), false},
		"use empty":                   {with(jwk, "use", ""), false},
		"key_ops empty":               {with(jwk, "key_ops", []any{}), false},
		"key_ops sign":                {with(jwk, "key_ops", []any{"sign"}), false},
		"key_ops nested":              {with(jwk, "key_ops", []any{[]any{"verify"}}), false},
		"key_ops a string":            {with(jwk, "key_ops", "verify"), false},
		"kty null":                    {with(jwk, "kty", nil), false},
		"a nil key":                   {nil, false},
	} {
		if got := token.SignedBy(test.jwk); got != test.signed {
			t.Errorf("%s: signed = %v", name, got)
		}
	}
}

func segment(json string) string {
	return b64([]byte(json))
}

func TestOnlyACompactJWSWithJSONObjectsInsideParses(t *testing.T) {
	header := segment(alg("ES256"))
	claims := segment(`{"sub":"taylor"}`)
	nested := func(n int) string {
		return `{"a":` + strings.Repeat("[", n-1) + strings.Repeat("]", n-1) + `}`
	}

	for name, test := range map[string]struct {
		token string
		err   error
	}{
		"no signature":                {header + "." + claims + ".", nil},
		"31 nested containers":        {header + "." + segment(nested(31)) + ".", nil},
		"a key list out of order":     {header + "." + segment(`{"1":"a","0":"b"}`) + ".", nil},
		"a key 00":                    {header + "." + segment(`{"00":1}`) + ".", nil},
		"a paired surrogate":          {header + "." + segment(`{"a":"\ud83d\ude00"}`) + ".", nil},
		"an escaped NUL":              {header + "." + segment(`{"a":"\u0000"}`) + ".", nil},
		"whitespace around":           {header + "." + segment(" {\"a\":1}\n") + ".", nil},
		"two parts":                   {header + "." + claims, jose.ErrNotCompact},
		"four parts":                  {header + "." + claims + "..", jose.ErrNotCompact},
		"an empty header":             {"." + claims + ".", jose.ErrNotCompact},
		"padding":                     {header + "=." + claims + ".", jose.ErrNotCompact},
		"a trailing newline":          {header + "." + claims + ".\n", jose.ErrNotCompact},
		"a space":                     {header + " ." + claims + ".", jose.ErrNotCompact},
		"a header that isn't base64":  {"a." + claims + ".", jose.ErrNotBase64URL},
		"trailing bits":               {header + "." + claims + ".AB", jose.ErrNotBase64URL},
		"a signature one char long":   {header + "." + claims + ".A", jose.ErrNotBase64URL},
		"crit":                        {segment(`{"alg":"ES256","crit":["exp"]}`) + "." + claims + ".", jose.ErrCritical},
		"crit null":                   {segment(`{"alg":"ES256","crit":null}`) + "." + claims + ".", jose.ErrCritical},
		"crit before bad claims":      {segment(`{"crit":1}`) + "." + segment("[1]") + ".", jose.ErrCritical},
		"an empty header object":      {segment("{}") + "." + claims + ".", jose.ErrNotObject},
		"empty claims":                {header + "." + segment("{}") + ".", jose.ErrNotObject},
		"a list":                      {header + "." + segment("[1]") + ".", jose.ErrNotObject},
		"a string":                    {header + "." + segment(`"x"`) + ".", jose.ErrNotObject},
		"a list-shaped object":        {header + "." + segment(`{"0":"a","1":"b"}`) + ".", jose.ErrNotObject},
		"a list by its last key":      {header + "." + segment(`{"0":"a","0":"b"}`) + ".", jose.ErrNotObject},
		"a list by escaped keys":      {header + "." + segment(`{"\u0030":"a"}`) + ".", jose.ErrNotObject},
		"32 nested containers":        {header + "." + segment(nested(32)) + ".", jose.ErrNotJSON},
		"too deep in a replaced key":  {header + "." + segment(`{"a":`+strings.Repeat("[", 31)+strings.Repeat("]", 31)+`,"a":1}`) + ".", jose.ErrNotJSON},
		"invalid UTF-8":               {header + "." + segment("{\"a\":\"\xff\"}") + ".", jose.ErrNotJSON},
		"an encoded surrogate":        {header + "." + segment("{\"a\":\"\xed\xa0\x80\"}") + ".", jose.ErrNotJSON},
		"a lone high surrogate":       {header + "." + segment(`{"a":"\ud800"}`) + ".", jose.ErrNotJSON},
		"a lone low surrogate":        {header + "." + segment(`{"a":"\udc00"}`) + ".", jose.ErrNotJSON},
		"a high surrogate then a":     {header + "." + segment(`{"a":"\ud800\u0041"}`) + ".", jose.ErrNotJSON},
		"a lone surrogate in a key":   {header + "." + segment(`{"\ud800":1}`) + ".", jose.ErrNotJSON},
		"a byte order mark":           {header + "." + segment("\xef\xbb\xbf{\"a\":1}") + ".", jose.ErrNotJSON},
		"two objects":                 {header + "." + segment(`{"a":1}{}`) + ".", jose.ErrNotJSON},
		"a control character":         {header + "." + segment("{\"a\":\"\x01\"}") + ".", jose.ErrNotJSON},
		"a leading zero":              {header + "." + segment(`{"a":01}`) + ".", jose.ErrNotJSON},
		"nothing":                     {header + "." + segment(" ") + ".", jose.ErrNotJSON},
		"a header that isn't JSON":    {segment("alg") + "." + claims + ".", jose.ErrNotJSON},
		"bad claims, a bad signature": {header + "." + segment("[]") + ".A", jose.ErrNotObject},
	} {
		_, err := jose.Parse(test.token)
		if !errors.Is(err, test.err) {
			t.Errorf("%s: err = %v, want %v", name, err, test.err)
		}
	}
}

func TestATokenLongerThan64KiBIsRefused(t *testing.T) {
	header := segment(alg("ES256"))
	claims := segment(`{"sub":"taylor"}`)
	longest := header + "." + claims + "." + strings.Repeat("A", jose.Longest-len(header)-len(claims)-2)

	if _, err := jose.Parse(longest); err != nil {
		t.Fatalf("64 KiB: %v", err)
	}
	if _, err := jose.Parse(longest + "A"); !errors.Is(err, jose.ErrTooLong) {
		t.Fatalf("err = %v", err)
	}
	if jose.ErrTooLong.Error() != "It is longer than 64 KiB." {
		t.Fatal(jose.ErrTooLong)
	}
}

func TestTheHeaderAndClaimsAreReadAsPHPReadsThem(t *testing.T) {
	token, err := jose.Parse(segment(`{"alg":"RS256","kid":7}`) + "." + segment(`{"exp":1700000000,"aud":{"0":"a","1":"b"},"groups":{},"x":{"1":"a","0":"b"},"exp":1.5}`) + ".")
	if err != nil {
		t.Fatal(err)
	}

	if algorithm, ok := token.Algorithm(); !ok || algorithm != "RS256" {
		t.Fatalf("alg = %q", algorithm)
	}
	if _, ok := token.KeyID(); ok {
		t.Fatal("a numeric kid is a key ID")
	}
	if token.Claims["exp"] != json.Number("1.5") {
		t.Fatalf("exp = %#v, the last one given", token.Claims["exp"])
	}
	if aud, ok := token.Claims["aud"].([]any); !ok || len(aud) != 2 || aud[1] != "b" || !jose.IsList(aud) {
		t.Fatalf("aud = %#v", token.Claims["aud"])
	}
	if groups, ok := token.Claims["groups"].([]any); !ok || len(groups) != 0 {
		t.Fatalf("groups = %#v", token.Claims["groups"])
	}
	if x, ok := token.Claims["x"].(map[string]any); !ok || x["0"] != "b" || jose.IsList(x) {
		t.Fatalf("x = %#v", token.Claims["x"])
	}
}

func TestDecodeJSONCountsDepthAsPHPDoes(t *testing.T) {
	for _, test := range []struct {
		json  string
		depth int
		ok    bool
	}{
		{"1", 1, true},
		{"[]", 1, false},
		{"[]", 2, true},
		{"[[1]]", 2, false},
		{"[[1]]", 3, true},
		{`{"a":{}}`, 2, false},
		{`{"a":{}}`, 3, true},
		{"1", 0, false},
		{"1", -1, false},
	} {
		if _, err := jose.DecodeJSON([]byte(test.json), test.depth); (err == nil) != test.ok {
			t.Errorf("%s at %d: err = %v", test.json, test.depth, err)
		}
	}
}

func TestIsListIsArrayIsList(t *testing.T) {
	for _, test := range []struct {
		value any
		list  bool
	}{
		{[]any{}, true},
		{[]any{1}, true},
		{map[string]any{}, true},
		{map[string]any{"0": 1}, false},
		{"x", false},
		{nil, false},
		{json.Number("1"), false},
	} {
		if jose.IsList(test.value) != test.list {
			t.Errorf("%#v: list = %v", test.value, !test.list)
		}
	}
}

func TestNumericDateReadsAsOidcProviderTimeDoes(t *testing.T) {
	for _, test := range []struct {
		value any
		date  int64
		ok    bool
	}{
		{json.Number("1700000000"), 1700000000, true},
		{json.Number("-5"), -5, true},
		{json.Number("-0"), 0, true},
		{json.Number("9223372036854775807"), 9223372036854775807, true},
		{json.Number("-9223372036854775808"), -9223372036854775808, true},
		{json.Number("1999999999999999"), 1999999999999999, true},
		{json.Number("1.5"), 1, true},
		{json.Number("-1.5"), -2, true},
		{json.Number("1e3"), 1000, true},
		{json.Number("1E3"), 1000, true},
		{json.Number("1.0"), 1, true},
		{json.Number("1e-400"), 0, true},
		{json.Number("999999999999999.9"), 999999999999999, true},
		// A float as large as 1e15, or an integer too big for 64 bits,
		// which PHP reads as one.
		{json.Number("1e15"), 0, false},
		{json.Number("-1e15"), 0, false},
		{json.Number("1000000000000000.0"), 0, false},
		{json.Number("9223372036854775808"), 0, false},
		{json.Number("1e400"), 0, false},
		{json.Number("x"), 0, false},
		{1700000000, 1700000000, true},
		{int64(5), 5, true},
		{1.5, 1, true},
		{float32(2.5), 2, true},
		{1e15, 0, false},
		{"1700000000", 0, false},
		{true, 0, false},
		{nil, 0, false},
	} {
		date, ok := jose.NumericDate(test.value)
		if date != test.date || ok != test.ok {
			t.Errorf("%#v: %d, %v; want %d, %v", test.value, date, ok, test.date, test.ok)
		}
	}
}

func TestAKeyThatPanicsGoIsNoKey(t *testing.T) {
	token := signed(t, alg("EdDSA"), func([]byte) []byte { return make([]byte, 64) })

	for _, jwk := range []map[string]any{
		{"kty": "OKP", "crv": "Ed25519", "x": map[string]any{}},
		{"kty": "OKP", "crv": "Ed25519", "x": []any{"a"}, "alg": []any{"EdDSA"}, "use": map[string]any{}},
		{"kty": []any{}, "crv": map[string]any{}},
	} {
		if token.SignedBy(jwk) {
			t.Errorf("%#v: signed", jwk)
		}
	}
}
