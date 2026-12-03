package webauthn

import (
	"crypto/ed25519"
	"crypto/sha512"
	"errors"
	"math/big"
	"slices"
	"testing"
)

// identityPoint is the Ed25519 identity, 01 00…00, a point of small order.
func identityPoint() []byte {
	point := make([]byte, 32)
	point[0] = 0x01

	return point
}

// edKey is an Ed25519 COSE key with x as its point.
func edKey(x []byte) []byte {
	return slices.Concat([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, x)
}

// littleEndian is b as a little-endian integer.
func littleEndian(b []byte) *big.Int {
	return new(big.Int).SetBytes(reversed(b))
}

// reversed is a reversed copy of b.
func reversed(b []byte) []byte {
	r := slices.Clone(b)
	slices.Reverse(r)

	return r
}

func TestAnEd25519KeyOfSmallOrderIsRefused(t *testing.T) {
	// p, which isn't a canonical encoding of 0.
	nonCanonical := slices.Repeat([]byte{0xff}, 32)
	nonCanonical[0], nonCanonical[31] = 0xed, 0x7f
	// The identity with its sign bit set.
	signed := identityPoint()
	signed[31] |= 0x80

	for name, x := range map[string][]byte{
		"the identity":     identityPoint(),
		"zero":             make([]byte, 32),
		"the identity, -0": signed,
		"not canonical":    nonCanonical,
	} {
		if parsed, err := ParsePublicKey(edKey(x)); !errors.Is(err, errKey) {
			t.Errorf("%s: %#v, %v", name, parsed, err)
		}
	}

	if _, err := ParsePublicKey(newKey(t, EdDSA).cose(t)); err != nil {
		t.Fatalf("a real key: %v", err)
	}
}

func TestASignatureForgedForTheIdentityKeyChecksNothing(t *testing.T) {
	// R the identity and S zero: what crypto/ed25519 alone takes for any
	// message, with the identity as the key.
	forged := slices.Concat(identityPoint(), make([]byte, 32))
	if !ed25519.Verify(identityPoint(), []byte("any message"), forged) {
		t.Fatal("the forgery doesn't check with crypto/ed25519, so this test checks nothing")
	}

	key := PublicKey{Algorithm: EdDSA, key: ed25519.PublicKey(identityPoint())}
	for _, message := range []string{"any message", "another"} {
		if key.verify([]byte(message), forged) {
			t.Errorf("%q checks", message)
		}
	}
}

func TestASignatureWithASmallOrderRIsRefused(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	message := []byte("signed")

	// S = k·a, so [S]B - [k]A is the identity, and R the identity checks.
	h := sha512.Sum512(private.Seed())
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	a := littleEndian(h[:32])
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	k := sha512.Sum512(slices.Concat(identityPoint(), public, message))
	s := new(big.Int).Mod(new(big.Int).Mul(littleEndian(k[:]), a), order)
	signature := slices.Concat(identityPoint(), reversed(s.FillBytes(make([]byte, 32))))

	if !ed25519.Verify(public, message, signature) {
		t.Fatal("the signature doesn't check with crypto/ed25519, so this test checks nothing")
	}

	parsed, err := ParsePublicKey(edKey(public))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.verify(message, signature) {
		t.Fatal("a signature with R of small order checks")
	}
	if !parsed.verify(message, ed25519.Sign(private, message)) {
		t.Fatal("a real signature doesn't check")
	}
}
