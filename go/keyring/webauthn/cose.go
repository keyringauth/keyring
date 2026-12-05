package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"sync"

	"keyringauth.com/go/internal/edpoint"
)

// The signature algorithms a key may sign with, by their COSE numbers
// (RFC 9053), as the PHP package names them in keyring.webauthn.algorithms.
const (
	ES256 int64 = -7
	EdDSA int64 = -8
	RS256 int64 = -257
	// ML-DSA (FIPS 204), post-quantum, at its three security levels, as
	// draft-ietf-cose-dilithium numbers them.
	MLDSA44 int64 = -48
	MLDSA65 int64 = -49
	MLDSA87 int64 = -50
)

// IsMLDSA reports whether the COSE algorithm is ML-DSA-44, ML-DSA-65 or
// ML-DSA-87.
func IsMLDSA(algorithm int64) bool {
	return algorithm == MLDSA44 || algorithm == MLDSA65 || algorithm == MLDSA87
}

// MLDSAAvailable reports whether this build can check ML-DSA signatures.
// Go's crypto/mldsa always can, except in a build against the FIPS 140-3
// Go Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0, or certified, which
// selects it as of Go 1.27), which doesn't have ML-DSA and refuses every
// key. Asked once, by reading a key.
func MLDSAAvailable() bool {
	return mlDSAAvailable()
}

var mlDSAAvailable = sync.OnceValue(func() bool {
	params := mldsa.MLDSA44()
	_, err := mldsa.NewPublicKey(params, make([]byte, params.PublicKeySize()))

	return err == nil
})

// AlgorithmNamed is the COSE number of an algorithm the PHP package names
// in keyring.webauthn.algorithms (ES256, EdDSA, RS256, ML-DSA-44, ML-DSA-65
// or ML-DSA-87), and false for any other name.
func AlgorithmNamed(name string) (int64, bool) {
	switch name {
	case "ES256":
		return ES256, true
	case "EdDSA":
		return EdDSA, true
	case "RS256":
		return RS256, true
	case "ML-DSA-44":
		return MLDSA44, true
	case "ML-DSA-65":
		return MLDSA65, true
	case "ML-DSA-87":
		return MLDSA87, true
	}

	return 0, false
}

// AlgorithmName is what keyring.webauthn.algorithms calls a COSE
// algorithm, or "COSE algorithm N" for one it doesn't know, as the PHP
// package's Ceremonies::algorithmOf() names it.
func AlgorithmName(algorithm int64) string {
	switch algorithm {
	case ES256:
		return "ES256"
	case EdDSA:
		return "EdDSA"
	case RS256:
		return "RS256"
	case MLDSA44:
		return "ML-DSA-44"
	case MLDSA65:
		return "ML-DSA-65"
	case MLDSA87:
		return "ML-DSA-87"
	}

	return "COSE algorithm " + big.NewInt(algorithm).String()
}

// ShortestRSAKey is the shortest RSA key RS256 ever takes, in bits, as the
// PHP package's Ceremonies::SHORTEST_RSA_KEY: what RFC 8812 asks of RS256.
const ShortestRSAKey = 2048

// LongestRSAKey is the longest RSA key read, in bits, as cose-lib's
// RsaKeyValidator::MAXIMUM_MODULUS_LENGTH, which every RSA algorithm of
// that library checks before it computes anything: what RFC 8230 expects
// implementations to cope with. Checking a signature costs more the longer
// the key, and the key is the sender's when it's registered.
const LongestRSAKey = 16384

// errKey is a public key that can't be read, or isn't one the algorithm
// it names can check.
var errKey = errors.New("webauthn: a public key that can't be read")

// PublicKey is a credential's public key, read from the COSE key it was
// registered with: the algorithm it names, and the key itself.
type PublicKey struct {
	Algorithm int64
	key       crypto.PublicKey
	// u2f is whether it was stored as a FIDO U2F key, a raw P-256 point,
	// whose assertions hash the origin in place of the relying party ID.
	u2f bool
}

// U2F reports whether the key was stored as a FIDO U2F key, a raw P-256
// point, rather than a COSE key. It's read as ES256, but only signs in
// through the appid extension, which Keyring doesn't send: without it the
// browser signs over the relying party ID's hash, where a U2F key is
// checked against the origin's. Registration never stores one; only an
// import can bring one in.
func (k PublicKey) U2F() bool {
	return k.u2f
}

// ES256Key is a P-256 public key as COSE, from its coordinates, as an
// authenticator registers one: its type (EC2), its algorithm (ES256), its
// curve (P-256), then x and y.
func ES256Key(x, y []byte) []byte {
	key := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	key = append(key, x...)
	key = append(key, 0x22, 0x58, 0x20)

	return append(key, y...)
}

// ParsePublicKey reads a credential's public key as webauthn-lib reads one
// for an assertion: a COSE key with nothing after it, or a FIDO U2F key (a
// raw uncompressed P-256 point, 65 bytes starting 0x04), which is taken as
// an ES256 key. The key has to name its algorithm, and be a key that
// algorithm checks: an EC2 key on P-256 for ES256, an OKP key on Ed25519
// for EdDSA (canonical, and not of small order, as libsodium takes one),
// an RSA key of at most LongestRSAKey bits for RS256, an AKP key whose pub
// is the FIPS 204 encoding of a key at that level (1312, 1952 or 2592
// bytes) for ML-DSA-44, ML-DSA-65 or ML-DSA-87. A key with any other
// algorithm, or an ML-DSA key where this build can't check ML-DSA, is
// read, but can't check anything.
func ParsePublicKey(cose []byte) (PublicKey, error) {
	if len(cose) == 65 && cose[0] == 0x04 {
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), cose)
		if err != nil {
			return PublicKey{}, errKey
		}

		return PublicKey{Algorithm: ES256, key: key, u2f: true}, nil
	}

	decoded, err := decodeAllCBOR(cose)
	if err != nil {
		return PublicKey{}, errKey
	}
	fields, ok := decoded.(cborMap)
	if !ok {
		return PublicKey{}, errKey
	}

	kty, hasType := fields.get(1)
	alg, hasAlgorithm := fields.get(3)
	if !hasType || !hasAlgorithm {
		return PublicKey{}, errKey
	}
	algorithm, ok := asInt(alg)
	if !ok {
		return PublicKey{}, errKey
	}

	bytesAt := func(label int64) []byte {
		value, _ := fields.get(label)
		b, _ := value.([]byte)

		return b
	}
	// A type or curve by its number, as an integer or text, or by its
	// name, as cose-lib's TYPE_NAME_* and curve names: "OKP", "EC" (not
	// "EC2"), "RSA" and "oct".
	is := func(value any, number int64, name string) bool {
		if text, ok := value.(string); ok && text == name {
			return true
		}
		n, ok := asInt(value)

		return ok && n == number
	}
	// A number as an integer only, not as text.
	isInteger := func(value any, number int64) bool {
		n, ok := value.(int64)

		return ok && n == number
	}
	crv, _ := fields.get(-1)

	switch algorithm {
	case ES256:
		x, y := bytesAt(-2), bytesAt(-3)
		if !is(kty, 2, "EC") || !is(crv, 1, "P-256") || len(x) != 32 || len(y) != 32 {
			return PublicKey{}, errKey
		}
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{0x04}, x, y))
		if err != nil {
			return PublicKey{}, errKey
		}

		return PublicKey{Algorithm: algorithm, key: key}, nil
	case EdDSA:
		x := bytesAt(-2)
		if !is(kty, 1, "OKP") || !is(crv, 6, "Ed25519") || len(x) != ed25519.PublicKeySize {
			return PublicKey{}, errKey
		}
		// cose-lib checks EdDSA with libsodium, which refuses a key whose
		// encoding isn't canonical or that is of small order: with the
		// identity as the key, one signature checks for every message.
		if !edpoint.IsCanonical(x) || edpoint.HasSmallOrder(x) {
			return PublicKey{}, errKey
		}

		return PublicKey{Algorithm: algorithm, key: ed25519.PublicKey(slices.Clone(x))}, nil
	case RS256:
		n, e := bytesAt(-1), bytesAt(-2)
		modulus := new(big.Int).SetBytes(n)
		if !is(kty, 3, "RSA") || modulus.Sign() == 0 || modulus.BitLen() > LongestRSAKey || len(e) == 0 || len(e) > 4 {
			return PublicKey{}, errKey
		}
		exponent := int(new(big.Int).SetBytes(e).Int64())

		return PublicKey{Algorithm: algorithm, key: &rsa.PublicKey{N: modulus, E: exponent}}, nil
	case MLDSA44, MLDSA65, MLDSA87:
		params := map[int64]mldsa.Parameters{MLDSA44: mldsa.MLDSA44(), MLDSA65: mldsa.MLDSA65(), MLDSA87: mldsa.MLDSA87()}[algorithm]
		// An AKP key (Algorithm Key Pair, kty 7) has its public key in
		// pub, label -1, which has to be as long as its level's. As the
		// PHP package's AkpKey::fromCbor() and the Rust crate read one,
		// kty and alg have to be integers, and kty, alg and pub under
		// integer labels, not text ones, none of them tagged, in a map
		// that isn't either.
		tagged, err := decodeAllCBORKeepingTags(cose)
		akp, isMap := tagged.(cborMap)
		if err != nil || !isMap {
			return PublicKey{}, errKey
		}
		atInteger := func(label int64) any {
			for _, pair := range akp {
				if key, ok := pair.key.(int64); ok && key == label {
					return pair.value
				}
			}

			return nil
		}
		pub, _ := atInteger(-1).([]byte)
		if !isInteger(atInteger(1), 7) || !isInteger(atInteger(3), algorithm) || len(pub) != params.PublicKeySize() {
			return PublicKey{}, errKey
		}
		// Read but checking nothing where this build has no ML-DSA (see
		// MLDSAAvailable), as a key of an algorithm nothing here checks.
		if !MLDSAAvailable() {
			return PublicKey{Algorithm: algorithm}, nil
		}
		key, err := mldsa.NewPublicKey(params, pub)
		if err != nil {
			return PublicKey{}, errKey
		}

		return PublicKey{Algorithm: algorithm, key: key}, nil
	}

	// A key type the PHP package reads (including AKP), with an algorithm nothing here
	// checks: it's known by its number, and verifies nothing.
	if !is(kty, 1, "OKP") && !is(kty, 2, "EC") && !is(kty, 3, "RSA") && !is(kty, 4, "oct") && !isInteger(kty, 7) {
		return PublicKey{}, errKey
	}

	return PublicKey{Algorithm: algorithm}, nil
}

// RSABits is how long an RSA key's modulus is, in bits, or 0 for a key
// that isn't RSA.
func (k PublicKey) RSABits() int {
	if key, ok := k.key.(*rsa.PublicKey); ok {
		return key.N.BitLen()
	}

	return 0
}

// verify checks a signature over data with the key, as its algorithm does:
// ES256 takes the signature DER encoded, as WebAuthn sends it, or as r and
// s side by side, as webauthn-lib's CoseSignatureFixer does. ML-DSA is
// pure ML-DSA over the data itself, with an empty context, not HashML-DSA.
func (k PublicKey) verify(data, signature []byte) bool {
	switch key := k.key.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(data)
		if len(signature) == 64 {
			r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])

			return ecdsa.Verify(key, digest[:], r, s)
		}

		return ecdsa.VerifyASN1(key, digest[:], signature)
	case ed25519.PublicKey:
		// As libsodium's crypto_sign_verify_detached(), which cose-lib
		// checks with: Go's crypto/ed25519 also takes a key or an R of
		// small order, and a key whose encoding isn't canonical.
		if len(signature) != ed25519.SignatureSize || edpoint.HasSmallOrder(signature[:32]) ||
			!edpoint.IsCanonical(key) || edpoint.HasSmallOrder(key) {
			return false
		}

		return ed25519.Verify(key, data, signature)
	case *rsa.PublicKey:
		digest := sha256.Sum256(data)

		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
	case *mldsa.PublicKey:
		if len(signature) != key.Parameters().SignatureSize() {
			return false
		}

		return mldsa.Verify(key, data, signature, nil) == nil
	}

	return false
}
