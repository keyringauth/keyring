package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"

	"github.com/keyringphp/keyring/go/keyring/internal/edpoint"
)

// longestRSAKey is the longest RSA modulus, in bits, as web-auth/cose-lib's
// RsaKeyValidator allows it.
const longestRSAKey = 16384

// longestRSAExponent is the longest public exponent, in bytes, as
// RsaKeyValidator allows it.
const longestRSAExponent = 256 / 8

// largestGoExponent is the largest public exponent Go's crypto/rsa takes.
// RsaKeyValidator and OpenSSL take larger ones (up to 256 bits, or 64 bits
// for a modulus longer than 3072), which no provider publishes: a key with
// one is refused here where PHP would check its signature.
const largestGoExponent = 1<<31 - 1

// verifyRSA checks an RS256 or PS256 signature as the PHP package does:
// the key held to cose-lib's RsaKeyValidator::create(2048), then the
// signature checked by OpenSSL.
func (t *Token) verifyRSA(jwk map[string]any, pss bool) bool {
	if jwk["kty"] != "RSA" {
		return false
	}

	n, okN := member(jwk, "n")
	e, okE := member(jwk, "e")

	if !okN || !okE || !validRSAKey(n, e) {
		return false
	}

	exponent := new(big.Int).SetBytes(e)
	if !exponent.IsInt64() || exponent.Int64() > largestGoExponent {
		return false
	}

	key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}
	digest := sha256.Sum256([]byte(t.signed))

	if !pss {
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], t.signature) == nil
	}

	// OpenSSL reads a PSS signature as a number, so one shorter than the
	// modulus is the same signature with its leading zeros left off. Go
	// wants every byte.
	signature := t.signature
	if size := key.Size(); len(signature) < size {
		signature = append(make([]byte, size-len(signature)), signature...)
	}

	return rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) == nil
}

// validRSAKey is RsaKey::create() and RsaKeyValidator::create(2048)
// ->isValid() from web-auth/cose-lib: a modulus that's odd and between the
// shortest and longest lengths, and an exponent that's odd, at least 3,
// smaller than the modulus and no longer than 256 bits.
func validRSAKey(n, e []byte) bool {
	n = bytes.TrimLeft(n, "\x00")
	e = bytes.TrimLeft(e, "\x00")

	if len(n) == 0 || len(e) == 0 {
		return false
	}

	bits := new(big.Int).SetBytes(n).BitLen()

	return bits >= ShortestRSAKey && bits <= longestRSAKey &&
		n[len(n)-1]&1 == 1 &&
		e[len(e)-1]&1 == 1 &&
		!(len(e) == 1 && e[0] < 3) &&
		(len(e) < len(n) || (len(e) == len(n) && bytes.Compare(e, n) < 0)) &&
		len(e) <= longestRSAExponent
}

// verifyEC checks an ES256 signature as the PHP package does: the key's
// coordinates 32 bytes each, as cose-lib's Ec2Key insists, and a point on
// the curve, as OpenSSL insists; the signature r and s side by side (RFC
// 7518, Sec. 3.4), neither of them zero.
func (t *Token) verifyEC(jwk map[string]any) bool {
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		return false
	}

	x, okX := member(jwk, "x")
	y, okY := member(jwk, "y")

	if !okX || !okY || len(x) != 32 || len(y) != 32 || len(t.signature) != 64 {
		return false
	}

	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{0x04}, x...), y...))
	if err != nil {
		return false
	}

	r := new(big.Int).SetBytes(t.signature[:32])
	s := new(big.Int).SetBytes(t.signature[32:])

	if r.Sign() == 0 || s.Sign() == 0 {
		return false
	}

	digest := sha256.Sum256([]byte(t.signed))

	return ecdsa.Verify(key, digest[:], r, s)
}

// verifyEd25519 checks an EdDSA signature as libsodium's
// crypto_sign_verify_detached() does. Go's crypto/ed25519 checks the same
// equation, and that S is canonical, but takes three things libsodium
// refuses: a public key whose encoding isn't canonical, and a public key
// or R of small order.
func (t *Token) verifyEd25519(jwk map[string]any) bool {
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
		return false
	}

	key, ok := member(jwk, "x")
	if !ok || len(key) != ed25519.PublicKeySize || len(t.signature) != ed25519.SignatureSize {
		return false
	}

	if edpoint.HasSmallOrder(t.signature[:32]) || !edpoint.IsCanonical(key) || edpoint.HasSmallOrder(key) {
		return false
	}

	return ed25519.Verify(key, []byte(t.signed), t.signature)
}
