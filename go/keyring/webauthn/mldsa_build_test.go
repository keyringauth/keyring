package webauthn

import (
	"bytes"
	"crypto/fips140"
	"crypto/mldsa"
	"os"
	"testing"
)

// TestMLDSAOnThisBuild checks ML-DSA against the crypto/mldsa this test is
// built with, with no override: CI runs it alone in a GOFIPS140=v1.0.0
// build, where crypto/mldsa refuses every key, as well as in the normal
// one. So it makes no key where ML-DSA isn't there, and reads one from
// fixed bytes (any 1312 bytes are an ML-DSA-44 public key's encoding).
// That run sets KEYRING_EXPECT_NO_MLDSA=1 too, so it fails rather than
// passing as a normal build would if the setting stopped taking effect.
func TestMLDSAOnThisBuild(t *testing.T) {
	if os.Getenv("KEYRING_EXPECT_NO_MLDSA") == "1" && MLDSAAvailable() {
		t.Fatalf("KEYRING_EXPECT_NO_MLDSA is set, but this build has ML-DSA, with the FIPS module at %s", fips140.Version())
	}

	// Only the FIPS 140-3 Go Cryptographic Module v1.0.0, which
	// GOFIPS140=v1.0.0 selects (and certified, as of Go 1.27), has no
	// ML-DSA.
	if want := fips140.Version() != "v1.0.0"; MLDSAAvailable() != want {
		t.Fatalf("MLDSAAvailable() is %v with the FIPS module at %s", MLDSAAvailable(), fips140.Version())
	}

	pub := bytes.Repeat([]byte{0x5a, 0xa5}, 656)
	rp := RelyingParty{Algorithms: []int64{ES256, MLDSA44}}

	parsed, err := ParsePublicKey(mldsaKey(mldsa.MLDSA44(), pub))
	if err != nil || parsed.Algorithm != MLDSA44 {
		t.Fatalf("a well-formed key: %#v, %v", parsed, err)
	}
	if rp.Takes(parsed) != MLDSAAvailable() {
		t.Errorf("a well-formed key is taken: %v, ML-DSA available: %v", rp.Takes(parsed), MLDSAAvailable())
	}
	if _, err := ParsePublicKey(mldsaKey(mldsa.MLDSA44(), pub[:1311])); err == nil {
		t.Error("a short key is read")
	}

	if !MLDSAAvailable() {
		if parsed.verify([]byte("data"), make([]byte, mldsa.MLDSA44().SignatureSize())) {
			t.Error("it checks a signature")
		}

		return
	}

	// Where ML-DSA is there, a key made from a fixed seed signs, and the
	// key read from its public half checks the signature.
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x01}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := private.Sign(nil, []byte("data"), nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePublicKey(mldsaKey(mldsa.MLDSA44(), private.PublicKey().Bytes()))
	if err != nil || !rp.Takes(signer) {
		t.Fatalf("the seed's key: %#v, %v", signer, err)
	}
	if !signer.verify([]byte("data"), signature) {
		t.Error("its signature isn't checked")
	}
	if parsed.verify([]byte("data"), signature) {
		t.Error("another key's signature passes")
	}
}
