package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"slices"
	"testing"
)

// virtualKey is an authenticator for the tests: a key pair that answers
// options as a platform authenticator does, with real signatures.
type virtualKey struct {
	id      []byte
	handle  []byte
	counter uint32
	signer  crypto.Signer
	// flags are what it says it did: user present and verified to start.
	flags byte
	// rawSignature sends ES256 as r and s side by side, not DER.
	rawSignature bool
}

const (
	testRPID   = "example.com"
	testOrigin = "https://example.com"
)

func newKey(t *testing.T, algorithm int64) *virtualKey {
	t.Helper()

	var signer crypto.Signer
	var err error
	switch algorithm {
	case ES256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EdDSA:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	case RS256:
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case MLDSA44, MLDSA65, MLDSA87:
		signer, err = mldsa.GenerateKey(mldsaParameters(algorithm))
	}
	if err != nil {
		t.Fatal(err)
	}

	return &virtualKey{id: []byte("credential-id-0123456789"), handle: []byte("user-handle"), signer: signer, flags: flagUserPresent | flagUserVerified}
}

// cose is the key's public half as COSE.
func (k *virtualKey) cose(t *testing.T) []byte {
	t.Helper()

	switch public := k.signer.Public().(type) {
	case *ecdsa.PublicKey:
		point, err := public.Bytes()
		if err != nil {
			t.Fatal(err)
		}

		return ES256Key(point[1:33], point[33:])
	case ed25519.PublicKey:
		return slices.Concat([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, public)
	case *rsa.PublicKey:
		n := public.N.Bytes()
		e := big.NewInt(int64(public.E)).Bytes()
		key := []byte{0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, byte(len(n) >> 8), byte(len(n))}
		key = append(key, n...)
		key = append(key, 0x21, 0x40|byte(len(e)))

		return append(key, e...)
	case *mldsa.PublicKey:
		return mldsaKey(public.Parameters(), public.Bytes())
	}

	t.Fatal("no such key")

	return nil
}

func (k *virtualKey) credential(t *testing.T) Credential {
	return Credential{ID: k.id, PublicKey: k.cose(t), UserHandle: k.handle}
}

func (k *virtualKey) sign(t *testing.T, data []byte) []byte {
	t.Helper()

	var signature []byte
	var err error
	switch signer := k.signer.(type) {
	case ed25519.PrivateKey:
		signature = ed25519.Sign(signer, data)
	case *mldsa.PrivateKey:
		// Pure ML-DSA, over the data itself, with an empty context.
		signature, err = signer.Sign(rand.Reader, data, nil)
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(data)
		if k.rawSignature {
			r, s, err := ecdsa.Sign(rand.Reader, signer, digest[:])
			if err != nil {
				t.Fatal(err)
			}

			return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}
		signature, err = ecdsa.SignASN1(rand.Reader, signer, digest[:])
	default:
		digest := sha256.Sum256(data)
		signature, err = k.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		t.Fatal(err)
	}

	return signature
}

// answer is the key's answer to options, as PublicKeyCredential.toJSON()
// gives it, with change made to the client data before it's signed.
func (k *virtualKey) answer(t *testing.T, options RequestOptions, change func(data map[string]any)) map[string]any {
	t.Helper()

	data := map[string]any{"type": "webauthn.get", "challenge": options.Challenge, "origin": testOrigin, "crossOrigin": false}
	if change != nil {
		change(data)
	}
	clientData, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}

	k.counter++
	hash := sha256.Sum256([]byte(options.RPID))
	authData := slices.Concat(hash[:], []byte{k.flags}, binary.BigEndian.AppendUint32(nil, k.counter))
	clientHash := sha256.Sum256(clientData)

	return map[string]any{
		"id":    Encode(k.id),
		"rawId": Encode(k.id),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    Encode(clientData),
			"authenticatorData": Encode(authData),
			"signature":         Encode(k.sign(t, slices.Concat(authData, clientHash[:]))),
			"userHandle":        Encode(k.handle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

func testOptions(verification string) RequestOptions {
	challenge := make([]byte, 32)
	_, _ = rand.Read(challenge)

	return RequestOptions{Challenge: Encode(challenge), Timeout: 60000, RPID: testRPID, AllowCredentials: []Descriptor{}, UserVerification: verification}
}

func testParty() RelyingParty {
	return RelyingParty{ID: testRPID, Origins: []string{testOrigin}, Algorithms: []int64{ES256, EdDSA}, MinimumRSABits: 2048}
}

// parsed reads an answer, failing the test when it can't.
func parsed(t *testing.T, answer any) *Assertion {
	t.Helper()

	a, err := ParseAssertion(answer)
	if err != nil {
		t.Fatalf("the answer didn't parse: %v", err)
	}

	return a
}

// mldsaParameters are the FIPS 204 parameters of an ML-DSA algorithm.
func mldsaParameters(algorithm int64) mldsa.Parameters {
	switch algorithm {
	case MLDSA65:
		return mldsa.MLDSA65()
	case MLDSA87:
		return mldsa.MLDSA87()
	}

	return mldsa.MLDSA44()
}

// mldsaKey is an ML-DSA public key as COSE: kty AKP, its algorithm, and
// pub, whatever its length.
func mldsaKey(params mldsa.Parameters, pub []byte) []byte {
	algorithm := map[string]int64{"ML-DSA-44": MLDSA44, "ML-DSA-65": MLDSA65, "ML-DSA-87": MLDSA87}[params.String()]

	return slices.Concat([]byte{0xa3, 0x01, 0x07, 0x03, 0x38, byte(-1 - algorithm), 0x20, 0x59, byte(len(pub) >> 8), byte(len(pub))}, pub)
}
