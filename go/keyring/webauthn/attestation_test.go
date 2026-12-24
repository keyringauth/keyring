package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Little CBOR helpers for building custom attestation objects in tests.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}

	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func cborInt(n int64) []byte {
	if n < 0 {
		return cborHead(1, uint64(-1-n))
	}

	return cborHead(0, uint64(n))
}

func cborBytes(b []byte) []byte {
	return append(cborHead(2, uint64(len(b))), b...)
}

func cborText(s string) []byte {
	return append(cborHead(3, uint64(len(s))), s...)
}

func cborArray(items ...[]byte) []byte {
	return slices.Concat(append([][]byte{cborHead(4, uint64(len(items)))}, items...)...)
}

func cborMapBytes(items ...[]byte) []byte {
	return slices.Concat(append([][]byte{cborHead(5, uint64(len(items)/2))}, items...)...)
}

type testCA struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func testP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func testSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}

	return n.Add(n, big.NewInt(1))
}

func makeCert(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) testCA {
	t.Helper()
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = testSerial(t)
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return testCA{cert: cert, der: der}
}

func newTestRoot(t *testing.T, key crypto.Signer, notBefore, notAfter time.Time, mutate func(*x509.Certificate)) testCA {
	t.Helper()
	tmpl := &x509.Certificate{
		Subject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Keyring Test"},
			CommonName:   "Test Root CA",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	ca := makeCert(t, tmpl, nil, key.Public(), key)
	ca.key = key

	return ca
}

func newTestIntermediate(t *testing.T, parent testCA, key crypto.Signer, notBefore, notAfter time.Time, mutate func(*x509.Certificate)) testCA {
	t.Helper()
	tmpl := &x509.Certificate{
		Subject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Keyring Test"},
			CommonName:   "Test Intermediate CA",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	ca := makeCert(t, tmpl, parent.cert, key.Public(), parent.key)
	ca.key = key

	return ca
}

func newTestLeaf(t *testing.T, parent testCA, key crypto.Signer, aaguid []byte, notBefore, notAfter time.Time, mutate func(*x509.Certificate)) testCA {
	t.Helper()
	var extra []pkix.Extension
	if len(aaguid) == 16 && !isZeroBytes(aaguid) {
		val, err := asn1.Marshal(aaguid)
		if err != nil {
			t.Fatal(err)
		}
		extra = append(extra, pkix.Extension{Id: oidFidoAAGUID, Value: val})
	}
	tmpl := &x509.Certificate{
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"Keyring Test"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         "Test Key",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtraExtensions:       extra,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	ca := makeCert(t, tmpl, parent.cert, key.Public(), parent.key)
	ca.key = key

	return ca
}

func signPacked(t *testing.T, key crypto.Signer, alg int64, data []byte) []byte {
	t.Helper()
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		var digest []byte
		switch alg {
		case ES256:
			h := sha256.Sum256(data)
			digest = h[:]
		case coseES384:
			h := sha512.Sum384(data)
			digest = h[:]
		case coseES512:
			h := sha512.Sum512(data)
			digest = h[:]
		default:
			t.Fatalf("unsupported ECDSA alg %d", alg)
		}
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}

		return sig
	case ed25519.PrivateKey:
		return ed25519.Sign(k, data)
	case *rsa.PrivateKey:
		switch alg {
		case RS256:
			h := sha256.Sum256(data)
			sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
			if err != nil {
				t.Fatal(err)
			}

			return sig
		case cosePS256:
			h := sha256.Sum256(data)
			sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			if err != nil {
				t.Fatal(err)
			}

			return sig
		default:
			t.Fatalf("unsupported RSA alg %d", alg)
		}
	default:
		t.Fatalf("unsupported signer %T", key)
	}

	return nil
}

func packedCredential(t *testing.T, credKey *virtualKey, creation Creation, aaguid []byte, attKey crypto.Signer, attAlg int64, chain [][]byte, mutateStmt func(authData, clientData, sig []byte) []byte) map[string]any {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": creation.Challenge, "origin": testOrigin, "crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(creation.RPID))
	if len(aaguid) == 0 {
		aaguid = make([]byte, 16)
	}
	authData := slices.Concat(
		rpHash[:],
		[]byte{credKey.flags | flagAttested},
		binary.BigEndian.AppendUint32(nil, 0),
		aaguid,
		binary.BigEndian.AppendUint16(nil, uint16(len(credKey.id))),
		credKey.id,
		credKey.cose(t),
	)
	clientHash := sha256.Sum256(clientData)
	var sig []byte
	if attKey != nil {
		sig = signPacked(t, attKey, attAlg, slices.Concat(authData, clientHash[:]))
	}
	var attStmt []byte
	if mutateStmt != nil {
		attStmt = mutateStmt(authData, clientData, sig)
	} else {
		x5c := make([][]byte, len(chain))
		for i, der := range chain {
			x5c[i] = cborBytes(der)
		}
		attStmt = cborMapBytes(
			cborText("alg"), cborInt(attAlg),
			cborText("sig"), cborBytes(sig),
			cborText("x5c"), cborArray(x5c...),
		)
	}
	obj := cborMapBytes(
		cborText("fmt"), cborText("packed"),
		cborText("attStmt"), attStmt,
		cborText("authData"), cborBytes(authData),
	)

	return map[string]any{
		"id": Encode(credKey.id), "rawId": Encode(credKey.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    Encode(clientData),
			"attestationObject": Encode(obj),
			"transports":        []any{"usb"},
		},
	}
}

func u2fCredential(t *testing.T, credKey *virtualKey, creation Creation, aaguid []byte, attKey *ecdsa.PrivateKey, chain [][]byte, mutateSig func([]byte) []byte) map[string]any {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": creation.Challenge, "origin": testOrigin, "crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(creation.RPID))
	if len(aaguid) == 0 {
		aaguid = make([]byte, 16)
	}
	authData := slices.Concat(
		rpHash[:],
		[]byte{credKey.flags | flagAttested},
		binary.BigEndian.AppendUint32(nil, 0),
		aaguid,
		binary.BigEndian.AppendUint16(nil, uint16(len(credKey.id))),
		credKey.id,
		credKey.cose(t),
	)
	clientHash := sha256.Sum256(clientData)
	var u2fPub []byte
	if ec, ok := credKey.signer.(*ecdsa.PrivateKey); ok {
		u2fPub, _ = ec.PublicKey.Bytes()
	} else {
		u2fPub = make([]byte, 65)
		u2fPub[0] = 0x04
	}
	u2fData := slices.Concat([]byte{0x00}, rpHash[:], clientHash[:], credKey.id, u2fPub)
	sig := signPacked(t, attKey, ES256, u2fData)
	if mutateSig != nil {
		sig = mutateSig(sig)
	}
	x5c := make([][]byte, len(chain))
	for i, der := range chain {
		x5c[i] = cborBytes(der)
	}
	obj := cborMapBytes(
		cborText("fmt"), cborText("fido-u2f"),
		cborText("attStmt"), cborMapBytes(
			cborText("sig"), cborBytes(sig),
			cborText("x5c"), cborArray(x5c...),
		),
		cborText("authData"), cborBytes(authData),
	)

	return map[string]any{
		"id": Encode(credKey.id), "rawId": Encode(credKey.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    Encode(clientData),
			"attestationObject": Encode(obj),
			"transports":        []any{"usb"},
		},
	}
}

func fixedNow() time.Time {
	return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
}

var testAAGUID = []byte{0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9, 0x20, 0x2a}

const testAAGUIDString = "2fc0579f-8113-47ea-b116-bb5a8db9202a"

func TestPackedAttestationDirectIntermediateLeafRootAndDuplicateRoot(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	nb, na := now.Add(-time.Hour), now.Add(24*time.Hour)

	root := newTestRoot(t, testP256(t), nb, na, nil)
	inter := newTestIntermediate(t, root, testP256(t), nb, na, nil)
	directLeaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
	interLeaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)

	cases := map[string]struct {
		leaf  testCA
		chain [][]byte
		roots []string
	}{
		"direct root PEM": {
			leaf:  directLeaf,
			chain: [][]byte{directLeaf.der},
			roots: []string{FormatPEM(root.der)},
		},
		"direct root base64 DER": {
			leaf:  directLeaf,
			chain: [][]byte{directLeaf.der},
			roots: []string{base64.StdEncoding.EncodeToString(root.der)},
		},
		"intermediate CA": {
			leaf:  interLeaf,
			chain: [][]byte{interLeaf.der, inter.der},
			roots: []string{FormatPEM(root.der)},
		},
		"duplicate trailing root in x5c": {
			leaf:  interLeaf,
			chain: [][]byte{interLeaf.der, inter.der, root.der},
			roots: []string{FormatPEM(root.der)},
		},
		"leaf listed as its own root": {
			leaf:  directLeaf,
			chain: [][]byte{directLeaf.der},
			roots: []string{FormatPEM(directLeaf.der)},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			credKey := newKey(t, ES256)
			creation := testCreation()
			creation.Attestation = true
			creation.Now = now
			creation.Roots = func(aaguid string) ([]string, error) {
				if aaguid != testAAGUIDString {
					t.Errorf("unexpected aaguid %q", aaguid)
				}

				return tc.roots, nil
			}
			cred := packedCredential(t, credKey, creation, testAAGUID, tc.leaf.key, ES256, tc.chain, nil)
			reg, err := testParty().VerifyRegistration(cred, creation)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if reg.AttestationType != "basic" {
				t.Fatalf("want attestationType basic, got %q", reg.AttestationType)
			}
			if len(reg.TrustPath) != len(tc.chain) {
				t.Fatalf("want %d trust path certs, got %d", len(tc.chain), len(reg.TrustPath))
			}
		})
	}
}

func TestPackedAttestationSupportsStatementAlgorithmsAndMLDSACredential(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	nb, na := now.Add(-time.Hour), now.Add(24*time.Hour)
	root := newTestRoot(t, testP256(t), nb, na, nil)

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	algs := []struct {
		name string
		key  crypto.Signer
		alg  int64
	}{
		{"ES384", p384Key, coseES384},
		{"EdDSA", edKey, EdDSA},
		{"RS256", rsaKey, RS256},
		{"PS256", rsaKey, cosePS256},
	}

	for _, tc := range algs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			leaf := newTestLeaf(t, root, tc.key, testAAGUID, nb, na, nil)
			credKey := newKey(t, ES256)
			creation := testCreation()
			creation.Attestation = true
			creation.Now = now
			creation.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }
			cred := packedCredential(t, credKey, creation, testAAGUID, leaf.key, tc.alg, [][]byte{leaf.der}, nil)
			if _, err := testParty().VerifyRegistration(cred, creation); err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
		})
	}

	t.Run("ML-DSA-65 credential rejected when attestation is required", func(t *testing.T) {
		t.Parallel()
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		credKey := newKey(t, MLDSA65)
		rp := testParty()
		rp.Algorithms = append(rp.Algorithms, MLDSA65)
		creation := testCreation()
		creation.Algorithms = []int64{MLDSA65, ES256}
		creation.Attestation = true
		creation.Now = now
		creation.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }
		cred := packedCredential(t, credKey, creation, testAAGUID, leaf.key, ES256, [][]byte{leaf.der}, nil)
		if _, err := rp.VerifyRegistration(cred, creation); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ML-DSA with attestation required: want ErrInvalid, got %v", err)
		}
	})
}

func TestRealYubiKeyFixtureVerifies(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "Fixtures", "attestation", "yubikey.json"))
	if err != nil {
		t.Fatalf("read yubikey fixture: %v", err)
	}
	var fixture struct {
		Origin     string         `json:"origin"`
		AAGUID     string         `json:"aaguid"`
		Challenge  string         `json:"challenge"`
		Root       string         `json:"root"`
		Credential map[string]any `json:"credential"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}

	rp := RelyingParty{
		ID:         "localhost",
		Origins:    []string{fixture.Origin},
		Algorithms: []int64{ES256, EdDSA},
	}
	creation := Creation{
		Challenge:        fixture.Challenge,
		RPID:             "localhost",
		UserVerification: "preferred",
		Algorithms:       []int64{ES256},
		Attestation:      true,
		AAGUIDs:          []string{fixture.AAGUID},
		Now:              fixedNow(),
		Roots: func(aaguid string) ([]string, error) {
			if aaguid != fixture.AAGUID {
				return nil, nil
			}

			return []string{fixture.Root}, nil
		},
	}

	reg, err := rp.VerifyRegistration(fixture.Credential, creation)
	if err != nil {
		t.Fatalf("real yubikey fixture failed: %v", err)
	}
	if reg.AttestationType != "basic" || FormatAAGUID(reg.AAGUID) != fixture.AAGUID {
		t.Fatalf("unexpected registered yubikey: %+v", reg)
	}
}

func TestFidoU2FAttestationValidAndRejectedCases(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	nb, na := now.Add(-time.Hour), now.Add(24*time.Hour)
	root := newTestRoot(t, testP256(t), nb, na, nil)
	inter := newTestIntermediate(t, root, testP256(t), nb, na, nil)
	leaf := newTestLeaf(t, root, testP256(t), nil, nb, na, nil)
	interLeaf := newTestLeaf(t, inter, testP256(t), nil, nb, na, nil)

	validCreation := func() Creation {
		c := testCreation()
		c.UserVerification = "preferred"
		c.Attestation = true
		c.Now = now
		c.Roots = func(aaguid string) ([]string, error) {
			if aaguid != "00000000-0000-0000-0000-000000000000" {
				t.Errorf("unexpected u2f aaguid %q", aaguid)
			}

			return []string{FormatPEM(root.der)}, nil
		}

		return c
	}

	t.Run("valid fido-u2f", func(t *testing.T) {
		t.Parallel()
		credKey := newKey(t, ES256)
		credKey.flags = flagUserPresent
		c := validCreation()
		cred := u2fCredential(t, credKey, c, nil, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, nil)
		reg, err := testParty().VerifyRegistration(cred, c)
		if err != nil {
			t.Fatalf("valid fido-u2f failed: %v", err)
		}
		if reg.AttestationType != "basic" || len(reg.TrustPath) != 1 {
			t.Fatalf("unexpected u2f registration: %+v", reg)
		}
	})

	t.Run("fido-u2f leaf as own root", func(t *testing.T) {
		t.Parallel()
		credKey := newKey(t, ES256)
		credKey.flags = flagUserPresent
		c := validCreation()
		c.Roots = func(string) ([]string, error) { return []string{FormatPEM(leaf.der)}, nil }
		cred := u2fCredential(t, credKey, c, nil, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, nil)
		if _, err := testParty().VerifyRegistration(cred, c); err != nil {
			t.Fatalf("leaf-as-root fido-u2f failed: %v", err)
		}
	})

	rejectCases := map[string]func() map[string]any{
		"uv flag set": func() map[string]any {
			k := newKey(t, ES256)
			k.flags = flagUserPresent | flagUserVerified

			return u2fCredential(t, k, validCreation(), nil, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, nil)
		},
		"backup eligible set": func() map[string]any {
			k := newKey(t, ES256)
			k.flags = flagUserPresent | flagBackupEligible

			return u2fCredential(t, k, validCreation(), nil, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, nil)
		},
		"non-zero AAGUID": func() map[string]any {
			k := newKey(t, ES256)
			k.flags = flagUserPresent

			return u2fCredential(t, k, validCreation(), testAAGUID, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, nil)
		},
		"chain longer than 1": func() map[string]any {
			k := newKey(t, ES256)
			k.flags = flagUserPresent

			return u2fCredential(t, k, validCreation(), nil, interLeaf.key.(*ecdsa.PrivateKey), [][]byte{interLeaf.der, inter.der}, nil)
		},
		"EdDSA credential key": func() map[string]any {
			k := newKey(t, EdDSA)
			k.flags = flagUserPresent

			return u2fCredential(t, k, validCreation(), nil, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, nil)
		},
		"tampered signature": func() map[string]any {
			k := newKey(t, ES256)
			k.flags = flagUserPresent

			return u2fCredential(t, k, validCreation(), nil, leaf.key.(*ecdsa.PrivateKey), [][]byte{leaf.der}, func(sig []byte) []byte {
				bad := slices.Clone(sig)
				bad[len(bad)-1] ^= 0xff

				return bad
			})
		},
	}

	for name, build := range rejectCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := testParty().VerifyRegistration(build(), validCreation()); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: want ErrInvalid, got %v", name, err)
			}
		})
	}
}

func TestAttestationModeAndSelfAttestationRejection(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	nb, na := now.Add(-time.Hour), now.Add(24*time.Hour)
	root := newTestRoot(t, testP256(t), nb, na, nil)
	leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)

	// None attestation rejected when Attestation is required.
	credKey := newKey(t, ES256)
	c := testCreation()
	c.Attestation = true
	c.Now = now
	c.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }
	if _, err := testParty().VerifyRegistration(credKey.attest(t, c, nil, nil), c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("none attestation accepted when attestation required: %v", err)
	}

	// Packed attestation rejected when Attestation is false.
	cNone := testCreation()
	cNone.Attestation = false
	packed := packedCredential(t, credKey, cNone, testAAGUID, leaf.key, ES256, [][]byte{leaf.der}, nil)
	if _, err := testParty().VerifyRegistration(packed, cNone); !errors.Is(err, ErrInvalid) {
		t.Fatalf("packed attestation accepted when attestation false: %v", err)
	}

	// Self-attestation (no x5c) rejected when Attestation is true.
	selfCred := packedCredential(t, credKey, c, testAAGUID, credKey.signer, ES256, nil, func(_, _, sig []byte) []byte {
		return cborMapBytes(cborText("alg"), cborInt(ES256), cborText("sig"), cborBytes(sig))
	})
	if _, err := testParty().VerifyRegistration(selfCred, c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("self-attested packed accepted: %v", err)
	}

	// ecdaaKeyId rejected.
	ecdaaCred := packedCredential(t, credKey, c, testAAGUID, leaf.key, ES256, [][]byte{leaf.der}, func(_, _, sig []byte) []byte {
		return cborMapBytes(
			cborText("alg"), cborInt(ES256),
			cborText("sig"), cborBytes(sig),
			cborText("x5c"), cborArray(cborBytes(leaf.der)),
			cborText("ecdaaKeyId"), cborBytes([]byte{1, 2, 3}),
		)
	})
	if _, err := testParty().VerifyRegistration(ecdaaCred, c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ecdaaKeyId accepted: %v", err)
	}

	// RS1 (-65535) rejected.
	rs1Cred := packedCredential(t, credKey, c, testAAGUID, leaf.key, ES256, [][]byte{leaf.der}, func(_, _, sig []byte) []byte {
		return cborMapBytes(
			cborText("alg"), cborInt(coseRS1),
			cborText("sig"), cborBytes(sig),
			cborText("x5c"), cborArray(cborBytes(leaf.der)),
		)
	})
	if _, err := testParty().VerifyRegistration(rs1Cred, c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("RS1 accepted: %v", err)
	}
}

func TestHardenedX509ChainChecks(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	nb, na := now.Add(-time.Hour), now.Add(24*time.Hour)

	verify := func(t *testing.T, leaf testCA, chain [][]byte, roots []string, aaguid []byte, allow []string) error {
		t.Helper()
		credKey := newKey(t, ES256)
		c := testCreation()
		c.Attestation = true
		c.Now = now
		c.AAGUIDs = allow
		c.Roots = func(string) ([]string, error) { return roots, nil }
		alg := ES256
		if _, ok := leaf.key.(*rsa.PrivateKey); ok {
			alg = RS256
		}
		cred := packedCredential(t, credKey, c, aaguid, leaf.key, alg, chain, nil)
		_, err := testParty().VerifyRegistration(cred, c)

		return err
	}

	t.Run("expired leaf rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, now.Add(-48*time.Hour), now.Add(-time.Hour), nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("not yet valid leaf rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, now.Add(time.Hour), now.Add(48*time.Hour), nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("expired root rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), now.Add(-48*time.Hour), now.Add(-time.Hour), nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("SHA-1 signed leaf rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.SignatureAlgorithm = x509.ECDSAWithSHA1
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("RSA-PSS signed leaf rejected", func(t *testing.T) {
		t.Parallel()
		rsaRootKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		root := newTestRoot(t, rsaRootKey, nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.SignatureAlgorithm = x509.SHA256WithRSAPSS
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("1024-bit RSA root rejected", func(t *testing.T) {
		t.Parallel()
		weakRootKey, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		root := newTestRoot(t, weakRootKey, nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("1024-bit RSA intermediate rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		weakInterKey, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		inter := newTestIntermediate(t, root, weakInterKey, nb, na, nil)
		leaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("1024-bit RSA leaf accepted under strong root", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		weakLeafKey, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		leaf := newTestLeaf(t, root, weakLeafKey, testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); err != nil {
			t.Fatalf("1024-bit leaf under strong root should pass issuer check, got %v", err)
		}
	})

	t.Run("non-CA intermediate rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		rogue := newTestIntermediate(t, root, testP256(t), nb, na, func(c *x509.Certificate) {
			c.IsCA = false
			c.KeyUsage = x509.KeyUsageDigitalSignature
		})
		leaf := newTestLeaf(t, rogue, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, rogue.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("pathlen exceeded rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		inter1 := newTestIntermediate(t, root, testP256(t), nb, na, func(c *x509.Certificate) {
			c.MaxPathLen = 0
			c.MaxPathLenZero = true
		})
		inter2 := newTestIntermediate(t, inter1, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, inter2, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter2.der, inter1.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("packed leaf CA:TRUE rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.IsCA = true
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("packed leaf wrong OU rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.Subject.OrganizationalUnit = []string{"Not Attestation"}
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("packed leaf wrong AAGUID extension rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		other := slices.Clone(testAAGUID)
		other[15] ^= 0xff
		leaf := newTestLeaf(t, root, testP256(t), other, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("packed leaf critical AAGUID extension rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.ExtraExtensions[0].Critical = true
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("unhandled critical extension rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
				Id:       asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7},
				Critical: true,
				Value:    []byte{0x05, 0x00},
			})
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("untrusted root rejected", func(t *testing.T) {
		t.Parallel()
		rootA := newTestRoot(t, testP256(t), nb, na, nil)
		rootB := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, rootA, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(rootB.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("AAGUID allowlist enforces match and empty list refuses all", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		// Case-insensitive match passes.
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, []string{"2FC0579F-8113-47EA-B116-BB5A8DB9202A"}); err != nil {
			t.Fatalf("case-insensitive allowlist match failed: %v", err)
		}
		// Different AAGUID fails.
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, []string{"11111111-1111-1111-1111-111111111111"}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unlisted AAGUID accepted: %v", err)
		}
		// Empty non-nil allowlist refuses all.
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID, []string{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("empty allowlist accepted: %v", err)
		}
	})

	t.Run("unreadable root returns ErrAttestationRoot", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		err := verify(t, leaf, [][]byte{leaf.der}, []string{"not-a-cert"}, testAAGUID, nil)
		if !errors.Is(err, ErrAttestationRoot) {
			t.Fatalf("want ErrAttestationRoot, got %v", err)
		}
	})

	t.Run("chain over 6 certs rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		parent := root
		var inters [][]byte
		for range 6 {
			next := newTestIntermediate(t, parent, testP256(t), nb, na, nil)
			inters = append([][]byte{next.der}, inters...)
			parent = next
		}
		leaf := newTestLeaf(t, parent, testP256(t), testAAGUID, nb, na, nil)
		chain := append([][]byte{leaf.der}, inters...)
		if err := verify(t, leaf, chain, []string{FormatPEM(root.der)}, testAAGUID, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("chain of %d certs accepted: %v", len(chain), err)
		}
	})
}

func TestParseRootCertificates(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	r1 := newTestRoot(t, testP256(t), now.Add(-time.Hour), now.Add(time.Hour), nil)
	r2 := newTestRoot(t, testP256(t), now.Add(-time.Hour), now.Add(time.Hour), nil)

	certs, err := ParseRootCertificates(FormatPEM(r1.der) + "\n" + FormatPEM(r2.der))
	if err != nil || len(certs) != 2 {
		t.Fatalf("multi-PEM parse failed: %v, len=%d", err, len(certs))
	}

	certs, err = ParseRootCertificates(base64.StdEncoding.EncodeToString(r1.der))
	if err != nil || len(certs) != 1 {
		t.Fatalf("base64 DER parse failed: %v, len=%d", err, len(certs))
	}

	if _, err := ParseRootCertificates("garbage"); !errors.Is(err, ErrAttestationRoot) {
		t.Fatalf("expected ErrAttestationRoot for garbage, got %v", err)
	}

	// Malformed trailing PEM block after a valid certificate must be rejected.
	trailing := FormatPEM(r1.der) + "\n-----BEGIN CERTIFICATE-----\ntruncated-without-end"
	if _, err := ParseRootCertificates(trailing); !errors.Is(err, ErrAttestationRoot) {
		t.Fatalf("expected ErrAttestationRoot for malformed trailing PEM block, got %v", err)
	}
}

func TestHardenedSecurityReviewFindings(t *testing.T) {
	t.Parallel()
	now := fixedNow()
	nb, na := now.Add(-time.Hour), now.Add(24*time.Hour)

	verify := func(t *testing.T, leaf testCA, chain [][]byte, roots []string, aaguid []byte) error {
		t.Helper()
		credKey := newKey(t, ES256)
		c := testCreation()
		c.Attestation = true
		c.Now = now
		c.Roots = func(string) ([]string, error) { return roots, nil }
		alg := ES256
		switch leaf.key.(type) {
		case *rsa.PrivateKey:
			alg = RS256
		case ed25519.PrivateKey:
			alg = EdDSA
		}
		cred := packedCredential(t, credKey, c, aaguid, leaf.key, alg, chain, nil)
		_, err := testParty().VerifyRegistration(cred, c)

		return err
	}

	t.Run("critical NameConstraints on intermediate rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		inter := newTestIntermediate(t, root, testP256(t), nb, na, func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical = true
			c.PermittedDNSDomains = []string{"example.com"}
		})
		leaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("non-critical NameConstraints on intermediate rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		inter := newTestIntermediate(t, root, testP256(t), nb, na, func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical = false
			c.PermittedDNSDomains = []string{"example.com"}
		})
		leaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("critical ExtKeyUsage on leaf rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		ekuVal, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
		if err != nil {
			t.Fatal(err)
		}
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
				Id:       oidExtKeyUsage,
				Critical: true,
				Value:    ekuVal,
			})
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("non-critical ExtKeyUsage on intermediate rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		inter := newTestIntermediate(t, root, testP256(t), nb, na, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		})
		leaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("critical PolicyConstraints on leaf rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		// PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] INTEGER OPTIONAL }
		pcVal, err := asn1.Marshal(struct {
			RequireExplicitPolicy int `asn1:"tag:0"`
		}{RequireExplicitPolicy: 0})
		if err != nil {
			t.Fatal(err)
		}
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 36},
				Critical: true,
				Value:    pcVal,
			})
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("CA with empty KeyUsage bitstring rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		emptyKU, err := asn1.Marshal(asn1.BitString{})
		if err != nil {
			t.Fatal(err)
		}
		inter := newTestIntermediate(t, root, testP256(t), nb, na, func(c *x509.Certificate) {
			c.KeyUsage = 0
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
				Id:       oidKeyUsage,
				Critical: true,
				Value:    emptyKU,
			})
		})
		if inter.cert.KeyUsage != 0 || !hasExtension(inter.cert, oidKeyUsage) {
			t.Fatalf("expected empty KeyUsage extension on intermediate, got KeyUsage=%d hasExt=%v", inter.cert.KeyUsage, hasExtension(inter.cert, oidKeyUsage))
		}
		leaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("leaf with KeyUsage present without digitalSignature rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageKeyEncipherment
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})

	t.Run("oversized RSA key rejected without expensive verification", func(t *testing.T) {
		t.Parallel()
		// 16385-bit synthetic modulus (> LongestRSAKey = 16384).
		oversizedN := new(big.Int).SetBit(new(big.Int), LongestRSAKey, 1)
		oversizedPub := &rsa.PublicKey{N: oversizedN, E: 65537}
		sig := make([]byte, (LongestRSAKey/8)+1)

		if verifyStatementSignature(oversizedPub, RS256, []byte("msg"), sig) {
			t.Fatal("verifyStatementSignature accepted oversized RSA key")
		}
		if verifyStatementSignature(oversizedPub, cosePS256, []byte("msg"), sig) {
			t.Fatal("verifyStatementSignature accepted oversized RSA-PSS key")
		}
		if verifyX509Signature(oversizedPub, oidSHA256WithRSA, []byte("tbs"), sig) {
			t.Fatal("verifyX509Signature accepted oversized RSA key")
		}

		// Also verify full VerifyRegistration rejects a leaf cert carrying an oversized RSA key.
		root := newTestRoot(t, testP256(t), nb, na, nil)
		val, err := asn1.Marshal(testAAGUID)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			Subject: pkix.Name{
				Country:            []string{"US"},
				Organization:       []string{"Keyring Test"},
				OrganizationalUnit: []string{"Authenticator Attestation"},
				CommonName:         "Oversized RSA Key",
			},
			NotBefore:             nb,
			NotAfter:              na,
			BasicConstraintsValid: true,
			IsCA:                  false,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtraExtensions:       []pkix.Extension{{Id: oidFidoAAGUID, Value: val}},
		}
		oversizedLeaf := makeCert(t, leafTmpl, root.cert, oversizedPub, root.key)

		credKey := newKey(t, ES256)
		c := testCreation()
		c.Attestation = true
		c.Now = now
		c.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }
		cred := packedCredential(t, credKey, c, testAAGUID, nil, RS256, [][]byte{oversizedLeaf.der}, func(_, _, _ []byte) []byte {
			return cborMapBytes(
				cborText("alg"), cborInt(RS256),
				cborText("sig"), cborBytes(sig),
				cborText("x5c"), cborArray(cborBytes(oversizedLeaf.der)),
			)
		})
		if _, err := testParty().VerifyRegistration(cred, c); !errors.Is(err, ErrInvalid) {
			t.Fatalf("oversized RSA leaf cert: want ErrInvalid, got %v", err)
		}
	})

	t.Run("raw r||s ECDSA rejected for packed and fido-u2f", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		u2fLeaf := newTestLeaf(t, root, testP256(t), nil, nb, na, nil)

		derToRaw := func(t *testing.T, der []byte) []byte {
			t.Helper()
			var rs struct{ R, S *big.Int }
			if _, err := asn1.Unmarshal(der, &rs); err != nil {
				t.Fatal(err)
			}
			raw := make([]byte, 64)
			rs.R.FillBytes(raw[:32])
			rs.S.FillBytes(raw[32:])

			return raw
		}

		// Packed raw r||s rejected.
		credKey := newKey(t, ES256)
		c := testCreation()
		c.Attestation = true
		c.Now = now
		c.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }
		packedRaw := packedCredential(t, credKey, c, testAAGUID, leaf.key, ES256, [][]byte{leaf.der}, func(_, _, sig []byte) []byte {
			return cborMapBytes(
				cborText("alg"), cborInt(ES256),
				cborText("sig"), cborBytes(derToRaw(t, sig)),
				cborText("x5c"), cborArray(cborBytes(leaf.der)),
			)
		})
		if _, err := testParty().VerifyRegistration(packedRaw, c); !errors.Is(err, ErrInvalid) {
			t.Fatalf("packed raw r||s ECDSA: want ErrInvalid, got %v", err)
		}

		// fido-u2f raw r||s rejected.
		u2fKey := newKey(t, ES256)
		u2fKey.flags = flagUserPresent
		cU2F := testCreation()
		cU2F.UserVerification = "preferred"
		cU2F.Attestation = true
		cU2F.Now = now
		cU2F.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }
		u2fRaw := u2fCredential(t, u2fKey, cU2F, nil, u2fLeaf.key.(*ecdsa.PrivateKey), [][]byte{u2fLeaf.der}, func(sig []byte) []byte {
			return derToRaw(t, sig)
		})
		if _, err := testParty().VerifyRegistration(u2fRaw, cU2F); !errors.Is(err, ErrInvalid) {
			t.Fatalf("fido-u2f raw r||s ECDSA: want ErrInvalid, got %v", err)
		}
	})

	t.Run("64-byte ASN.1 DER ECDSA signature accepted", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		credKey := newKey(t, ES256)
		c := testCreation()
		c.Attestation = true
		c.Now = now
		c.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }

		// Build authData and clientDataJSON first so we know the exact hash z.
		clientData, _ := json.Marshal(map[string]any{
			"type": "webauthn.create", "challenge": c.Challenge, "origin": testOrigin, "crossOrigin": false,
		})
		rpHash := sha256.Sum256([]byte(c.RPID))
		authData := slices.Concat(
			rpHash[:],
			[]byte{credKey.flags | flagAttested},
			binary.BigEndian.AppendUint32(nil, 0),
			testAAGUID,
			binary.BigEndian.AppendUint16(nil, uint16(len(credKey.id))),
			credKey.id,
			credKey.cose(t),
		)
		clientHash := sha256.Sum256(clientData)
		signed := slices.Concat(authData, clientHash[:])
		digest := sha256.Sum256(signed)
		z := new(big.Int).SetBytes(digest[:])

		// Construct a valid P-256 keypair and (r, s) whose DER encoding is
		// exactly 64 bytes (6 overhead + 32-byte r + 26-byte s = 64):
		// pick random k with 32-byte positive DER r, fix 26-byte s, and solve
		// for private key d = (k*s - z) * r^-1 mod n.
		n := elliptic.P256().Params().N
		s := new(big.Int).SetBit(big.NewInt(1), 200, 1) // 26 DER bytes (high byte 0x01)
		var attPub *ecdsa.PublicKey
		var der64 []byte
		for range 1000 {
			ephem := testP256(t)
			k := ephem.D
			r := new(big.Int).Mod(ephem.X, n)
			if r.Sign() == 0 || r.BitLen() < 249 || r.BitLen() > 255 {
				continue
			}
			rInv := new(big.Int).ModInverse(r, n)
			if rInv == nil {
				continue
			}
			d := new(big.Int).Mul(k, s)
			d.Sub(d, z)
			d.Mul(d, rInv)
			d.Mod(d, n)
			if d.Sign() == 0 {
				continue
			}
			dBytes := make([]byte, 32)
			d.FillBytes(dBytes)
			ecdhKey, err := ecdh.P256().NewPrivateKey(dBytes)
			if err != nil {
				continue
			}
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), ecdhKey.PublicKey().Bytes())
			if err != nil {
				continue
			}
			encoded, err := asn1.Marshal(struct{ R, S *big.Int }{R: r, S: s})
			if err != nil || len(encoded) != 64 {
				continue
			}
			attPub = pub
			der64 = encoded
			break
		}
		if attPub == nil || len(der64) != 64 {
			t.Fatal("failed to construct 64-byte DER ECDSA signature")
		}

		val, err := asn1.Marshal(testAAGUID)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			Subject: pkix.Name{
				Country:            []string{"US"},
				Organization:       []string{"Keyring Test"},
				OrganizationalUnit: []string{"Authenticator Attestation"},
				CommonName:         "64-Byte DER Leaf",
			},
			NotBefore:             nb,
			NotAfter:              na,
			BasicConstraintsValid: true,
			IsCA:                  false,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtraExtensions:       []pkix.Extension{{Id: oidFidoAAGUID, Value: val}},
		}
		leaf := makeCert(t, leafTmpl, root.cert, attPub, root.key)

		obj := cborMapBytes(
			cborText("fmt"), cborText("packed"),
			cborText("attStmt"), cborMapBytes(
				cborText("alg"), cborInt(ES256),
				cborText("sig"), cborBytes(der64),
				cborText("x5c"), cborArray(cborBytes(leaf.der)),
			),
			cborText("authData"), cborBytes(authData),
		)
		cred := map[string]any{
			"id": Encode(credKey.id), "rawId": Encode(credKey.id), "type": "public-key",
			"response": map[string]any{
				"clientDataJSON":    Encode(clientData),
				"attestationObject": Encode(obj),
				"transports":        []any{"usb"},
			},
		}
		if _, err := testParty().VerifyRegistration(cred, c); err != nil {
			t.Fatalf("valid 64-byte DER ECDSA signature was rejected: %v", err)
		}
	})

	t.Run("RSA-PSS with non-hash salt length rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		leaf := newTestLeaf(t, root, rsaKey, testAAGUID, nb, na, nil)
		credKey := newKey(t, ES256)
		c := testCreation()
		c.Attestation = true
		c.Now = now
		c.Roots = func(string) ([]string, error) { return []string{FormatPEM(root.der)}, nil }

		cred := packedCredential(t, credKey, c, testAAGUID, nil, cosePS256, [][]byte{leaf.der}, func(authData, clientData, _ []byte) []byte {
			ch := sha256.Sum256(clientData)
			h := sha256.Sum256(slices.Concat(authData, ch[:]))
			// SaltLength: 16 != SHA-256 hash length (32).
			badSig, err := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: 16})
			if err != nil {
				t.Fatal(err)
			}

			return cborMapBytes(
				cborText("alg"), cborInt(cosePS256),
				cborText("sig"), cborBytes(badSig),
				cborText("x5c"), cborArray(cborBytes(leaf.der)),
			)
		})
		if _, err := testParty().VerifyRegistration(cred, c); !errors.Is(err, ErrInvalid) {
			t.Fatalf("RSA-PSS non-hash salt: want ErrInvalid, got %v", err)
		}
	})

	t.Run("multiple roots with same subject DN: weak 1024-bit RSA + strong P-256", func(t *testing.T) {
		t.Parallel()
		weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		weakRoot := newTestRoot(t, weakKey, nb, na, nil)
		strongRoot := newTestRoot(t, testP256(t), nb, na, nil)

		strongLeaf := newTestLeaf(t, strongRoot, testP256(t), testAAGUID, nb, na, nil)
		weakLeaf := newTestLeaf(t, weakRoot, testP256(t), testAAGUID, nb, na, nil)

		bothRoots := []string{FormatPEM(weakRoot.der), FormatPEM(strongRoot.der)}
		// Leaf signed by strong root passes even when weak root with same DN comes first.
		if err := verify(t, strongLeaf, [][]byte{strongLeaf.der}, bothRoots, testAAGUID); err != nil {
			t.Fatalf("strong leaf with colliding weak root should pass: %v", err)
		}
		// Leaf signed by weak 1024-bit root is still rejected.
		if err := verify(t, weakLeaf, [][]byte{weakLeaf.der}, bothRoots, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("weak leaf with colliding strong root: want ErrInvalid, got %v", err)
		}
	})

	t.Run("ASN.1 PrintableString vs UTF8String DN mismatch rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, func(c *x509.Certificate) {
			c.Subject = pkix.Name{CommonName: "Exact DN Root"}
		})
		// Build a RawSubject with the same CN string encoded as UTF8String instead
		// of PrintableString (Go defaults ASCII CN to PrintableString).
		utf8DN, err := asn1.Marshal(pkix.RDNSequence{
			{{
				Type:  asn1.ObjectIdentifier{2, 5, 4, 3},
				Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("Exact DN Root")},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if string(utf8DN) == string(root.cert.RawSubject) {
			t.Fatal("expected UTF8String DN to differ from PrintableString RawSubject")
		}
		fakeParent := *root.cert
		fakeParent.RawSubject = utf8DN
		leaf := newTestLeaf(t, testCA{cert: &fakeParent, key: root.key}, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ASN.1 DN encoding mismatch: want ErrInvalid, got %v", err)
		}
	})

	t.Run("Ed25519 X.509 issuer chain accepted", func(t *testing.T) {
		t.Parallel()
		_, rootKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, interKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		root := newTestRoot(t, rootKey, nb, na, nil)
		inter := newTestIntermediate(t, root, interKey, nb, na, nil)
		leaf := newTestLeaf(t, inter, testP256(t), testAAGUID, nb, na, nil)
		if err := verify(t, leaf, [][]byte{leaf.der, inter.der}, []string{FormatPEM(root.der)}, testAAGUID); err != nil {
			t.Fatalf("Ed25519 X.509 issuer chain failed: %v", err)
		}
	})

	t.Run("SHA-1 and MD5 RSA issuer signatures rejected", func(t *testing.T) {
		t.Parallel()
		rsaRootKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		root := newTestRoot(t, rsaRootKey, nb, na, nil)

		// SHA-1 RSA issuer rejected.
		sha1Leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.SignatureAlgorithm = x509.SHA1WithRSA
		})
		if err := verify(t, sha1Leaf, [][]byte{sha1Leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("SHA1WithRSA issuer: want ErrInvalid, got %v", err)
		}

		// MD5 RSA issuer rejected: rewrite a valid leaf's TBSCertificate
		// signature OID from sha256WithRSAEncryption (..11) to
		// md5WithRSAEncryption (..4) — same byte length — and sign with MD5.
		baseLeaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, nil)
		var parsed rawCertificate
		if _, err := asn1.Unmarshal(baseLeaf.der, &parsed); err != nil {
			t.Fatal(err)
		}
		sha256OIDBytes, err := asn1.Marshal(oidSHA256WithRSA)
		if err != nil {
			t.Fatal(err)
		}
		md5OID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}
		md5OIDBytes, err := asn1.Marshal(md5OID)
		if err != nil {
			t.Fatal(err)
		}
		tbsFull := bytes.Replace(parsed.TBSCertificate.FullBytes, sha256OIDBytes, md5OIDBytes, 1)
		if bytes.Equal(tbsFull, parsed.TBSCertificate.FullBytes) {
			t.Fatal("failed to patch TBSCertificate signature OID to MD5")
		}
		md5Alg := pkix.AlgorithmIdentifier{
			Algorithm:  md5OID,
			Parameters: asn1.NullRawValue,
		}
		sum := md5.Sum(tbsFull)
		md5Sig, err := rsa.SignPKCS1v15(rand.Reader, rsaRootKey, crypto.MD5, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		md5DER, err := asn1.Marshal(rawCertificate{
			TBSCertificate:     asn1.RawValue{FullBytes: tbsFull},
			SignatureAlgorithm: md5Alg,
			SignatureValue:     asn1.BitString{Bytes: md5Sig, BitLength: len(md5Sig) * 8},
		})
		if err != nil {
			t.Fatal(err)
		}
		md5Cert, err := x509.ParseCertificate(md5DER)
		if err != nil {
			t.Fatal(err)
		}
		md5Leaf := testCA{cert: md5Cert, der: md5DER, key: baseLeaf.key}
		if err := verify(t, md5Leaf, [][]byte{md5Leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("MD5WithRSA issuer: want ErrInvalid, got %v", err)
		}
	})

	t.Run("expired leaf-as-own-root rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		expiredLeaf := newTestLeaf(t, root, testP256(t), testAAGUID, now.Add(-48*time.Hour), now.Add(-time.Hour), nil)
		if err := verify(t, expiredLeaf, [][]byte{expiredLeaf.der}, []string{FormatPEM(expiredLeaf.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expired leaf-as-own-root: want ErrInvalid, got %v", err)
		}
	})

	t.Run("leaf-as-own-root with critical ExtKeyUsage rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		ekuVal, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
		if err != nil {
			t.Fatal(err)
		}
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
				Id:       oidExtKeyUsage,
				Critical: true,
				Value:    ekuVal,
			})
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(leaf.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("critical EKU leaf-as-own-root: want ErrInvalid, got %v", err)
		}
	})

	t.Run("whitespace-only CommonName on packed leaf rejected", func(t *testing.T) {
		t.Parallel()
		root := newTestRoot(t, testP256(t), nb, na, nil)
		leaf := newTestLeaf(t, root, testP256(t), testAAGUID, nb, na, func(c *x509.Certificate) {
			c.Subject.CommonName = "   "
		})
		if err := verify(t, leaf, [][]byte{leaf.der}, []string{FormatPEM(root.der)}, testAAGUID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("whitespace CommonName packed leaf: want ErrInvalid, got %v", err)
		}
	})
}
