package keyringtest

import (
	"cmp"
	"context"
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
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/webauthn"
)

// VirtualAuthenticator is a software WebAuthn authenticator for tests, as
// the PHP package's VirtualAuthenticator. It answers the options Keyring
// gives the browser with real, signed responses, so the whole ceremony is
// exercised without a browser or a hardware key:
//
//	key := keyringtest.NewVirtualAuthenticator()
//	credential := key.Register(t, res.JSON[...]().Enrollment.Options)
//	answer := key.Assert(t, loginOptions)
//
// By default it registers with a "none" attestation. Use [VirtualManufacturer]
// (or [VirtualAuthenticator.AttestedBy]) for "packed" or "fido-u2f"
// attestation chaining to a test root, or [VirtualAuthenticator.SelfAttested]
// for self-attested "packed" statements.
type VirtualAuthenticator struct {
	// Origin is where it says it is. Empty, it's the application's first
	// WebAuthn origin once [VirtualAuthenticator.AddTo] adds it there
	// (APP_URL's, unless [keyring.Config].WebAuthn.Origins lists others),
	// as the PHP package's, and http://localhost before then.
	Origin string
	// UserVerification is whether it says it verified the user.
	UserVerification bool
	// Algorithm is what it signs with: ES256, EdDSA, RS256, ML-DSA-44,
	// ML-DSA-65 or ML-DSA-87.
	Algorithm string
	// Synced makes it a passkey that syncs between devices: backup
	// eligible, and backed up unless NotBackedUp.
	Synced      bool
	NotBackedUp bool
	// Counts is whether it counts its signatures. Passkeys that sync
	// mostly don't: their count stays at zero, so it can't tell an answer
	// sent twice.
	Counts bool
	// CorruptSignature has its next answers signed wrongly, for a check
	// that's faked.
	CorruptSignature bool
	// Transports are the ways it says the browser can reach it.
	Transports []string
	// AAGUID is the 16-byte authenticator model identifier embedded in
	// attested credential data during registration.
	AAGUID [16]byte

	id              []byte
	appOrigin       string
	key             crypto.Signer
	counter         uint32
	userHandle      []byte
	attestationMode string
	maker           *VirtualManufacturer
}

// NewVirtualAuthenticator is a P-256 passkey that verifies the user and
// counts its signatures.
func NewVirtualAuthenticator() *VirtualAuthenticator {
	return newVirtual("ES256", 0)
}

// NewEdDSAVirtualAuthenticator is a key that signs with Ed25519.
func NewEdDSAVirtualAuthenticator() *VirtualAuthenticator {
	return newVirtual("EdDSA", 0)
}

// NewRSAVirtualAuthenticator is a key that signs with RS256, as Windows
// Hello does where it has nothing else, bits long (2048 when it's 0).
// Keyring only takes one where [keyring.Config].WebAuthn.Algorithms lists
// RS256.
func NewRSAVirtualAuthenticator(bits int) *VirtualAuthenticator {
	return newVirtual("RS256", bits)
}

// NewMLDSAVirtualAuthenticator is a post-quantum key that signs with
// ML-DSA (FIPS 204) at level 44, 65 or 87: ML-DSA-44, ML-DSA-65 or
// ML-DSA-87. Keyring only takes one where [keyring.Config].WebAuthn.Algorithms
// lists that level. It panics in a build against the FIPS 140-3 Go
// Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0, or certified, which
// selects it as of Go 1.27), which has no ML-DSA.
func NewMLDSAVirtualAuthenticator(level int) *VirtualAuthenticator {
	if level != 44 && level != 65 && level != 87 {
		panic(fmt.Sprintf("keyringtest: ML-DSA has levels 44, 65 and 87, not %d", level))
	}

	return newVirtual(fmt.Sprintf("ML-DSA-%d", level), 0)
}

func newVirtual(algorithm string, bits int) *VirtualAuthenticator {
	id := make([]byte, 32)
	_, _ = rand.Read(id)

	var key crypto.Signer
	var err error
	switch algorithm {
	case "EdDSA":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "RS256":
		if bits == 0 {
			bits = 2048
		}
		key, err = rsa.GenerateKey(rand.Reader, bits)
	case "ML-DSA-44":
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		panic(err)
	}

	return &VirtualAuthenticator{UserVerification: true, Algorithm: algorithm, Counts: true, Transports: []string{"usb"}, id: id, key: key}
}

// CredentialID is its credential ID, base64url as Keyring keeps it.
func (v *VirtualAuthenticator) CredentialID() string {
	return webauthn.Encode(v.id)
}

// AttestedBy configures v to register with an attestation statement certified
// by maker using format ([AttestationPacked] or [AttestationFidoU2F]).
func (v *VirtualAuthenticator) AttestedBy(maker *VirtualManufacturer, format AttestationFormat) *VirtualAuthenticator {
	v.maker = maker
	v.attestationMode = string(format)

	return v
}

// SelfAttested configures v to register with a self-attested "packed"
// attestation statement (signed by its own credential key, with no x5c).
func (v *VirtualAuthenticator) SelfAttested() *VirtualAuthenticator {
	v.maker = nil
	v.attestationMode = "self"

	return v
}

// WithAAGUID sets v's AAGUID from an RFC 4122 UUID string (or "" for all
// zeros).
func (v *VirtualAuthenticator) WithAAGUID(aaguid string) *VirtualAuthenticator {
	v.AAGUID = parseAAGUID(aaguid)

	return v
}

// Register answers navigator.credentials.create() for these options,
// such as the enrollment options POST /user/authenticators/passkey gives,
// with the JSON PublicKeyCredential.toJSON() gives.
func (v *VirtualAuthenticator) Register(t testing.TB, options map[string]any) map[string]any {
	t.Helper()

	user, _ := options["user"].(map[string]any)
	handle, ok := webauthn.DecodeNoPadding(stringOf(user["id"]))
	if !ok {
		t.Fatalf("keyringtest: the options name no user: %v", options)
	}
	v.userHandle = handle
	rp, _ := options["rp"].(map[string]any)
	rpID := stringOf(rp["id"])
	clientData := v.clientData(t, "webauthn.create", stringOf(options["challenge"]))
	clientHash := sha256.Sum256(clientData)
	authData := v.authenticatorData(rpID, true)

	var fmtName string
	var attStmt []byte
	switch v.attestationMode {
	case "self":
		alg, ok := webauthn.AlgorithmNamed(v.Algorithm)
		if !ok {
			t.Fatalf("keyringtest: unknown algorithm %q", v.Algorithm)
		}
		sig := v.sign(t, slices.Concat(authData, clientHash[:]))
		fmtName = "packed"
		attStmt = cborMap(
			cborText("alg"), cborInt(alg),
			cborText("sig"), cborBytes(sig),
		)
	case string(AttestationPacked):
		if v.maker == nil {
			t.Fatal("keyringtest: packed attestation requires a VirtualManufacturer")
		}
		attKey, chain := v.maker.Certify(v.AAGUID)
		sig := signP256(t, attKey, slices.Concat(authData, clientHash[:]))
		x5c := make([][]byte, len(chain))
		for i, der := range chain {
			x5c[i] = cborBytes(der)
		}
		fmtName = "packed"
		attStmt = cborMap(
			cborText("alg"), cborInt(webauthn.ES256),
			cborText("sig"), cborBytes(sig),
			cborText("x5c"), cborArray(x5c...),
		)
	case string(AttestationFidoU2F):
		if v.maker == nil {
			t.Fatal("keyringtest: fido-u2f attestation requires a VirtualManufacturer")
		}
		ecKey, ok := v.key.(*ecdsa.PrivateKey)
		if !ok {
			t.Fatalf("keyringtest: fido-u2f attestation requires an ES256 key, got %s", v.Algorithm)
		}
		pub, err := ecKey.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		attKey, chain := v.maker.Certify(v.AAGUID)
		rpHash := sha256.Sum256([]byte(rpID))
		signed := slices.Concat([]byte{0x00}, rpHash[:], clientHash[:], v.id, pub)
		sig := signP256(t, attKey, signed)
		x5c := make([][]byte, len(chain))
		for i, der := range chain {
			x5c[i] = cborBytes(der)
		}
		fmtName = "fido-u2f"
		attStmt = cborMap(
			cborText("sig"), cborBytes(sig),
			cborText("x5c"), cborArray(x5c...),
		)
	default:
		fmtName = "none"
		attStmt = cborMap()
	}

	attestation := cborMap(
		cborText("fmt"), cborText(fmtName),
		cborText("attStmt"), attStmt,
		cborText("authData"), cborBytes(authData),
	)

	return map[string]any{
		"id": v.CredentialID(), "rawId": v.CredentialID(), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    webauthn.Encode(clientData),
			"attestationObject": webauthn.Encode(attestation),
			"transports":        slices.Clone(v.Transports),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// Assert answers navigator.credentials.get() for these options, such as
// the ones GET /login/passkey/options gives, or a challenge page's.
func (v *VirtualAuthenticator) Assert(t testing.TB, options map[string]any) map[string]any {
	t.Helper()

	clientData := v.clientData(t, "webauthn.get", stringOf(options["challenge"]))
	authData := v.authenticatorData(stringOf(options["rpId"]), false)
	clientHash := sha256.Sum256(clientData)
	signature := v.sign(t, slices.Concat(authData, clientHash[:]))
	if v.CorruptSignature {
		signature[len(signature)-1] ^= 0xff
	}
	var handle any
	if v.userHandle != nil {
		handle = webauthn.Encode(v.userHandle)
	}

	return map[string]any{
		"id": v.CredentialID(), "rawId": v.CredentialID(), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    webauthn.Encode(clientData),
			"authenticatorData": webauthn.Encode(authData),
			"signature":         webauthn.Encode(signature),
			"userHandle":        handle,
		},
		"clientExtensionResults": map[string]any{},
	}
}

// RewindCounter pretends the key was cloned: its next answer reuses an old
// count.
func (v *VirtualAuthenticator) RewindCounter() *VirtualAuthenticator {
	v.counter = max(v.counter, 2) - 2

	return v
}

// PublicKey is its public key as COSE, as it registers it.
func (v *VirtualAuthenticator) PublicKey() []byte {
	switch public := v.key.Public().(type) {
	case ed25519.PublicKey:
		// kty OKP, alg EdDSA, crv Ed25519, x.
		return cborMap(cborInt(1), cborInt(1), cborInt(3), cborInt(-8), cborInt(-1), cborInt(6), cborInt(-2), cborBytes(public))
	case *rsa.PublicKey:
		// kty RSA, alg RS256, n, e.
		return cborMap(cborInt(1), cborInt(3), cborInt(3), cborInt(-257), cborInt(-1), cborBytes(public.N.Bytes()), cborInt(-2), cborBytes(big.NewInt(int64(public.E)).Bytes()))
	case *ecdsa.PublicKey:
		point, _ := public.Bytes()

		return webauthn.ES256Key(point[1:33], point[33:65])
	case *mldsa.PublicKey:
		// kty AKP, alg ML-DSA-44, -65 or -87, pub.
		algorithm, _ := webauthn.AlgorithmNamed(public.Parameters().String())

		return cborMap(cborInt(1), cborInt(7), cborInt(3), cborInt(algorithm), cborInt(-1), cborBytes(public.Bytes()))
	}

	return nil
}

// AddTo adds the key for user as if they'd registered it as a passkey, through
// k's application, and returns the row: verifying the user if it does, syncing
// if it does. The answers it gives from then on sign in.
func (v *VirtualAuthenticator) AddTo[U auth.Authenticatable](k *Keyring[U], user *U) Authenticator {
	k.t.Helper()

	return v.AddToAs(k, user, "passkey")
}

// AddToAs adds the key for user under factor (such as "passkey",
// "security-key", or a custom WebAuthn key factor) as if they'd registered it
// through k's application, and returns the row. If v is attested by a
// [VirtualManufacturer], its attestation is recorded as "basic".
func (v *VirtualAuthenticator) AddToAs[U auth.Authenticatable](k *Keyring[U], user *U, factor string) Authenticator {
	k.t.Helper()

	ctx := k.client.Context()
	handle, err := k.k.UserHandle(ctx, user)
	if err != nil {
		k.t.Fatal(err)
	}
	v.userHandle = handle
	v.appOrigin = appOrigin(ctx, k.k.Config().WebAuthn.Origins)
	synced := v.Synced
	aaguid := webauthn.FormatAAGUID(v.AAGUID[:])
	record := keyring.PasskeyRecord{
		CredentialID: v.id, PublicKey: v.PublicKey(), UserHandle: handle, Transports: slices.Clone(v.Transports),
		Counter: v.counter, UserVerified: v.UserVerification, BackupEligible: synced, BackedUp: synced && !v.NotBackedUp,
		AAGUID: aaguid,
	}
	var attestation any
	if v.maker != nil && (v.attestationMode == string(AttestationPacked) || v.attestationMode == string(AttestationFidoU2F)) {
		_, chain := v.maker.Certify(v.AAGUID)
		trustPath := make([]string, len(chain))
		for i, der := range chain {
			trustPath[i] = webauthn.FormatPEM(der)
		}
		record.AttestationType = "basic"
		record.TrustPath = trustPath
		attestation = "basic"
	}
	stored, err := record.JSON()
	if err != nil {
		k.t.Fatal(err)
	}
	// In the PHP package's order.
	meta, _ := json.Marshal(struct {
		UserVerified   bool `json:"user_verified"`
		BackupEligible bool `json:"backup_eligible"`
		BackedUp       bool `json:"backed_up"`
	}{record.UserVerified, record.BackupEligible, record.BackedUp})
	transports, _ := json.Marshal(record.Transports)

	name := "Security key"
	if factor == "passkey" {
		name = "Passkey"
	}
	now := date.Now(ctx).UTC().Truncate(time.Second)
	added := Authenticator{ID: strings.ToLower(str.ULID()), Factor: factor, UserID: idOf(user)}
	row := db.Values{
		"id": added.ID, "authenticatable_type": k.k.Config().AuthenticatableType, "authenticatable_id": added.UserID,
		"factor": factor, "name": name, "credential_id": v.CredentialID(), "public_key": stored,
		"sign_count": int64(v.counter), "aaguid": aaguid,
		"transports": string(transports), "meta": string(meta),
		"confirmed_at": now, "created_at": now, "updated_at": now,
	}
	if attestation != nil {
		row["attestation"] = attestation
	}
	if err := db.Table("keyring_authenticators").Insert(ctx, row); err != nil {
		k.t.Fatal(err)
	}

	return added
}

// appOrigin is the first origin the application takes passkey answers
// from, as Keyring works it out: the first of WebAuthn.Origins, else
// APP_URL's.
func appOrigin(ctx context.Context, origins []string) string {
	origin := config.From(ctx).App.URL
	if len(origins) > 0 {
		origin = origins[0]
	}
	if normalized, ok := webauthn.NormalizeOrigin(origin, true); ok {
		return normalized
	}

	return origin
}

// clientData is the client data a browser would sign, for a ceremony of
// this type.
func (v *VirtualAuthenticator) clientData(t testing.TB, kind, challenge string) []byte {
	origin := cmp.Or(v.Origin, v.appOrigin, "http://localhost")
	data, err := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// authenticatorData is what it says it did, for the relying party, with
// the credential it attests to when it's registering.
func (v *VirtualAuthenticator) authenticatorData(rpID string, attested bool) []byte {
	flags := byte(0x01)
	if v.UserVerification {
		flags |= 0x04
	}
	if v.Synced {
		flags |= 0x08
		if !v.NotBackedUp {
			flags |= 0x10
		}
	}
	if attested {
		flags |= 0x40
	}
	count := uint32(0)
	if v.Counts {
		v.counter++
		count = v.counter
	}
	hash := sha256.Sum256([]byte(rpID))
	data := slices.Concat(hash[:], []byte{flags}, binary.BigEndian.AppendUint32(nil, count))
	if attested {
		data = slices.Concat(data, v.AAGUID[:], binary.BigEndian.AppendUint16(nil, uint16(len(v.id))), v.id, v.PublicKey())
	}

	return data
}

// sign signs data with its key: ES256 in ASN.1, as WebAuthn has it, and
// ML-DSA pure, over the data itself, with an empty context.
func (v *VirtualAuthenticator) sign(t testing.TB, data []byte) []byte {
	var signature []byte
	var err error
	switch key := v.key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(key, data)
	case *rsa.PrivateKey:
		sum := sha256.Sum256(data)
		signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(data)
		signature, err = ecdsa.SignASN1(rand.Reader, key, sum[:])
	case *mldsa.PrivateKey:
		signature, err = key.Sign(rand.Reader, data, nil)
	}
	if err != nil {
		t.Fatal(err)
	}

	return signature
}

func signP256(t testing.TB, key *ecdsa.PrivateKey, data []byte) []byte {
	t.Helper()

	sum := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}

	return sig
}

// A little CBOR, as much as an attestation object and a COSE key take.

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

// cborArray is an array of the encoded items given in turn.
func cborArray(items ...[]byte) []byte {
	return slices.Concat(append([][]byte{cborHead(4, uint64(len(items)))}, items...)...)
}

// cborMap is a map of the keys and values given in turn.
func cborMap(items ...[]byte) []byte {
	return slices.Concat(append([][]byte{cborHead(5, uint64(len(items)/2))}, items...)...)
}
