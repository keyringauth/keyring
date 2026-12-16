package keyringtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"keyringauth.com/go/webauthn"
)

// AttestationFormat is the attestation statement format a [VirtualAuthenticator]
// signs when certified by a [VirtualManufacturer].
type AttestationFormat string

const (
	// AttestationPacked produces a "packed" attestation statement with x5c.
	AttestationPacked AttestationFormat = "packed"
	// AttestationFidoU2F produces a "fido-u2f" attestation statement with a
	// single P-256 leaf certificate in x5c.
	AttestationFidoU2F AttestationFormat = "fido-u2f"
)

// ManufacturerOption configures a [VirtualManufacturer].
type ManufacturerOption func(*manufacturerOptions)

type manufacturerOptions struct {
	intermediate bool
	days         int
	hasDays      bool
	issuedAt     *time.Time
}

// WithIntermediate has the [VirtualManufacturer] sign leaf attestation
// certificates with an intermediate CA (CA:TRUE, pathlen:0) rather than
// directly with its root CA, sending [leaf, intermediate] in x5c.
func WithIntermediate() ManufacturerOption {
	return func(o *manufacturerOptions) {
		o.intermediate = true
	}
}

// ValidFor sets how many days the [VirtualManufacturer]'s certificates last.
// Defaults to 3650 days. A negative value produces already-expired
// certificates.
func ValidFor(days int) ManufacturerOption {
	return func(o *manufacturerOptions) {
		o.days = days
		o.hasDays = true
	}
}

// IssuedAt sets the NotBefore timestamp of the [VirtualManufacturer]'s
// certificates. Defaults to an hour before now.
func IssuedAt(at time.Time) ManufacturerOption {
	return func(o *manufacturerOptions) {
		t := at.UTC()
		o.issuedAt = &t
	}
}

// VirtualManufacturer is a maker of security keys for tests, as the PHP
// package's VirtualManufacturer: a throwaway root certificate, and keys whose
// attestation chains to it, so a factor that requires attestation can be
// exercised without hardware:
//
//	maker := keyringtest.NewVirtualManufacturer()
//	cfg.WebAuthn.AttestationRoots = []string{maker.Root}
//	key := maker.Key("2fc0579f-8113-47ea-b116-bb5a8db9202a")
type VirtualManufacturer struct {
	// Root is the PEM-encoded root CA certificate to trust in
	// WebAuthn.AttestationRoots or return from TrustsAuthenticators.
	Root string

	issuerCert    *x509.Certificate
	issuerKey     *ecdsa.PrivateKey
	intermediates [][]byte
	notBefore     time.Time
	notAfter      time.Time
}

// oidFidoAAGUID is id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4).
var oidFidoAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// NewVirtualManufacturer creates a throwaway P-256 attestation CA for tests.
func NewVirtualManufacturer(opts ...ManufacturerOption) *VirtualManufacturer {
	cfg := manufacturerOptions{days: 3650}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	now := time.Now().UTC()
	var notBefore, notAfter time.Time
	switch {
	case cfg.issuedAt != nil:
		notBefore = *cfg.issuedAt
		notAfter = notBefore.Add(time.Duration(cfg.days) * 24 * time.Hour)
	case cfg.hasDays && cfg.days <= 0:
		notAfter = now.Add(time.Duration(cfg.days)*24*time.Hour - time.Hour)
		notBefore = notAfter.Add(-24 * time.Hour)
	default:
		notBefore = now.Add(-time.Hour)
		notAfter = now.Add(time.Duration(cfg.days) * 24 * time.Hour)
	}

	m := &VirtualManufacturer{notBefore: notBefore, notAfter: notAfter}

	rootKey := mustP256Key()
	rootCert, rootDER := m.issueCert("Virtual Root", rootKey, nil, rootKey, true, nil, nil)
	m.Root = webauthn.FormatPEM(rootDER)
	m.issuerCert, m.issuerKey = rootCert, rootKey

	if cfg.intermediate {
		interKey := mustP256Key()
		zero := 0
		interCert, interDER := m.issueCert("Virtual Intermediate", interKey, rootCert, rootKey, true, &zero, nil)
		m.issuerCert, m.issuerKey = interCert, interKey
		m.intermediates = [][]byte{interDER}
	}

	return m
}

// Key returns a device-bound ES256 [VirtualAuthenticator] with this model
// AAGUID (RFC 4122 UUID, or "" for all zeros), attesting with "packed" and
// user verification enabled.
func (m *VirtualManufacturer) Key(aaguid string) *VirtualAuthenticator {
	v := NewVirtualAuthenticator()
	v.AAGUID = parseAAGUID(aaguid)

	return v.AttestedBy(m, AttestationPacked)
}

// U2FKey returns a device-bound ES256 [VirtualAuthenticator] with an all-zero
// AAGUID and user verification off, attesting with "fido-u2f".
func (m *VirtualManufacturer) U2FKey() *VirtualAuthenticator {
	v := NewVirtualAuthenticator()
	v.UserVerification = false
	v.AAGUID = [16]byte{}

	return v.AttestedBy(m, AttestationFidoU2F)
}

// Certify issues a fresh P-256 leaf attestation key and certificate chain
// (DER-encoded, leaf first) for a model with the given raw 16-byte AAGUID.
// Non-zero AAGUIDs are embedded in the id-fido-gen-ce-aaguid extension.
func (m *VirtualManufacturer) Certify(aaguid [16]byte) (*ecdsa.PrivateKey, [][]byte) {
	leafKey := mustP256Key()
	var extra []pkix.Extension
	if aaguid != ([16]byte{}) {
		val, err := asn1.Marshal(aaguid[:])
		if err != nil {
			panic(err)
		}
		extra = append(extra, pkix.Extension{Id: oidFidoAAGUID, Value: val})
	}
	_, leafDER := m.issueCert("Virtual Key", leafKey, m.issuerCert, m.issuerKey, false, nil, extra)
	chain := make([][]byte, 0, 1+len(m.intermediates))
	chain = append(chain, leafDER)
	for _, inter := range m.intermediates {
		chain = append(chain, slices.Clone(inter))
	}

	return leafKey, chain
}

func (m *VirtualManufacturer) issueCert(
	cn string,
	subjectKey *ecdsa.PrivateKey,
	issuerCert *x509.Certificate,
	issuerKey *ecdsa.PrivateKey,
	isCA bool,
	maxPathLen *int,
	extra []pkix.Extension,
) (*x509.Certificate, []byte) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		panic(err)
	}
	serial.Add(serial, big.NewInt(1))

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"Keyring"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         cn,
		},
		NotBefore:             m.notBefore,
		NotAfter:              m.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		ExtraExtensions:       extra,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		if maxPathLen != nil {
			tmpl.MaxPathLen = *maxPathLen
			tmpl.MaxPathLenZero = *maxPathLen == 0
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}

	parent := tmpl
	if issuerCert != nil {
		parent = issuerCert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &subjectKey.PublicKey, issuerKey)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}

	return cert, der
}

func mustP256Key() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	return key
}

func parseAAGUID(s string) [16]byte {
	var out [16]byte
	if s == "" {
		return out
	}
	cleaned := strings.ReplaceAll(s, "-", "")
	if len(cleaned) != 32 {
		panic(fmt.Sprintf("keyringtest: %q is not a UUID AAGUID", s))
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil || len(raw) != 16 {
		panic(fmt.Sprintf("keyringtest: %q is not a UUID AAGUID", s))
	}
	copy(out[:], raw)

	return out
}
