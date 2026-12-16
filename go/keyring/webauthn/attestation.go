package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"keyringauth.com/go/internal/edpoint"
)

// Attestation verification for "packed" and "fido-u2f" statements, matching
// the PHP package's Attestation / Ceremonies and the Rust crate's hardened
// X.509 path validation: SHA-2 / Ed25519 signatures only (Ed448 is unavailable
// in Go's standard library), RSA >= 2048 bits on issuer certificates, exact
// issuer matching, valid-at-clock checks, and format-specific checks (packed
// certificate requirements & AAGUID extension, fido-u2f flags & zero AAGUID).

const (
	// longestChain is the most certificates a maker's attestation chain may
	// carry, as the PHP package's Attestation::LONGEST_CHAIN.
	longestChain = 6

	// hardenedRSABits is the shortest RSA key an issuer certificate in an
	// attestation chain may have, as the PHP package's
	// PathValidationConfig::HARDENED_MINIMUM_RSA_KEY_SIZE.
	hardenedRSABits = 2048

	// Additional COSE signature algorithms used by attestation certificates
	// in "packed" statements (RFC 8152 / RFC 8812).
	coseES384 int64 = -35
	coseES512 int64 = -36
	cosePS256 int64 = -37
	cosePS384 int64 = -38
	cosePS512 int64 = -39
	coseRS384 int64 = -258
	coseRS512 int64 = -259
	// coseRS1 is RSASSA-PKCS1-v1_5 with SHA-1, always refused.
	coseRS1 int64 = -65535
)

// ErrAttestationRoot is returned when a configured attestation root
// certificate cannot be read or none is configured. Callers report it while
// refusing the registration.
var ErrAttestationRoot = errors.New("webauthn: invalid or missing attestation root certificate")

var (
	// oidFidoAAGUID is FIDO's id-fido-gen-ce-aaguid extension (1.3.6.1.4.1.45724.1.1.4).
	oidFidoAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

	// Standard X.509 v3 extension OIDs enforced or rejected during hardened
	// chain validation.
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidNameConstraints  = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// Signature algorithm OIDs allowed on certificates in an attestation chain:
// RSA PKCS#1 v1.5 and ECDSA over SHA-224 to SHA-512, and Ed25519 (Ed448 is
// unavailable in Go's standard library). Never SHA-1, MD5, or RSASSA-PSS.
var (
	oidSHA224WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 14}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSAWithSHA224 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidEd25519         = asn1.ObjectIdentifier{1, 3, 101, 112}
)

var hardenedSignatureOIDs = []asn1.ObjectIdentifier{
	oidSHA224WithRSA,
	oidSHA256WithRSA,
	oidSHA384WithRSA,
	oidSHA512WithRSA,
	oidECDSAWithSHA224,
	oidECDSAWithSHA256,
	oidECDSAWithSHA384,
	oidECDSAWithSHA512,
	oidEd25519,
}

// ParseRootCertificates reads one or more X.509 certificates from PEM text
// (one or several CERTIFICATE blocks) or bare standard base64 DER (as FIDO
// metadata statements list in attestationRootCertificates). Any unreadable
// block or non-certificate input returns an error wrapping ErrAttestationRoot.
func ParseRootCertificates(raw string) ([]*x509.Certificate, error) {
	if strings.Contains(raw, "-----BEGIN") {
		var certs []*x509.Certificate
		rest := []byte(raw)
		for {
			block, next := pem.Decode(rest)
			if block == nil {
				if bytes.Contains(rest, []byte("-----BEGIN")) {
					return nil, fmt.Errorf("%w: malformed PEM block", ErrAttestationRoot)
				}
				break
			}
			rest = next
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrAttestationRoot, err)
			}
			certs = append(certs, cert)
		}
		if len(certs) == 0 {
			return nil, fmt.Errorf("%w: no PEM certificate block found", ErrAttestationRoot)
		}

		return certs, nil
	}

	compact := strings.Join(strings.Fields(raw), "")
	if compact == "" {
		return nil, fmt.Errorf("%w: empty certificate", ErrAttestationRoot)
	}
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil || len(der) == 0 {
		return nil, fmt.Errorf("%w: not a PEM certificate or base64 DER", ErrAttestationRoot)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestationRoot, err)
	}

	return []*x509.Certificate{cert}, nil
}

// FormatPEM encodes a DER certificate as a standard PEM CERTIFICATE block.
func FormatPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// FormatAAGUID formats a 16-byte AAGUID as a lowercase RFC 4122 UUID.
func FormatAAGUID(raw []byte) string {
	if len(raw) != 16 {
		return "00000000-0000-0000-0000-000000000000"
	}
	encoded := hex.EncodeToString(raw)

	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

// verifyAttestation checks a "packed" or "fido-u2f" attestation statement,
// its model AAGUID allowlist, its statement signature, and its X.509 chain
// against the trusted roots returned by options.Roots.
func verifyAttestation(format string, stmt cborMap, authData authenticatorData, clientDataJSON []byte, credKey PublicKey, options Creation) (string, []string, error) {
	if format != "packed" && format != "fido-u2f" {
		return "", nil, ErrInvalid
	}

	aaguid := FormatAAGUID(authData.attested.aaguid)
	if options.AAGUIDs != nil && !slices.ContainsFunc(options.AAGUIDs, func(allowed string) bool {
		return strings.EqualFold(allowed, aaguid)
	}) {
		return "", nil, ErrInvalid
	}

	rawX5C, hasX5C := stmt.text("x5c")
	x5cList, isList := rawX5C.([]any)
	if !hasX5C || !isList || len(x5cList) == 0 || len(x5cList) > longestChain {
		return "", nil, ErrInvalid
	}

	rawSig, hasSig := stmt.text("sig")
	sig, sigOK := rawSig.([]byte)
	if !hasSig || !sigOK || len(sig) == 0 {
		return "", nil, ErrInvalid
	}

	certs := make([]*x509.Certificate, 0, len(x5cList))
	for _, entry := range x5cList {
		der, ok := entry.([]byte)
		if !ok || len(der) == 0 {
			return "", nil, ErrInvalid
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return "", nil, ErrInvalid
		}
		if rsaPub, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsaPub.N.BitLen() > LongestRSAKey {
			return "", nil, ErrInvalid
		}
		certs = append(certs, cert)
	}

	var (
		packedAlg int64
		u2fAttPub *ecdsa.PublicKey
		u2fPub    []byte
	)
	switch format {
	case "packed":
		if _, hasECDAA := stmt.text("ecdaaKeyId"); hasECDAA {
			return "", nil, ErrInvalid
		}
		rawAlg, hasAlg := stmt.text("alg")
		alg, algOK := rawAlg.(int64)
		if !hasAlg || !algOK || alg == coseRS1 {
			return "", nil, ErrInvalid
		}
		if !validPackedLeaf(certs[0], authData.attested.aaguid) {
			return "", nil, ErrInvalid
		}
		packedAlg = alg

	case "fido-u2f":
		// WebAuthn Level 3 §8.6: x5c has exactly one element.
		if len(certs) != 1 {
			return "", nil, ErrInvalid
		}
		// A fido-u2f statement signs neither the flags nor the AAGUID; a U2F
		// key sets none of UV/BE/BS and always reports an all-zero AAGUID.
		if authData.flags&(flagUserVerified|flagBackupEligible|flagBackedUp) != 0 {
			return "", nil, ErrInvalid
		}
		if !isZeroBytes(authData.attested.aaguid) {
			return "", nil, ErrInvalid
		}
		attPub, ok := certs[0].PublicKey.(*ecdsa.PublicKey)
		if !ok || attPub.Curve != elliptic.P256() {
			return "", nil, ErrInvalid
		}
		if credKey.Algorithm != ES256 {
			return "", nil, ErrInvalid
		}
		credEC, ok := credKey.key.(*ecdsa.PublicKey)
		if !ok || credEC.Curve != elliptic.P256() {
			return "", nil, ErrInvalid
		}
		pubBytes, err := credEC.Bytes()
		if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
			return "", nil, ErrInvalid
		}
		u2fAttPub, u2fPub = attPub, pubBytes
	}

	if options.Roots == nil {
		return "", nil, fmt.Errorf("%w: no attestation roots provider configured", ErrAttestationRoot)
	}
	rawRoots, err := options.Roots(aaguid)
	if err != nil {
		return "", nil, err
	}
	var roots []*x509.Certificate
	for _, rawRoot := range rawRoots {
		parsed, err := ParseRootCertificates(rawRoot)
		if err != nil {
			return "", nil, err
		}
		roots = append(roots, parsed...)
	}
	if len(roots) == 0 {
		return "", nil, ErrInvalid
	}

	now := options.Now
	if now.IsZero() {
		now = time.Now()
	}
	if !verifyChain(certs, roots, now) {
		return "", nil, ErrInvalid
	}

	switch format {
	case "packed":
		clientHash := sha256.Sum256(clientDataJSON)
		signed := slices.Concat(authData.raw, clientHash[:])
		if !verifyStatementSignature(certs[0].PublicKey, packedAlg, signed, sig) {
			return "", nil, ErrInvalid
		}

	case "fido-u2f":
		clientHash := sha256.Sum256(clientDataJSON)
		u2fData := slices.Concat([]byte{0x00}, authData.rpIDHash, clientHash[:], authData.attested.id, u2fPub)
		if !verifyECDSASignature(u2fAttPub, crypto.SHA256, u2fData, sig) {
			return "", nil, ErrInvalid
		}
	}

	trustPath := make([]string, len(certs))
	for i, cert := range certs {
		trustPath[i] = FormatPEM(cert.Raw)
	}

	return "basic", trustPath, nil
}

// validPackedLeaf checks the WebAuthn Level 3 §8.2.1 requirements on a
// "packed" attestation certificate: v3, non-empty C/O/CN, OU="Authenticator
// Attestation", BasicConstraints with CA:FALSE, and matching non-critical
// id-fido-gen-ce-aaguid extension when present.
func validPackedLeaf(cert *x509.Certificate, aaguid []byte) bool {
	if cert.Version != 3 {
		return false
	}
	if !hasNonEmpty(cert.Subject.Country) ||
		!hasNonEmpty(cert.Subject.Organization) ||
		!slices.Contains(cert.Subject.OrganizationalUnit, "Authenticator Attestation") ||
		strings.TrimSpace(cert.Subject.CommonName) == "" {
		return false
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		return false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidFidoAAGUID) {
			continue
		}
		if ext.Critical {
			return false
		}
		var extAAGUID []byte
		rest, err := asn1.Unmarshal(ext.Value, &extAAGUID)
		if err != nil || len(rest) != 0 || len(extAAGUID) != 16 {
			return false
		}
		if subtle.ConstantTimeCompare(extAAGUID, aaguid) != 1 {
			return false
		}
	}

	return true
}

func hasNonEmpty(values []string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}

	return false
}

func isZeroBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	var acc byte
	for _, v := range b {
		acc |= v
	}

	return acc == 0
}

// verifyChain reports whether certs (leaf first) chains to one of roots at
// now under hardened path validation.
func verifyChain(certs, roots []*x509.Certificate, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false
	}
	if hasUnsupportedCriticalExtension(leaf) {
		return false
	}
	if hasExtension(leaf, oidKeyUsage) && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	if rsaPub, ok := leaf.PublicKey.(*rsa.PublicKey); ok && rsaPub.N.BitLen() > LongestRSAKey {
		return false
	}

	// FIDO metadata lists some models' own attestation certificate as the
	// root. Validity, critical extensions, and leaf KeyUsage are still enforced
	// above.
	if len(certs) == 1 {
		for _, root := range roots {
			if subtle.ConstantTimeCompare(leaf.Raw, root.Raw) == 1 {
				return true
			}
		}
	}

	for _, root := range roots {
		if chainsToRoot(certs, root, now) {
			return true
		}
	}

	return false
}

// hasUnsupportedCriticalExtension reports whether cert marks any extension
// critical other than the ones chainsToRoot enforces (BasicConstraints and
// KeyUsage). Checking cert.Extensions directly avoids Go's x509 parser silently
// swallowing critical NameConstraints, ExtKeyUsage, PolicyConstraints,
// InhibitAnyPolicy, PolicyMappings, CertificatePolicies, or SubjectAltName.
func hasUnsupportedCriticalExtension(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if !ext.Critical {
			continue
		}
		if ext.Id.Equal(oidBasicConstraints) || ext.Id.Equal(oidKeyUsage) {
			continue
		}

		return true
	}

	return false
}

func hasExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return true
		}
	}

	return false
}

// chainsToRoot checks certs -> ... -> root at now with hardened rules:
// valid-at-clock on every certificate in the path, no critical extensions on
// sent certificates outside BasicConstraints and KeyUsage, no NameConstraints
// or ExtKeyUsage on CA/intermediate certs, exact ASN.1 raw issuer/subject
// matching, CA basic constraints and keyCertSign usage on issuers (and
// digitalSignature on leaves when KeyUsage is present), pathLenConstraint
// enforcement, RSA 2048..LongestRSAKey bits on issuer certificates, allowed
// SHA-2 / Ed25519 certificate signature algorithms only, and top-down
// signature verification from the trusted root.
func chainsToRoot(certs []*x509.Certificate, root *x509.Certificate, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}
	sent := certs
	// If the authenticator appended the root itself to x5c, trim the duplicate
	// trust anchor so path length checks see the real intermediates only.
	if len(sent) > 1 && subtle.ConstantTimeCompare(sent[len(sent)-1].Raw, root.Raw) == 1 {
		sent = sent[:len(sent)-1]
	}

	if now.Before(root.NotBefore) || now.After(root.NotAfter) {
		return false
	}
	for _, cert := range sent {
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return false
		}
		if hasUnsupportedCriticalExtension(cert) {
			return false
		}
		if rsaPub, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
	}
	if hasExtension(sent[0], oidKeyUsage) && sent[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}

	path := make([]*x509.Certificate, 0, len(sent)+1)
	path = append(path, sent...)
	path = append(path, root)

	sigOIDs := make([]asn1.ObjectIdentifier, len(path)-1)
	for i := 0; i < len(path)-1; i++ {
		child, parent := path[i], path[i+1]
		isIntermediate := i < len(path)-2

		// Exact issuer matching on raw ASN.1 DER Distinguished Names.
		if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
			return false
		}

		// Intermediates must assert CA:TRUE; a trust anchor with BasicConstraints
		// must not assert CA:FALSE.
		if isIntermediate {
			if !parent.BasicConstraintsValid || !parent.IsCA {
				return false
			}
		} else if parent.BasicConstraintsValid && !parent.IsCA {
			return false
		}

		// When KeyUsage is present on an issuer, keyCertSign must be set (even
		// if the bitstring has no other recognized bits).
		if hasExtension(parent, oidKeyUsage) && parent.KeyUsage&x509.KeyUsageCertSign == 0 {
			return false
		}

		// Reject CA/intermediate certs carrying NameConstraints or ExtKeyUsage
		// (even non-critical) so restricted intermediates cannot issue outside
		// their limits.
		if hasExtension(parent, oidNameConstraints) || hasExtension(parent, oidExtKeyUsage) {
			return false
		}

		// PathLenConstraint limits the number of intermediate CA certificates
		// between parent and the end-entity leaf (i intermediates sit below
		// parent: 0 when parent signs the leaf directly).
		if (parent.MaxPathLenZero || parent.MaxPathLen > 0) && i > parent.MaxPathLen {
			return false
		}

		// Issuer RSA keys must be at least 2048 bits and within LongestRSAKey.
		if rsaPub, ok := parent.PublicKey.(*rsa.PublicKey); ok && (rsaPub.N.BitLen() < hardenedRSABits || rsaPub.N.BitLen() > LongestRSAKey) {
			return false
		}

		sigOID, ok := certificateSignatureOID(child.Raw)
		if !ok || !isHardenedSignatureOID(sigOID) {
			return false
		}
		sigOIDs[i] = sigOID
	}

	// Verify certificate signatures top-down from the trusted root.
	for i := len(path) - 2; i >= 0; i-- {
		if !verifyX509Signature(path[i+1].PublicKey, sigOIDs[i], path[i].RawTBSCertificate, path[i].Signature) {
			return false
		}
	}

	return true
}

type rawCertificate struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func certificateSignatureOID(der []byte) (asn1.ObjectIdentifier, bool) {
	var parsed rawCertificate
	rest, err := asn1.Unmarshal(der, &parsed)
	if err != nil || len(rest) != 0 {
		return nil, false
	}

	return parsed.SignatureAlgorithm.Algorithm, true
}

func isHardenedSignatureOID(oid asn1.ObjectIdentifier) bool {
	for _, allowed := range hardenedSignatureOIDs {
		if oid.Equal(allowed) {
			return true
		}
	}

	return false
}

func verifyX509Signature(pub crypto.PublicKey, sigOID asn1.ObjectIdentifier, tbs, sig []byte) bool {
	switch {
	case sigOID.Equal(oidSHA224WithRSA):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha256.Sum224(tbs)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA224, sum[:], sig) == nil
	case sigOID.Equal(oidSHA256WithRSA):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha256.Sum256(tbs)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig) == nil
	case sigOID.Equal(oidSHA384WithRSA):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha512.Sum384(tbs)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA384, sum[:], sig) == nil
	case sigOID.Equal(oidSHA512WithRSA):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha512.Sum512(tbs)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA512, sum[:], sig) == nil
	case sigOID.Equal(oidECDSAWithSHA224):
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		sum := sha256.Sum224(tbs)

		return ecdsa.VerifyASN1(ecPub, sum[:], sig)
	case sigOID.Equal(oidECDSAWithSHA256):
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		sum := sha256.Sum256(tbs)

		return ecdsa.VerifyASN1(ecPub, sum[:], sig)
	case sigOID.Equal(oidECDSAWithSHA384):
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		sum := sha512.Sum384(tbs)

		return ecdsa.VerifyASN1(ecPub, sum[:], sig)
	case sigOID.Equal(oidECDSAWithSHA512):
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		sum := sha512.Sum512(tbs)

		return ecdsa.VerifyASN1(ecPub, sum[:], sig)
	case sigOID.Equal(oidEd25519):
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize || edpoint.HasSmallOrder(sig[:32]) ||
			!edpoint.IsCanonical(edPub) || edpoint.HasSmallOrder(edPub) {
			return false
		}

		return ed25519.Verify(edPub, tbs, sig)
	}

	return false
}

// verifyStatementSignature checks a "packed" attestation statement signature
// made with the attestation certificate's public key and the statement's COSE
// alg. RS1 (SHA-1) is never accepted.
func verifyStatementSignature(pub crypto.PublicKey, alg int64, data, sig []byte) bool {
	switch alg {
	case ES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return false
		}

		return verifyECDSASignature(ecPub, crypto.SHA256, data, sig)
	case coseES384:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P384() {
			return false
		}

		return verifyECDSASignature(ecPub, crypto.SHA384, data, sig)
	case coseES512:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P521() {
			return false
		}

		return verifyECDSASignature(ecPub, crypto.SHA512, data, sig)
	case EdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize || edpoint.HasSmallOrder(sig[:32]) ||
			!edpoint.IsCanonical(edPub) || edpoint.HasSmallOrder(edPub) {
			return false
		}

		return ed25519.Verify(edPub, data, sig)
	case RS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha256.Sum256(data)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig) == nil
	case coseRS384:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha512.Sum384(data)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA384, sum[:], sig) == nil
	case coseRS512:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha512.Sum512(data)

		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA512, sum[:], sig) == nil
	case cosePS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha256.Sum256(data)

		return rsa.VerifyPSS(rsaPub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case cosePS384:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha512.Sum384(data)

		return rsa.VerifyPSS(rsaPub, crypto.SHA384, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case cosePS512:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub.N == nil || rsaPub.N.BitLen() > LongestRSAKey {
			return false
		}
		sum := sha512.Sum512(data)

		return rsa.VerifyPSS(rsaPub, crypto.SHA512, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}

	return false
}

func verifyECDSASignature(pub *ecdsa.PublicKey, hash crypto.Hash, data, sig []byte) bool {
	var digest []byte
	switch hash {
	case crypto.SHA256:
		sum := sha256.Sum256(data)
		digest = sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(data)
		digest = sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512(data)
		digest = sum[:]
	default:
		return false
	}

	return ecdsa.VerifyASN1(pub, digest, sig)
}
