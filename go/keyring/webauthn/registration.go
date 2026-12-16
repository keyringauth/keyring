package webauthn

import (
	"crypto/sha256"
	"crypto/subtle"
	"slices"
	"time"
)

// Registration checks a key's answer to navigator.credentials.create() as
// the PHP package does: with only "none" attestation when Creation.Attestation
// is false, and with "packed" or "fido-u2f" attestation chaining to a trusted
// root when Creation.Attestation is true. Keyring's enrollment keeps the
// options and stores what this returns.

// Creation is what a registration is checked against: the options sent to
// navigator.credentials.create(), as far as webauthn-lib's creation
// ceremony looks at them.
type Creation struct {
	// Challenge is base64url, as the options sent it.
	Challenge string
	// RPID is the options' rp.id.
	RPID string
	// UserVerification is the options' authenticatorSelection
	// userVerification: "required" asks the key to verify the user.
	UserVerification string
	// Algorithms are the options' pubKeyCredParams' algorithms; none takes
	// ES256 and RS256, as webauthn-lib's CheckAlgorithm.
	Algorithms []int64
	// Attestation is whether the registration must carry a verified "packed"
	// or "fido-u2f" attestation chaining to a trusted root. When false, only
	// "none" attestation with an empty attStmt is accepted.
	Attestation bool
	// AAGUIDs limits attested registrations to these models (RFC 4122 UUIDs,
	// matched case-insensitively). Nil allows any model; a non-nil empty
	// slice allows none. Ignored when Attestation is false.
	AAGUIDs []string
	// Roots returns the trusted root certificates (PEM blocks or bare base64
	// DER) for the given lowercase UUID AAGUID. Required when Attestation is
	// true.
	Roots func(aaguid string) ([]string, error)
	// Now is the clock for X.509 certificate validity checks; defaults to
	// time.Now() when zero.
	Now time.Time
}

// Registered is a key a registration added.
type Registered struct {
	ID []byte
	// PublicKey is its COSE key, as it registered it.
	PublicKey      []byte
	AAGUID         []byte
	SignCount      uint32
	UserVerified   bool
	BackupEligible bool
	BackedUp       bool
	// Transports are the ways the browser says it can reach the key.
	Transports []string
	// AttestationType is the verified attestation type ("basic") when
	// Creation.Attestation is true, or "none" otherwise.
	AttestationType string
	// TrustPath is the verified x5c certificate chain, PEM encoded (leaf
	// first), when Creation.Attestation is true, or nil otherwise.
	TrustPath []string
}

// VerifyRegistration reads and checks a registration: the JSON
// PublicKeyCredential.toJSON() gives for navigator.credentials.create(),
// as an object or in a string, with a "none" attestation. As webauthn-lib's
// creation ceremony checks it, in its order: client data of type
// webauthn.create for the options' challenge, from one of the origins and
// not from another page's frame, the relying party ID's hash, the user
// present, verified when the options require it, backup flags that agree,
// a key with one of the options' algorithms, an empty attestation
// statement, the attested credential, and a credential ID of 1 to 1023
// bytes. An attestation object over LongestData bytes is refused before
// it's read. The credential's id and rawId also have to be the ID the
// authenticator data attests, where webauthn-lib stores the attested one
// whatever the browser posted beside it. The key also has to be one the
// relying party takes now (Takes), as the PHP package's
// Ceremonies::canVerify() asks, so a key that could never sign in isn't
// added. Any failure is ErrInvalid.
func (rp RelyingParty) VerifyRegistration(credential any, options Creation) (Registered, error) {
	fields, ok := objectOf(credential)
	if !ok {
		return Registered{}, ErrInvalid
	}
	id, idOK := fields["id"].(string)
	rawID, rawOK := fields["rawId"].(string)
	kind, typeOK := fields["type"].(string)
	response, responseOK := fields["response"].(map[string]any)
	if !idOK || !rawOK || !typeOK || !responseOK || kind != "public-key" {
		return Registered{}, ErrInvalid
	}
	decodedID, ok := DecodeNoPadding(id)
	if !ok {
		return Registered{}, ErrInvalid
	}
	decodedRaw, ok := DecodeAny(rawID)
	if !ok || subtle.ConstantTimeCompare(decodedID, decodedRaw) != 1 {
		return Registered{}, ErrInvalid
	}

	encodedData, dataOK := response["clientDataJSON"].(string)
	encodedObject, objectOK := response["attestationObject"].(string)
	if !dataOK || !objectOK {
		return Registered{}, ErrInvalid
	}
	clientDataJSON, ok := DecodeNoPadding(encodedData)
	if !ok {
		return Registered{}, ErrInvalid
	}
	if tooLong(encodedObject) {
		return Registered{}, ErrInvalid
	}
	object, ok := DecodeAny(encodedObject)
	if !ok || len(object) > LongestData {
		return Registered{}, ErrInvalid
	}
	var transports []string
	switch listed := response["transports"].(type) {
	case nil:
	case []any:
		for _, transport := range listed {
			name, ok := transport.(string)
			if !ok {
				return Registered{}, ErrInvalid
			}
			transports = append(transports, name)
		}
	default:
		return Registered{}, ErrInvalid
	}

	client, err := parseClientData(clientDataJSON)
	if err != nil {
		return Registered{}, err
	}
	parsed, err := parseAttestationObject(object, options.Attestation)
	if err != nil {
		return Registered{}, err
	}
	authData := parsed.authData

	if client.Type != "webauthn.create" {
		return Registered{}, ErrInvalid
	}
	challenge, ok := DecodeAny(options.Challenge)
	if !ok || len(challenge) == 0 || subtle.ConstantTimeCompare(challenge, client.Challenge) != 1 {
		return Registered{}, ErrInvalid
	}
	if !rp.allowsOrigin(client.Origin) || client.CrossOrigin || client.TopOrigin {
		return Registered{}, ErrInvalid
	}
	rpID := options.RPID
	if rpID == "" {
		rpID = rp.ID
	}
	hashed := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(hashed[:], authData.rpIDHash) != 1 {
		return Registered{}, ErrInvalid
	}
	flags := authData.flags
	if flags&flagUserPresent == 0 ||
		options.UserVerification == "required" && flags&flagUserVerified == 0 ||
		flags&flagBackupEligible == 0 && flags&flagBackedUp != 0 {
		return Registered{}, ErrInvalid
	}
	if authData.attested == nil || len(authData.attested.id) == 0 || len(authData.attested.id) > 1023 || subtle.ConstantTimeCompare(decodedID, authData.attested.id) != 1 {
		return Registered{}, ErrInvalid
	}

	key, err := ParsePublicKey(authData.attested.publicKey)
	algorithms := options.Algorithms
	if len(algorithms) == 0 {
		algorithms = []int64{ES256, RS256}
	}
	if err != nil || !slices.Contains(algorithms, key.Algorithm) || !rp.Takes(key) {
		return Registered{}, ErrInvalid
	}
	if options.Attestation && IsMLDSA(key.Algorithm) {
		return Registered{}, ErrInvalid
	}

	attType := "none"
	var trustPath []string
	if options.Attestation {
		attType, trustPath, err = verifyAttestation(parsed.format, parsed.statement, authData, clientDataJSON, key, options)
		if err != nil {
			return Registered{}, err
		}
	}

	return Registered{
		ID:              slices.Clone(authData.attested.id),
		PublicKey:       slices.Clone(authData.attested.publicKey),
		AAGUID:          slices.Clone(authData.attested.aaguid),
		SignCount:       authData.signCount,
		UserVerified:    flags&flagUserVerified != 0,
		BackupEligible:  flags&flagBackupEligible != 0,
		BackedUp:        flags&flagBackedUp != 0,
		Transports:      transports,
		AttestationType: attType,
		TrustPath:       trustPath,
	}, nil
}

type parsedAttestation struct {
	format    string
	statement cborMap
	authData  authenticatorData
}

// parseAttestationObject reads an attestation object with nothing after
// it, and its authenticator data. When attested is false, only fmt "none"
// with an empty attStmt is read; when attested is true, only "packed" and
// "fido-u2f" with a map attStmt are read.
func parseAttestationObject(object []byte, attested bool) (parsedAttestation, error) {
	decoded, err := decodeAllCBOR(object)
	if err != nil {
		return parsedAttestation{}, ErrInvalid
	}
	fields, ok := decoded.(cborMap)
	if !ok {
		return parsedAttestation{}, ErrInvalid
	}

	rawFormat, _ := fields.text("fmt")
	format, formatOK := rawFormat.(string)
	rawStatement, hasStatement := fields.text("attStmt")
	data, _ := fields.text("authData")
	raw, isBytes := data.([]byte)
	if !formatOK || !isBytes {
		return parsedAttestation{}, ErrInvalid
	}

	var stmt cborMap
	if !attested {
		if format != "none" {
			return parsedAttestation{}, ErrInvalid
		}
		if hasStatement {
			empty, isMap := rawStatement.(cborMap)
			if !isMap || len(empty) != 0 {
				return parsedAttestation{}, ErrInvalid
			}
			stmt = empty
		}
	} else {
		if format != "packed" && format != "fido-u2f" {
			return parsedAttestation{}, ErrInvalid
		}
		mapped, isMap := rawStatement.(cborMap)
		if !hasStatement || !isMap {
			return parsedAttestation{}, ErrInvalid
		}
		stmt = mapped
	}

	authData, err := parseAuthenticatorData(raw)
	if err != nil {
		return parsedAttestation{}, err
	}

	return parsedAttestation{format: format, statement: stmt, authData: authData}, nil
}
