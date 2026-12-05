package webauthn

import (
	"crypto/sha256"
	"crypto/subtle"
	"slices"
)

// Registration checks a key's answer to navigator.credentials.create() as
// the PHP package does for a factor that doesn't ask for attestation:
// webauthn-lib with only the "none" attestation format, so a key that
// attests in any other format isn't read at all. Keyring's enrollment
// keeps the options and stores what this returns.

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
	authData, err := parseAttestationObject(object)
	if err != nil {
		return Registered{}, err
	}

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

	return Registered{
		ID:             slices.Clone(authData.attested.id),
		PublicKey:      slices.Clone(authData.attested.publicKey),
		AAGUID:         slices.Clone(authData.attested.aaguid),
		SignCount:      authData.signCount,
		UserVerified:   flags&flagUserVerified != 0,
		BackupEligible: flags&flagBackupEligible != 0,
		BackedUp:       flags&flagBackedUp != 0,
		Transports:     transports,
	}, nil
}

// parseAttestationObject reads an attestation object with nothing after
// it, and its authenticator data, as webauthn-lib reads one with only the
// "none" format known: fmt "none" and an empty attStmt.
func parseAttestationObject(object []byte) (authenticatorData, error) {
	decoded, err := decodeAllCBOR(object)
	if err != nil {
		return authenticatorData{}, ErrInvalid
	}
	fields, ok := decoded.(cborMap)
	if !ok {
		return authenticatorData{}, ErrInvalid
	}

	format, _ := fields.text("fmt")
	statement, hasStatement := fields.text("attStmt")
	data, _ := fields.text("authData")
	raw, isBytes := data.([]byte)
	if format != "none" || !isBytes {
		return authenticatorData{}, ErrInvalid
	}
	if empty, isMap := statement.(cborMap); hasStatement && (!isMap || len(empty) != 0) {
		return authenticatorData{}, ErrInvalid
	}

	return parseAuthenticatorData(raw)
}
