package webauthn

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The flags in authenticator data (WebAuthn Level 3, 6.1).
const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackedUp       = 0x10
	flagAttested       = 0x40
	flagExtensions     = 0x80
)

// LongestData is the most authenticator data, or attestation object, an
// answer may carry, in bytes, decoded: real ones are under 2 KB, and one
// past this is refused before its CBOR is read.
const LongestData = 64 << 10

// tooLong reports whether base64 of data is longer than LongestData bytes
// could be, padded, so it's refused before it's decoded.
func tooLong(encoded string) bool {
	return len(encoded) > base64.StdEncoding.EncodedLen(LongestData)
}

// ErrInvalid is an answer that isn't right: it can't be read, or a check
// refused it. Every such answer is refused alike.
var ErrInvalid = errors.New("webauthn: the answer isn't valid")

// ErrCounter is an answer signed by the key with a signature count that
// didn't go up since the last one, which can mean the key was copied, as
// webauthn-lib's CounterException says.
var ErrCounter = errors.New("webauthn: the signature count didn't go up, so the key may have been copied")

// RequestOptions are navigator.credentials.get() options, as the PHP
// package sends them to the browser and keeps them to check the answer
// against, in its order.
type RequestOptions struct {
	// Challenge is 32 random bytes, base64url without padding.
	Challenge string `json:"challenge"`
	// Timeout is how long the browser waits for the user, in milliseconds.
	Timeout int64  `json:"timeout"`
	RPID    string `json:"rpId"`
	// AllowCredentials are the keys that may answer, or none for any of the
	// site's (a sign in with a passkey alone).
	AllowCredentials []Descriptor `json:"allowCredentials"`
	// UserVerification is "required" or "preferred".
	UserVerification string `json:"userVerification"`
}

// Descriptor names a credential that may answer, as webauthn-lib writes
// one: its transports only when it has some.
type Descriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

// Assertion is a browser's answer to request options: the JSON
// PublicKeyCredential.toJSON() gives, read as webauthn-lib's denormalizer
// reads it, without checking anything it says.
type Assertion struct {
	// RawID is the credential's ID.
	RawID          []byte
	clientDataJSON []byte
	clientData     clientData
	authData       authenticatorData
	signature      []byte
	// userHandle is the handle the key knows its user by, or nil when the
	// answer names none.
	userHandle []byte
}

// clientData is what the browser says it asked the key to sign, as
// webauthn-lib's CollectedClientData reads it.
type clientData struct {
	Type        string
	Challenge   []byte
	Origin      string
	CrossOrigin bool
	// TopOrigin is set when the client data names one, null or not.
	TopOrigin bool
}

// authenticatorData is what the key signed, read as webauthn-lib's
// AuthenticatorDataDenormalizer reads it.
type authenticatorData struct {
	raw       []byte
	rpIDHash  []byte
	flags     byte
	signCount uint32
	// attested is the credential it carries, when the attested flag is set.
	attested *attestedCredential
}

type attestedCredential struct {
	aaguid    []byte
	id        []byte
	publicKey []byte
}

// ParseAssertion reads an answer a browser posted: the JSON
// PublicKeyCredential.toJSON() gives, as an object or as that JSON in a
// string. It's a public-key credential whose id and rawId are the same
// bytes, with an assertion response: base64url authenticator data,
// signature and client data, and a user handle or none. The authenticator
// data is at most LongestData bytes. The client data
// is JSON with a type, a challenge and an origin, and the authenticator
// data has nothing after what its flags say it holds. Anything else is
// ErrInvalid.
func ParseAssertion(credential any) (*Assertion, error) {
	fields, ok := objectOf(credential)
	if !ok {
		return nil, ErrInvalid
	}

	id, idOK := fields["id"].(string)
	rawID, rawOK := fields["rawId"].(string)
	kind, typeOK := fields["type"].(string)
	response, responseOK := fields["response"].(map[string]any)
	if !idOK || !rawOK || !typeOK || !responseOK || kind != "public-key" {
		return nil, ErrInvalid
	}
	decodedID, ok := DecodeNoPadding(id)
	if !ok {
		return nil, ErrInvalid
	}
	decodedRaw, ok := DecodeAny(rawID)
	if !ok || subtle.ConstantTimeCompare(decodedID, decodedRaw) != 1 {
		return nil, ErrInvalid
	}

	// An attestation, which answers a registration, isn't an assertion.
	if _, attestation := response["attestationObject"]; attestation {
		return nil, ErrInvalid
	}
	authData, dataOK := response["authenticatorData"].(string)
	signature, signatureOK := response["signature"].(string)
	clientDataJSON, clientOK := response["clientDataJSON"].(string)
	if !dataOK || !signatureOK || !clientOK {
		return nil, ErrInvalid
	}

	a := &Assertion{RawID: decodedRaw}
	if tooLong(authData) {
		return nil, ErrInvalid
	}
	var decodedData []byte
	if decodedData, ok = decodeStrict(authData); !ok || len(decodedData) > LongestData {
		return nil, ErrInvalid
	}
	if a.signature, ok = decodeStrict(signature); !ok {
		return nil, ErrInvalid
	}
	if a.clientDataJSON, ok = DecodeNoPadding(clientDataJSON); !ok {
		return nil, ErrInvalid
	}

	switch handle := response["userHandle"].(type) {
	case nil:
	case string:
		if handle != "" {
			if a.userHandle, ok = decodeStrict(handle); !ok {
				return nil, ErrInvalid
			}
		}
	default:
		return nil, ErrInvalid
	}

	var err error
	if a.clientData, err = parseClientData(a.clientDataJSON); err != nil {
		return nil, err
	}
	if a.authData, err = parseAuthenticatorData(decodedData); err != nil {
		return nil, err
	}

	return a, nil
}

// objectOf is the credential as a JSON object: itself, or the JSON a
// string holds.
func objectOf(credential any) (map[string]any, bool) {
	if text, ok := credential.(string); ok {
		var decoded any
		if json.Unmarshal([]byte(text), &decoded) != nil {
			return nil, false
		}
		credential = decoded
	}

	fields, ok := credential.(map[string]any)

	return fields, ok
}

// parseClientData reads client data as webauthn-lib's CollectedClientData:
// a JSON object with a type that isn't empty, a challenge that's base64url
// without padding and isn't empty, and an origin that isn't empty. A
// crossOrigin has to be a boolean, a topOrigin a string, and a token
// binding what WebAuthn Level 2 said it is.
func parseClientData(raw []byte) (clientData, error) {
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return clientData{}, ErrInvalid
	}

	kind, _ := fields["type"].(string)
	challenge, isText := fields["challenge"].(string)
	if fields["challenge"] == nil {
		challenge, isText = "", true
	}
	origin, _ := fields["origin"].(string)
	if kind == "" || !isText || origin == "" {
		return clientData{}, ErrInvalid
	}
	decoded, ok := DecodeNoPadding(challenge)
	if !ok || len(decoded) == 0 {
		return clientData{}, ErrInvalid
	}

	data := clientData{Type: kind, Challenge: decoded, Origin: origin}
	switch crossOrigin := fields["crossOrigin"].(type) {
	case nil:
	case bool:
		data.CrossOrigin = crossOrigin
	default:
		return clientData{}, ErrInvalid
	}
	if topOrigin, named := fields["topOrigin"]; named {
		if _, isString := topOrigin.(string); topOrigin != nil && !isString {
			return clientData{}, ErrInvalid
		}
		data.TopOrigin = true
	}
	if binding, named := fields["tokenBinding"]; named && binding != nil {
		values, ok := binding.(map[string]any)
		status, _ := values["status"].(string)
		id, _ := values["id"].(string)
		if !ok || !slices.Contains([]string{"present", "supported", "not-supported"}, status) || status == "present" && id == "" {
			return clientData{}, ErrInvalid
		}
	}

	return data, nil
}

// parseAuthenticatorData reads authenticator data: the relying party ID's
// hash, the flags and the signature count, then the attested credential
// and the extensions when the flags say they're there, and nothing after.
func parseAuthenticatorData(raw []byte) (authenticatorData, error) {
	if len(raw) < 37 {
		return authenticatorData{}, ErrInvalid
	}

	data := authenticatorData{
		raw:       raw,
		rpIDHash:  raw[:32],
		flags:     raw[32],
		signCount: binary.BigEndian.Uint32(raw[33:37]),
	}
	rest := raw[37:]

	if data.flags&flagAttested != 0 {
		if len(rest) < 18 {
			return authenticatorData{}, ErrInvalid
		}
		aaguid, length := rest[:16], int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if len(rest) < length {
			return authenticatorData{}, ErrInvalid
		}
		id := rest[:length]
		rest = rest[length:]

		key, after, err := decodeCBOR(rest)
		if _, isMap := key.(cborMap); err != nil || !isMap {
			return authenticatorData{}, ErrInvalid
		}
		data.attested = &attestedCredential{aaguid: aaguid, id: id, publicKey: rest[:len(rest)-len(after)]}
		rest = after
	}

	if data.flags&flagExtensions != 0 {
		extensions, after, err := decodeCBOR(rest)
		if _, isMap := extensions.(cborMap); err != nil || !isMap {
			return authenticatorData{}, ErrInvalid
		}
		rest = after
	}

	if len(rest) != 0 {
		return authenticatorData{}, ErrInvalid
	}

	return data, nil
}

// UserVerified reports whether the key says it verified the user, with a
// PIN or a biometric, for this answer.
func (a *Assertion) UserVerified() bool {
	return a.authData.flags&flagUserVerified != 0
}

// BackupEligible reports whether the key says it may sync to other
// devices.
func (a *Assertion) BackupEligible() bool {
	return a.authData.flags&flagBackupEligible != 0
}

// BackedUp reports whether the key says it has synced.
func (a *Assertion) BackedUp() bool {
	return a.authData.flags&flagBackedUp != 0
}

// SignCount is the signature count the key sent.
func (a *Assertion) SignCount() uint32 {
	return a.authData.signCount
}

// FromAnotherPage reports whether the client data says the page that asked
// wasn't the top one: crossOrigin set, or a topOrigin named.
func (a *Assertion) FromAnotherPage() bool {
	return a.clientData.CrossOrigin || a.clientData.TopOrigin
}

// Credential is a stored credential an answer is checked against.
type Credential struct {
	ID []byte
	// PublicKey is the COSE key it was registered with, or a FIDO U2F key.
	PublicKey  []byte
	UserHandle []byte
	// Counter is the last signature count it sent.
	Counter int64
	// BackupEligible is whether it said it may sync when it was added, or
	// nil for a record that never noted it.
	BackupEligible *bool
}

// RelyingParty is the site answers are for.
type RelyingParty struct {
	// ID is the relying party ID, which options name too.
	ID string
	// Origins are where answers may come from, as scheme://host[:port],
	// without a default port.
	Origins []string
	// Algorithms are the COSE algorithms a key may sign with.
	Algorithms []int64
	// MinimumRSABits is the shortest RSA key RS256 takes, never under
	// ShortestRSAKey.
	MinimumRSABits int
}

// VerifyAssertion checks an answer from a credential against the options
// it answers, as webauthn-lib's request ceremony does, in its order: a
// credential the options allow, the user handle the answer names (if it
// names one) the credential's, client data of type webauthn.get for the
// options' challenge from one of the origins and from the top page, the
// relying party ID's hash, the user present, verified when the options
// require it, backup flags that agree, a signature by the credential's key
// with one of the algorithms, backup eligibility unchanged, and a
// signature count that went up (unless both are zero).
//
// An answer from inside another page's frame (crossOrigin true, or any
// topOrigin) is refused, as VerifyRegistration refuses one and as the Rust
// crate's audit has it, though webauthn-lib with no top origin validator
// lets a null topOrigin through.
//
// A count that didn't go up, on an answer that's right otherwise, is
// ErrCounter; any other failure ErrInvalid.
func (rp RelyingParty) VerifyAssertion(a *Assertion, options RequestOptions, credential Credential) error {
	if len(options.AllowCredentials) > 0 && !slices.ContainsFunc(options.AllowCredentials, func(allowed Descriptor) bool {
		id, ok := DecodeAny(allowed.ID)

		return ok && subtle.ConstantTimeCompare(id, credential.ID) == 1
	}) {
		return ErrInvalid
	}

	if len(a.userHandle) > 0 && subtle.ConstantTimeCompare(a.userHandle, credential.UserHandle) != 1 {
		return ErrInvalid
	}

	if a.clientData.Type != "webauthn.get" {
		return ErrInvalid
	}
	challenge, ok := DecodeAny(options.Challenge)
	if !ok || len(challenge) == 0 || subtle.ConstantTimeCompare(challenge, a.clientData.Challenge) != 1 {
		return ErrInvalid
	}
	if !rp.allowsOrigin(a.clientData.Origin) || a.FromAnotherPage() {
		return ErrInvalid
	}

	rpID := options.RPID
	if rpID == "" {
		rpID = rp.ID
	}
	u2f := len(credential.PublicKey) == 65 && credential.PublicKey[0] == 0x04
	hashed := sha256.Sum256([]byte(rpID))
	if u2f {
		hashed = sha256.Sum256([]byte(a.clientData.Origin))
	}
	if subtle.ConstantTimeCompare(hashed[:], a.authData.rpIDHash) != 1 {
		return ErrInvalid
	}

	if a.authData.flags&flagUserPresent == 0 {
		return ErrInvalid
	}
	if options.UserVerification == "required" && !a.UserVerified() {
		return ErrInvalid
	}
	if !a.BackupEligible() && a.BackedUp() {
		return ErrInvalid
	}

	if !rp.verifies(credential.PublicKey, a.authData.raw, a.clientDataJSON, a.signature) {
		return ErrInvalid
	}

	if credential.BackupEligible != nil && *credential.BackupEligible != a.BackupEligible() {
		return ErrInvalid
	}

	if count := int64(a.authData.signCount); (count != 0 || credential.Counter != 0) && count <= credential.Counter {
		return ErrCounter
	}

	return nil
}

// verifies reports whether signature is the key's over the authenticator
// data and the client data's hash, with an algorithm the relying party
// takes, by a key long enough for it.
func (rp RelyingParty) verifies(cose, authData, clientDataJSON, signature []byte) bool {
	key, err := ParsePublicKey(cose)
	if err != nil || !rp.Takes(key) {
		return false
	}

	hashed := sha256.Sum256(clientDataJSON)

	return key.verify(slices.Concat(authData, hashed[:]), signature)
}

// Takes reports whether the relying party checks signatures from the key:
// its algorithm is one it takes, and an RSA key is long enough, as the PHP
// package's Ceremonies::canVerify() asks.
func (rp RelyingParty) Takes(key PublicKey) bool {
	if key.key == nil || !slices.Contains(rp.Algorithms, key.Algorithm) {
		return false
	}

	return key.Algorithm != RS256 || key.RSABits() >= max(rp.MinimumRSABits, ShortestRSAKey)
}

// allowsOrigin reports whether an answer's origin is one of the relying
// party's, as webauthn-lib's CheckAllowedOrigins compares them: its
// scheme, host and port, a default port left out, as PHP's parse_url()
// reads them, so the host's case counts.
func (rp RelyingParty) allowsOrigin(origin string) bool {
	normalized, ok := NormalizeOrigin(origin, false)

	return ok && slices.Contains(rp.Origins, normalized)
}

// NormalizeOrigin is a URL's origin as scheme://host[:port], without a
// port that's the scheme's default, or false when it has no scheme or no
// host. With lower, the scheme and host are lowercased, as a URL parser
// does for a configured origin; without, they have to be lowercase
// already, as PHP's parse_url() leaves them for an answer's.
func NormalizeOrigin(origin string, lower bool) (string, bool) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" || parsed.Opaque != "" {
		return "", false
	}

	scheme, host := parsed.Scheme, parsed.Hostname()
	if lower {
		host = strings.ToLower(host)
	} else if !strings.HasPrefix(origin, scheme+":") {
		// url.Parse lowercases the scheme, which parse_url() doesn't.
		return "", false
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	normalized := scheme + "://" + host
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 0 || number > 65535 {
			return "", false
		}
		if !(scheme == "https" && number == 443 || scheme == "http" && number == 80) {
			normalized += ":" + strconv.Itoa(number)
		}
	}

	return normalized, true
}
