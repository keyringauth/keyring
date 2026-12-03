// Package jose reads a JSON Web Signature in compact form (RFC 7515), as an
// ID token is sent, and checks it against a JSON Web Key (RFC 7517), as the
// PHP package's Keyring\Sso\SignedToken does: what it takes and what it
// refuses are the same, byte for byte where Go allows.
//
// Parsing a token checks nothing but its shape: what it claims is only
// worth reading once [Token.SignedBy] says one of the provider's keys
// signed it. Which key that is, by the token's kid, and fetching the keys
// again when a provider rotates them, are the caller's.
//
// Only asymmetric algorithms are taken, so the key that checks a signature
// can never make one. "none" signs nothing, and with HS256 the provider's
// public key would be the secret: an attacker who has it (everyone does)
// could sign anything. The algorithm the token names must also be the one
// its key is for, so a token can't pick how its own key is read.
package jose

import (
	"errors"
	"regexp"
	"slices"

	"github.com/keyringphp/keyring/go/keyring/webauthn"
)

// Longest is how long a token may be, in bytes. It's far longer than any
// ID token, even one carrying a large groups claim, and short enough that
// a hostile one can't cost much to look at.
const Longest = 64 * 1024

// ShortestRSAKey is the shortest RSA key, in bits, a signature is checked
// with. It's its own floor, not the one passkeys have: Google and Microsoft
// sign with 2048-bit keys, so raising that one for passkeys mustn't refuse
// every token they send.
const ShortestRSAKey = 2048

// Algorithms are the ones a token may be signed with. RS256 is what OpenID
// Connect requires every provider to offer, ES256 and EdDSA (or Ed25519, as
// RFC 9864 renames it) are what newer ones sign with, and PS256 is RS256's
// successor.
var Algorithms = []string{"RS256", "PS256", "ES256", "EdDSA", "Ed25519"}

// What Parse says a token isn't. The messages are the PHP package's, which
// an application may show or log, so they're written as it writes them.
var (
	ErrTooLong      = errors.New("It is longer than 64 KiB.")
	ErrNotCompact   = errors.New("It is not a signed JWT in compact form.")
	ErrCritical     = errors.New("It names critical header parameters.")
	ErrNotJSON      = errNotJSON
	ErrNotObject    = errors.New("It does not hold a JSON object.")
	ErrNotBase64URL = errors.New("It is not base64url.")
)

var compact = regexp.MustCompile(`^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)$`)

// Token is a parsed compact JWS. Header and Claims hold the JSON as PHP's
// json_decode($json, true) would, in Go's terms: an object is a
// map[string]any, unless its keys are "0", "1" and so on in order (an empty
// one too), which PHP reads as a list and so is a []any here, as is any
// array. A number is a json.Number, which NumericDate reads as a date.
type Token struct {
	Header map[string]any
	Claims map[string]any

	signed    string
	signature []byte
}

// Parse reads a compact JWS whose header and claims are JSON objects. The
// error says what it isn't: one of the Err values above.
func Parse(token string) (*Token, error) {
	if len(token) > Longest {
		return nil, ErrTooLong
	}

	parts := compact.FindStringSubmatch(token)
	if parts == nil {
		return nil, ErrNotCompact
	}

	header, err := object(parts[1])
	if err != nil {
		return nil, err
	}

	// Extensions that must be understood: Keyring understands none.
	if _, ok := header["crit"]; ok {
		return nil, ErrCritical
	}

	claims, err := object(parts[2])
	if err != nil {
		return nil, err
	}

	signature, err := decode(parts[3])
	if err != nil {
		return nil, err
	}

	return &Token{Header: header, Claims: claims, signed: parts[1] + "." + parts[2], signature: signature}, nil
}

// Algorithm is the alg the header names, when it's a string.
func (t *Token) Algorithm() (string, bool) {
	algorithm, ok := t.Header["alg"].(string)

	return algorithm, ok
}

// KeyID is the kid the header names, when it's a string.
func (t *Token) KeyID() (string, bool) {
	id, ok := t.Header["kid"].(string)

	return id, ok
}

// SignedBy reports whether this JSON Web Key signed the token, with an
// algorithm in Algorithms the key is for. A key that names its use,
// operations or algorithm has to allow this one, an EC key has to be on
// P-256 and an OKP key Ed25519, and an RSA key has to be at least
// ShortestRSAKey bits long.
//
// The key is a JWK as encoding/json or this package decodes one. A member
// that's null counts as absent, as PHP's isset() reads it, and key_ops may
// be a JSON object as well as an array, as PHP reads both as arrays. A key
// that isn't what it says, or holds a member that isn't base64url, is no
// key at all: SignedBy is false, and never panics.
func (t *Token) SignedBy(jwk map[string]any) (signed bool) {
	defer func() {
		if recover() != nil {
			signed = false
		}
	}()

	algorithm, _ := t.Algorithm()

	if !slices.Contains(Algorithms, algorithm) ||
		(isset(jwk, "alg") && jwk["alg"] != algorithm) ||
		(isset(jwk, "use") && jwk["use"] != "sig") ||
		(isset(jwk, "key_ops") && !allows(jwk["key_ops"], "verify")) {
		return false
	}

	switch algorithm {
	case "RS256":
		return t.verifyRSA(jwk, false)
	case "PS256":
		return t.verifyRSA(jwk, true)
	case "ES256":
		return t.verifyEC(jwk)
	}

	return t.verifyEd25519(jwk)
}

// isset reports whether the member is there and isn't null.
func isset(jwk map[string]any, member string) bool {
	return jwk[member] != nil
}

// allows reports whether operations, an array as PHP sees one, holds the
// string operation.
func allows(operations any, operation string) bool {
	switch operations := operations.(type) {
	case []any:
		return slices.Contains(operations, any(operation))
	case []string:
		return slices.Contains(operations, operation)
	case map[string]any:
		for _, value := range operations {
			if value == any(operation) {
				return true
			}
		}
	}

	return false
}

// object reads a segment that has to hold a JSON object.
func object(segment string) (map[string]any, error) {
	data, err := decode(segment)
	if err != nil {
		return nil, err
	}

	value, err := DecodeJSON(data, tokenDepth)
	if err != nil {
		return nil, err
	}

	object, ok := value.(map[string]any)
	if !ok {
		return nil, ErrNotObject
	}

	return object, nil
}

// decode reads base64url without padding, as ParagonIE's
// Base64UrlSafe::decodeNoPadding() does.
func decode(value string) ([]byte, error) {
	decoded, ok := webauthn.DecodeNoPadding(value)
	if !ok {
		return nil, ErrNotBase64URL
	}

	return decoded, nil
}

// member is the JWK member, decoded, when it's a string of base64url.
func member(jwk map[string]any, name string) ([]byte, bool) {
	value, ok := jwk[name].(string)
	if !ok {
		return nil, false
	}

	decoded, err := decode(value)

	return decoded, err == nil
}
