package webauthn

import (
	"encoding/base64"
	"strings"
)

// The ways webauthn-lib reads base64, which the PHP package's stored data
// and a browser's answers are written in. None of them skips a line break,
// as Go's decoders do even when strict: ParagonIE refuses a CR or LF as any
// other character outside the alphabet.

// hasLineBreak reports whether encoded has a CR or LF in it.
func hasLineBreak(encoded string) bool {
	return strings.ContainsAny(encoded, "\r\n")
}

// DecodeNoPadding reads base64url without padding, as ParagonIE's
// Base64UrlSafe::decodeNoPadding(): no "=", and no bits set past the last
// whole byte.
func DecodeNoPadding(encoded string) ([]byte, bool) {
	if strings.ContainsRune(encoded, '=') || hasLineBreak(encoded) {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)

	return decoded, err == nil
}

// decodeStrict reads base64url with or without its padding, as
// Base64UrlSafe::decode($encoded, true): padding, when there is any, has
// to be exactly what the length asks for.
func decodeStrict(encoded string) ([]byte, bool) {
	if hasLineBreak(encoded) {
		return nil, false
	}
	encoding := base64.RawURLEncoding
	if strings.HasSuffix(encoded, "=") {
		encoding = base64.URLEncoding
	}
	decoded, err := encoding.Strict().DecodeString(encoded)

	return decoded, err == nil
}

// DecodeAny reads base64url or plain base64, with or without padding, as
// webauthn-lib's Base64::decode() reads what it stored: base64url first,
// then base64.
func DecodeAny(encoded string) ([]byte, bool) {
	if hasLineBreak(encoded) {
		return nil, false
	}
	trimmed := strings.TrimRight(encoded, "=")
	if decoded, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
		return decoded, true
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return decoded, true
	}

	return nil, false
}

// Encode is base64url without padding, as webauthn-lib writes IDs, keys
// and handles.
func Encode(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}
