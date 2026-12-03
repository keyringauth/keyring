// Package totp makes and checks time-based one-time passwords (RFC 6238),
// the six-digit codes an authenticator app shows, as Google2FA makes them
// for Keyring's PHP package: HMAC-SHA1, SHA-256 or SHA-512 of the 30 second
// step, truncated as RFC 4226 says, from a base32 secret.
//
// It knows nothing of Keyring. What stops a code being used twice is the
// caller's: [Match] says which step a code was made for, and takes the
// last step used, so a code from that step or an earlier one never matches
// again.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash"
	"strings"
	"time"
)

// Digits is how many digits a code has.
const Digits = 6

// Period is how long each step lasts.
const Period = 30 * time.Second

// MaxWindow is the most steps either side of now a code may be from. A
// window of 1 takes the step before and the step after as well, as RFC
// 6238 allows for delay (Sec. 5.2) and a clock that's a little off (Sec. 6),
// so a code works for up to 90 seconds. A window of 0 takes only this
// step's code, as OWASP ASVS 5.0.0 (6.5.5) asks. Anything wider keeps every
// code working for minutes, so [Match] never looks further.
const MaxWindow = 1

// MinSecretBytes is the fewest bytes a secret may decode to: 16 base32
// characters, 80 bits, the least Google2FA takes. A shorter key would let
// anyone work codes out, so [Key] refuses it and nothing matches.
const MinSecretBytes = 10

// Algorithm is the digest a code is made with.
type Algorithm string

// The digests RFC 6238 lets a code be made with, by the names Keyring's PHP
// package stores them under. SHA-1 is the one every authenticator app
// makes, and several ignore a request for anything else.
const (
	SHA1   Algorithm = "sha1"
	SHA256 Algorithm = "sha256"
	SHA512 Algorithm = "sha512"
)

// ParseAlgorithm is the digest by its stored name, and false for any name
// that isn't one of RFC 6238's: then no code matches.
func ParseAlgorithm(name string) (Algorithm, bool) {
	switch algorithm := Algorithm(name); algorithm {
	case SHA1, SHA256, SHA512:
		return algorithm, true
	}

	return "", false
}

func (a Algorithm) hash() func() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	}

	return sha1.New
}

// Timestep is the 30 second step t falls in, counted from the Unix epoch.
func Timestep(t time.Time) int64 {
	seconds := t.Unix()
	step := seconds / int64(Period/time.Second)
	if seconds < 0 && seconds%int64(Period/time.Second) != 0 {
		step--
	}

	return step
}

// Code is the code for a step: RFC 4226's dynamic truncation of the HMAC of
// the step's big-endian count, six digits.
func Code(key []byte, algorithm Algorithm, step int64) string {
	mac := hmac.New(algorithm.hash(), key)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac.Write(counter[:])
	digest := mac.Sum(nil)

	offset := digest[len(digest)-1] & 0x0f
	truncated := uint32(digest[offset]&0x7f)<<24 | uint32(digest[offset+1])<<16 | uint32(digest[offset+2])<<8 | uint32(digest[offset+3])

	return fmt.Sprintf("%0*d", Digits, truncated%1_000_000)
}

// Match is the step code was made for, if it's a right code for the key
// from within window steps of now (a step, as [Timestep] gives) and later
// than after, the last step used, as Google2FA's verifyKeyNewer() finds it:
// the earliest such step. A code is six digits and nothing else; the
// caller strips the spaces users paste them with. A window wider than
// [MaxWindow] is taken as MaxWindow, and a negative one as 0.
//
// Every step in the window is worked out and compared in constant time,
// matching or not, so how long it takes doesn't say which step a code was
// for.
func Match(key []byte, algorithm Algorithm, code string, now int64, window int, after int64) (int64, bool) {
	if len(code) != Digits || strings.Trim(code, "0123456789") != "" {
		return 0, false
	}

	window = min(max(window, 0), MaxWindow)
	var found int64
	matched := false
	for step := now - int64(window); step <= now+int64(window); step++ {
		right := subtle.ConstantTimeCompare([]byte(Code(key, algorithm, step)), []byte(code)) == 1
		if right && step > after && !matched {
			found, matched = step, true
		}
	}

	return found, matched
}

// Decode is a base32 secret (RFC 4648) as the bytes it stands for, as an
// authenticator app reads one: in any case, with or without padding and
// spaces. It reports false for anything that isn't base32.
func Decode(encoded string) ([]byte, bool) {
	var decoded []byte
	var buffer, bits uint32

	for _, character := range []byte(strings.TrimRight(encoded, "=")) {
		var value byte
		switch {
		case character == ' ':
			continue
		case character >= 'A' && character <= 'Z':
			value = character - 'A'
		case character >= 'a' && character <= 'z':
			value = character - 'a'
		case character >= '2' && character <= '7':
			value = character - '2' + 26
		default:
			return nil, false
		}

		buffer = buffer<<5 | uint32(value)
		bits += 5
		if bits >= 8 {
			bits -= 8
			decoded = append(decoded, byte(buffer>>bits))
		}
	}

	return decoded, true
}

// Key is the key a base32 secret stands for, or false when it has
// characters base32 doesn't, or is too short to be one ([MinSecretBytes]):
// an empty or short key would let anyone work out its codes, so nothing
// should match it.
func Key(secret string) ([]byte, bool) {
	key, ok := Decode(secret)
	if !ok || len(key) < MinSecretBytes {
		return nil, false
	}

	return key, true
}

// NewSecret is a new secret for an app: 20 random bytes (160 bits, as RFC
// 4226 recommends for HMAC-SHA1) as 32 characters of uppercase base32, as
// Google2FA's generateSecretKey(32) makes one.
func NewSecret() string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

	random := make([]byte, 20)
	// crypto/rand.Read never fails, and panics where it can't read.
	_, _ = rand.Read(random)

	var encoded strings.Builder
	var buffer, bits uint32
	for _, b := range random {
		buffer = buffer<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			encoded.WriteByte(alphabet[buffer>>bits&31])
		}
	}

	return encoded.String()
}
