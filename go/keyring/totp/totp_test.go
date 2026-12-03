package totp_test

import (
	"regexp"
	"testing"
	"time"

	"github.com/keyringphp/keyring/go/keyring/totp"
)

// RFC 6238, appendix B: the test secrets for each digest, and the
// eight-digit codes' last six.
var (
	sha1Key   = []byte("12345678901234567890")
	sha256Key = []byte("12345678901234567890123456789012")
	sha512Key = []byte("1234567890123456789012345678901234567890123456789012345678901234")
)

func TestCodesAreRFC6238s(t *testing.T) {
	for _, vector := range []struct {
		seconds              int64
		sha1, sha256, sha512 string
	}{
		{59, "287082", "119246", "693936"},
		{1_111_111_109, "081804", "084774", "091201"},
		{1_234_567_890, "005924", "819424", "441116"},
		{20_000_000_000, "353130", "737706", "863826"},
	} {
		step := totp.Timestep(time.Unix(vector.seconds, 0))

		for _, c := range []struct {
			key       []byte
			algorithm totp.Algorithm
			want      string
		}{
			{sha1Key, totp.SHA1, vector.sha1},
			{sha256Key, totp.SHA256, vector.sha256},
			{sha512Key, totp.SHA512, vector.sha512},
		} {
			if got := totp.Code(c.key, c.algorithm, step); got != c.want {
				t.Errorf("at %d with %s the code is %s, want %s", vector.seconds, c.algorithm, got, c.want)
			}
		}
	}
}

func TestAStepIsThirtySecondsFromTheEpoch(t *testing.T) {
	for seconds, want := range map[int64]int64{0: 0, 29: 0, 30: 1, 59: 1, 60: 2, -1: -1, -30: -1, -31: -2} {
		if got := totp.Timestep(time.Unix(seconds, 0)); got != want {
			t.Errorf("second %d is step %d, want %d", seconds, got, want)
		}
	}
}

func TestACodeMatchesWithinTheWindowAndAfterTheLastStepUsed(t *testing.T) {
	now := totp.Timestep(time.Unix(1_234_567_890, 0))
	code := func(step int64) string { return totp.Code(sha1Key, totp.SHA1, step) }

	for offset := int64(-1); offset <= 1; offset++ {
		if step, ok := totp.Match(sha1Key, totp.SHA1, code(now+offset), now, 1, 0); !ok || step != now+offset {
			t.Errorf("the code from %d steps off matched %d, %v", offset, step, ok)
		}
	}
	for _, offset := range []int64{-2, 2} {
		if _, ok := totp.Match(sha1Key, totp.SHA1, code(now+offset), now, 1, 0); ok {
			t.Errorf("the code from %d steps off matched", offset)
		}
	}

	// A window of 0 takes this step's code alone.
	if _, ok := totp.Match(sha1Key, totp.SHA1, code(now-1), now, 0, 0); ok {
		t.Error("with a window of 0, the last step's code matched")
	}
	// Wider than MaxWindow is MaxWindow.
	if _, ok := totp.Match(sha1Key, totp.SHA1, code(now-2), now, 5, 0); ok {
		t.Error("with a window of 5, a code two steps off matched")
	}

	// The step used last, and any before it, never match again.
	if _, ok := totp.Match(sha1Key, totp.SHA1, code(now), now, 1, now); ok {
		t.Error("the step used last matched again")
	}
	if step, ok := totp.Match(sha1Key, totp.SHA1, code(now+1), now, 1, now); !ok || step != now+1 {
		t.Errorf("the next step's code matched %d, %v", step, ok)
	}
}

func TestADigestsCodesArentAnothersAndOnlySixDigitsAreACode(t *testing.T) {
	now := totp.Timestep(time.Unix(59, 0))

	if _, ok := totp.Match(sha256Key, totp.SHA1, totp.Code(sha256Key, totp.SHA256, now), now, 0, 0); ok {
		t.Error("a SHA-256 code matched as SHA-1")
	}
	for _, code := range []string{"28708", "2870822", "28708a", " 287082", "", "２８７０８２"} {
		if _, ok := totp.Match(sha1Key, totp.SHA1, code, now, 1, 0); ok {
			t.Errorf("[%s] matched", code)
		}
	}
	if _, ok := totp.Match(sha1Key, totp.SHA1, "287082", now, 1, 0); !ok {
		t.Error("the right code didn't match")
	}
}

func TestOnlyRFC6238sDigestsAreKnown(t *testing.T) {
	for _, name := range []string{"sha1", "sha256", "sha512"} {
		if algorithm, ok := totp.ParseAlgorithm(name); !ok || string(algorithm) != name {
			t.Errorf("%s parsed as %q, %v", name, algorithm, ok)
		}
	}
	for _, name := range []string{"md5", "SHA1", ""} {
		if _, ok := totp.ParseAlgorithm(name); ok {
			t.Errorf("%q parsed", name)
		}
	}
}

func TestBase32DecodesInAnyCaseWithOrWithoutPaddingAndSpaces(t *testing.T) {
	for _, encoded := range []string{"MZXW6YTBOI", "mzxw6ytboi======", "MZXW 6YTB OI"} {
		if decoded, ok := totp.Decode(encoded); !ok || string(decoded) != "foobar" {
			t.Errorf("%q decoded to %q, %v", encoded, decoded, ok)
		}
	}
	if _, ok := totp.Decode("MZXW1"); ok {
		t.Error("a 1 decoded")
	}
}

func TestASecretIsSixteenBase32CharactersAtTheLeast(t *testing.T) {
	for _, secret := range []string{"GEZDGNBVGY3TQOJQ", "gezd gnbv gy3t qojq"} {
		if key, ok := totp.Key(secret); !ok || string(key) != "1234567890" {
			t.Errorf("%q is the key %q, %v", secret, key, ok)
		}
	}

	// Empty, short, and not base32 at all: no key, so no code matches.
	for _, secret := range []string{"", "A", "=", "====", "GEZDGNBVGY3TQOJ", "GEZDGNBVGY3TQO1Q", "GEZDGNBV-Y3TQOJQ"} {
		if _, ok := totp.Key(secret); ok {
			t.Errorf("[%s] is a key", secret)
		}
	}
}

func TestANewSecretIs32Base32CharactersOfItsOwn(t *testing.T) {
	first, second := totp.NewSecret(), totp.NewSecret()

	if !regexp.MustCompile(`^[A-Z2-7]{32}$`).MatchString(first) {
		t.Errorf("the secret is %q", first)
	}
	if key, ok := totp.Key(first); !ok || len(key) != 20 {
		t.Errorf("the secret decodes to %d bytes, %v", len(key), ok)
	}
	if first == second {
		t.Error("two secrets were the same")
	}
}
