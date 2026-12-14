package keyring

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	"keyringauth.com/go/totp"
)

func TestCodesLoseTheSpacesAndDashesTheyrePastedWith(t *testing.T) {
	t.Parallel()

	for typed, want := range map[string]string{
		"123 456":      "123456",
		"123-456":      "123456",
		" 12\t3\n456 ": "123456",
		"12 - 34\v56":  "123456",
		"12 3456":      "12 3456",
	} {
		if got := normalizeCode(typed); got != want {
			t.Errorf("%q normalized to %q, want %q", typed, got, want)
		}
	}
}

func TestOnlyKeyringsAndFortifysFormsAreRecoveryCodes(t *testing.T) {
	t.Parallel()

	for typed, want := range map[string]string{
		"ABCD-efgh-2345-6723-4567-abcd-ef": "abcdefgh234567234567abcdef",
		"abcd efgh 2345 6723 4567 abcd ef": "abcdefgh234567234567abcdef",
		"Fortify1234567890abc":             "Fortify1234567890abc",
	} {
		if got, ok := canonicalRecoveryCode(typed); !ok || got != want {
			t.Errorf("%q is %q, %v, want %q", typed, got, ok, want)
		}
	}
	for _, typed := range []string{"short", "abcd-efgh-2345-6789-abcd-efgh-ab", "abcdefgh234567234567abcde", "Fortify1234567890ab!", ""} {
		if got, ok := canonicalRecoveryCode(typed); ok {
			t.Errorf("%q is the code %q", typed, got)
		}
	}
}

func TestRecoveryCodesAreThePHPPackagesKeyedHashOfTheCanonicalForm(t *testing.T) {
	t.Parallel()

	code, _ := canonicalRecoveryCode("AAAA AAAA-AAAA-AAAA-AAAA-AAAA-AA")

	// hash_hmac('sha256', 'aaaaaaaaaaaaaaaaaaaaaaaaaa', hash_hkdf('sha256',
	// '0123456789abcdef0123456789abcdef', 32, 'keyring:recovery-codes'))
	hashed, err := keyedHash([]byte("0123456789abcdef0123456789abcdef"), "recovery-codes", code)
	if err != nil || hashed != "9dd5fde81e29e233d7c2a68998854cc1757142604c2854cd8acfdf62cd03de6b" {
		t.Errorf("the hash is %s, %v", hashed, err)
	}
}

func TestANewSetIsEightCodesOf26Base32CharactersInGroupsOfFour(t *testing.T) {
	t.Parallel()

	k := New[struct {
		authenticatable
		ID int64
	}]()
	k.config.Factors.RecoveryCodes = 8
	ctx := laraveltest.New(t, laravel.Options{}).Context()

	set, err := k.GenerateRecoveryCodes(ctx)
	if err != nil {
		t.Fatal(err)
	}

	shape := regexp.MustCompile(`^[a-z2-7]{4}(-[a-z2-7]{4}){5}-[a-z2-7]{2}$`)
	var hashes []string
	if err := json.Unmarshal([]byte(set.Secret), &hashes); err != nil {
		t.Fatal(err)
	}
	if len(set.Codes) != 8 || len(hashes) != 8 {
		t.Fatalf("a set has %d codes and %d hashes", len(set.Codes), len(hashes))
	}
	for i, code := range set.Codes {
		if !shape.MatchString(code) {
			t.Errorf("the code %q isn't in groups of four", code)
		}
		candidates, err := recoveryCandidates(ctx, strings.ReplaceAll(code, "-", ""))
		if err != nil || candidates[0] != hashes[i] {
			t.Errorf("the code %d is stored as %s, want its keyed hash %v", i, hashes[i], candidates)
		}
		if strings.Contains(set.Secret, strings.ReplaceAll(code, "-", "")) {
			t.Error("the secret holds a code")
		}
	}
	if set.Codes[0] == set.Codes[1] {
		t.Error("two codes are the same")
	}

	// Printed, it gives nothing away.
	for _, printed := range []string{fmt.Sprint(set), fmt.Sprintf("%v %+v %#v %s", set, set, set, set)} {
		if strings.Contains(printed, set.Codes[0]) || strings.Contains(printed, hashes[0]) {
			t.Errorf("a set printed as %s", printed)
		}
	}
}

func TestTheLastStepReadsAsPHPStoredIt(t *testing.T) {
	t.Parallel()

	meta := func(raw string) *string { return &raw }

	for raw, want := range map[string]int64{
		`{"algorithm":"sha1"}`:     0,
		`{"last_timestep":42}`:     42,
		`{"last_timestep":"42"}`:   42,
		`{"last_timestep":42.0}`:   42,
		`{"last_timestep":"nope"}`: 1<<63 - 1,
		// Past what an int64 holds, either way, fails closed too.
		`{"last_timestep":1e300}`:    1<<63 - 1,
		`{"last_timestep":-1e300}`:   1<<63 - 1,
		`{"last_timestep":"-1e300"}`: 1<<63 - 1,
		`{"last_timestep":"-Inf"}`:   1<<63 - 1,
		`{"last_timestep":[1]}`:      1<<63 - 1,
		`{"last_timestep":null}`:     0,
		`not json`:                   0,
	} {
		if got := lastStepOf(meta(raw)); got != want {
			t.Errorf("%s is step %d, want %d", raw, got, want)
		}
	}
	if got := lastStepOf(nil); got != 0 {
		t.Errorf("no meta is step %d", got)
	}
}

func TestTheDigestComesFromTheMetaAndDefaultsToSHA1(t *testing.T) {
	t.Parallel()

	meta := func(raw string) *string { return &raw }

	for raw, want := range map[string]totp.Algorithm{`{}`: totp.SHA1, `{"algorithm":"sha512"}`: totp.SHA512, `{"algorithm":null}`: totp.SHA1} {
		if got, ok := totpAlgorithmOf(meta(raw)); !ok || got != want {
			t.Errorf("%s is %q, %v", raw, got, ok)
		}
	}
	if got, ok := totpAlgorithmOf(nil); !ok || got != totp.SHA1 {
		t.Errorf("no meta is %q, %v", got, ok)
	}
	for _, raw := range []string{`{"algorithm":"md5"}`, `{"algorithm":1}`} {
		if _, ok := totpAlgorithmOf(meta(raw)); ok {
			t.Errorf("%s is a digest", raw)
		}
	}
}

func TestMetaIsWrittenBackAsPHPsArrayCastWritesIt(t *testing.T) {
	t.Parallel()

	meta := func(raw string) *string { return &raw }

	for _, c := range []struct {
		before *string
		want   string
	}{
		{nil, `{"last_timestep":7}`},
		{meta(`[]`), `{"last_timestep":7}`},
		{meta(`null`), `{"last_timestep":7}`},
		// Its keys where they were, a new one last, and PHP's escapes.
		{meta(`{"z":1,"algorithm":"sha1","name":"é/x","n":1.5,"list":[1,"a"],"o":{"b":true}}`), `{"z":1,"algorithm":"sha1","name":"\u00e9\/x","n":1.5,"list":[1,"a"],"o":{"b":true},"last_timestep":7}`},
		// One already there keeps its place.
		{meta(`{"last_timestep":3,"algorithm":"sha256"}`), `{"last_timestep":7,"algorithm":"sha256"}`},
	} {
		got, err := withMeta(c.before, "last_timestep", int64(7))
		if err != nil || got != c.want {
			t.Errorf("withMeta(%v) is %s, %v, want %s", c.before, got, err, c.want)
		}
	}
}

func TestAUsedUpSetIsNoFactor(t *testing.T) {
	t.Parallel()

	set := authenticator{ID: "codes", Factor: "recovery", remaining: 1}
	if got := set.categories(); len(got) != 1 || got[0] != possession {
		t.Errorf("a set with a code left proves %v", got)
	}

	set.remaining = 0
	if got := set.wouldProve(1); len(got.Categories) != 0 {
		t.Errorf("a used-up set would prove %v", got.Categories)
	}

	if got := set.presented(); got["remaining"] != 0 || got["replace"] != false {
		t.Errorf("a set is shown as %v", got)
	}
}
