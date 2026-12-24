package keyring

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"keyringauth.com/go/webauthn"
)

func TestAFreezesWaitIsSaidAsCarbonSaysItRoundedUp(t *testing.T) {
	t.Parallel()

	for span, want := range map[int64]string{
		0:               "1 second",
		1:               "1 second",
		59:              "59 seconds",
		60:              "1 minute",
		61:              "2 minutes",
		3599:            "1 hour",
		3601:            "2 hours",
		23*3600 + 1:     "1 day",
		6 * 24 * 3600:   "6 days",
		6*24*3600 + 1:   "1 week",
		7 * 24 * 3600:   "1 week",
		7*24*3600 + 1:   "2 weeks",
		29*24*3600 + 1:  "1 month",
		400 * 24 * 3600: "2 years",
	} {
		if got := humanSpan(span); got != want {
			t.Errorf("%d seconds is %q, want %q", span, got, want)
		}
	}
}

func TestNamesAreTrimmedCutAndDefaulted(t *testing.T) {
	t.Parallel()

	for name, want := range map[any]string{
		nil:                     "Passkey",
		"   ":                   "Passkey",
		42.0:                    "Passkey",
		"  Laptop  ":            "Laptop",
		string(make([]byte, 0)): "Passkey",
	} {
		if got := nameFrom(map[string]any{"name": name}, "Passkey"); got != want {
			t.Errorf("%v: %q", name, got)
		}
	}

	long := ""
	for range 70 {
		long += "x"
	}
	if got := nameFrom(map[string]any{"name": long}, "Passkey"); len(got) != 64 {
		t.Errorf("%d characters", len(got))
	}
	// A wide character takes two of the 64 columns, as Str::limit() counts.
	wide := ""
	for range 40 {
		wide += "鍵"
	}
	if got := []rune(nameFrom(map[string]any{"name": wide}, "Passkey")); len(got) != 32 {
		t.Errorf("%d characters", len(got))
	}
}

func TestURLsAreEncodedAsRawurlencodeDoes(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]string{
		"taylor+1@example.com": "taylor%2B1%40example.com",
		"My App":               "My%20App",
		"a-b_c.d~e":            "a-b_c.d~e",
		"é":                    "%C3%A9",
	} {
		if got := rawURLEncode(value); got != want {
			t.Errorf("%q is %q, want %q", value, got, want)
		}
	}
}

func TestAQRCodeIsAnSVGOf192Pixels(t *testing.T) {
	t.Parallel()

	svg, err := qrCode("otpauth://totp/App:taylor%40example.com?secret=ABC")
	if err != nil {
		t.Fatal(err)
	}
	if len(svg) < 200 || svg[:4] != "<svg" || svg[len(svg)-6:] != "</svg>" {
		t.Fatalf("%s", svg)
	}
}

func TestAnAAGUIDIsWrittenAsRFC4122InLowercase(t *testing.T) {
	t.Parallel()

	raw, _ := webauthn.DecodeAny("-LGqb3gG0GqMm6u3bqzRpA")
	if got := formatUUID(raw); got != "f8b1aa6f-7806-d06a-8c9b-abb76eacd1a4" {
		t.Fatal(got)
	}
	if got := formatUUID(nil); got != "00000000-0000-0000-0000-000000000000" {
		t.Fatal(got)
	}
}

func TestAChangeIsBoundToTheNameARenameGives(t *testing.T) {
	t.Parallel()

	name := "Old phone"
	sum := sha256.Sum256([]byte(name))
	if got := freezeChange("rename", "a", &name); got != "rename:a:"+hex.EncodeToString(sum[:]) {
		t.Fatal(got)
	}
	if got := freezeChange("remove", "a", nil); got != "remove:a" {
		t.Fatal(got)
	}
}
