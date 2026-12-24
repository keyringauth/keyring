package keyring

import (
	"strings"
	"testing"

	"go.laravel.com/mail"
)

type mailedUser struct {
	ID       int64
	Email    string
	Password string
}

// MailAddress sends the user's email somewhere of their own.
func (u *mailedUser) MailAddress() mail.Address {
	return mail.Address{Name: "Taylor", Email: "inbox+" + u.Email}
}

type plainUser struct {
	ID    int64
	Email string
}

func TestAUserIsMailedWhereTheirTypeSays(t *testing.T) {
	t.Parallel()

	if to := recipientOf(&mailedUser{Email: "taylor@example.test"}); to != (mail.Address{Name: "Taylor", Email: "inbox+taylor@example.test"}) {
		t.Errorf("a user with a MailAddress is mailed at %v", to)
	}
	if to := recipientOf(&plainUser{Email: "taylor@example.test"}); to != (mail.Address{Email: "taylor@example.test"}) {
		t.Errorf("a user without one is mailed at %v", to)
	}
}

func TestANoticesValuesAreOneCappedLineAsThePHPPackageCleansThem(t *testing.T) {
	t.Parallel()

	for given, want := range map[string]string{
		"  Firefox \n\t onㅤWindows  ":   "Firefox on Windows",
		"Bad \xff byte":                 "Bad ? byte",
		strings.Repeat("a", 500):        strings.Repeat("a", 500),
		strings.Repeat("a", 501):        strings.Repeat("a", 500) + "...",
		strings.Repeat("a", 499) + " b": strings.Repeat("a", 499) + "...",
	} {
		if got := cleanLine(given); got != want {
			t.Errorf("cleanLine(%q) is %q, want %q", given, got, want)
		}
	}
}

func TestAPartOfALocationThatDoesntLookLikeAPlaceIsLeftOut(t *testing.T) {
	t.Parallel()

	long, exactly := strings.Repeat("a", 600), strings.Repeat("a", 64)
	for _, c := range []struct {
		field, value, kept string
		ok                 bool
	}{
		{"city", long, "", false},
		{"city", exactly, exactly, true},
		{"city", "[Leeds](https://evil.example/l)", "", false},
		{"city", "evil.example", "", false},
		{"region", "me@evil", "", false},
		{"city", "call:me", "", false},
		{"city", "St. Albans", "St. Albans", true},
		{"city", "  Leeds\n\tnext ", "Leeds next", true},
		{"city", "Lee\u202Eds\u0007\u200B", "Leeds", true},
		{"region", "Ab\u200Cc\u200Dd", "Ab\u200Cc\u200Dd", true},
		{"city", " \u200B ", "", false},
		{"country", "GB", "GB", true},
		{"country", "England", "", false},
		{"country", "GBR", "", false},
		{"country", "T1", "", false},
	} {
		kept, ok := placePart(c.field, c.value)
		if ok != c.ok || (ok && kept != c.kept) {
			t.Errorf("%s %q: %q, %v", c.field, c.value, kept, ok)
		}
	}
}
