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
	if to := recipientOf(&mailedUser{Email: "taylor@example.test"}); to != (mail.Address{Name: "Taylor", Email: "inbox+taylor@example.test"}) {
		t.Errorf("a user with a MailAddress is mailed at %v", to)
	}
	if to := recipientOf(&plainUser{Email: "taylor@example.test"}); to != (mail.Address{Email: "taylor@example.test"}) {
		t.Errorf("a user without one is mailed at %v", to)
	}
}

func TestANoticesValuesAreOneCappedLineAsThePHPPackageCleansThem(t *testing.T) {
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
