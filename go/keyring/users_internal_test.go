package keyring

import (
	"strings"
	"testing"
)

// authenticatable gives a user type made up for a test the methods
// auth.Authenticatable asks for, for the tests that never sign it in.
type authenticatable struct{}

func (authenticatable) AuthIdentifier() string    { return "" }
func (authenticatable) AuthPassword() string      { return "" }
func (authenticatable) AuthRememberToken() string { return "" }

// identifiedBy is a user type whose AuthIdentifier returns what it holds.
type identifiedBy struct {
	authenticatable
	ID         int64
	identifier string
}

func (u identifiedBy) AuthIdentifier() string { return u.identifier }

func TestAUserIsSignedInOnlyWhenItsAuthIdentifierIsItsID(t *testing.T) {
	t.Parallel()

	if err := checkIdentifier(&identifiedBy{ID: 42, identifier: "42"}); err != nil {
		t.Errorf("an AuthIdentifier that's the ID was refused: %v", err)
	}

	for _, identifier := range []string{"", "042", "taylor@example.test", "42 "} {
		err := checkIdentifier(&identifiedBy{ID: 42, identifier: identifier})
		if err == nil || !strings.Contains(err.Error(), "strconv.FormatInt") {
			t.Errorf("an AuthIdentifier of %q was let through: %v", identifier, err)
		}
	}
}
