package keyring

import "testing"

type (
	pointerNamed struct {
		Name  *string
		Email string
	}
	plainlyNamed struct {
		Name  string
		Email string
	}
	nameless struct {
		Email string
	}
	nothingToGoBy struct {
		ID   int64
		Name int
	}
)

func TestADisplayNameIsTheNameElseWhatTheUserSignsInWith(t *testing.T) {
	text := func(name *string) string {
		if name == nil {
			return "<nil>"
		}

		return *name
	}
	empty := ""
	ada := "Ada"
	cfg := Config{Username: "email"}

	for _, c := range []struct {
		named, want string
		got         *string
	}{
		{"a *string name", "Ada", (&Keyring[pointerNamed]{config: cfg}).displayNameOf(&pointerNamed{Name: &ada, Email: "ada@example.test"})},
		{"a nil *string name", "ada@example.test", (&Keyring[pointerNamed]{config: cfg}).displayNameOf(&pointerNamed{Email: "ada@example.test"})},
		// Kept as it is, as the PHP package keeps ''.
		{"an empty *string name", "", (&Keyring[pointerNamed]{config: cfg}).displayNameOf(&pointerNamed{Name: &empty, Email: "ada@example.test"})},
		{"an empty name", "", (&Keyring[plainlyNamed]{config: cfg}).displayNameOf(&plainlyNamed{Email: "ada@example.test"})},
		{"no name", "ada@example.test", (&Keyring[nameless]{config: cfg}).displayNameOf(&nameless{Email: "ada@example.test"})},
		// Neither, nor a panic.
		{"a name that isn't text, and no username", "<nil>", (&Keyring[nothingToGoBy]{config: cfg}).displayNameOf(&nothingToGoBy{ID: 1, Name: 7})},
	} {
		if text(c.got) != c.want {
			t.Errorf("%s: named %q, want %q", c.named, text(c.got), c.want)
		}
	}
}
