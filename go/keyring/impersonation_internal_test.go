package keyring

import (
	"net/http/httptest"
	"testing"

	"go.laravel.com/web"
)

type stubAuthenticatable struct{}

func (stubAuthenticatable) AuthIdentifier() string    { return "" }
func (stubAuthenticatable) AuthPassword() string      { return "" }
func (stubAuthenticatable) AuthRememberToken() string { return "" }

type (
	pointerNamed struct {
		stubAuthenticatable
		Name  *string
		Email string
	}
	plainlyNamed struct {
		stubAuthenticatable
		Name  string
		Email string
	}
	nameless struct {
		stubAuthenticatable
		Email string
	}
	nothingToGoBy struct {
		stubAuthenticatable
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

// The route named "logout", Keyring's or the application's own with
// Keyring's routes off, and a listed route sign out only on a method that
// isn't GET, HEAD or OPTIONS, in any case: a page load, or a link from
// another site, never signs out.
func TestOnlyAnUnsafeMethodSignsOutInAnyCase(t *testing.T) {
	k := &Keyring[nameless]{config: Config{Impersonation: Impersonation{SignOutRoutes: []string{"own.sign-out"}}}}

	for _, route := range []string{"logout", "own.sign-out"} {
		for method, want := range map[string]bool{
			"POST": true, "post": true, "DELETE": true, "Put": true,
			"GET": false, "get": false, "Get": false, "HEAD": false, "head": false, "OPTIONS": false, "options": false,
		} {
			r := web.NewRequest(httptest.NewRequest(method, "/", nil))
			r.SetRoute(web.Route{Name: route})

			if got := k.signsOut(r); got != want {
				t.Errorf("%s to %q signs out: %v, want %v", method, route, got, want)
			}
		}
	}

	r := web.NewRequest(httptest.NewRequest("POST", "/", nil))
	r.SetRoute(web.Route{Name: "own.elsewhere"})
	if k.signsOut(r) {
		t.Error("a POST to a route that isn't listed signs out")
	}
}
