package keyring_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"

	"github.com/keyringphp/keyring/go/keyring"
)

// An application keeps some accounts out, here those whose name it has
// changed to start with "Banned", as the PHP package's SignInGateTest has
// it. However they come, they're answered like nobody at all.

// notBanned lets in anyone whose name doesn't start with "Banned".
func notBanned(_ context.Context, u *user) bool {
	return !strings.HasPrefix(u.Name, "Banned")
}

// gated is Keyring with notBanned.
func gated(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(configure...).AllowSignInWhen(notBanned)
}

func ban(t testing.TB, client *laraveltest.Client) {
	t.Helper()

	rename(t, client, "taylor@example.test", "Banned Taylor")
}

func TestAnAccountKeptOutIsAnsweredAsAWrongPasswordIs(t *testing.T) {
	client := newApp(t, gated())
	createUser(t, client, "taylor@example.test")
	signIn(browser(client, "Browser 0"), "taylor@example.test", password).AssertOK()
	ban(t, client)
	b := browser(client, "Browser 1")

	refused := signIn(b, "taylor@example.test", password).AssertUnprocessable()
	wrongly := signIn(browser(client, "Browser 2"), "taylor@example.test", wrong).AssertUnprocessable()
	if got, want := refused.JSON[map[string]any](), wrongly.JSON[map[string]any](); !reflect.DeepEqual(got, want) {
		t.Errorf("refused with %v, a wrong password with %v", got, want)
	}
	if signedIn(t, b) {
		t.Error("an account the application keeps out signed in")
	}
	if keyring.From[user](client.Context()).AllowsSignIn(nil, taylor(t, client)) {
		t.Error("AllowsSignIn lets a banned account in")
	}
}

func TestAPasskeyAloneOfAnAccountKeptOutIsRefused(t *testing.T) {
	client := newApp(t, gated())
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	ban(t, client)
	b := browser(client, "Browser 1")

	// The passkey's owner is loaded with Find, not FindForLogin, as the PHP
	// package loads it: the gate is what keeps them out.
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertUnprocessable().
		AssertJSONPath("errors.credential.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Error("a passkey signed in an account the application keeps out")
	}
}

func TestASignInWaitingForItsSecondFactorEndsOnceTheAccountIsKeptOut(t *testing.T) {
	client := newApp(t, gated())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	ban(t, client)

	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
	if signedIn(t, b) {
		t.Error("a sign in finished for an account the application keeps out")
	}
}

func TestASignedInAccountThatIsKeptOutIsSignedOutEverywhereByItsFirstRequest(t *testing.T) {
	client := newApp(t, gated(withDevices))
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	laptop := browser(client, "Laptop")
	rememberMe(t, laptop)
	phone := signedInBrowser(t, client, "Phone")
	trustEveryDevice(t, client)
	token := rememberTokenOf(t, client, "taylor@example.test")

	ban(t, client)

	assertSignedOut(t, phone.GetJSON("/user/sessions"))
	if open := openRecords(t, client); len(open) != 0 {
		t.Errorf("records %v are still open", open)
	}
	if trusted := trustedDevices(t, client); len(trusted) != 0 {
		t.Errorf("devices %v are still trusted", trusted)
	}
	if rememberTokenOf(t, client, "taylor@example.test") == token {
		t.Error("the remember token is the one the laptop's cookie carries")
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 || *revoked[0].Meta != `{"count":2}` {
		t.Errorf("logged %+v", revoked)
	}
	if ended := loggedOf(t, client, "session_ended"); len(ended) != 1 || *ended[0].Meta != `{"reason":"not_allowed"}` {
		t.Errorf("logged %+v", ended)
	}
	for _, row := range sessionRows(t, client) {
		if endReasonOf(t, client, row.ID) != "not_allowed" {
			t.Errorf("record %s ended as %q", row.ID, endReasonOf(t, client, row.ID))
		}
	}

	// The laptop, which stayed away, finds out on its own next request,
	// without ending everything again.
	token = rememberTokenOf(t, client, "taylor@example.test")
	assertSignedOut(t, laptop.GetJSON("/user/sessions"))
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 {
		t.Errorf("signing out everywhere was logged %d times", len(revoked))
	}
	if ended := loggedOf(t, client, "session_ended"); len(ended) != 2 {
		t.Errorf("logged %d session endings, want each browser's", len(ended))
	}
	if rememberTokenOf(t, client, "taylor@example.test") != token {
		t.Error("the laptop's request changed the remember token again")
	}
}

func TestARememberMeCookieOfAnAccountKeptOutBringsNothingBackEvenOnceLetIn(t *testing.T) {
	client := newApp(t, gated())
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))

	ban(t, client)
	assertSignedOut(t, lostSession(t, client, held, "Browser 1").GetJSON("/user/sessions"))
	if ended := loggedOf(t, client, "session_ended"); len(ended) != 1 || *ended[0].Meta != `{"reason":"not_allowed"}` {
		t.Errorf("logged %+v", ended)
	}
	if resumed := loggedOf(t, client, "session_resumed"); len(resumed) != 0 {
		t.Errorf("a kept-out account's session was resumed: %+v", resumed)
	}

	// Let back in, the cookie brings nothing back: keeping the account out
	// ended everything it had.
	rename(t, client, "taylor@example.test", "Taylor")
	b := lostSession(t, client, held, "Browser 1")
	b.GetJSON("/user/sessions").AssertUnauthorized()
	if signedIn(t, b) {
		t.Error("the cookie signed a browser in once the account was let back")
	}
}

func TestASignInTheApplicationStartedItselfIsSignedOutWhenKeptOut(t *testing.T) {
	client := newApp(t, gated(), webRoutes(func(route *routing.Router) {
		route.Post("/own-sign-in", ownSignIn)
	}))
	createUser(t, client, "taylor@example.test")
	ban(t, client)
	b := browser(client, "Browser 1")

	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()
	assertSignedOut(t, b.GetJSON("/user/sessions"))
}

func TestRegisteringNeverSignsInSomeoneKeptOut(t *testing.T) {
	client := newApp(t, registering(registrar{}, revealing).AllowSignInWhen(func(context.Context, *user) bool { return false }))
	b := browser(client, "Browser 1")

	b.PostJSON("/register", registration("ada@example.test")).AssertOK().AssertJSONPath("status", "registered")
	if signedIn(t, b) {
		t.Error("registering signed in someone the application keeps out")
	}
}

func TestEveryoneElseSignsIn(t *testing.T) {
	client := newApp(t, gated())
	createUser(t, client, "taylor@example.test")

	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/user/sessions").AssertOK()
}
