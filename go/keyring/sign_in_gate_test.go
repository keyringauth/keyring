package keyring_test

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing).AllowSignInWhen(func(context.Context, *user) bool { return false }))
	b := browser(client, "Browser 1")

	b.PostJSON("/register", registration("ada@example.test")).AssertOK().AssertJSONPath("status", "registered")
	if signedIn(t, b) {
		t.Error("registering signed in someone the application keeps out")
	}
}

func TestEveryoneElseSignsIn(t *testing.T) {
	parallel(t)

	client := newApp(t, gated())
	createUser(t, client, "taylor@example.test")

	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/user/sessions").AssertOK()
}

func TestAKeptOutAccountsIdleSessionsStillEndEverywhere(t *testing.T) {
	parallel(t)

	client := newApp(t, gated(withDevices))
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	held := heldAfter(rememberMe(t, browser(client, "Laptop")))
	signedInBrowser(t, client, "Phone")
	token := rememberTokenOf(t, client, "taylor@example.test")

	// Past Sessions.RememberIdle, within Sessions.Absolute: both sessions
	// have idled out, but their records are still open, and "remember me"
	// could carry the laptop's on once the account is let back.
	ban(t, client)
	client.Travel(15 * 24 * time.Hour)
	trustEveryDevice(t, client)

	assertSignedOut(t, lostSession(t, client, held, "Laptop").GetJSON("/user/sessions"))
	if open := openRecords(t, client); len(open) != 0 {
		t.Errorf("records %v are still open", open)
	}
	for _, row := range sessionRows(t, client) {
		if reason := endReasonOf(t, client, row.ID); reason != "not_allowed" {
			t.Errorf("record %s ended as %q", row.ID, reason)
		}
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
}

func TestABrowserKeptOutIsSignedOutWhenItsSessionsCantAllEnd(t *testing.T) {
	parallel(t)

	client := newApp(t, gated(), withDDL)
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	rememberMe(t, browser(client, "Laptop"))
	phone := signedInBrowser(t, client, "Phone")
	laptop, own := recordOn(t, client, "Laptop"), recordOn(t, client, "Phone")
	refuseEnding(t, client, "old.id = '"+laptop+"' and new.revoked_at is not null")

	ban(t, client)

	phone.GetJSON("/user/sessions").AssertStatus(500)
	if reason := endReasonOf(t, client, own); reason != "not_allowed" {
		t.Errorf("this browser's record ended as %q", reason)
	}
	if signedIn(t, phone) {
		t.Error("the browser is still signed in")
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 0 {
		t.Errorf("logged %+v for sessions that didn't end", revoked)
	}
}

func TestARememberedBrowserKeptOutEndsItsRememberedSessionWhenTheRestCantEnd(t *testing.T) {
	parallel(t)

	client := newApp(t, gated(), withDDL)
	id := createUser(t, client, "taylor@example.test")
	rememberUser(t, client, id)
	held := heldAfter(rememberMe(t, browser(client, "Laptop")))
	signedInBrowser(t, client, "Phone")
	laptop, phone := recordOn(t, client, "Laptop"), recordOn(t, client, "Phone")
	refuseEnding(t, client, "old.id = '"+phone+"' and new.revoked_at is not null")

	ban(t, client)

	// Signing out everywhere fails (on PostgreSQL it rolls back whole), but
	// the session the laptop's "remember me" would carry on ends all the
	// same, as the PHP package's signOut() ends it for not_allowed.
	b := lostSession(t, client, held, "Laptop")
	b.GetJSON("/user/sessions").AssertStatus(500)
	if reason := endReasonOf(t, client, laptop); reason != "not_allowed" {
		t.Errorf("the remembered record ended as %q", reason)
	}
	if open := openRecords(t, client); !slices.Equal(open, []string{phone}) {
		t.Errorf("records %v are open, want the phone's alone", open)
	}
}

func TestAllowsSignInAnswersARequestWithoutASession(t *testing.T) {
	parallel(t)

	var unverified, banned, allowed bool
	client := newApp(t, registering(registrar{}).AllowSignInWhen(notBanned), apiRoutes(func(route *routing.Router) {
		route.Get("/allowed", func(r *web.Request) *web.Response {
			k := keyring.From[user](r)
			find := func(email string) *user {
				found, err := auth.ModelUsers[user]{}.FindForLogin(r, email)
				if err != nil || found == nil {
					t.Fatalf("%s isn't there: %v", email, err)
				}

				return found
			}
			unverified = k.AllowsSignIn(r, find("ada@example.test"))
			banned = k.AllowsSignIn(r, find("banned@example.test"))
			allowed = k.AllowsSignIn(r, find("taylor@example.test"))

			return web.NoContent()
		})
	}))
	unverifiedUser(t, client, "ada@example.test")
	createUser(t, client, "banned@example.test")
	rename(t, client, "banned@example.test", "Banned")
	createUser(t, client, "taylor@example.test")

	// The API group starts no session, so no link was followed in it.
	browser(client, "Browser 1").GetJSON("/api/allowed").AssertNoContent()
	if unverified {
		t.Error("an unverified address may sign in where registration hides who has an account")
	}
	if banned {
		t.Error("an account the application keeps out may sign in")
	}
	if !allowed {
		t.Error("a verified account the application lets in may not sign in")
	}
}
