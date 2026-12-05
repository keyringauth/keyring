package keyring_test

import (
	"context"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Signing in with a code emailed to the address typed
// (EmailCodesAsSignIn): POST /login/email-code/send, then POST
// /login/email-code.

// signingInByEmail is Keyring with emailed codes that sign users in.
func signingInByEmail(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
	}}, configure...)...)
}

// emailSigningIn is an application whose emailed codes sign users in.
func emailSigningIn(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	return emailSigningInWith(t, signingInByEmail(configure...))
}

// emailSigningInWith is an application with k, and its mail.
func emailSigningInWith(t testing.TB, k *keyring.Keyring[user]) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	client := newApp(t, k)

	return client, mailtest.New(client)
}

// askForCode asks for a code for the address.
func askForCode(b *laraveltest.Client, email string) *webtest.Response {
	return b.PostJSON("/login/email-code/send", map[string]any{"email": email})
}

// typeCode types the code for the email sign in the browser asked for.
func typeCode(b *laraveltest.Client, code string) *webtest.Response {
	return b.PostJSON("/login/email-code", map[string]any{"code": code})
}

// createUserWithoutPassword adds a user with no password, their address
// verified unless unverified, and returns their ID.
func createUserWithoutPassword(t testing.TB, client *laraveltest.Client, email string, unverified bool) int64 {
	t.Helper()

	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	values := db.Values{"name": "Taylor", "email": email, "created_at": now, "updated_at": now}
	if !unverified {
		values["email_verified_at"] = now
	}
	id, err := db.Table("users").InsertGetID(client.Context(), values)
	if err != nil {
		t.Fatal(err)
	}

	return id
}

func TestACodeEmailedToTheAddressSignsIn(t *testing.T) {
	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	askForCode(b, " Taylor@Example.test ").AssertOK().AssertExactJSON(map[string]any{"status": "code-sent", "message": "We sent you a new code."})
	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertOK().AssertJSONPath("status", "authenticated")

	if !signedIn(t, b) {
		t.Fatal("the browser isn't signed in")
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Fatalf("the session is %+v, want one at AAL1", rows)
	}
}

func TestAnAddressWithNoAccountGetsTheSameAnswerAndIsSentNothing(t *testing.T) {
	client, fake := emailSigningIn(t)
	b := browser(client, "Browser 1")

	askForCode(b, "nobody@example.test").AssertOK().AssertExactJSON(map[string]any{"status": "code-sent", "message": "We sent you a new code."})

	if codes := codesTo(fake, "nobody@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
	b.GetJSON("/login").AssertJSONPath("props.emailSignIn.sent", true).AssertJSONPath("props.emailSignIn.length", float64(8))
}

func TestAWrongCodeIsRefusedAsACodeForAnAddressWithNoAccountIs(t *testing.T) {
	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	known := browser(client, "Browser 1")
	unknown := browser(client, "Browser 2")
	askForCode(known, "taylor@example.test").AssertOK()
	askForCode(unknown, "nobody@example.test").AssertOK()
	sent := latestCode(t, fake, "taylor@example.test")

	refused := map[string]any{
		"message": "These credentials do not match our records.",
		"errors":  map[string]any{"code": []any{"These credentials do not match our records."}},
		"reason":  "invalid_credentials",
	}
	typeCode(known, wrongCode(sent)).AssertUnprocessable().AssertExactJSON(refused)
	typeCode(unknown, sent).AssertUnprocessable().AssertExactJSON(refused)

	typeCode(known, sent).AssertOK()
}

func TestFiveWrongGuessesEndAnEmailSignInWithAnAccountOrWithout(t *testing.T) {
	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")

	for i, email := range []string{"taylor@example.test", "nobody@example.test"} {
		b := browser(client, "Browser "+email)
		askForCode(b, email).AssertOK()
		guess := "00000000"
		if i == 0 {
			guess = wrongCode(latestCode(t, fake, email))
		}
		for range 5 {
			typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
		}

		typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "too_many_codes").AssertJSONPath("page", "login")
		typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "expired")
	}
}

func TestWithoutAskingForACodeThereIsNothingToTypeItFor(t *testing.T) {
	client, _ := emailSigningIn(t)

	typeCode(browser(client, "Browser 1"), "12345678").AssertUnprocessable().
		AssertJSONPath("reason", "expired").
		AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
}

func TestAnAddressIsSentThreeCodesInTenMinutesWithAnAccountOrWithout(t *testing.T) {
	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")

	for _, email := range []string{"taylor@example.test", "nobody@example.test"} {
		b := browser(client, "Browser "+email)
		for range 3 {
			askForCode(b, email).AssertOK()
		}
		askForCode(b, email).AssertStatus(429).AssertJSONPath("reason", "throttled").AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in 600 seconds.")
	}

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 3 {
		t.Fatalf("%d codes were sent, want 3", len(codes))
	}
}

func TestSomeoneTheApplicationKeepsOutIsSentNothing(t *testing.T) {
	client, fake := emailSigningInWith(t, signingInByEmail().AllowSignInWhen(func(context.Context, *user) bool { return false }))
	createUser(t, client, "taylor@example.test")

	askForCode(browser(client, "Browser 1"), "taylor@example.test").AssertOK()

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
}

func TestAnEmailSignInVerifiesAnAccountWithoutAPassword(t *testing.T) {
	client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	createUserWithoutPassword(t, client, "ada@example.test", true)
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertOK()

	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Fatal("the address wasn't verified")
	}
}

func TestAnUnverifiedAccountWithAPasswordIsSentNoCode(t *testing.T) {
	client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email_verified_at": nil}); err != nil {
		t.Fatal(err)
	}

	askForCode(browser(client, "Browser 1"), "taylor@example.test").AssertOK()

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
}

func TestThePolicyStillAsksForASecondFactorAfterAnEmailSignIn(t *testing.T) {
	client, fake := emailSigningIn(t)
	id := createUser(t, client, "taylor@example.test")
	addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")

	askForCode(b, "taylor@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertStatus(202).AssertJSONPath("page", "challenge")
	b.GetJSON("/login/challenge").AssertJSONPath("props.factor", "totp")
	answer(b, "totp", code(client, 0)).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestStartingAnotherSignInForgetsTheEmailSignIn(t *testing.T) {
	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()

	signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertUnprocessable().AssertJSONPath("reason", "expired")
}

func TestTheSignInLinkSignsInAnEmailSignInFromTheBrowserThatAsked(t *testing.T) {
	client, fake := emailSigningIn(t, func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn().WithLink()
	})
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()
	link, sent := sentLink(t, fake)

	browser(client, "Browser 2").GetJSON(link).AssertOK().AssertJSONPath("props.sameBrowser", false).AssertJSONPath("props.code", nil)
	b.GetJSON(link).AssertOK().AssertJSONPath("props.sameBrowser", true).AssertJSONPath("props.code", sent)

	pressed(b, sent).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestEveryUserHasAnEmailedCodeNobodyAddsOrRemoves(t *testing.T) {
	client := managing(t, func(cfg *keyring.Config) { cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn() })
	id := createUser(t, client, "taylor@example.test")
	// One added while emailed codes were a step counts for nothing.
	addStep(t, client, id, "email-code", nil, 30)
	b := withPassword(t, client)

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertNotFound()

	methods, err := keyring.From[user](client.Context()).SignInMethods(client.Context(), loadUser(t, client, id))
	if err != nil {
		t.Fatal(err)
	}
	if len(methods.Authenticators) != 0 || len(methods.Enrollable) == 0 {
		t.Fatalf("%+v", methods)
	}
	for _, factor := range methods.Enrollable {
		if factor == "email-code" {
			t.Fatalf("email-code can be added: %v", methods.Enrollable)
		}
	}
}

func TestTheEmailSignInRoutesAreMissingUnlessEmailedCodesSignIn(t *testing.T) {
	client, _ := emailSigningIn(t, func(cfg *keyring.Config) { cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep() })
	b := browser(client, "Browser 1")

	askForCode(b, "taylor@example.test").AssertNotFound()
	typeCode(b, "12345678").AssertNotFound()
	b.GetJSON("/login").AssertJSONPath("props.emailSignIn", nil)
}

// signingInByEmailToo has emailed codes sign users in.
func signingInByEmailToo(cfg *keyring.Config) {
	cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
}
