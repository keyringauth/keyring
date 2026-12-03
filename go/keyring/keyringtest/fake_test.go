package keyringtest_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/internal/faked"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"
)

// The fake: factor checks a test decides, and the assertions on what was
// checked, as the PHP package's Keyring::fake() and the Rust crate's
// testing_fake.rs.

func TestItRefusesToFakeInProduction(t *testing.T) {
	client := newApp(t, keyring.New[user](), production)
	createUser(t, client, email)

	rec := &recorder{TB: t}
	fatally(func() { keyringtest.New[user](rec, client).Fake().Pass("password") })

	if failures := rec.failures(); len(failures) != 1 || !strings.Contains(failures[0], "can't be used in production") {
		t.Errorf("New said %q, want it refused in production", failures)
	}
	b := browser(client)
	signIn(b, email, "wrong").AssertStatus(422)
	if signedIn(t, b) {
		t.Error("a wrong password signed in")
	}
}

func TestAFakeInstalledByHandDecidesNothingInProduction(t *testing.T) {
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) { cfg.Timebox = 0 }), production)
	createUser(t, client, email)
	fake := installByHand(t, client)
	fake.Pass("password")

	b := browser(client)
	signIn(b, email, "wrong").AssertStatus(422)
	b.PostJSON("/login", map[string]any{"email": email}).AssertInvalid("password")
	if signedIn(t, b) {
		t.Error("a wrong password signed in")
	}

	fake.Fail("password")
	signIn(b, email, password).AssertOK()
	if !signedIn(t, b) {
		t.Error("the right password didn't sign in")
	}
	fake.AssertNothingChecked()
}

func TestItPassesAPasswordForWhoeverTheNameIdentifies(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	createUser(t, client, email)
	keyringtest.New[user](t, client).Fake().Pass("password")

	b := browser(client)
	signIn(b, "nobody@example.test", "anything").AssertStatus(422)
	if signedIn(t, b) {
		t.Fatal("a name nobody has signed in")
	}

	// Nothing posted at all: the password's rules are skipped.
	b.PostJSON("/login", map[string]any{"email": email}).AssertOK()
	if !signedIn(t, b) {
		t.Error("the passed password didn't sign in")
	}
}

func TestItPassesASecondFactorWithoutItsProof(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	kt := keyringtest.New[user](t, client)
	app := kt.Add(createUser(t, client, email), keyringtest.TOTP())

	b := browser(client)
	signIn(b, email, password).AssertStatus(202).AssertJSONPath("page", "challenge")
	kt.Fake().Pass("totp")

	b.PostJSON("/login/challenge/totp", map[string]any{}).AssertOK()
	if !signedIn(t, b) {
		t.Error("the passed code didn't sign in")
	}
	// Marked as used, as a real code would have it.
	if lastUsedAt(t, client, app.ID) == nil {
		t.Error("the passed authenticator app isn't marked as used")
	}
}

func TestItFailsFactorsOnDemand(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	kt := keyringtest.New[user](t, client)
	app := kt.Add(createUser(t, client, email), keyringtest.TOTP())
	kt.Fake().Fail("totp")

	b := browser(client)
	signIn(b, email, password).AssertStatus(202)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(app, 0)}).AssertInvalid("code")
	if signedIn(t, b) {
		t.Error("a failed code signed in")
	}
}

func TestItAssertsWhichFactorsWereCheckedAndHowTheyWent(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	rec := &recorder{TB: t}
	kt := keyringtest.New[user](rec, client)
	kt.Add(createUser(t, client, email), keyringtest.TOTP())
	fake := kt.Fake().Fail("totp")
	fake.AssertNothingChecked()

	b := browser(client)
	signIn(b, email, "wrong")
	// An account nobody has is never checked.
	signIn(b, "nobody@example.test", "wrong")
	signIn(b, email, password)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": "123456"})

	fake.AssertFailedTimes("password", 1).
		AssertVerified("password").
		AssertVerifiedTimes("password", 1).
		AssertFailed("totp").
		AssertNotChecked("recovery")
	if failures := rec.failures(); len(failures) > 0 {
		t.Errorf("the assertions failed: %q", failures)
	}
	want := []keyringtest.Check{{Factor: "password", Verified: false}, {Factor: "password", Verified: true}, {Factor: "totp", Verified: false}}
	if checks := fake.Checks(); !slices.Equal(checks, want) {
		t.Errorf("the checks are %v, want %v", checks, want)
	}

	fake.AssertVerified("totp")
	fake.AssertVerifiedTimes("password", 2)
	fake.AssertNotChecked("totp")
	fake.AssertNothingChecked()
	want2 := []string{
		"The [totp] factor never verified.",
		"The [password] factor verified 1 times instead of 2.",
		"The [totp] factor was checked.",
		`Factors were checked: ["password" "totp"].`,
	}
	if failures := rec.failures(); !slices.Equal(failures, want2) {
		t.Errorf("the assertions said %q, want %q", failures, want2)
	}
}

func TestItNotesRealChecksToo(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	kt := keyringtest.New[user](t, client)
	app := kt.Add(createUser(t, client, email), keyringtest.TOTP())
	fake := kt.Fake()

	b := browser(client)
	signIn(b, email, password).AssertStatus(202)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": "000000"})
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(app, 0)}).AssertOK()

	fake.AssertVerified("password").AssertFailedTimes("totp", 1).AssertVerifiedTimes("totp", 1)
}

func TestItPassesAPasskeyThatNamesOneOfTheUsersKeys(t *testing.T) {
	client := newApp(t, keyring.New[user](passkeysOn))
	kt := keyringtest.New[user](t, client)
	key := keyringtest.NewVirtualAuthenticator()
	added := key.AddTo(kt, createUser(t, client, email))
	key.CorruptSignature = true

	b := browser(client)
	options := b.GetJSON("/login/passkey/options").AssertOK().JSON[map[string]any]()["options"].(map[string]any)
	answer := key.Assert(t, options)
	fake := kt.Fake().Pass("passkey")

	b.PostJSON("/login/passkey", map[string]any{"credential": answer}).AssertOK()
	if !signedIn(t, b) {
		t.Error("the passed passkey didn't sign in")
	}
	fake.AssertVerified("passkey")
	if lastUsedAt(t, client, added.ID) == nil {
		t.Error("the passed passkey isn't marked as used")
	}

	// A key nobody has identifies nobody, passed or not.
	other := browser(client)
	stranger := keyringtest.NewVirtualAuthenticator().Assert(t, options)
	other.PostJSON("/login/passkey", map[string]any{"credential": stranger}).AssertStatus(422)
	fake.AssertVerifiedTimes("passkey", 1)
}

func TestItDecidesAConfirm(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	client.FreezeSecond()
	createUser(t, client, email)
	b := browser(client)
	signIn(b, email, password).AssertOK()
	client.Travel(time.Hour)
	keyringtest.New[user](t, client).Fake().Pass("password")

	b.DeleteJSON("/danger").AssertStatus(423)
	b.GetJSON("/confirm")
	b.PostJSON("/confirm/password", map[string]any{}).AssertOK()
	b.DeleteJSON("/danger").AssertNoContent()
}

func TestAFakeMadeAgainStartsAfresh(t *testing.T) {
	client := newApp(t, keyring.New[user]())
	createUser(t, client, email)
	kt := keyringtest.New[user](t, client)
	first := kt.Fake().Pass("password")
	second := kt.Fake()

	signIn(browser(client), email, "wrong").AssertStatus(422)

	second.AssertFailedTimes("password", 1)
	if checks := first.Checks(); len(checks) != 0 {
		t.Errorf("the first fake noted %v after it was replaced", checks)
	}
}

// installByHand installs a fake for the application without keyringtest,
// as nothing outside Keyring can, so it's there even in production.
func installByHand(t testing.TB, client *laraveltest.Client) *keyringtest.Fake {
	fake := keyringtest.NewFakeForTest(t)
	t.Cleanup(faked.Install(keyring.From[user](client.Context()), fake))

	return fake
}

// production runs the application in production, on the host the test
// client sends its requests to.
var production = laraveltest.Env(map[string]string{"APP_ENV": "production", "APP_URL": "http://example.com"})

// passkeysOn turns passkeys on.
func passkeysOn(cfg *keyring.Config) {
	cfg.Factors.Passkeys = true
}
