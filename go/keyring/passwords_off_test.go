package keyring_test

import (
	"context"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Applications without passwords (Factors.Password off), and users the
// application turns them off for (AllowPasswordsWhen).

// passwordsOff has nobody sign in with a password, and emailed codes sign
// users in.
func passwordsOff(cfg *keyring.Config) {
	cfg.Factors.Password = false
	cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
}

// signedInByEmail is a browser signed in as the address with an emailed
// code.
func signedInByEmail(t testing.TB, client *laraveltest.Client, fake *mailtest.Fake, email string) *laraveltest.Client {
	t.Helper()

	b := browser(client, "Browser 1")
	askForCode(b, email).AssertOK()
	typeCode(b, latestCode(t, fake, email)).AssertOK()

	return b
}

func TestWithoutPasswordsTheirRoutesAreA404(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, passwords(passwordAction{}, passwordsOff))
	createUser(t, client, "taylor@example.test")
	b := signedInByEmail(t, client, fake, "taylor@example.test")
	guest := browser(client, "Browser 2")

	signIn(guest, "taylor@example.test", password).AssertNotFound()
	guest.GetJSON("/forgot-password").AssertNotFound()
	guest.PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertNotFound()
	guest.GetJSON("/reset-password/some-token").AssertNotFound()
	guest.PostJSON("/reset-password", map[string]any{"token": "t", "email": "taylor@example.test", "password": fresh}).AssertNotFound()
	b.PutJSON("/user/password", changing(password, fresh)).AssertNotFound()
	b.DeleteJSON("/user/password", removal(password)).AssertNotFound()
}

func TestWithoutPasswordsTheLoginPageOffersNoneAndSaysEmailSignInIsOn(t *testing.T) {
	parallel(t)

	client, _ := emailSigningInWith(t, passwords(passwordAction{}, passwordsOff))

	browser(client, "Browser 1").GetJSON("/login").
		AssertJSONPath("props.canResetPassword", false).
		AssertJSONPath("props.canSignInWithPassword", false).
		AssertJSONPath("props.emailSignIn", map[string]any{"length": float64(8), "sent": false, "expiresAt": nil})
}

func TestWithoutPasswordsAStoredOneDoesntCountAndNobodyIsHeld(t *testing.T) {
	parallel(t)

	client, _ := emailSigningInWith(t, signingInByEmail(passwordsOff))
	id := createUser(t, client, "taylor@example.test")
	k := keyring.From[user](client.Context())
	taylor := loadUser(t, client, id)

	if k.AllowsPassword(client.Context(), taylor) {
		t.Fatal("the user may have a password")
	}
	held, err := k.RequirePasswordChange(client.Context(), taylor, "")
	if err != nil || held {
		t.Fatalf("held %v, %v", held, err)
	}
}

func TestRegistrationWithoutPasswordsNeedsEmailSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(hidingRegistration, func(cfg *keyring.Config) { cfg.Factors.Password = false }).CreateUsersWith(noPasswordRegistrar{}))

	browser(client, "Browser 1").PostJSON("/register", map[string]any{"name": "Ada", "email": "ada@example.test"}).AssertStatus(500)
}

// noPasswordRegistrar registers users with a name and an address alone.
type noPasswordRegistrar struct{}

type noPasswordForm struct {
	Name  string `json:"name"`
	Email string `json:"email" transform:"lowercase"`
}

func (f *noPasswordForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Name, rule.Required), rule.Field(&f.Email, rule.Required, rule.Email))
}

func (noPasswordRegistrar) Validate(r *web.Request) (map[string]any, error) {
	form, err := r.Validate[noPasswordForm]()
	if err != nil {
		return nil, err
	}

	return map[string]any{"name": form.Name, "email": form.Email}, nil
}

func (noPasswordRegistrar) Create(ctx context.Context, input map[string]any) (*user, error) {
	return insertUserWithoutPassword(ctx, input["name"].(string), input["email"].(string))
}

func TestANewAccountWithoutAPasswordSignsInByEmailWhichVerifiesIt(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, quick(hidingRegistration, passwordsOff).CreateUsersWith(noPasswordRegistrar{}))
	b := browser(client, "Browser 1")

	b.PostJSON("/register", map[string]any{"name": "Ada", "email": "ada@example.test"}).AssertOK().AssertJSONPath("status", "registration-received")
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Fatal("the address was verified before anyone proved it")
	}

	askForCode(b, "ada@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertOK().AssertJSONPath("status", "authenticated")

	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Fatal("the address wasn't verified")
	}
}

// hidingRegistration has registration on, answering the same for every
// address.
func hidingRegistration(cfg *keyring.Config) {
	cfg.Features.Registration = true
	cfg.Features.EmailVerification = true
}

// refusingPasswords is Keyring with password resets and changes, which
// lets nobody named Ada have a password.
func refusingPasswords(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return passwords(passwordAction{}, configure...).AllowPasswordsWhen(func(_ context.Context, u *user) bool {
		return u.Name != "Ada"
	})
}

func TestSomeoneRefusedAPasswordIsRefusedAsAWrongPasswordIs(t *testing.T) {
	parallel(t)

	client := newApp(t, refusingPasswords())
	createUser(t, client, "taylor@example.test")
	renamed(t, client, "taylor@example.test", "Ada")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertUnprocessable().
		AssertJSONPath("reason", "invalid_credentials").
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	renamed(t, client, "taylor@example.test", "Taylor")
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()
}

func TestSomeoneRefusedAPasswordCantChangeOrRemoveItOrBeSentAResetLink(t *testing.T) {
	parallel(t)

	client := newApp(t, refusingPasswords())
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	renamed(t, client, "taylor@example.test", "Ada")

	b.PutJSON("/user/password", changing(password, fresh)).AssertNotFound()
	b.DeleteJSON("/user/password", removal(password)).AssertNotFound()
	browser(client, "Browser 2").PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()

	if sent := fake.Emails(); len(sent) != 0 {
		t.Fatalf("%d emails were sent", len(sent))
	}
}

// renamed renames the user with the address.
func renamed(t testing.TB, client *laraveltest.Client, email, name string) {
	t.Helper()

	if _, err := db.Table("users").Where("email", "=", email).Update(client.Context(), db.Values{"name": name}); err != nil {
		t.Fatal(err)
	}
}

// insertUserWithoutPassword adds the user registering, with no password
// and their address not verified.
func insertUserWithoutPassword(ctx context.Context, name, email string) (*user, error) {
	now := date.Now(ctx).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(ctx, db.Values{"name": name, "email": email, "created_at": now, "updated_at": now})
	if err != nil {
		return nil, err
	}

	return &user{ID: id, Name: name, Email: email, CreatedAt: &now, UpdatedAt: &now}, nil
}

func TestAResetLinkIsRefusedForSomeoneRefusedAPassword(t *testing.T) {
	parallel(t)

	client := newApp(t, refusingPasswords())
	createUser(t, client, "taylor@example.test")
	before := passwordHash(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", "the-token", 0)
	renamed(t, client, "taylor@example.test", "Ada")

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", "the-token", fresh)).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "This password reset token is invalid.")

	if passwordHash(t, client, "taylor@example.test") != before {
		t.Fatal("the password was reset")
	}
}
