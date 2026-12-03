package keyringtest_test

import (
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/internal/faked"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"
)

// The instant timebox on every route that checks a sign in, and the fake
// deciding a first factor of the application's own, as the PHP package's
// InstantTimebox and FakeVerifyFactor.

// longTimebox is a timebox no refusal could mistake for an instant one:
// waited out, a refusal takes all of it; instant, a fraction of it, on
// however slow a machine.
const longTimebox = 10 * time.Second

// withLongTimebox has Keyring wait out longTimebox on a refusal.
func withLongTimebox(cfg *keyring.Config) {
	cfg.Timebox = longTimebox
}

// answersAtOnce fails the test unless send answers in well under
// longTimebox.
func answersAtOnce(t *testing.T, what string, send func()) {
	t.Helper()

	started := time.Now()
	send()
	if took := time.Since(started); took >= longTimebox/2 {
		t.Errorf("%s took %v with the timebox instant", what, took)
	}
}

// waitsOut fails the test unless send takes at least timebox.
func waitsOut(t *testing.T, timebox time.Duration, what string, send func()) {
	t.Helper()

	started := time.Now()
	send()
	if took := time.Since(started); took < timebox {
		t.Errorf("%s took %v, want the timebox of %v waited out", what, took, timebox)
	}
}

func TestAnInstantTimeboxAnswersARefusalAtOnce(t *testing.T) {
	client := newApp(t, keyring.New[user](withLongTimebox))
	createUser(t, client, email)
	kt := keyringtest.New[user](t, client)

	answersAtOnce(t, "a wrong password", func() { signIn(browser(client), email, "wrong").AssertStatus(422) })
	if timebox := kt.Keyring().Config().Timebox; timebox != longTimebox {
		t.Errorf("the timebox setting is %v, want it left at %v", timebox, longTimebox)
	}
}

func TestWithoutKeyringtestARefusalWaitsOutTheTimebox(t *testing.T) {
	const timebox = 300 * time.Millisecond
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) { cfg.Timebox = timebox }))
	createUser(t, client, email)

	waitsOut(t, timebox, "a wrong password", func() { signIn(browser(client), email, "wrong").AssertStatus(422) })
}

func TestTheInstantTimeboxIsIgnoredInProduction(t *testing.T) {
	const timebox = 300 * time.Millisecond
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) { cfg.Timebox = timebox }), production)
	createUser(t, client, email)
	// As nothing outside Keyring can, so it's there even in production.
	t.Cleanup(faked.InstallInstantTimebox(keyring.From[user](client.Context())))

	waitsOut(t, timebox, "a wrong password in production", func() { signIn(browser(client), email, "wrong").AssertStatus(422) })
}

func TestEveryRouteThatChecksASignInAnswersARefusalAtOnce(t *testing.T) {
	for _, route := range []struct {
		name      string
		configure func(cfg *keyring.Config)
		with      []laraveltest.Option
		refuse    func(b *laraveltest.Client)
	}{
		{
			name: "single sign-on with no identity",
			configure: func(cfg *keyring.Config) {
				keyringtest.NewFakeIdentityProvider("", "").Register("fake")(cfg)
			},
			refuse: func(b *laraveltest.Client) { b.PostJSON("/login/sso", map[string]any{}).AssertStatus(422) },
		},
		{
			name: "a first factor of the application's own",
			refuse: func(b *laraveltest.Client) {
				b.PostJSON("/login/magic", map[string]any{"who": email, "token": "wrong"}).AssertStatus(422)
			},
		},
		{
			name: "the application's own single sign-on",
			configure: func(cfg *keyring.Config) {
				keyringtest.NewFakeIdentityProvider("", "").Register("fake")(cfg)
			},
			with:   []laraveltest.Option{ownSSO()},
			refuse: func(b *laraveltest.Client) { b.PostJSON("/own-sso", map[string]any{}).AssertStatus(422) },
		},
		{
			name: "registration",
			configure: func(cfg *keyring.Config) {
				cfg.Features.Registration = true
				cfg.Features.EmailVerification = true
			},
			refuse: func(b *laraveltest.Client) { b.PostJSON("/register", map[string]any{"name": "Taylor"}) },
		},
		{
			name: "a password reset",
			configure: func(cfg *keyring.Config) {
				cfg.Features.ResetPasswords = true
			},
			refuse: func(b *laraveltest.Client) {
				b.PostJSON("/reset-password", map[string]any{"email": email, "token": "wrong", "password": "a-new-long-password", "password_confirmation": "a-new-long-password"}).AssertStatus(422)
			},
		},
	} {
		t.Run(route.name, func(t *testing.T) {
			configure := []func(cfg *keyring.Config){withLongTimebox}
			if route.configure != nil {
				configure = append(configure, route.configure)
			}
			k := keyring.New[user](configure...).AddPrimaryFactor(magicFactor()).
				CreateUsersWith(createUsers[user]{}).ResetPasswordsWith(passwords[user]{})
			client := newApp(t, k, route.with...)
			createUser(t, client, email)
			keyringtest.New[user](t, client)

			answersAtOnce(t, route.name, func() { route.refuse(browser(client)) })
		})
	}
}

func TestASubtestsHelpersLeaveTheParentsInPlace(t *testing.T) {
	client := newApp(t, keyring.New[user](withLongTimebox))
	createUser(t, client, email)
	kt := keyringtest.New[user](t, client)
	fake := kt.Fake().Pass("password")

	t.Run("its own", func(t *testing.T) {
		own := keyringtest.New[user](t, client).Fake().Fail("password")
		signIn(browser(client), email, password).AssertStatus(422)
		own.AssertFailedTimes("password", 1)
	})

	answersAtOnce(t, "a refusal after the subtest", func() { signIn(browser(client), "nobody@example.test", "wrong").AssertStatus(422) })
	signIn(browser(client), email, "wrong").AssertOK()
	fake.AssertVerifiedTimes("password", 1)
}

func TestAFakeDecidesAFirstFactorOfTheApplicationsOwn(t *testing.T) {
	client := newApp(t, keyring.New[user]().AddPrimaryFactor(magicFactor()))
	createUser(t, client, email)
	kt := keyringtest.New[user](t, client)

	fake := kt.Fake().Pass("magic")
	// Nothing posted but who: the factor's rules are skipped.
	b := browser(client)
	b.PostJSON("/login/magic", map[string]any{"who": email}).AssertOK()
	if !signedIn(t, b) {
		t.Error("the passed factor didn't sign in")
	}
	// Nobody identified: nothing to check, passed or not.
	browser(client).PostJSON("/login/magic", map[string]any{"who": "nobody@example.test"}).AssertStatus(422)
	fake.AssertVerifiedTimes("magic", 1).AssertFailedTimes("magic", 0)

	fake = kt.Fake().Fail("magic")
	b = browser(client)
	b.PostJSON("/login/magic", map[string]any{"who": email, "token": "right"}).AssertStatus(422)
	if signedIn(t, b) {
		t.Error("the failed factor signed in")
	}
	fake.AssertFailedTimes("magic", 1).AssertVerifiedTimes("magic", 0)

	// Undecided, it's checked for real, and noted.
	fake = kt.Fake()
	browser(client).PostJSON("/login/magic", map[string]any{"who": email}).AssertInvalid("token")
	browser(client).PostJSON("/login/magic", map[string]any{"who": email, "token": "wrong"}).AssertStatus(422)
	browser(client).PostJSON("/login/magic", map[string]any{"who": email, "token": "right"}).AssertOK()
	fake.AssertFailedTimes("magic", 1).AssertVerifiedTimes("magic", 1)
}

// magic is a first factor of the application's own: whoever "who" names,
// with the token "right".
type magic struct{}

func (magic) Validate(_ *web.Request, input map[string]any) error {
	if token, _ := input["token"].(string); token == "" {
		return &web.InputError{Fields: validation.Errors{{Field: "token", Messages: []string{"The token field is required."}}}}
	}

	return nil
}

func (magic) Identify(r *web.Request, input map[string]any) (*keyring.Identified[user], error) {
	who, _ := input["who"].(string)
	found, err := db.Table("users").Where("email", "=", who).Get[user](r)
	if err != nil || len(found) == 0 {
		return nil, err
	}

	return &keyring.Identified[user]{User: &found[0]}, nil
}

func (magic) Verify(_ *web.Request, _ *user, _ keyring.PrimaryAuthenticator, input map[string]any) (bool, error) {
	return input["token"] == "right", nil
}

// magicFactor is magic under the key "magic", named by the who field.
func magicFactor() keyring.PrimaryFactor[user] {
	return keyring.PrimaryFactor[user]{
		Key: "magic", DefaultName: "Magic link", Identifies: magic{},
		Categories: []string{keyring.Possession}, IdentifiedBy: []string{"who"},
	}
}

// ownSSO is a route of the application's own, POST /own-sso, signing in
// whoever an account at the fake provider nobody linked is, through
// Keyring.AttemptSSO.
func ownSSO() laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		routes := options.Routes.Web
		options.Routes.Web = func(route *routing.Router, cfg *config.Config) {
			routes(route, cfg)
			route.Post("/own-sso", attemptSSO)
		}
	})
}

func attemptSSO(r *web.Request) *web.Response {
	identity := &keyring.Identity{Provider: "fake", Issuer: "https://idp.test", Subject: "nobody-linked-this"}
	res, err := keyring.From[user](r).AttemptSSO(r, identity, false)
	if err != nil {
		return web.Fail(err)
	}

	return res
}
