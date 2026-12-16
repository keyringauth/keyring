package keyringtest_test

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

// The conformance checks, as the PHP package's KeyringConformance and the
// Rust crate's testing_conformance.rs: a setup that keeps every guarantee
// passes, one that breaks one fails that check, and one without a feature
// skips its checks.

// guarded is the application's user with the Updating hook Keyring's
// docs give, refusing protected changes outside Keyring's flows.
type guarded user

func (guarded) TableName() string {
	return "users"
}

func (u guarded) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u guarded) AuthPassword() string { return textOf(u.Password) }

func (u guarded) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u guarded) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u guarded) EmailForVerification() string { return u.Email }

func (u *guarded) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[guarded](ctx).GuardChanges(ctx, u, values)
}

// unguarded is the application's user without it.
type unguarded user

func (unguarded) TableName() string {
	return "users"
}

func (u unguarded) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u unguarded) AuthPassword() string { return textOf(u.Password) }

func (u unguarded) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u unguarded) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u unguarded) EmailForVerification() string { return u.Email }

// The application's actions, as the contract app's.

type createUsers[U auth.Authenticatable] struct {
	// refuseTaken has the form say when an address is taken, which shows
	// who has an account.
	refuseTaken bool
}

type registration struct {
	Name     string `json:"name"`
	Email    string `json:"email" transform:"lowercase"`
	Password string `json:"password"`
}

func (f *registration) Rules(r *web.Request) (validation.Rules, error) {
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
		rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255)),
		rule.Field(&f.Password, rule.Required, rule.Min(8)),
	), nil
}

func (c createUsers[U]) Validate(r *web.Request) (map[string]any, error) {
	form, err := r.Validate[registration]()
	if err != nil {
		return nil, err
	}
	if c.refuseTaken {
		if taken, _ := db.Table("users").Where("email", "=", form.Email).Exists(r); taken {
			return nil, &web.InputError{Fields: validation.Errors{{Field: "email", Messages: []string{"The email has already been taken."}}}}
		}
	}

	return map[string]any{"name": form.Name, "email": form.Email, "password": form.Password}, nil
}

func (createUsers[U]) Create(ctx context.Context, input map[string]any) (*U, error) {
	hashed, err := hash.Make(ctx, input["password"].(string))
	if err != nil {
		return nil, err
	}
	now := date.Now(ctx).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(ctx, db.Values{"name": input["name"], "email": input["email"], "password": hashed, "created_at": now, "updated_at": now})
	if err != nil {
		return nil, err
	}

	return auth.ModelUsers[U]{}.Find(ctx, fmt.Sprint(id))
}

type passwords[U any] struct{}

func (passwords[U]) Update(ctx context.Context, user *U, input map[string]any) error {
	return nil
}

func (passwords[U]) Reset(ctx context.Context, user *U, input map[string]any) error {
	return nil
}

type emailChanges[U any] struct{}

func (emailChanges[U]) Validate(r *web.Request, _ *U) (string, error) {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return "", err
	}
	address, _ := input["email"].(string)

	return address, nil
}

// everything is Keyring with every feature a check looks at on, and the
// application's actions, with configure changing it.
func everything[U auth.Authenticatable](configure ...func(cfg *keyring.Config)) *keyring.Keyring[U] {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	k := keyring.New[U](append([]func(cfg *keyring.Config){
		idp.Register("fake"),
		func(cfg *keyring.Config) {
			cfg.Features.Registration = true
			cfg.Features.EmailVerification = true
			cfg.Features.ResetPasswords = true
			cfg.Features.UpdatePasswords = true
			cfg.Features.EmailChanges = true
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
			cfg.Limits.Forms = 0
		},
	}, configure...)...)

	return k.CreateUsersWith(createUsers[U]{}).UpdatePasswordsWith(passwords[U]{}).ResetPasswordsWith(passwords[U]{}).ValidateEmailChangesWith(emailChanges[U]{})
}

// conformance is the checks for applications k makes, with options of
// their own.
func conformance[U auth.Authenticatable](k func() *keyring.Keyring[U], with ...laraveltest.Option) keyringtest.Conformance[U] {
	return keyringtest.Conformance[U]{
		App: func(t testing.TB) *laraveltest.Client {
			return newApp(t, k(), with...)
		},
		User: func(t testing.TB, client *laraveltest.Client) *U {
			return find[U](t, client, insertUser(t, client, "taylor-"+strings.ToLower(time.Now().Format("150405.000000"))+"@example.test", "password"))
		},
		ProductionHashRounds: hashRounds,
	}
}

// outcomes is how each check went, each in a subtest of its own, so its
// application, and the transaction RefreshDatabase holds it in, is gone
// before the next starts.
func outcomes[U auth.Authenticatable](t *testing.T, c keyringtest.Conformance[U]) map[string]keyringtest.Outcome {
	t.Helper()

	found := map[string]keyringtest.Outcome{}
	for _, name := range keyringtest.Checks {
		t.Run(name, func(t *testing.T) {
			found[name] = c.Check(t, name)
		})
	}

	return found
}

// check is how one check went, in a subtest of its own.
func check[U auth.Authenticatable](t *testing.T, c keyringtest.Conformance[U], name string) keyringtest.Outcome {
	t.Helper()

	var outcome keyringtest.Outcome
	t.Run(name, func(t *testing.T) {
		outcome = c.Check(t, name)
	})

	return outcome
}

func TestASetupThatKeepsEveryGuaranteePasses(t *testing.T) {
	c := conformance(func() *keyring.Keyring[guarded] { return everything[guarded]() })

	for name, outcome := range outcomes(t, c) {
		if outcome.Status != keyringtest.Passed {
			t.Errorf("%s: %+v", name, outcome)
		}
	}

	c.Run(t)
}

func TestChecksForFeaturesThatAreOffAreSkipped(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() })

	var skipped []string
	for name, outcome := range outcomes(t, c) {
		switch outcome.Status {
		case keyringtest.Failed:
			t.Errorf("%s failed: %s", name, outcome.Message)
		case keyringtest.Skipped:
			skipped = append(skipped, name)
		}
	}

	want := []string{
		keyringtest.LimitsHowOftenAnAccountIsSentAResetLink, keyringtest.RegistersATakenAddressLikeAFreeOne, keyringtest.ProtectsEmailAndPassword,
		keyringtest.RequiresAFreshVerificationToChangeSignInMethods, keyringtest.LetsEveryEnrollableFactorBeginEnrolling,
	}
	slices.Sort(skipped)
	slices.Sort(want)
	if !slices.Equal(skipped, want) {
		t.Errorf("skipped %v, want %v", skipped, want)
	}
}

func TestASetupThatBreaksAGuaranteeFailsItsCheck(t *testing.T) {
	c := conformance(func() *keyring.Keyring[unguarded] {
		return everything[unguarded](func(cfg *keyring.Config) {
			cfg.Passwords.Max = 32
			cfg.Timebox = time.Millisecond
			cfg.Passwords.ResetThrottle = 0
			cfg.ChangesMiddleware = nil
			// Register refuses a user type without an Updating hook unless
			// the application says it guards changes itself, and then
			// forgets to: the check is what catches that.
			cfg.GuardChangesManually = true
		}).CreateUsersWith(createUsers[unguarded]{refuseTaken: true})
	})
	c.ProductionHashRounds = 10

	found := outcomes(t, c)

	for name, says := range map[string]string{
		keyringtest.TakesPasswordsOf64Characters:                    "Passwords.Max is 32",
		keyringtest.HoldsARefusalForLongerThanAPasswordHashTakes:    "Timebox is 1ms",
		keyringtest.LimitsHowOftenAnAccountIsSentAResetLink:         "Passwords.ResetThrottle is zero",
		keyringtest.ProtectsEmailAndPassword:                        "The [password] attribute changed outside a Keyring flow",
		keyringtest.RequiresAFreshVerificationToChangeSignInMethods: "should ask for one (423)",
		keyringtest.RegistersATakenAddressLikeAFreeOne:              "must answer the same for an address that has an account",
	} {
		if outcome := found[name]; outcome.Status != keyringtest.Failed || !strings.Contains(outcome.Message, says) {
			t.Errorf("%s: %+v, want it failed saying %q", name, outcome, says)
		}
	}
	for _, name := range []string{keyringtest.SignsInWithAPasswordOrAsksForMore, keyringtest.RevokesTheSessionOnSignOut, keyringtest.AnnouncesEachSessionThatEnds} {
		if found[name].Status != keyringtest.Passed {
			t.Errorf("%s: %+v, want it passed", name, found[name])
		}
	}
}

func TestOnlyTheChecksNamedRun(t *testing.T) {
	var apps atomic.Int32
	c := conformance(func() *keyring.Keyring[user] {
		apps.Add(1)

		return keyring.New[user]()
	})

	c.Run(t, keyringtest.TakesPasswordsOf64Characters, keyringtest.SignsInWithAPasswordOrAsksForMore)

	if made := apps.Load(); made != 2 {
		t.Errorf("the checks made %d applications, want one each for the two named", made)
	}
}

// sessionsOfTheirOwn is routes that start a session without Keyring's
// session middleware: bare routes with StartSession of their own.
func sessionsOfTheirOwn() laraveltest.Option {
	return laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
			route.Middleware(middleware.StartSession{}).Get("/own-session", noContent)
		}
	})
}

func TestARouteWithASessionButNoSessionCheckFails(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() }, sessionsOfTheirOwn())

	outcome := check(t, c, keyringtest.ChecksTheSessionOnEverySignedInRoute)
	if outcome.Status != keyringtest.Failed || !strings.Contains(outcome.Message, "/own-session") {
		t.Errorf("%+v, want it failed naming /own-session", outcome)
	}

	c.AcknowledgedUncheckedRoutes = []string{"/own-session"}
	if outcome := check(t, c, keyringtest.ChecksTheSessionOnEverySignedInRoute); outcome.Status != keyringtest.Passed {
		t.Errorf("acknowledged, %+v", outcome)
	}
}

func TestADangerouslyRemovedStepFailsUntilItsAcknowledged(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] {
		return keyring.New[user]().Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
			return steps.DangerouslyRemove(keyring.StepEnsureNotRiskLocked)
		})
	})

	outcome := check(t, c, keyringtest.KeepsItsMandatoryPipelineSteps)
	if outcome.Status != keyringtest.Failed || !strings.Contains(outcome.Message, keyring.StepEnsureNotRiskLocked) {
		t.Errorf("%+v, want it failed naming the step", outcome)
	}

	c.AcknowledgedDangerousSteps = []string{keyring.StepEnsureNotRiskLocked}
	if outcome := check(t, c, keyringtest.KeepsItsMandatoryPipelineSteps); outcome.Status != keyringtest.Passed {
		t.Errorf("acknowledged, %+v", outcome)
	}
}

func TestTheChecksFindTheRoutesUnderAPrefix(t *testing.T) {
	c := conformance(func() *keyring.Keyring[guarded] {
		return everything[guarded](func(cfg *keyring.Config) { cfg.Prefix = "auth" })
	})

	for name, outcome := range outcomes(t, c) {
		if outcome.Status != keyringtest.Passed {
			t.Errorf("%s: %+v", name, outcome)
		}
	}
}

func TestRoundsThatCantHashFailTheTimingCheck(t *testing.T) {
	c := conformance(func() *keyring.Keyring[user] { return keyring.New[user]() })
	c.ProductionHashRounds = 40

	outcome := check(t, c, keyringtest.HoldsARefusalForLongerThanAPasswordHashTakes)
	if outcome.Status != keyringtest.Failed || !strings.Contains(outcome.Message, "couldn't be hashed at 40 rounds") {
		t.Errorf("%+v, want it failed", outcome)
	}
}
