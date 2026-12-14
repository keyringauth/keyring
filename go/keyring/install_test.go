package keyring_test

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// keyring:install, as the Rust crate's tests/it/console.rs has it: it checks
// the sign-in methods and features asked for, and prints the settings that
// turn them on, with what's left to do.

func TestInstallingSaysWhatToSet(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	userType := keyring.From[user](client.Context()).Config().SessionUserType

	client.Command("keyring:install --factor=totp --feature=devices").AssertSuccessful().
		AssertOutputContains("keyring.New[models.User](func(cfg *keyring.Config) {").
		AssertOutputContains("cfg.Features.Devices = true").
		AssertOutputContains("cfg.Features.ManageAuthenticators = true").
		// Only what was picked: the security log starts on, and is turned
		// off, as passkeys are.
		AssertOutputContains("cfg.Features.SecurityLog = false").
		AssertOutputContains("cfg.Factors.Passkeys = false").
		AssertOutputMissing("cfg.Features.Registration").
		AssertOutputContains(fmt.Sprintf("set SessionUserType (or KEYRING_SESSION_USER_TYPE) to the connection and table it writes, such as pgsql:users. It's %s now", userType)).
		AssertErrorOutputContains("Keyring installed.")

	client.Command("keyring:install").AssertSuccessful().
		AssertOutputContains("cfg.Features.Registration = true").
		AssertOutputContains("cfg.Features.ResetPasswords = true").
		AssertOutputContains("cfg.Features.EmailVerification = true").
		AssertOutputContains("cfg.Features.UpdatePasswords = true").
		AssertOutputMissing("cfg.Features.SecurityLog").
		AssertOutputContains("Users sign in with a password alone").
		AssertOutputContains("Give your user model an Updating hook, so the password only changes through Keyring's flows").
		AssertOutputContains("set Config.GuardChangesManually")

	client.Command("keyring:install --feature=email-changes").AssertSuccessful().
		AssertOutputContains("cfg.Features.EmailChanges = true").
		AssertOutputContains("ValidateEmailChangesWith()").
		AssertOutputContains("so the email address only changes through Keyring's flows")

	client.Command("keyring:install --feature=email-changes --feature=update-passwords").AssertSuccessful().
		AssertOutputContains("so the password and email address only change through Keyring's flows")

	// Nothing protected, no hook to add.
	client.Command("keyring:install --feature=security-log").AssertSuccessful().
		AssertOutputMissing("Updating hook")

	client.Command("keyring:install --feature=impersonation").AssertSuccessful().
		AssertOutputContains("cfg.Features.Impersonation = true").
		AssertOutputContains("Say who may impersonate whom with AllowImpersonationWhen: until then nobody may")

	client.Command("keyring:install --feature=last-login-method").AssertSuccessful().
		AssertOutputContains("cfg.Features.LastLoginMethod = true").
		AssertOutputContains("Keyring.UnencryptedCookies()")

	client.Command("keyring:install --feature=bearer-tokens").AssertSuccessful().
		AssertOutputContains("cfg.Features.BearerTokens = true")

	client.Command("keyring:install --factor=sms --feature=webhooks").AssertExitCode(1).
		AssertErrorOutputContains("Unknown --factor: sms.").
		AssertErrorOutputContains("Unknown --feature: webhooks.").
		AssertErrorOutputContains("security-log, impersonation, last-login-method, bearer-tokens.")
}

// As the PHP command's features(): what the features picked need is turned
// on, and said.
func TestInstallingTurnsOnWhatThePickedFeaturesNeed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	client.Command("keyring:install --feature=registration").AssertSuccessful().
		AssertOutputContains("cfg.Features.Registration = true").
		AssertOutputContains("cfg.Features.EmailVerification = true").
		AssertErrorOutputContains("Turned on email verification, so users prove their address before they sign in. Registration needs it unless you set Registration.RevealTaken.").
		AssertErrorOutputMissing("Turned on managing sign-in methods")

	client.Command("keyring:install --factor=totp --feature=devices").AssertSuccessful().
		AssertErrorOutputContains("Turned on managing sign-in methods, so users can set up the ones you picked.").
		AssertErrorOutputMissing("Turned on email verification")

	// Picked already, nothing is said.
	client.Command("keyring:install --factor=totp --feature=registration --feature=email-verification --feature=manage-authenticators").AssertSuccessful().
		AssertErrorOutputMissing("Turned on")
}

// installingUser is a new application's user model before Keyring is
// installed: it has no Updating hook.
type installingUser struct {
	ID              int64
	Name            string
	Email           string
	EmailVerifiedAt *time.Time
	Password        *string
	RememberToken   *string
	CreatedAt       *time.Time
	UpdatedAt       *time.Time
}

func (installingUser) TableName() string { return "users" }

func (u installingUser) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u installingUser) AuthPassword() string { return textOf(u.Password) }

func (u installingUser) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u installingUser) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u installingUser) EmailForVerification() string { return u.Email }

// installedUser is installingUser given the Updating hook keyring:install
// asks for.
type installedUser struct {
	ID              int64
	Name            string
	Email           string
	EmailVerifiedAt *time.Time
	Password        *string
	RememberToken   *string
	CreatedAt       *time.Time
	UpdatedAt       *time.Time
}

func (installedUser) TableName() string { return "users" }

func (u installedUser) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u installedUser) AuthPassword() string { return textOf(u.Password) }

func (u installedUser) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u installedUser) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u installedUser) EmailForVerification() string { return u.Email }

func (u *installedUser) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[installedUser](ctx).GuardChanges(ctx, u, values)
}

// installedActions are the actions the bullets ask for, for any user type,
// for an application that's only booted.
type (
	installedRegistrar[U any]    struct{}
	installedPasswords[U any]    struct{}
	installedEmailChanges[U any] struct{}
)

func (installedRegistrar[U]) Validate(*web.Request) (map[string]any, error) { return nil, nil }

func (installedRegistrar[U]) Create(context.Context, map[string]any) (*U, error) { return nil, nil }

func (installedPasswords[U]) Update(context.Context, *U, map[string]any) error { return nil }

func (installedPasswords[U]) Reset(context.Context, *U, map[string]any) error { return nil }

func (installedEmailChanges[U]) Validate(*web.Request, *U) (string, error) { return "", nil }

// bootsWith boots an application with Keyring for U, configured as
// configure, with the actions the bullets ask for.
func bootsWith[U auth.Authenticatable](configure func(cfg *keyring.Config)) error {
	k := keyring.New[U](configure).
		CreateUsersWith(installedRegistrar[U]{}).
		ResetPasswordsWith(installedPasswords[U]{}).
		UpdatePasswordsWith(installedPasswords[U]{}).
		ValidateEmailChangesWith(installedEmailChanges[U]{})
	_, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}})

	return err
}

// What keyring:install prints is the settings of an application that
// boots: each line is applied as written to a Config, and Register takes
// it, for a user model that starts without an Updating hook and is given
// one only when the bullets ask for it, with the actions they ask for.
func TestEverySettingInstallingPrintsBoots(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	for _, line := range []string{
		"keyring:install",
		"keyring:install --factor=none",
		"keyring:install --factor=totp",
		"keyring:install --factor=passkeys --require-second-factor",
		"keyring:install --factor=email-codes",
		"keyring:install --factor=totp --factor=passkeys --factor=email-codes --optional-second-factor",
		"keyring:install --feature=registration",
		"keyring:install --factor=totp --feature=registration",
		"keyring:install --factor=passkeys --feature=registration --feature=devices --optional-second-factor",
		"keyring:install --feature=impersonation",
		"keyring:install --feature=security-log",
		"keyring:install --feature=update-passwords",
		"keyring:install --feature=email-changes",
		"keyring:install --factor=totp --feature=registration --feature=reset-passwords --feature=email-verification --feature=update-passwords --feature=manage-authenticators --feature=devices --feature=email-changes --feature=security-log --feature=impersonation",
	} {
		t.Run(line, func(t *testing.T) {
			printed := client.Command(line).AssertSuccessful().Stdout
			configure := printedSettings(t, printed)

			boot := bootsWith[installingUser]
			if strings.Contains(printed, "Give your user model an Updating hook") {
				if !strings.Contains(printed, "func (u *User) Updating(ctx context.Context, values db.Values) error { return keyring.From[User](ctx).GuardChanges(ctx, u, values) }") {
					t.Errorf("keyring:install asked for an Updating hook without the method to add:\n%s", printed)
				}
				boot = bootsWith[installedUser]
			}
			if err := boot(configure); err != nil {
				t.Errorf("the settings %s printed don't boot: %v\n%s", line, err, printed)
			}
		})
	}
}

// printedSettings reads back the settings keyring:install printed, a line
// at a time, failing the test on a line it can't apply.
func printedSettings(t testing.TB, printed string) func(cfg *keyring.Config) {
	t.Helper()

	start := strings.Index(printed, "keyring.New[models.User](func(cfg *keyring.Config) {")
	end := strings.Index(printed, "\n})")
	if start < 0 || end < start {
		t.Fatalf("keyring:install printed no settings:\n%s", printed)
	}

	var changes []func(cfg *keyring.Config)
	for _, line := range strings.Split(printed[start:end], "\n")[1:] {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		setting, value, found := strings.Cut(line, " = ")
		if !found {
			t.Fatalf("keyring:install printed %q, which isn't a setting", line)
		}

		switch {
		case setting == "cfg.Factors.EmailCodes" && value == "keyring.EmailCodesAsExtraStep()":
			changes = append(changes, func(cfg *keyring.Config) { cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep() })
		case setting == "cfg.EnrollmentURL":
			url, err := strconv.Unquote(value)
			if err != nil {
				t.Fatalf("keyring:install printed %q: %v", line, err)
			}
			changes = append(changes, func(cfg *keyring.Config) { cfg.EnrollmentURL = url })
		case strings.HasPrefix(setting, "cfg.") && (value == "true" || value == "false"):
			path := strings.Split(strings.TrimPrefix(setting, "cfg."), ".")
			on := value == "true"
			changes = append(changes, func(cfg *keyring.Config) {
				field := reflect.ValueOf(cfg).Elem()
				for _, name := range path {
					field = field.FieldByName(name)
				}
				field.SetBool(on)
			})
			field := reflect.ValueOf(&keyring.Config{}).Elem()
			for _, name := range path {
				if field = field.FieldByName(name); !field.IsValid() {
					t.Fatalf("keyring:install printed %q, but Config has no %s", line, setting)
				}
			}
			if field.Kind() != reflect.Bool {
				t.Fatalf("keyring:install printed %q, but %s isn't a bool", line, setting)
			}
		default:
			t.Fatalf("keyring:install printed %q, which the test can't apply", line)
		}
	}

	return func(cfg *keyring.Config) {
		for _, change := range changes {
			change(cfg)
		}
	}
}

func TestInstallingRequiresASecondFactorOnceThereIsOne(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	// As the PHP command answers without being asked: yes, with a second
	// factor users can set up.
	client.Command("keyring:install --factor=totp").AssertSuccessful().
		AssertOutputContains(`cfg.EnrollmentURL = "/settings/security"`).
		AssertOutputContains("m.Web.Append(keyring.RequireEnrollment[models.User]{})").
		AssertOutputContains("Build your page for adding a sign-in method at /settings/security")

	client.Command("keyring:install --factor=passkeys --require-second-factor").AssertSuccessful().
		AssertOutputContains("RequireEnrollment[models.User]{}").
		AssertOutputMissing("cfg.Factors.Passkeys = false")

	client.Command("keyring:install --factor=totp --optional-second-factor").AssertSuccessful().
		AssertOutputMissing("EnrollmentURL").
		AssertOutputMissing("RequireEnrollment").
		AssertOutputContains("Nothing makes users set up a second factor")

	// An emailed code isn't a second factor, so nothing is asked of anyone.
	client.Command("keyring:install --factor=email-codes").AssertSuccessful().
		AssertOutputContains("cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()").
		AssertOutputMissing("RequireEnrollment")

	client.Command("keyring:install --factor=email-codes --require-second-factor").AssertExitCode(1).
		AssertErrorOutputContains("an emailed code isn't one. Add --factor=totp")
}
