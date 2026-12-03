package keyring_test

import (
	"fmt"
	"testing"

	"github.com/keyringphp/keyring/go/keyring"
)

// keyring:install, as the Rust crate's tests/console.rs has it: it checks
// the sign-in methods and features asked for, and prints the settings that
// turn them on, with what's left to do.

func TestInstallingSaysWhatToSet(t *testing.T) {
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
		AssertOutputContains("Users sign in with a password alone")

	client.Command("keyring:install --feature=email-changes").AssertSuccessful().
		AssertOutputContains("cfg.Features.EmailChanges = true").
		AssertOutputContains("ValidateEmailChangesWith()")

	client.Command("keyring:install --factor=sms --feature=impersonation").AssertExitCode(1).
		AssertErrorOutputContains("Unknown --factor: sms.").
		AssertErrorOutputContains("Unknown --feature: impersonation.")
}

func TestInstallingRequiresASecondFactorOnceThereIsOne(t *testing.T) {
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
