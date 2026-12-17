package keyring

import (
	"context"
	"flag"
	"fmt"
	"slices"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/console"
	"go.laravel.com/schema"
)

// installCommand is keyring:install, the PHP package's InstallCommand, for
// an application in Go, as the Rust crate's Install is for one in Rust.
//
// The PHP command publishes the config, the migrations, a service provider
// and the account actions into the application. Here those are the
// application's own Go code: the migrations come with the package, and
// the settings, the package and the actions are written in
// bootstrap/app.go. So this checks the sign-in methods and features asked
// for, and prints the code that turns them on, with what's left to do.
type installCommand[U auth.Authenticatable] struct {
	k                                         *Keyring[U]
	factors, features                         listFlag
	requireSecondFactor, optionalSecondFactor bool
}

// listFlag is an option given once for each value, as --factor=totp
// --factor=passkeys.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(value string) error {
	*l = append(*l, value)

	return nil
}

// installFactors are the sign-in methods keyring:install takes besides the
// password, with each one's line in the settings. None is picked unless
// asked for: a new application starts with the password.
var installFactors = []struct{ name, line string }{
	{"totp", "// Authenticator apps are Keyring's own: users add one under /user/authenticators."},
	{"passkeys", "// Passkeys are on: users add one under /user/authenticators, and sign in with one alone."},
	{"security-keys", "// Hardware security keys as a second factor.\n\tcfg.WebAuthn.SecurityKeys = keyring.SecurityKeys()"},
	{"email-codes", "// An extra step at sign in, not a second factor: a password and an emailed code is still AAL1.\n\tcfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()"},
}

// noFactors is what --factor takes to mean the password alone.
const noFactors = "none"

// secondFactors are the sign-in methods that count as a second factor
// everyone could be made to set up. An emailed code doesn't: the inbox also
// resets the password.
var secondFactors = []string{"totp", "passkeys", "security-keys"}

// installFeatures are the features keyring:install takes, each with its
// switch in Config.Features.
var installFeatures = []struct{ name, field string }{
	{"registration", "Registration"},
	{"reset-passwords", "ResetPasswords"},
	{"email-verification", "EmailVerification"},
	{"update-passwords", "UpdatePasswords"},
	{"manage-authenticators", "ManageAuthenticators"},
	{"devices", "Devices"},
	{"email-changes", "EmailChanges"},
	{"security-log", "SecurityLog"},
	{"impersonation", "Impersonation"},
	{"last-login-method", "LastLoginMethod"},
	{"bearer-tokens", "BearerTokens"},
}

// defaultFeatures are the features turned on unless others are picked, as
// the PHP package's config ships with them.
var defaultFeatures = []string{"registration", "reset-passwords", "email-verification", "update-passwords", "security-log"}

// enrollmentPage is where users are sent to set up a second factor, as the
// Quick Start names the settings page.
const enrollmentPage = "/settings/security"

func (*installCommand[U]) Name() string { return "keyring:install" }

func (*installCommand[U]) Description() string {
	return "Install Keyring: pick sign-in methods and features, then see the settings to write and what's left to do"
}

func (i *installCommand[U]) Flags(flags *flag.FlagSet) {
	flags.Var(&i.factors, "factor", "A sign-in method to add besides the password: totp, passkeys, security-keys or email-codes. Without one, or with none, users sign in with the password alone")
	flags.Var(&i.features, "feature", "A feature to turn on, replacing the defaults (registration, reset-passwords, email-verification, update-passwords and security-log): registration, reset-passwords, email-verification, update-passwords, manage-authenticators, devices, email-changes, security-log, impersonation, last-login-method or bearer-tokens")
	flags.BoolVar(&i.requireSecondFactor, "require-second-factor", false, "Make every user set up a second factor (the default once you add an authenticator app, passkeys or security keys)")
	flags.BoolVar(&i.optionalSecondFactor, "optional-second-factor", false, "Leave setting up a second factor to each user")
}

func (i *installCommand[U]) Run(ctx context.Context, c *console.Console) error {
	factorNames := make([]string, len(installFactors))
	for n, factor := range installFactors {
		factorNames[n] = factor.name
	}
	featureNames := make([]string, len(installFeatures))
	for n, feature := range installFeatures {
		featureNames[n] = feature.name
	}

	unknownFactors := slices.DeleteFunc(slices.Clone(i.factors), func(factor string) bool {
		return factor == noFactors || slices.Contains(factorNames, factor)
	})
	unknownFeatures := slices.DeleteFunc(slices.Clone(i.features), func(feature string) bool {
		return slices.Contains(featureNames, feature)
	})
	if len(unknownFactors) > 0 {
		c.Errorf("Unknown --factor: %s. Pick from: %s, %s.", strings.Join(unknownFactors, ", "), strings.Join(factorNames, ", "), noFactors)
	}
	if len(unknownFeatures) > 0 {
		c.Errorf("Unknown --feature: %s. Pick from: %s.", strings.Join(unknownFeatures, ", "), strings.Join(featureNames, ", "))
	}
	if len(unknownFactors) > 0 || len(unknownFeatures) > 0 {
		return failure
	}

	factors := slices.DeleteFunc(slices.Clone(factorNames), func(factor string) bool { return !slices.Contains(i.factors, factor) })
	hasSecond := slices.ContainsFunc(factors, func(factor string) bool { return slices.Contains(secondFactors, factor) })

	// Nobody could meet it, and every page would send them to set up a
	// sign-in method the application doesn't offer.
	if i.requireSecondFactor && !hasSecond {
		emailed := ""
		if slices.Contains(factors, "email-codes") {
			emailed = ", and an emailed code isn't one"
		}
		c.Errorf("Requiring a second factor needs one users can set up%s. Add --factor=%s.", emailed, strings.Join(secondFactors, ", --factor="))

		return failure
	}

	// Yes whenever there's a second factor they could set up, unless told
	// otherwise, as the PHP command answers without asking.
	enrolled := hasSecond && (i.requireSecondFactor || !i.optionalSecondFactor)

	features := installedFeatures(c, featureNames, i.features, factors)

	c.Line(installSnippet(factors, features, enrolled))
	if enrolled {
		c.Line(enrollmentSnippet())
	}

	migrated, _ := schema.HasTable(ctx, "keyring_authenticators")
	has := func(feature string) bool { return slices.Contains(features, feature) }

	// What only Keyring's flows may change, which Register refuses to
	// protect without a hook guarding each save, as the PHP command asks
	// for the HasKeyring trait.
	var protected []string
	if has("update-passwords") {
		protected = append(protected, "password")
	}
	if has("email-changes") {
		protected = append(protected, "email address")
	}

	c.Info("Keyring installed.")
	c.Line(bullets(
		"Add the package above to Packages in bootstrap/app.go, with your actions for the features above (CreateUsersWith, ResetPasswordsWith, UpdatePasswordsWith), and FindUsersWith your auth.Users if the application has its own",
		when(len(protected) > 0, fmt.Sprintf("Give your user model an Updating hook, so the %s only change%s through Keyring's flows: func (u *User) Updating(ctx context.Context, values db.Values) error { return keyring.From[User](ctx).GuardChanges(ctx, u, values) }. For users that aren't Laravel for Go models, set Config.GuardChangesManually and call GuardChanges before every write of a user instead", strings.Join(protected, " and "), when(len(protected) == 1, "s"))),
		when(has("email-verification"), "Give your user type an EmailVerifiedAt field (a *time.Time) and the auth.MustVerifyEmail methods (HasVerifiedEmail and EmailForVerification), and find users with an auth.Users that's an auth.EmailVerifier, as auth.ModelUsers is"),
		when(has("email-changes"), "Give Keyring your ValidatesEmailChanges with ValidateEmailChangesWith(), which checks the new address"),
		when(has("impersonation"), "Say who may impersonate whom with AllowImpersonationWhen: until then nobody may"),
		when(has("last-login-method"), "Leave the last login method cookie unencrypted, so your pages' scripts can read it: add Keyring.UnencryptedCookies() to the Except of the web group's EncryptCookies"),
		when(!migrated, "Run your application's migrate command: Keyring brings its migrations"),
		"Build Keyring's pages in your frontend, or keep the ones it renders (Config.Pages), see the \"Headless Frontends\" docs",
		"Set SupportContact to a page or an address users can reach you at: the emails then say who to contact if something wasn't them",
		when(enrolled, fmt.Sprintf("Build your page for adding a sign-in method at %s, or point EnrollmentURL at yours: users are sent there until they have a second factor", enrollmentPage)),
		when(len(factors) == 0, "Users sign in with a password alone. Add --factor to see the settings for an authenticator app or passkeys"),
		when(len(factors) > 0 && !enrolled, "Nothing makes users set up a second factor. To require one, see \"Requiring a Second Factor\" in the \"Laravel for Go\" docs"),
		when(slices.Contains(factors, "email-codes"), "Email codes are an extra step at sign in, not a second factor: a password and an emailed code is still AAL1"),
	))

	// What whoever runs the application will want to know before it's
	// live.
	c.Info("Once it's running, see \"After Installing\" in the \"Installation\" docs.")
	c.Line(bullets(
		"Sessions end after two hours unused. Set Sessions.Idle to change that",
		"Run the scheduler (schedule:run): it prunes the security log and other old records every day at PruneAt, and runs keyring:sweep once Sessions.SweepEvery is set",
		"Run a queue worker, or use the sync queue connection: the security emails are queued",
		"keyring:sign-out signs one user out everywhere, or everyone with --all",
		fmt.Sprintf("If the PHP package shares this database, set SessionUserType (or KEYRING_SESSION_USER_TYPE) to the connection and table it writes, such as pgsql:users. It's %s now, and a sign in fails while a user has open sessions under another connection for the same table", i.k.config.SessionUserType),
	))

	return nil
}

// installedFeatures are the features to turn on, in installFeatures'
// order: those picked, or the defaults, with what they need added, saying
// so, as the PHP command's features().
func installedFeatures(c *console.Console, names, picked, factors []string) []string {
	chosen := slices.Clone(defaultFeatures)
	if len(picked) > 0 {
		chosen = slices.Clone(picked)
	}

	// Users can't set up the sign-in methods picked without it.
	if len(factors) > 0 && !slices.Contains(chosen, "manage-authenticators") {
		chosen = append(chosen, "manage-authenticators")
		c.Info("Turned on managing sign-in methods, so users can set up the ones you picked.")
	}

	// Registering answers the same whether or not an address has an
	// account, so a new user signs in once they've proved theirs: Register
	// refuses registration without it. Anyone can register someone else's
	// address, too.
	if slices.Contains(chosen, "registration") && !slices.Contains(chosen, "email-verification") {
		chosen = append(chosen, "email-verification")
		c.Info("Turned on email verification, so users prove their address before they sign in. Registration needs it unless you set Registration.RevealTaken.")
	}

	return slices.DeleteFunc(slices.Clone(names), func(feature string) bool { return !slices.Contains(chosen, feature) })
}

// when is text when on is, and "" otherwise, for bullets to leave out.
func when(on bool, text string) string {
	if on {
		return text
	}

	return ""
}

// bullets is a list, a line each, leaving out the empty ones.
func bullets(items ...string) string {
	var lines []string
	for _, item := range items {
		if item != "" {
			lines = append(lines, "  ⇂ "+item)
		}
	}

	return strings.Join(lines, "\n")
}

// installSnippet is the package with the settings that turn on what was
// picked. The security log starts on, and passkeys too, as the PHP
// package's contract app registers them: each is turned off when it isn't
// picked, as the PHP command leaves an unpicked factor's line commented
// out.
func installSnippet(factors, features []string, enrolled bool) string {
	lines := []string{"keyring.New[models.User](func(cfg *keyring.Config) {"}

	for _, feature := range installFeatures {
		on := slices.Contains(features, feature.name)
		switch {
		case feature.field == "SecurityLog" && !on:
			lines = append(lines, "\tcfg.Features.SecurityLog = false")
		case feature.field != "SecurityLog" && on:
			lines = append(lines, "\tcfg.Features."+feature.field+" = true")
		}
	}

	for _, factor := range installFactors {
		if slices.Contains(factors, factor.name) {
			lines = append(lines, "\t"+factor.line)
		}
	}
	if !slices.Contains(factors, "passkeys") {
		lines = append(lines, "\tcfg.Factors.Passkeys = false")
	}

	if enrolled {
		lines = append(lines, fmt.Sprintf("\tcfg.EnrollmentURL = %q", enrollmentPage))
	}

	return strings.Join(append(lines, "})"), "\n")
}

// enrollmentSnippet is the middleware that makes everyone set up a second
// factor, as the PHP command adds keyring.enrolled to the web group.
func enrollmentSnippet() string {
	return strings.Join([]string{
		"// Everyone needs a second factor: until they've set one up, every page",
		"// sends them to EnrollmentURL.",
		"Middleware: func(m *laravel.Middleware, _ *config.Config) {",
		"\tm.Web.Append(keyring.RequireEnrollment[models.User]{})",
		"},",
	}, "\n")
}
