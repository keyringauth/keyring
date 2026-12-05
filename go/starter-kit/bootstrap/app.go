// Package bootstrap configures the application.
//
// Keyring serves its own routes and renders its own pages (auth/login,
// auth/challenge and the rest, in resources/js/pages/auth). This app adds
// the users, the account actions Keyring calls, the home page, the
// dashboard and the settings pages, in routes/web.go.
package bootstrap

import (
	"context"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/inertia"
	"go.laravel.com/middleware"

	keyring "keyringauth.com/go"

	"app/actions"
	"app/database/migrations"
	"app/models"
	"app/resources"
	"app/routes"
)

// StarterKit are the starter kit's own settings, read from the
// environment.
type StarterKit struct {
	// RequireSecondFactor is whether every user has to set up a second
	// factor (a passkey or an authenticator app) before they can use the
	// app, as the PHP package's keyring.enrolled middleware asks:
	// REQUIRE_SECOND_FACTOR, on unless it's false. Until they have one,
	// every page sends them to the sign-in methods page.
	RequireSecondFactor bool
}

// Settings reads the starter kit's settings from the environment.
func Settings(env *config.Env) StarterKit {
	return StarterKit{RequireSecondFactor: env.Bool("REQUIRE_SECOND_FACTOR", true)}
}

// Options returns the application's configuration.
func Options() laravel.Options {
	var settings StarterKit
	k := NewKeyring()

	return laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{k},
		Views:    resources.Views,
		Configure: func(_ *config.Config, env *config.Env) {
			settings = Settings(env)
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			// The appearance and sidebar cookies are written by the
			// browser, so they're left unencrypted, as in the Laravel
			// starter kit, and so is Keyring's last login method cookie,
			// once that's on, for the login page's scripts to read.
			m.Web.Replace(middleware.EncryptCookies{Except: append(slices.Clone(PlainCookies), k.UnencryptedCookies()...)})

			// Keyring adds the session guard itself (AuthenticateSession),
			// before these.
			m.Web.Append(HandleAppearance{}, inertia.Middleware{Share: share})

			// A second factor for everyone (OWASP ASVS 5.0.0, 6.3.3): a
			// user without one is sent to EnrollmentURL, the sign-in
			// methods page, and back where they were going once they've
			// added one. Keyring's own routes, signing out, verifying the
			// address and that page are let through.
			if settings.RequireSecondFactor {
				m.Web.Append(keyring.RequireEnrollment[models.User]{})
			}
		},
		Routes:     laravel.Routes{Web: routes.Web},
		Migrations: migrations.All,
	}
}

// NewKeyring is Keyring as Keyring configures it, then as configure
// changes it (for a test, say), with the account actions it calls for
// registration, password resets and changes, and email changes.
func NewKeyring(configure ...func(cfg *keyring.Config)) *keyring.Keyring[models.User] {
	return keyring.New[models.User](append([]func(cfg *keyring.Config){Keyring}, configure...)...).
		CreateUsersWith(actions.CreateNewUser{}).
		ResetPasswordsWith(actions.ResetUserPassword{}).
		UpdatePasswordsWith(actions.UpdateUserPassword{}).
		ValidateEmailChangesWith(actions.ValidateEmailChange{}).
		Require(Policy)
}

// Policy is what signing in asks of a user: Keyring's own default, a
// second factor from whoever has one, except on a browser they trusted
// with the challenge page's "don't ask again on this device", where the
// password or a passkey is enough until the trust runs out. Trust does
// nothing without a policy that reads it. A fresh verification never asks
// less for it.
func Policy(ctx context.Context, _ *models.User, attempt keyring.Attempt) keyring.Requirement {
	if device := attempt.Device(); device != nil && device.IsTrusted(ctx) {
		return keyring.AAL1.Requirement()
	}

	return keyring.AAL2.Requirement().IfEnrolled()
}

// Keyring configures Keyring: the features this app has, its factors, and
// where its emails and answers send users to the app's own pages.
func Keyring(cfg *keyring.Config) {
	cfg.Features.Registration = true
	cfg.Features.ResetPasswords = true
	cfg.Features.EmailVerification = true
	cfg.Features.UpdatePasswords = true
	cfg.Features.ManageAuthenticators = true
	cfg.Features.EmailChanges = true
	cfg.Features.Devices = true

	// Passkeys, authenticator apps and recovery codes are always on.
	// Emailed codes are opt in, as in the PHP package: remove this line to
	// leave them out. (Keyring for Go has no security keys yet.)
	cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()

	// The settings pages: where the emails about sign-in methods link to,
	// where a user who has to add one first is sent (enroll-first), and
	// where a user held until they choose a new password changes it.
	cfg.AuthenticatorsURL = "/settings/security"
	cfg.EnrollmentURL = "/settings/security"
	cfg.PasswordChangeURL = "/settings/password"
}
