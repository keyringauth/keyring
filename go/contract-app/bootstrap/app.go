// Package bootstrap configures the contract app.
package bootstrap

import (
	"context"
	"os"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/inertia"
	"go.laravel.com/lottery"
	"go.laravel.com/mail"
	"go.laravel.com/middleware"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/useragent"

	"app/actions"
	"app/capture"
	"app/clock"
	"app/database/migrations"
	"app/factors"
	"app/models"
	"app/policies"
	"app/provider"
	"app/risk"
	"app/routes"
	"app/services"
)

// Options returns the contract app's configuration.
func Options() laravel.Options {
	moveClock := &clock.MoveClock{}
	// Next to the database, as contract/README.md says, or in memory for
	// a test's app, which has no database file.
	mailer := &capture.Mailer{}
	if database := os.Getenv("KEYRING_CONTRACT_DATABASE"); database != "" {
		mailer.Path = database + ".mail"
	}

	// Keyring, with the account actions the PHP package's stubs have, and
	// in passwordless mode a registration that takes no password.
	var creator keyring.CreatesNewUsers[models.User] = actions.CreateNewUser{}
	if services.Passwordless() {
		creator = actions.CreateUserWithoutPassword{}
	}
	k := keyring.New[models.User](Keyring).
		CreateUsersWith(creator).
		ResetPasswordsWith(actions.ResetUserPassword{}).
		UpdatePasswordsWith(actions.UpdateUserPassword{}).
		ValidateEmailChangesWith(actions.ValidateEmailChange{}).
		AddCodeFactor(factors.Text()).
		// The app's own primary factor, partner, which signs in whoever a
		// partner's one-time token names, as the PHP app has it.
		AddPrimaryFactor(factors.Partner()).
		// A policy only users with certain names notice, who may sign in at
		// all, who may have a password, and a step of the app's own, as the
		// PHP app has them.
		Require(policies.Policy).
		AllowSignInWhen(policies.AllowSignIn).
		AllowPasswordsWhen(policies.AllowPasswords).
		Pipeline(policies.Pipeline).
		// Every signal that runs without the network, each only for a
		// request that names it, as the PHP app has them.
		RiskSignals(risk.Signals()...).
		// Someone whose name starts with "Admin" may sign in as anyone
		// whose name doesn't, as the PHP app has it.
		AllowImpersonationWhen(func(_ context.Context, impersonator, user *models.User) bool {
			return strings.HasPrefix(impersonator.Name, "Admin") && !strings.HasPrefix(user.Name, "Admin")
		}).
		// Nobody whose name starts with "Private" has their sign in
		// remembered, as the PHP app has it.
		RememberLastLoginMethodWhen(func(_ *web.Request, user *models.User, _ string) bool {
			return !strings.HasPrefix(user.Name, "Private")
		})

	return laravel.Options{
		Env:      Env(),
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{k},
		Configure: func(cfg *config.Config, _ *config.Env) {
			// A request on a moved clock mustn't sweep anybody else's
			// session, as the PHP app turns the lottery off.
			cfg.Session.Lottery = lottery.Odds(0, 100)
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			// Outside everything else, so the moved clock and per-request
			// provider override are what loading the session sees too.
			m.Global.Prepend(moveClock, provider.Other{})
			// The last login method's cookie, left unencrypted, as the PHP
			// package leaves it.
			m.Web.Replace(middleware.EncryptCookies{Except: k.UnencryptedCookies()})
			// Inertia, so an Inertia visit gets Keyring's pages as page
			// objects, sharing nothing of the app's own but the errors a
			// form flashed (and Laravel for Go's head, which the suite leaves
			// out), as the PHP app's HandleInertiaRequests.
			m.Web.Append(inertia.Middleware{})
			// The suite is the app's trusted proxy: it sends Cloudflare's
			// location headers with X-Forwarded-For, as Cloudflare would,
			// and the locator only believes them from a trusted proxy.
			m.Proxies = []string{"127.0.0.1", "::1"}
		},
		Routes: laravel.Routes{
			Web:  routes.Web,
			Bare: routes.Hooks,
		},
		Migrations: migrations.All,
		Mailers:    map[string]mail.Transport{"capture": mailer},
		// The clock is the application's, which only the application
		// reaches, so the middleware gets it here.
		Services: func(_ *config.Env, app *laravel.App) any {
			moveClock.Use(app)

			return &services.Services{Clock: moveClock, Mail: mailer}
		},
	}
}

// Keyring configures Keyring as contract/README.md asks.
func Keyring(cfg *keyring.Config) {
	// Every request comes from 127.0.0.1, so the limits on one address
	// would otherwise be reached by the suite as a whole: sign-in attempts,
	// asking for passkey options, and the form buttons a guest presses (the PHP app's keyring limiter
	// of its own, the Rust app's limits.guest_forms). The limits on one
	// account, and on one signed-in user's presses, still apply.
	cfg.Limits.PerIP = 10_000
	cfg.Limits.GuestForms = 10_000
	// How long every refused sign in takes at least: Keyring's half a
	// second, unless KEYRING_CONTRACT_TIMEBOX gives another, such as the
	// 50ms contract/bin/run-go sets. The suite never times an answer, and
	// it refuses hundreds of sign ins, so the default's waits were most of
	// a run.
	if timebox := os.Getenv("KEYRING_CONTRACT_TIMEBOX"); timebox != "" {
		parsed, err := time.ParseDuration(timebox)
		if err != nil || parsed <= 0 {
			panic("KEYRING_CONTRACT_TIMEBOX is " + timebox + ": set it to a duration longer than zero, such as 50ms")
		}
		cfg.Timebox = parsed
	}
	// The keyring-login-options limiter on passkey options, which the PHP
	// app raises to 10,000 a minute too.
	cfg.Limits.LoginOptions = 10_000
	// The keyring-pages limiter on the pages emailed links open, likewise.
	cfg.Limits.Pages = 10_000
	// The PHP contract app's user model and connection, so the two write
	// the same rows.
	cfg.AuthenticatableType = `Workbench\App\Models\User`
	cfg.SessionUserType = "sqlite:users"
	// Every feature on, as in the PHP app, registration answering the same
	// for every address (Registration.RevealTaken off).
	cfg.Features.Devices = true
	cfg.Features.Registration = true
	cfg.Features.EmailVerification = true
	cfg.Features.ResetPasswords = true
	cfg.Features.UpdatePasswords = true
	cfg.Features.ManageAuthenticators = true
	cfg.Features.EmailChanges = true
	cfg.Features.Impersonation = true
	cfg.Features.BearerTokens = true
	cfg.Features.LastLoginMethod = true
	// Where a held user changes their password: a frontend's own page,
	// which the 403 change-password names as it's set.
	cfg.PasswordChangeURL = "/settings/password"
	// Where RequireEnrollment sends a user who still has to add a second
	// factor: a frontend's own page, which the 403 enroll-first names.
	cfg.EnrollmentURL = "/settings/security"
	// Pages that also serve guests: a page visit to one whose session
	// ended carries on signed out, as the PHP app lists its by name.
	cfg.Sessions.ContinueAsGuest = []string{"contract.welcome", "contract.docs.*"}
	// Emailed codes as a step at sign in, as the PHP app's
	// EmailCode::asExtraStep(): eight digits, ten minutes, five guesses.
	// In passwordless mode there's no password, and they sign users in
	// instead, as the PHP app's EmailCode::asSignIn(). In email sign-in mode
	// they sign users in beside the password.
	cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep().WithLink()
	if services.Passwordless() {
		cfg.Factors.Password = false
	}
	if services.Passwordless() || services.EmailSignIn() {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn().WithLink()
	}
	// The app's own name for its own user agent, KeyringContractApp, and
	// Keyring's reading of every other, as the PHP app has it.
	// Locations from Cloudflare's headers, which only the risk tests send,
	// as the PHP app's HeaderLocator.
	cfg.Devices.Locator = keyring.CloudflareLocator()
	// Every signature a passkey may use, the post-quantum ML-DSA levels
	// after the usual two, as the PHP app lists them.
	cfg.WebAuthn.Algorithms = []string{"ES256", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	// The fake identity provider the suite serves (contract/src/idp.ts),
	// as an OpenID Connect provider named "contract", as the PHP app has
	// it, again as "contract-post", which posts the user back
	// (response_mode=form_post), as Apple does, and its stand-in for Apple
	// as "contract-apple". Its issuer is on 127.0.0.1,
	// which Keyring lets use plain HTTP and fetch from.
	cfg.Factors.SingleSignOn = true
	if issuer := os.Getenv("KEYRING_CONTRACT_IDP"); issuer != "" {
		contract := keyring.OIDCProvider("contract", issuer, "keyring-contract", "contract-secret")
		contract.Label = "Contract"
		posting := keyring.OIDCProvider("contract-post", issuer, "keyring-contract", "contract-secret")
		posting.Label = "Contract (post)"
		posting.PostsBack = true
		cfg.SSO.Providers = []keyring.SSOProvider{contract, posting}
		// Its stand-in for Apple, with Keyring's own driver, signing its
		// client secrets with the key bin/run-go made.
		if key := os.Getenv("KEYRING_CONTRACT_APPLE_KEY"); key != "" {
			apple := keyring.AppleProvider("contract-apple", "com.keyring.contract.web", keyring.AppleKey{TeamID: "CONTRACT01", KeyID: "CONTRACTK1", PrivateKey: key})
			apple.Issuer = issuer + "/apple"
			apple.NotificationAudiences = []string{"com.keyring.contract"}
			cfg.SSO.Providers = append(cfg.SSO.Providers, apple)
		}
		cfg.SSO.ProvidersFor = provider.For(cfg.SSO.Providers)
	}
	cfg.Devices.Describe = func(agent string) string {
		if strings.Contains(agent, "KeyringContractApp/") {
			return "Contract App"
		}

		return useragent.Describe(agent)
	}
}

// Env returns the environment the contract app runs in: the process's,
// with what contract/README.md asks for over it. There's no .env file.
func Env() *config.Env {
	vars := map[string]string{}
	for _, pair := range os.Environ() {
		if name, value, ok := strings.Cut(pair, "="); ok {
			vars[name] = value
		}
	}

	set := map[string]string{
		// Bound to this machine alone, whatever the environment says.
		"SERVER_HOST": "127.0.0.1",
		"APP_ENV":     "local",
		// Database sessions and a database cache, as the PHP app has, so
		// sessions and rate limits outlive a request in the one SQLite
		// file. Sessions stay for Laravel's 120 idle minutes: the suite
		// moves a browser's clock 16 minutes on to make a verification
		// stale, and its session mustn't expire from that.
		"SESSION_DRIVER":   "database",
		"SESSION_LIFETIME": "120",
		"CACHE_STORE":      "database",
		// No mail leaves the app: the capture mailer keeps it for the mail
		// hook. Queued work, such as the security emails, runs at once.
		"MAIL_MAILER":      "capture",
		"QUEUE_CONNECTION": "sync",
		// Times in whole seconds, as the PHP app writes them, for what
		// Laravel for Go writes itself: the address auth.ModelUsers marks
		// verified, with its updated_at.
		"DB_TIME_PRECISION": "0",
	}
	if database := vars["KEYRING_CONTRACT_DATABASE"]; database != "" {
		set["DATABASE_URL"] = "sqlite:" + database
	}
	if url := vars["KEYRING_CONTRACT_URL"]; url != "" {
		set["APP_URL"] = url
	}

	return config.NewEnv(vars).With(set)
}
