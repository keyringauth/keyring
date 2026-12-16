// Package keyring adds sign in, second factors, passkeys and the session
// registry to a Laravel application, as the PHP package Keyring does, with
// the same tables, stored data and JSON, so one database or one frontend
// works with either. The tables are checked on SQLite, PostgreSQL and
// MySQL 8.4 (Laravel for Go's Timestamp creates datetime columns on MySQL
// where PHP creates timestamp, and Go reads and writes either). MariaDB's
// uuid type isn't checked yet.
//
// Install it in bootstrap/app.go, with the application's user type:
//
//	Packages: []laravel.Package{keyring.New[models.User]()},
//
// Keyring signs users in through auth.Session for that type, which its own
// [AuthenticateSession] runs inside it, and Keyring appends that to the web
// group itself: don't add auth.Session to the group yourself, and run any
// auth.Session of the application's own inside AuthenticateSession, never
// on routes it doesn't cover (see [Sessions.Middleware]).
package keyring

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"keyringauth.com/go/migrations"
	"keyringauth.com/go/webauthn"
)

// Keyring is the package, for users of type U, which is the application's
// user model, as auth.Session[U] names it. Install it with
// laravel.Options.Packages.
type Keyring[U auth.Authenticatable] struct {
	configure []func(cfg *Config)
	config    Config
	users     auth.Users[U]
	// registered is whether Register has run: the pipeline is built then,
	// and can't be changed after.
	registered bool
	// creator is the application's registration.
	creator CreatesNewUsers[U]
	// resetter and updater are the application's password reset and
	// password change.
	resetter ResetsUserPasswords[U]
	updater  UpdatesUserPasswords[U]
	// emailValidator is the application's check of a new address.
	emailValidator ValidatesEmailChanges[U]
	// impersonationGate is who may impersonate whom, as the application
	// decides it (AllowImpersonationWhen), or nil for nobody.
	impersonationGate func(ctx context.Context, impersonator, user *U) bool
	// lastLoginMethodGate is whether to remember how a browser signed in,
	// as the application decides it (RememberLastLoginMethodWhen), or nil
	// for every sign in.
	lastLoginMethodGate func(r *web.Request, user *U, method string) bool
	// relying is the site passkeys and security keys are checked for, worked
	// out from the settings and APP_URL as Register runs.
	relying webauthn.RelyingParty
	// attestationRoots are the PEM roots loaded from WebAuthn.AttestationRoots
	// as Register runs.
	attestationRoots []string
	// enrollmentGate is who may add a sign-in method, as the application
	// decides it (AllowEnrollmentWhen), or nil for Keyring's own rule.
	enrollmentGate func(ctx context.Context, user *U) bool
	// codeFactors are the application's own code factors
	// (AddCodeFactor).
	codeFactors []CodeFactor[U]
	// primaryFactors are the application's own primary factors
	// (AddPrimaryFactor).
	primaryFactors []PrimaryFactor[U]
	// policy is what users must prove to sign in, as the application
	// decides it (Require), or nil for the PHP package's default.
	policy func(ctx context.Context, user *U, attempt Attempt) Requirement
	// signInGate is who may sign in at all, as the application decides it
	// (AllowSignInWhen), or nil for everyone.
	signInGate func(ctx context.Context, user *U) bool
	// passwordGate is who has a password, as the application decides it
	// (AllowPasswordsWhen), or nil for everyone while Factors.Password is
	// on.
	passwordGate func(ctx context.Context, user *U) bool
	// greeter is what to call who an email is for (GreetUsing), or nil for
	// no greeting.
	greeter func(ctx context.Context, user *U, address string) string
	// pipelineChanges are the application's changes to the steps
	// (Pipeline), and steps the steps they made, as Register left them.
	pipelineChanges []func(steps Steps[U]) Steps[U]
	steps           Steps[U]
	// riskSignals are the risk signals the application picked
	// (RiskSignals), and riskResponder its answer to what they find
	// (RespondToRisk), or nil for Keyring's own.
	riskSignals   []Signal
	riskResponder func(ctx context.Context, risk *Risk, at Checkpoint) Action
	// noticeTimezone is the timezone each user's security emails show
	// their time in, as the application decides it (TimezoneUsing), or nil
	// for UTC.
	noticeTimezone func(ctx context.Context, user *U) string
	// ipRecorder is what Keyring keeps as a request's IP address in the
	// security log, on devices and sessions, and in security emails
	// (RecordIPsUsing), or nil to keep the request's address as it is.
	ipRecorder func(r *web.Request) string
}

// New returns the package. Each configure function changes the settings
// that Keyring read from the environment.
func New[U auth.Authenticatable](configure ...func(cfg *Config)) *Keyring[U] {
	return &Keyring[U]{configure: configure}
}

// FindUsersWith has Keyring find and load users with users, the same
// auth.Users the application registers in laravel.Options.Users, so a user
// it leaves out can't sign in with Keyring either. Without it Keyring uses
// auth.ModelUsers on [Config.Username]: Laravel for Go keeps the application's
// own provider to itself.
func (k *Keyring[U]) FindUsersWith(users auth.Users[U]) *Keyring[U] {
	k.users = users

	return k
}

// Register installs Keyring in an application: its settings, its tables,
// the security log's listeners, its middleware (noting each request for the
// security log, globally; in the web group, the session lock for routes
// that list BlockSession, AuthenticateSession and RequirePasswordChange,
// and what keeps a request sent before its session got a new ID from
// undoing it around StartSession, Sessions.OverlappingRequests, and ahead of
// those what ends a sign in's record when its session can't be saved), its
// routes in the web group, and its console commands (keyring:prune,
// keyring:sweep, keyring:sign-out, keyring:import, keyring:install), with keyring:prune scheduled every day
// at Config.PruneAt and keyring:sweep every Sessions.SweepEvery.
//
// The security log's listeners are a package's, so they run before the
// application's own in laravel.Options.Listeners, and an application
// listener that fails can't keep an entry from being written. A listener
// of a package listed before Keyring in laravel.Options.Packages runs
// first, and one of those that fails still stops the dispatch before
// Keyring's: Laravel for Go has no way for a package to go first.
func (k *Keyring[U]) Register(app *laravel.Registrar) error {
	cfg := configFromEnv(app.Env())
	// keyring.fresh:15m, the PHP package's changes_middleware, which needs
	// the user type.
	cfg.ChangesMiddleware = []web.Middleware{RequireFreshVerification[U]{}}
	for _, change := range k.configure {
		change(&cfg)
	}
	// A copy, so flipping Link on the settings the application kept can't
	// send links to routes that were never added.
	if cfg.Factors.EmailCodes != nil {
		emailCodes := *cfg.Factors.EmailCodes
		cfg.Factors.EmailCodes = &emailCodes
	}
	if cfg.WebAuthn.AAGUIDs != nil {
		cfg.WebAuthn.AAGUIDs = slices.Clone(cfg.WebAuthn.AAGUIDs)
	}
	if cfg.WebAuthn.SecurityKeys != nil {
		securityKeys := cfg.WebAuthn.SecurityKeys.clone()
		cfg.WebAuthn.SecurityKeys = &securityKeys
	}
	if len(cfg.WebAuthn.Keys) > 0 {
		copied := make([]KeyFactor, len(cfg.WebAuthn.Keys))
		for i, kf := range cfg.WebAuthn.Keys {
			copied[i] = KeyFactor{Key: kf.Key, Profile: kf.Profile.clone()}
		}
		cfg.WebAuthn.Keys = copied
	}
	if len(cfg.WebAuthn.AttestationRoots) > 0 {
		cfg.WebAuthn.AttestationRoots = slices.Clone(cfg.WebAuthn.AttestationRoots)
	}
	// keyring:aal2 and keyring.fresh:15m, the PHP package's
	// impersonation.middleware, which need the user type.
	if cfg.Impersonation.Middleware == nil {
		cfg.Impersonation.Middleware = []web.Middleware{RequireAssurance[U]{Level: AAL2}, RequireFreshVerification[U]{Within: defaultWindow}}
	}
	if k.users == nil {
		k.users = auth.ModelUsers[U]{Username: cfg.Username}
	}
	for _, factor := range k.codeFactors {
		cfg.codeFactors = append(cfg.codeFactors, factor.settings())
	}
	for _, factor := range k.primaryFactors {
		cfg.primaryFactors = append(cfg.primaryFactors, factor.settings())
	}
	steps, refused := k.buildSteps()
	if err := errors.Join(checkUserType[U](), cfg.check(), k.checkAccounts(cfg), checkCodeFactors(cfg, k.codeFactors), checkPrimaryFactors(cfg, k.primaryFactors), checkProcessKeys(k.codeFactors, k.primaryFactors, cfg.WebAuthn.Keys), checkLastLoginMethodCookie(cfg, app.Config().Session.Cookie), refused); err != nil {
		return err
	}
	// Known by their keys for the process, as the Rust crate classifies
	// them: what's read where only a factor's key is at hand.
	for _, factor := range k.primaryFactors {
		primaryRegistry.Store(factor.Key, struct{}{})
	}
	for _, factor := range k.codeFactors {
		codeRegistry.Store(factor.Key, struct{}{})
	}
	for _, factor := range cfg.WebAuthn.Keys {
		keyFactorRegistry.Store(factor.Key, struct{}{})
	}
	k.steps, k.registered = steps, true
	warnDangerouslyChanged(steps.dangerous)
	if cfg.hasWebAuthn() {
		relying, err := relyingPartyOf(cfg.WebAuthn, app.Config().App.URL)
		if err != nil {
			return err
		}
		k.relying = relying
	}
	roots, err := loadAttestationRoots(cfg.WebAuthn.AttestationRoots)
	if err != nil {
		return err
	}
	k.attestationRoots = roots
	k.config = cfg

	app.Services(k)
	app.Migrations(migrations.All...)
	app.Commands(k.commands()...)
	app.Schedule(k.schedule)
	app.Listeners(k.authSessionListeners()...)
	app.Listeners(k.securityLogListeners()...)
	// After the security log's, so a notice that can't be sent never keeps
	// an entry from being written.
	app.Listeners(
		laravel.ListenAtDispatch(k.noticedNewDevice), laravel.ListenAtDispatch(k.noticedUnrecordedDevice),
		laravel.ListenAtDispatch(k.noticedPasswordChange), laravel.ListenAtDispatch(k.noticedPasswordReset),
		laravel.ListenAtDispatch(k.noticedPasswordRemoval),
		laravel.ListenAtDispatch(k.noticedPasswordOutcome),
		laravel.ListenAtDispatch(k.noticedAuthenticatorRemoval), laravel.ListenAtDispatch(k.noticedAuthenticatorAddition),
		laravel.ListenAtDispatch(k.noticedFactorFailed), laravel.ListenAtDispatch(k.noticedRecoveryCodeUsed),
		laravel.ListenAtDispatch(k.noticedRecoveryCodes), laravel.ListenAtDispatch(k.noticedRisk),
		laravel.ListenAtDispatch(k.noticedClone), laravel.ListenAtDispatch(k.noticedAccountLocked),
		laravel.ListenAtDispatch(k.noticedEmailChange), laravel.ListenAtDispatch(k.noticedEmailChangeRevert),
	)
	// After the notice, as the PHP package's VerificationLink listener
	// runs after its notifications: a reset proves the address.
	app.Listeners(laravel.ListenAtDispatch(k.verifiedByReset))
	// After Keyring's own listeners, so an application listener on Laravel's
	// auth events that fails can't keep Keyring's security log or notices
	// from running.
	app.Listeners(k.authEventForwarders()...)
	// Tidying up after model.Delete(ctx, user), once the delete commits.
	app.Listeners(laravel.Listen(k.userModelDeleted))

	app.Middleware(func(m *laravel.Middleware) {
		// First of all, so whatever runs on any route, the web group's, the
		// API group's or a bare one, writes the security log with the
		// request's address, browser and ID.
		m.Global.Prepend(noteRequest{clientIP: cfg.ClientIP, recordIP: &k.ipRecorder})
		// The session lock for routes that list BlockSession, taken before
		// the session is read, and around StartSession what keeps a request
		// sent before its session got a new ID from undoing it.
		placeSessionLock(&m.Web, cfg.Sessions.OverlappingRequests, cfg.Sessions.RememberCookie)
		// Ahead of both, what ends a sign in's record when its session
		// can't be saved.
		placeEndUnsavedSignIns(&m.Web)
		// Outside all of them, bearer tokens standing in for the session
		// cookie.
		if cfg.Features.BearerTokens {
			placeBearerTokens(&m.Web, cfg.Sessions.RememberCookie)
		}
		if cfg.Sessions.Middleware {
			m.Web.Append(AuthenticateSession[U]{}, RequirePasswordChange[U]{})
		}
	})

	if cfg.Routes {
		app.Web(func(route *routing.Router, _ *config.Config) {
			k.Routes(route)
		})
	}

	return nil
}

// Routes adds Keyring's routes to route, under [Config.Prefix] (PHP's
// Keyring::routes() has no prefix; the Rust crate registers under its own)
// and with the security headers each of them is sent with. Keyring calls it in the web
// group itself unless [Config.Routes] is off, for an application that
// places them in a group of its own. Those that read and then write the
// session's state, or keep this session while changing others, take the
// session lock ([BlockSession]) as the PHP package's call block(), which
// needs them in the web group.
func (k *Keyring[U]) Routes(route *routing.Router) {
	route.Prefix(k.config.Prefix).Middleware(SecurityHeaders{}, keyringCookies{}).Group(func(route *routing.Router) {
		route.Middleware(Guest[U]{}).Group(func(route *routing.Router) {
			if k.config.Features.Registration {
				route.Get("/register", k.showRegister).Name("register")
				route.Post("/register", k.storeRegistration).Middleware(limitForms[U]{}).Name("register.store")
			}

			// Forgotten passwords: asking for a link, the page it opens,
			// and the new password. None without passwords: a reset would
			// save one nobody signs in with, and unlink every identity
			// provider, which may be the user's only way in.
			if k.config.Features.ResetPasswords && k.config.Factors.Password {
				route.Get("/forgot-password", k.showForgotPassword).Name("password.request")
				route.Post("/forgot-password", k.sendResetLink).Middleware(limitForms[U]{}).Name("password.email")
				route.Get("/reset-password/{token}", k.showResetPassword).Name("password.reset")
				route.Post("/reset-password", k.resetPassword).Middleware(limitForms[U]{}).Name("password.update")
			}

			route.Get("/login", k.showLogin).Name("login")
			route.Post("/login", k.login).Middleware(BlockSession{}).Name("login.store")

			// Signing in with a code emailed to the address typed
			// (EmailCodesAsSignIn): asking for one, and typing it. Ahead
			// of /login/{factor}, which is a 404 for email-code.
			if k.config.emailSignsIn() {
				route.Post("/login/email-code/send", k.sendEmailSignInCode).Middleware(limitForms[U]{}, BlockSession{}).Name("keyring.login.email.send")
				route.Post("/login/email-code", k.signInWithEmailCode).Middleware(BlockSession{}).Name("keyring.login.email")
			}

			// The challenge for a sign in that waits for its next factor:
			// one page per factor, sending a code for the factors that
			// send one, and its answer.
			route.Prefix("/login/challenge").Group(func(route *routing.Router) {
				route.Get("/{factor?}", k.showChallenge).Middleware(BlockSession{}).Name("keyring.login.challenge")
				route.Post("/{factor}/send", k.sendChallengeCode).Middleware(BlockSession{}).Name("keyring.login.send")
				route.Post("/{factor}", k.verifyChallenge).Middleware(BlockSession{}).Name("keyring.login.verify")
			})

			// The button on the page a sign-in link opens
			// (EmailCodes.Link): the code, verified as typing it would
			// be. Its own route, so it's sent with the headers of the
			// form on a page an emailed link opens.
			if k.config.sendsSignInLinks() {
				route.Post("/login/challenge/email-code/link", k.verifySignInLink).Middleware(BlockSession{}).Name("keyring.login.link.store")
			}

			// Signing in with any primary factor but the password's own
			// form, as the PHP package's /login/{factor}: a passkey alone,
			// single sign-on (which names nobody without a provider's
			// callback), and the application's own primary factors. A 404
			// for any other factor.
			route.Post("/login/{factor}", k.loginWithFactor).
				Where("factor", routing.Matches(`[a-z0-9-]+`)).
				Middleware(BlockSession{}).
				Name("keyring.login.factor")
			// What the browser needs to start a sign in with a factor that
			// names its own user: a passkey, whose options the login page
			// asks for on every load (for passkey autofill), and each of
			// the application's own that gives some, under a limit of
			// their own, as the PHP package's /login/{factor}/options. A
			// route for each, as /login/{factor}/options would clash with
			// /login/challenge/{factor} in Go's router, so any other
			// factor's is a 404.
			if k.config.Factors.Passkeys {
				route.Get("/login/passkey/options", k.showPasskeyOptions).Middleware(limitLoginOptions[U]{}, BlockSession{}).Name("keyring.login.options")
			}
			for _, factor := range k.primaryFactors {
				if discovers, ok := factor.Identifies.(DiscoversUsers); ok {
					route.Get("/login/"+factor.Key+"/options", k.showFactorOptions(discovers)).Middleware(limitLoginOptions[U]{}, BlockSession{})
				}
			}

			// Signing in with an identity provider, while
			// Factors.SingleSignOn is on and a provider is configured.
			k.ssoGuestRoutes(route)
		})

		// Where an identity provider sends the user back to, to sign in,
		// to link an account and to confirm a step-up, so each provider has
		// one redirect URI to register. What it's for decides who may
		// finish it, so the callback runs the guest or signed-in
		// middleware (and Config.ChangesMiddleware for a link) itself.
		k.ssoCallbackRoutes(route)

		// The "this wasn't me" link in a new device's email, for whoever
		// opens it, signed in or not. The page draws on the limit for such
		// pages, then checks the link's signature, as Laravel's middleware
		// priority sorts the PHP package's throttle:keyring-pages ahead of
		// keyring.signed, so a refused signature is counted too; the button
		// draws on the forms' limit, then checks the signature its body
		// posts.
		if k.config.Features.Devices {
			route.Get("/devices/{device}/report", k.showDeviceReport).Middleware(limitPages[U]{}, validSignature[U]{}).Name("keyring.devices.report")
			route.Post("/devices/{device}/report", k.reportDevice).Middleware(limitForms[U]{}, validPostedSignature[U]{}).Name("keyring.devices.report.store")
		}

		// The link in an emailed code's sign-in email, when it sends one
		// (an emailed link like those above, its button posting the code
		// to keyring.login.link.store), for anyone who opens it, signed in
		// or not: the page asks for the code to be typed where the sign in
		// started, unless this browser holds the sign in it was sent for.
		// A 404 while emailed codes send no links.
		if k.config.sendsSignInLinks() {
			route.Get("/login/challenge/email-code/link", k.showSignInLink).Middleware(limitPages[U]{}).Name("keyring.login.link")
		}

		// The link in a verification email, for whoever opens it: a browser
		// that isn't signed in is sent to sign in, the link kept first where
		// an unverified account can only sign in after following it. The
		// page draws on the limit for such pages, then checks the link's
		// signature, as the report link's does.
		if k.config.Features.EmailVerification {
			route.Get("/email/verify/{id}/{hash}", k.showVerificationPage).Middleware(limitPages[U]{}, validSignature[U]{}).Name("verification.verify")
		}

		// The links an email change mails, for whoever opens them, signed
		// in or not. The pages draw on the limit for such pages and change
		// nothing; their buttons post the link's token back, drawing on the
		// forms' limit, a confirm under the session lock as it may move
		// this session on.
		if k.config.Features.EmailChanges {
			route.Get("/email-changes/{change}/confirm/{token}", k.showEmailChangePage).Middleware(limitPages[U]{}).Name("keyring.email.confirm")
			route.Post("/email-changes/{change}/confirm", k.confirmEmailChange).Middleware(limitForms[U]{}, BlockSession{}).Name("keyring.email.confirm.store")
			route.Get("/email-changes/{change}/revert/{token}", k.showEmailChangePage).Middleware(limitPages[U]{}).Name("keyring.email.revert")
			route.Post("/email-changes/{change}/revert", k.revertEmailChange).Middleware(limitForms[U]{}).Name("keyring.email.revert.store")
		}

		route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
			// Asking to verify the address, the link's button, which posts
			// its signature in the body, and another link. Following it and
			// sending another are the user's to do, so both are refused
			// while impersonating.
			if k.config.Features.EmailVerification {
				route.Get("/email/verify", k.showVerificationNotice).Name("verification.notice")
				route.Post("/email/verify/{id}/{hash}", k.verifyEmail).Middleware(RefuseWhileImpersonating{}, limitForms[U]{}, validPostedSignature[U]{}).Name("verification.verify.store")
				route.Post("/email/verification-notification", k.sendVerification).Middleware(RefuseWhileImpersonating{}, limitForms[U]{}).Name("verification.send")
			}

			// The change of address waiting for confirmation, and
			// cancelling it.
			if k.config.Features.EmailChanges {
				route.Get("/user/email", k.showEmailChange).Name("keyring.email.show")
				route.Delete("/user/email", k.cancelEmailChange).Middleware(RefuseWhileImpersonating{}).Name("keyring.email.destroy")
			}

			route.Get("/user/sessions", k.listSessions).Name("keyring.sessions.index")
			if k.config.Features.Devices {
				route.Get("/user/devices", k.listDevices).Name("keyring.devices.index")
			}
			route.Post("/logout", k.logout).Name("logout")

			// Confirming it's you again (step-up): one page per factor, as
			// the challenge at sign in has. A browser impersonating someone
			// can't prove anything as them.
			route.Prefix("/confirm").Middleware(RefuseWhileImpersonating{}).Group(func(route *routing.Router) {
				route.Get("/{factor?}", k.showConfirm).Middleware(BlockSession{}).Name("keyring.confirm.challenge")
				route.Post("/{factor}/send", k.sendConfirmCode).Middleware(BlockSession{}).Name("keyring.confirm.send")
				route.Post("/{factor}", k.verifyConfirm).Middleware(BlockSession{}).Name("keyring.confirm.verify")
			})
			// Confirming by signing in again at the provider of a link the
			// confirm page offers.
			k.ssoSignedInRoutes(route)

			// Changing how someone signs in needs what Config.ChangesMiddleware
			// asks, a recent verification unless the application says
			// otherwise: ending sessions (DELETE /user/sessions and
			// /user/sessions/{session}), signing devices out (DELETE
			// /user/devices and /user/devices/{device}), changing the
			// password, managing sign-in methods (/user/authenticators),
			// and asking for a new address.
			// The refusal while impersonating comes first: the impersonated
			// session proved nothing, and a confirm would be refused anyway.
			route.Middleware(append([]web.Middleware{RefuseWhileImpersonating{}}, k.config.ChangesMiddleware...)...).Group(func(route *routing.Router) {
				k.changeRoutes(route)
			})

			// Signing in as someone else, and coming back.
			k.impersonationRoutes(route)
		})
	})
}

// checkAccounts refuses features that are on without what they need from
// the application, as the PHP package refuses them when they're first
// used: registration and the password flows without their actions, and
// email verification for a user type that has no verification, or users
// that can't record one; and protected attributes nothing guards, as the
// PHP package's HasKeyring guards them on its own (checkProtection).
func (k *Keyring[U]) checkAccounts(cfg Config) error {
	problems := []error{checkProtection[U](cfg)}
	if cfg.Features.Registration && k.creator == nil {
		problems = append(problems, errors.New("keyring: registration is on, so give Keyring the application's CreatesNewUsers with CreateUsersWith"))
	}
	if cfg.Features.ResetPasswords && cfg.Factors.Password && k.resetter == nil {
		problems = append(problems, errors.New("keyring: password resets are on, so give Keyring the application's ResetsUserPasswords with ResetPasswordsWith"))
	}
	if cfg.Features.UpdatePasswords && cfg.Factors.Password && k.updater == nil {
		problems = append(problems, errors.New("keyring: password changes are on, so give Keyring the application's UpdatesUserPasswords with UpdatePasswordsWith"))
	}
	if cfg.Features.EmailChanges && k.emailValidator == nil {
		problems = append(problems, errors.New("keyring: email changes are on, so give Keyring the application's ValidatesEmailChanges with ValidateEmailChangesWith"))
	}
	if cfg.Features.ManageAuthenticators && cfg.Features.Registration && !cfg.Features.EmailVerification && k.enrollmentGate == nil {
		problems = append(problems, errors.New("keyring: users can register and add sign-in methods, but nothing proves their address is theirs first, and a sign-in method someone added to an address they don't own would outlast the owner's password reset: turn Features.EmailVerification on, or say who may add one with AllowEnrollmentWhen"))
	}
	if cfg.Features.EmailVerification {
		if !mustVerifyEmail[U]() {
			problems = append(problems, fmt.Errorf("keyring: email verification is on, but %s isn't an auth.MustVerifyEmail: add HasVerifiedEmail and EmailForVerification methods with value receivers", reflect.TypeFor[U]()))
		}
		if !keepsVerification[U]() {
			problems = append(problems, fmt.Errorf("keyring: email verification is on, but %s has no EmailVerifiedAt field (a *time.Time) or EmailVerified bool: add one", reflect.TypeFor[U]()))
		}
		if _, ok := k.users.(auth.EmailVerifier[U]); !ok {
			problems = append(problems, fmt.Errorf("%w: %T has no MarkEmailAsVerified method, as auth.ModelUsers has", errNoEmailVerifier, k.users))
		}
	}

	return errors.Join(problems...)
}

// Config returns Keyring's settings, as Register left them.
func (k *Keyring[U]) Config() Config {
	return k.config
}

// From returns the Keyring that ctx's application installed for users of
// type U. It panics if the application didn't list Keyring in its
// packages, or listed it for another user type.
func From[U auth.Authenticatable](ctx context.Context) *Keyring[U] {
	return laravel.ServicesOf[*Keyring[U]](ctx)
}
