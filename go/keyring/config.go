package keyring

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/mail"
	"go.laravel.com/web"

	"keyringauth.com/go/totp"
	"keyringauth.com/go/webauthn"
)

// Config is Keyring's settings, with the defaults of the PHP package's
// config/keyring.php. Keyring reads them from the environment at the top of
// Register, then the functions passed to [New] change them:
//
//	keyring.New[models.User](func(cfg *keyring.Config) {
//		cfg.Prefix = "/account"
//	})
type Config struct {
	// Routes is whether Keyring adds its routes to the web group. Turn it
	// off to place them yourself with [Keyring.Routes], which adds them
	// under [Config.Prefix] as Register does. The PHP package's
	// Keyring::routes() adds them where it's called, with no prefix of its
	// own.
	Routes bool
	// Prefix is the path Keyring's routes are under, such as /account for
	// /account/login. It starts empty, for none.
	Prefix string
	// Pages is whether Keyring renders its pages. Turn it off when every
	// page is in a frontend Laravel doesn't serve: a request for a page
	// that doesn't ask for JSON is then a 404, unless the application
	// answers that page itself ([Config.RenderPage]). A JSON request still
	// gets the page's name and props.
	Pages bool
	// Home is where a sign in, a confirm or a verified address goes once
	// it's done, unless the browser was on its way somewhere else.
	// KEYRING_HOME sets it without code. A signed-in browser at a page for
	// guests goes where Laravel's guest middleware sends it instead (the
	// route named dashboard, else home, else the site's root).
	Home string
	// Username is the field the login form sends the username in, and the
	// field a refused sign in puts its message on. Register refuses an
	// empty one.
	Username string
	// Email is the field registration reads the address from, and the
	// users table's column it's kept in, as the PHP package's
	// keyring.email: the column an address is looked for in when someone
	// registers, and the field a refusal about the address goes on. Register
	// refuses an empty one while registration is on.
	Email string
	// Guard is the guard name each session's record keeps, as the PHP
	// package keeps it. Laravel for Go has one session guard, so it only names
	// it.
	Guard string
	// AuthenticatableType is what keyring_authenticators, keyring_devices
	// and keyring_failure_counts keep as the user's type, beside the ID. The
	// PHP package writes the user model's morph class there, such as
	// App\Models\User: set it to what the PHP side writes when the two
	// share a database. A sign in is refused with an error when the user
	// has authenticators under any other type, rather than let in on the
	// password alone.
	AuthenticatableType string
	// SessionUserType is what keyring_sessions keeps as the user's type:
	// the connection and table the user's ID is unique in, as
	// connection:table, such as pgsql:users, which is what the PHP package
	// writes (RegisteredSession::typeOf()). KEYRING_SESSION_USER_TYPE sets
	// it without code. It starts as DB_CONNECTION, or else the PHP name of
	// DATABASE_URL's driver, and the users table.
	SessionUserType string
	// Timebox is how long every refused sign in takes at least, so how
	// long an answer took doesn't show whether the account exists. Keep it
	// comfortably longer than one password hash takes.
	Timebox time.Duration
	// PendingLogins is how long a sign in that proved its password waits
	// for its second factor before it has to start again. Register refuses
	// less than a second, which no second factor could be given in (the
	// PHP package takes zero).
	PendingLogins time.Duration
	// EstablishedAfter is how long an account has to have had a sign-in
	// method before Keyring counts on it as the account's own (the PHP
	// package's authenticator_changes.established_after). Register refuses
	// a negative one.
	EstablishedAfter time.Duration
	// ChangesMiddleware is what Keyring's routes that change how someone
	// signs in run, after the session's user is known: ending sessions
	// (DELETE /user/sessions and /user/sessions/{session}) and signing
	// devices out (DELETE /user/devices and /user/devices/{device}),
	// changing the password (PUT /user/password), managing sign-in methods
	// (/user/authenticators), and asking for a new address (POST
	// /user/email). It starts as RequireFreshVerification for the user type, a
	// verification from the last 15 minutes, as the PHP package's
	// changes_middleware starts as keyring.fresh:15m. Set it to nil to ask
	// for nothing more than a signed-in user, or list others in its place,
	// such as RequireAssurance[models.User]{}. It only changes Keyring's own
	// routes: one of the application's own that runs RequireFreshVerification
	// still asks.
	ChangesMiddleware []web.Middleware
	// EnrollmentURL is where a user is sent who has to set up another way
	// to sign in before going on, as the PHP package's enrollment_url: one
	// the confirm page couldn't take what a route asks from, say. It's the
	// redirect of the 403 enroll-first answer to a JSON request, and a
	// browser is sent there with the enroll-first status. Empty answers the
	// browser with a 403, and gives JSON a null redirect. It's where
	// [RequireEnrollment] sends a user who hasn't set up enough, and that
	// page is always let through it.
	EnrollmentURL string
	// EnrollmentExcept names more routes a user who still has to set up a
	// second factor can reach past [RequireEnrollment], by name, with * as
	// a wildcard, as the PHP package's enrollment_except: besides
	// EnrollmentURL's page, Keyring's own routes, signing out, verifying
	// their email and changing their password. An empty entry is skipped.
	EnrollmentExcept []string
	// AuthenticatorsURL is the application's page for the user's sign-in
	// methods, a path or a full URL, as the PHP package's
	// authenticators_url: the button of the emails about a sign-in method
	// added or new recovery codes goes there (a path after the link root),
	// so the owner can remove one they didn't add. Empty sends them without
	// one.
	AuthenticatorsURL string
	// EnrollmentsFor is how long a sign-in method being added (an
	// authenticator app's secret, a passkey's options, new recovery codes)
	// waits for its confirm, as the PHP package's enrollments.keep_for:
	// 15 minutes. Register refuses less than a second while
	// Features.ManageAuthenticators is on.
	EnrollmentsFor time.Duration
	// SkipFreezeWithTotp lets an authenticator app the account has had for
	// EstablishedAfter prove a change while its sign-in methods are frozen,
	// as the PHP package's authenticator_changes.skip_with_totp, besides a
	// passkey. Off: a code can be phished as it's typed.
	SkipFreezeWithTotp bool
	// PasswordChangeURL is where a user held until they choose a new
	// password ([Keyring.RequirePasswordChange]) is sent from every other
	// page until they have, as the PHP package's password_change_url: a
	// path, such as /settings/password, or a full URL. It's the redirect
	// of the 403 change-password answer to a JSON request, as it's set,
	// and a browser is sent there with the change-password status. Empty
	// answers the browser with a 403, and gives JSON a null redirect.
	PasswordChangeURL string
	// PasswordChangeExcept names more routes a held user can still reach,
	// by name, with * as a wildcard, as the PHP package's
	// password_change_except: besides PasswordChangeURL's page, changing
	// the password, confirming, signing out and verifying their email.
	PasswordChangeExcept []string
	// LinkRoot is where the links in Keyring's emails start, such as
	// https://example.com, as the PHP package's Keyring::linkRootUsing():
	// each link is signed relative to the site, so the same link opens
	// wherever it's put. Nil is APP_URL. Never the request's Host header,
	// which whoever sent the request chose.
	LinkRoot func(ctx context.Context) string
	// ClientIP is the visitor's IP address, for an application that works
	// it out itself, such as from a header its host sets that Laravel for
	// Go's trusted proxies can't read. Keyring goes by it everywhere it
	// reads an address: the rate limits keyed by address, the sessions
	// list, the devices, the security log and the security emails. Nil
	// takes r.IP(), as does an answer that isn't an IP address, "" among
	// them, and an IPv6 address with a zone.
	ClientIP func(r *web.Request) string
	// SupportContact is where users can reach the application about their
	// account, a page's URL or an email address, as the PHP package's
	// support_contact. Keyring's security emails end with "if this wasn't
	// you and you need help, contact us" when it's set. Empty leaves the
	// line out.
	SupportContact string
	// VerificationLinkFor is how long an email verification link works, as
	// Laravel's auth.verification.expire: an hour.
	VerificationLinkFor time.Duration
	Registration        Registration
	Passwords           Passwords
	Notifications       Notifications
	Factors             Factors
	WebAuthn            WebAuthn
	Limits              Limits
	Sessions            Sessions
	Devices             Devices
	Risk                RiskSettings
	SecurityLog         SecurityLog
	// PruneAt is the time of day, "03:00", at which Keyring schedules
	// keyring:prune every day, as the PHP package's prune_at, so what it
	// keeps is deleted once its time is up wherever the application runs
	// schedule:run. Empty leaves scheduling it to the application.
	// Register refuses anything but a 24-hour time.
	PruneAt string
	// SSO is single sign-on's identity providers, for
	// Factors.SingleSignOn.
	SSO SSO
	// EmailChanges are how long an email change's links work, for
	// Features.EmailChanges.
	EmailChanges EmailChanges
	// Impersonation is how signing in as another user goes, for
	// Features.Impersonation.
	Impersonation Impersonation
	// LastLoginMethod is the cookie that remembers how each browser last
	// signed in, for Features.LastLoginMethod.
	LastLoginMethod LastLoginMethod
	// Protected are the user's attributes, besides the password and the
	// address, that only Keyring's flows may change, as the PHP package's
	// keyring.protected: see [Keyring.GuardChanges]. The password is
	// protected with Features.UpdatePasswords and the address (Email) with
	// Features.EmailChanges. Empty, as in the PHP package's config.
	Protected []string
	// GuardChangesManually says the application calls
	// [Keyring.GuardChanges] itself before every write of a user, for users
	// that aren't Laravel for Go models. Without it, Register refuses a user
	// type with no Updating hook while any attribute is protected. Off.
	GuardChangesManually bool
	Features             Features
	// codeFactors are the settings of the application's own code factors
	// (Keyring.AddCodeFactor), as Register found them.
	codeFactors []codeSettings
	// primaryFactors are the settings of the application's own primary
	// factors (Keyring.AddPrimaryFactor), as Register found them.
	primaryFactors []primarySettings
	// pages are what the application gave for Keyring's pages, by name
	// ([Config.Page] and [Config.RenderPage]).
	pages map[string]pageOverride
}

// EmailChanges are the settings of changing the address, as the PHP
// package's keyring.email_changes. Set them one at a time: assigning the
// whole struct leaves SignOutOthers off.
type EmailChanges struct {
	// ConfirmableFor is how long a change can be confirmed from its emailed
	// links: a day.
	ConfirmableFor time.Duration
	// RevertableFor is how long the old address can undo a change once it
	// applied, during which nobody else can take that address: 7 days.
	RevertableFor time.Duration
	// EstablishedAfter is how long the account must have had a second
	// factor before a session that proved it skips the current address's
	// confirmation, and how new a sign-in method is when undoing a change
	// removes it: 7 days.
	EstablishedAfter time.Duration
	// SignOutOthers is whether a change that applies signs out the
	// account's other sessions, as the PHP package's sign_out_others: on.
	SignOutOthers bool
	// KeepEndedFor is how long keyring:prune keeps a change once it ended
	// (expired unconfirmed, cancelled, undone, or past the time to undo
	// it), as the PHP package's keep_ended_for: 30 days. Each holds both
	// addresses, encrypted. Zero is 30 days, so an EmailChanges set whole
	// doesn't delete every change. Register refuses a negative one.
	KeepEndedFor time.Duration
}

// LastLoginMethod are the settings of the cookie that remembers how each
// browser last signed in, as the PHP package's keyring.last_login_method.
// Set them one at a time: assigning the whole struct leaves CookieLifetime
// at zero, which Register refuses while Features.LastLoginMethod is on.
type LastLoginMethod struct {
	// Cookie is the cookie's name: empty names it last_login_method over
	// plain HTTP, and prefixes it over HTTPS as the device cookie is:
	// __Host-last_login_method, or __Secure-last_login_method when the
	// session cookie is shared with subdomains or kept to a path. The cookie
	// is never encrypted, so leave it out of EncryptCookies (see
	// [Keyring.UnencryptedCookies]).
	Cookie string
	// CookieLifetime is how long the browser keeps it after each sign in:
	// 30 days. Register refuses anything under a minute while the feature
	// is on.
	CookieLifetime time.Duration
	// HTTPOnly keeps the cookie from the page's scripts, leaving only the
	// login page's prop with it. Off, so they can read it.
	HTTPOnly bool
}

// Impersonation are the settings of signing in as another user, as the
// PHP package's keyring.impersonation. Who may impersonate whom is the
// application's to say, with [Keyring.AllowImpersonationWhen]. Set them one
// at a time: assigning the whole struct leaves Lifetime at zero, which
// Register refuses while Features.Impersonation is on.
type Impersonation struct {
	// Lifetime is how long an impersonation lasts before it ends by
	// itself, going back to the impersonator: an hour. Never longer than a
	// session lasts (Sessions.Absolute).
	Lifetime time.Duration
	// ShowInSessions is whether the user sees the impersonated session in
	// their sessions list, with who is in it, and can end it, as the PHP
	// package's show_in_sessions: nil is on. Off, it's left out, but for
	// the impersonating browser's own list, and still counts in the
	// sessions "sign out everywhere else" ends.
	ShowInSessions *bool
	// ShowInActivity is whether an impersonation's start and end are in
	// the user's activity ([Keyring.Activity]), as the PHP package's
	// show_in_activity: nil is on. They're in the security log either way.
	// Off, [Keyring.UnlistedActivityTypes] includes impersonation_started
	// and impersonation_ended.
	ShowInActivity *bool
	// Middleware is what starting asks of the impersonator's session, after
	// the refusal while impersonating already: by default two factors
	// (RequireAssurance at AAL2) proved in the last 15 minutes
	// (RequireFreshVerification), as the PHP package's
	// ['keyring:aal2', 'keyring.fresh:15m']. Register fills it in when it's
	// nil; an empty list asks for nothing more. A bearer request skips it,
	// as starting refuses it whatever the session proved (RefusalBearer).
	Middleware []web.Middleware
	// RedirectURL is where starting goes, and ReturnURL where stopping, or
	// running out, goes back to: Home when empty.
	RedirectURL string
	ReturnURL   string
	// SignOutRoutes names routes of the application's own that sign out,
	// as web.Request.RouteIs takes them ("account.sign-out", say), as the
	// PHP package's impersonation.sign_out_routes, on any method but GET,
	// HEAD and OPTIONS. Keyring's POST /logout, and such a request to one
	// of these, sign the browser out even when the impersonation is over by
	// the time they arrive: they never go back, so a broad pattern signs out
	// every such request to a route it matches.
	SignOutRoutes []string
}

// Factors are the settings of Keyring's own second factors, as the PHP
// package's Totp and RecoveryCodes factors are constructed. Set them one
// at a time: assigning the whole struct leaves the others at zero, which
// Register refuses for RecoveryCodes.
type Factors struct {
	// TotpWindow is how many 30 second steps either side of now an
	// authenticator app's code may be from: 1 takes the step before and
	// the step after as well, for a clock that's a little off, so a code
	// works for up to 90 seconds; 0 takes only the current step's, as OWASP
	// ASVS 5.0.0 (6.5.5) asks. Register refuses anything else: a wider one
	// keeps every code working for minutes.
	TotpWindow int
	// TotpIssuer is the name an authenticator app shows beside a new
	// account's codes, the PHP package's Totp issuer: empty is APP_NAME.
	TotpIssuer string
	// TotpAlgorithm is the digest a new authenticator app makes its codes
	// with, as the PHP package's Totp algorithm: SHA-1, the one every app
	// makes, and several ignore a request for anything else. An app keeps
	// the one it was set up with whatever this says later. Register
	// refuses one that isn't RFC 6238's.
	TotpAlgorithm totp.Algorithm
	// RecoveryCodes is how many codes a new set of recovery codes has
	// (see [Keyring.GenerateRecoveryCodes]). Register refuses fewer than
	// one.
	RecoveryCodes int
	// Password is whether users sign in with a password, the PHP package's
	// Password factor in Keyring::factors(). On. Off, nobody's password
	// counts anywhere, even where the users table still has a hash: POST
	// /login, the password resets and PUT and DELETE /user/password are a
	// 404 whatever Features says, registration takes no password, and the
	// login page's canSignInWithPassword is false. Users sign in another
	// way: passkeys, single sign-on, a code emailed to them
	// ([EmailCodesAsSignIn]) or a primary factor of the application's own.
	Password bool
	// Passkeys is whether the application has passkeys, the PHP package's
	// WebAuthn::passkeys(), set up in [Config.WebAuthn]: signing in with
	// one alone (GET /login/passkey/options and POST /login/passkey), and
	// as a second factor on the challenge and confirm pages. On, as the PHP
	// package's contract app registers them. Off, those routes are a 404
	// and a passkey answers nothing, and a user who has one can't sign in
	// until it's back, since skipping it would let them in on less.
	Passkeys bool
	// EmailCodes turns emailed codes on, one of two ways. With
	// [EmailCodesAsExtraStep] they're a step at sign in after the password
	// that proves the address and is never a second factor: users add one
	// under /user/authenticators/email-code, ask for a code at the
	// challenge and confirm pages, and type it there. With
	// [EmailCodesAsSignIn] every user signs in with a code sent to their
	// address (POST /login/email-code/send and POST /login/email-code),
	// which stands in for the password. Nil, as the PHP package has none
	// unless it's registered, leaves them off, and a user who added one as
	// a step can't sign in until they're back, since skipping it would let
	// them in on less.
	EmailCodes *EmailCodes
	// SingleSignOn is signing in with an identity provider from
	// [Config.SSO], linking an account there and confirming a step-up
	// through it: the PHP package's SingleSignOn factor. Its routes are
	// only there while SSO.Providers lists a provider too, and linking (POST
	// /user/authenticators/sso) needs Features.ManageAuthenticators. Off,
	// as the Rust crate's features.sso, since it needs a provider. A user
	// with a link (one a PHP application made, say) is then refused at sign
	// in, as one with any factor Keyring can't check is, rather than let in
	// on less.
	SingleSignOn bool
}

// WebAuthn is how passkeys and security keys are checked, as the PHP package's
// keyring.webauthn. Set the fields one at a time: assigning the whole
// struct leaves Algorithms empty, which Register refuses while any WebAuthn
// factor is on.
type WebAuthn struct {
	// RelyingPartyID is the relying party ID passkeys are made for: a
	// host, such as example.com. Empty takes APP_URL's host, and localhost
	// when there's none. KEYRING_WEBAUTHN_RP_ID sets it without code.
	RelyingPartyID string
	// Origins are where a passkey's answer may come from, as full URLs,
	// such as https://example.com. Empty takes APP_URL's origin. Register
	// refuses one that isn't a full URL, or whose host the relying party
	// ID isn't (or a parent domain of), where no browser could ever answer
	// (the Rust crate's audit fix; the PHP package refuses every answer).
	Origins []string
	// Timeout is how long the browser waits for the user, sent as the
	// options' timeout, a millisecond at least.
	Timeout time.Duration
	// LoginOptionsFor is how long the options of a sign in with a passkey
	// alone can be answered for: never shorter than Timeout, so a prompt
	// that's still open isn't answered too late.
	LoginOptionsFor time.Duration
	// RequireUserVerification is whether a passkey has to verify the user,
	// with a PIN or a biometric, as WebAuthn::passkeys() asks. Off, as
	// requireUserVerification(false), a passkey that only saw the user was
	// there is one factor on the challenge page, and the policy asks for
	// another. Signing in with a passkey alone always asks for it.
	RequireUserVerification bool
	// RequireAttestation is whether a passkey is only added when its
	// attestation chains to a trusted root (AttestationRoots or Trusts),
	// as WebAuthn::passkeys()->requireAttestation(). Off by default: most
	// passkey managers use none attestation.
	RequireAttestation bool
	// AAGUIDs limits passkey enrollment to these models, by RFC 4122 UUID,
	// as WebAuthn::passkeys()->allowOnly(...). Nil allows any model; an
	// empty non-nil slice allows none. Needs RequireAttestation.
	AAGUIDs []string
	// SecurityKeys turns on hardware security keys (the security-key factor),
	// as the PHP package's WebAuthn::securityKeys(): a second factor that
	// never starts a sign in, enrolled at /user/authenticators/security-key.
	// Nil leaves them off.
	SecurityKeys *KeyProfile
	// Keys adds more WebAuthn security-key factors under keys of their own,
	// as the PHP package's WebAuthn::securityKeys()->as("staff-key").
	Keys []KeyFactor
	// AttestationRoots lists trusted root certificates for attestation
	// verification, as the PHP package's keyring.webauthn.attestation_roots:
	// each entry is inline PEM certificate(s) or a path to a PEM file.
	// Ignored when Trusts is set.
	AttestationRoots []string
	// Trusts looks up trusted root certificates per AAGUID, as the PHP
	// package's TrustsAuthenticators, taking precedence over AttestationRoots.
	Trusts TrustsAuthenticators
	// Algorithms are the signatures keys may use, in order of preference,
	// as the PHP package names them: ES256, EdDSA, RS256, ML-DSA-44,
	// ML-DSA-65 and ML-DSA-87. A key that signs with any other is refused.
	// RS256 is off unless listed: OWASP ASVS doesn't approve its padding,
	// and its keys fall short of 128 bits of strength. ML-DSA (FIPS 204),
	// post-quantum, is off unless listed too, as few authenticators make
	// such keys yet: list it first to prefer it. A build against the FIPS
	// 140-3 Go Cryptographic Module v1.0.0, as GOFIPS140=v1.0.0 selects
	// (and certified, as of Go 1.27), has no ML-DSA, so there it's left
	// out, and a list of nothing else stops the application booting.
	Algorithms []string
	// MinimumRSABits is the shortest RSA key RS256 takes, in bits: never
	// under 2048, whatever it says.
	MinimumRSABits int
}

// Limits are the rate limits on signing in and on security emails, as the
// PHP package's keyring.limits, and on its routes, as its
// keyring-session-changes, keyring and keyring-pages limiters. Register
// refuses a negative count or duration, and the zeros noted below.
type Limits struct {
	// PerAccount is how many sign-in attempts an account gets a minute,
	// from browsers it hasn't signed in from and from those it has, each.
	// It can't be turned off, as in the PHP package: Register refuses
	// zero, which would refuse every sign in.
	PerAccount int
	// PerIP is how many sign-in attempts one IP address gets a minute, for
	// every account together. Zero is no limit.
	PerIP int
	// Consecutive is how many failures in a row an account's password
	// gets, from anywhere, before it's refused until the account's limits
	// are cleared (a password reset clears them). Zero is no cap.
	Consecutive int
	// ConsecutiveElsewhere is how many of those a browser the account
	// hasn't signed in from may make, so whoever is guessing can't use the
	// whole cap up for the owner. It needs Features.Devices: without
	// devices no browser is known, so the whole cap is shared. Zero keeps
	// nothing back.
	ConsecutiveElsewhere int
	// RememberNamesFor is how long the failures in a row under a name as it
	// was typed are kept. Under a second keeps them a second, as the cache
	// keeps nothing for less.
	RememberNamesFor time.Duration
	// LongestLock is how long a lock on an account grows to at most, each
	// one twice the last. A refusal past it says what ends it rather than
	// how long it has left. Register refuses less than a second, which
	// would leave locks of a second, so the per-minute limits locked
	// nothing (the PHP package takes zero).
	LongestLock time.Duration
	// LongestIPLock is the same for an IP address, and refused under a
	// second likewise.
	LongestIPLock time.Duration
	// LockAfter is how many locks in a day hold an account as if it had
	// used its failures in a row up. Zero never does.
	LockAfter int
	// SessionChanges is how many times a minute one session may sign out
	// everywhere else or change the password, kept across the records it
	// moves to: the PHP
	// package's keyring-session-changes limiter, six. A request on a
	// session that has ended draws on one count of this many for all such
	// sessions of the user's. Zero is no limit.
	SessionChanges int
	// SessionChangesPerUser is the same a minute from all the user's
	// sessions together, thirty, so signing in again and again doesn't buy
	// more. Zero is no limit.
	SessionChangesPerUser int
	// Forms is how many times a minute Keyring's form buttons may be
	// pressed by one signed-in user: the PHP package's keyring limiter,
	// six. It limits asking for another verification link, the buttons of
	// the pages emailed links open ("this wasn't me" and verifying the
	// address), and Keyring's other forms for a signed-in user. Zero is
	// no limit.
	Forms int
	// LoginOptions is how many times a minute one IP address may ask for
	// the options of a sign in with a passkey alone, the PHP package's
	// keyring-login-options limiter, sixty: the login page asks for them
	// on every load, for passkey autofill, so it's well above PerIP. Zero
	// is no limit.
	LoginOptions int
	// ProviderNotifications is how many times a minute one IP address may
	// send an identity provider's server-to-server notifications, the PHP
	// package's keyring-provider-notifications limiter, 600: a provider
	// sends them from a few of its addresses for every user it has. Zero
	// is no limit.
	ProviderNotifications int
	// GuestForms is the same from one IP address while signed out (the
	// "this wasn't me" button, registering, and asking for a reset link
	// and resetting once the port has them): the other half of the keyring
	// limiter, six, as the Rust crate's limits.guest_forms. Zero is no
	// limit.
	GuestForms int
	// Pages is how many times a minute one IP address may open the pages
	// emailed links open, the PHP package's keyring-pages limiter, sixty:
	// they only show a button, and don't draw on Forms. Zero is no limit.
	Pages int
	// Notices is how many security emails of one type an account is sent
	// every NoticesPer, however often what they're about happens: the PHP
	// package's limits.notices, five. The security log still has every
	// entry. Registering counts the emails it sends an address the same
	// way, and asking for another verification link draws on that count.
	// Zero is no limit.
	Notices int
	// NoticesPer is how long Notices counts over, an hour. Register
	// refuses less than a second while Notices is on.
	NoticesPer time.Duration
	// Codes is how many codes an account is sent for one code factor every
	// CodesPer, in each of three buckets: sign ins from browsers that
	// never signed in to it, sign ins from browsers that did, and the
	// signed-in user's own (confirming it's them, adding one), as the PHP
	// package's limits.codes: three. So it's sent three times that at
	// most. Register refuses fewer than one while a code factor is on.
	Codes int
	// CodesPer is how long Codes counts over, ten minutes.
	CodesPer time.Duration
}

// Registration is how registering answers, as the PHP package's
// keyring.registration.
type Registration struct {
	// RevealTaken says on the form when an address is taken, and signs new
	// users in straight away, rather than answering the same for every
	// address, as the PHP package's reveal_taken. Off, as in the PHP
	// package: the form then gives nothing away, and a new user signs in
	// once they've followed the link emailed to them, which needs
	// Features.EmailVerification.
	RevealTaken bool
}

// Passwords are the rules for a new password, as the PHP package's
// keyring.passwords: length over complexity, no composition rules,
// breached and common passwords refused, and nothing cut short. See
// [PasswordRules].
type Passwords struct {
	// MinWithMFA is how many characters a new password needs at least for
	// a user with a second factor: 8. Register refuses fewer than 8.
	MinWithMFA int
	// MinWithoutMFA is how many it needs without one, and at registration:
	// 15. Register refuses fewer than 8.
	MinWithoutMFA int
	// Max is how many characters it may have at most: 128, or zero for no
	// limit. Register refuses one under MinWithMFA or MinWithoutMFA. Under
	// bcrypt, its 72 bytes come first.
	Max int
	// Uncompromised is whether a new password is looked for in Have I Been
	// Pwned's breaches (only the first five characters of its SHA-1 are
	// sent). Nil asks in production alone (APP_ENV=production), so local
	// and test runs make no network calls, as the PHP package's null. One
	// that couldn't be asked about passes, as Laravel's uncompromised()
	// lets it, unless RefuseUnchecked.
	Uncompromised *bool
	// RefuseUnchecked refuses a new password Have I Been Pwned couldn't be
	// asked about, rather than let it through, as the PHP package's
	// refuse_unchecked.
	RefuseUnchecked bool
	// Context lists words a password mustn't be made up of: names of the
	// organisation, its products and teams. The application's name
	// (APP_NAME) and each user's name and address count without listing.
	Context []string
	// ResetLinkFor is how long a password reset link works, as Laravel's
	// auth.passwords.users.expire: an hour. Register refuses less than a
	// second while Features.ResetPasswords is on.
	ResetLinkFor time.Duration
	// ResetThrottle is how soon after a reset link is sent to an address
	// another can be, as Laravel's auth.passwords.users.throttle: a minute.
	// One asked for sooner isn't sent, and the form answers the same.
	ResetThrottle time.Duration
}

// Notifications are the settings of the security emails Keyring sends, as
// the PHP package's Keyring::notifications() and
// SecurityNotice::toMailUsing() change them. Each is queued once any open
// database transaction commits, as the PHP package's are: run a queue
// worker, or the sync queue connection.
type Notifications struct {
	// On lists the types that start off to turn on, as listing a type in
	// the PHP package's Keyring::notifications() does: "clone_suspected" is
	// the one type that starts off. Register refuses a type Keyring doesn't
	// send.
	On []string
	// Off lists the types Keyring sends no email for, as the PHP package's
	// null for a type: "new_device", say. Register refuses a type Keyring
	// doesn't send.
	Off []string
	// Mail builds the email of every security notice the application's own
	// way, from its own views say, given the notice. Nil is Keyring's own
	// (SecurityNotice is a mail.Mailable). Don't set a recipient: Keyring
	// addresses it to the user.
	Mail func(ctx context.Context, notice SecurityNotice) mail.Mailable
	// AccountMail builds the emails registering, verifying an address and
	// resetting a password send, the verification link, the note to an
	// address that already has an account and the reset link, the
	// application's own way, given the email. Nil is
	// Keyring's own (AccountEmail is a mail.Mailable). Don't set a
	// recipient: Keyring addresses it. These aren't queued, as the PHP
	// package's Laravel doesn't queue them: they're sent with the mailer
	// off the request's goroutine (r.Background), never waited on for the
	// answer, so no link or reset token is kept in the jobs table.
	AccountMail func(ctx context.Context, email AccountEmail) mail.Mailable
}

// Sessions are the session registry's settings, as the PHP package's
// keyring.sessions. Keyring for Go keeps the registry in keyring_sessions
// on the application's database: the PHP package's driver, table and
// connection settings aren't ported.
type Sessions struct {
	// Max is how many sessions an account may have at once. A sign in past
	// it ends whichever has gone unused longest. Zero is no limit.
	Max int
	// Idle is how long a session may go unused before it ends, in whole
	// seconds. Zero is no limit, as the PHP package's null.
	Idle time.Duration
	// RememberIdle is the same for a session that ticked "remember me".
	RememberIdle time.Duration
	// Absolute is how long a session lasts from its sign in, however much
	// it's used, in whole seconds. It can't be turned off: Register
	// refuses less than a second.
	Absolute time.Duration
	// Middleware is whether Keyring appends its [AuthenticateSession],
	// which runs auth.Session for the user type itself, to the web group,
	// and [RequirePasswordChange] after it. Turn it off to place them
	// yourself, AuthenticateSession in place of auth.Session, around
	// every route that signs anyone in: an auth.Session (or another guard)
	// has to run inside it wherever it runs. With one before it, it answers
	// every request with a 500. One on routes it doesn't run on, in a group
	// beside its own, it can't tell: that one's remember cookie signs in a
	// session Keyring then records afresh.
	Middleware bool
	// OverlappingRequests keeps a request sent before a sign in, step-up or
	// sign-out gave the session a new ID from undoing it, as the PHP
	// package's sessions.overlapping_requests: such a request doesn't save
	// the old session again or send its cookies, so the browser keeps the
	// new one, and one sent with the old ID after a few seconds more starts
	// on a fresh, empty session. It covers the web group's StartSession,
	// where Laravel for Go starts the session, but not one the application adds
	// to another group or lists on a route: Laravel for Go runs a package's
	// middleware changes before the application's. A session store of the
	// application's own is covered when it's registered by name
	// (laravel.Options.SessionStores) and named in SESSION_DRIVER; given to
	// a StartSession that replaces the web group's, it isn't, which is
	// reported once. On, as in the PHP
	// package; off leaves Laravel for Go's StartSession as it is, and Keyring
	// remembers nothing.
	OverlappingRequests bool
	// SweepEvery runs keyring:sweep that often, as the PHP package's
	// sessions.sweep_every: it ends sessions that timed out with no
	// request to end them, and announces again any ended session whose
	// announcement was lost, so every session that ends is announced at
	// least once. Keyring schedules it on one runner at a time, wherever
	// the application runs schedule:run. Under a minute is a minute, and
	// longer than 12 hours is 12 hours, with a warning in the log. Zero,
	// as the PHP package's null, leaves it off. Register refuses a
	// negative one.
	SweepEvery time.Duration
	// SweepLimit is how many lost announcements one sweep sends again at
	// most, and how many timed-out sessions it ends at most, each: 1000,
	// and never more than 10000. Zero is 1000, as in the PHP package.
	// Register refuses a negative one.
	SweepLimit int
	// Levels are how long each assurance level keeps counting, as the PHP
	// package's sessions.levels. Past them the user stays signed in, and
	// routes that ask for the level (RequireAssurance) ask them to prove it
	// again. AAL1 goes by Idle and Absolute above. Set the fields one at a
	// time (cfg.Sessions.Levels.AAL2.Idle = ...): assigning cfg.Sessions or
	// cfg.Sessions.Levels whole leaves the rest zero.
	Levels Levels
	// RememberCookie names the cookie that ties "remember me" to the
	// session it was ticked for, as the PHP package's
	// sessions.remember_cookie. Empty is remembered_session, with the
	// __Host- or __Secure- prefix wherever the application is served over
	// HTTPS, as the device cookie is named.
	RememberCookie string
	// RememberGrace is how long after "remember me" brought a session back
	// the browser's other requests, sent with the same cookies alongside
	// the one that used them, still join it, as the PHP package's
	// sessions.remember_grace: 10 seconds. Past it, or from another
	// browser, the cookies used again end the session for both. Zero lets
	// none join. Register refuses a negative one.
	RememberGrace time.Duration
	// EndOnLapse ends a session once the level it signed in at runs out,
	// rather than carrying it on at a lower one, as NIST SP 800-63B-4 words
	// it (Sec. 5.2) and the PHP package's sessions.end_on_lapse does. A
	// session signed in with a password and an authenticator app ends after
	// an hour unused, by default, though Idle would give it two. Off, as in
	// the PHP package.
	EndOnLapse bool
	// ContinueAsGuest names the routes of pages that also serve guests,
	// as the PHP package's sessions.continue_as_guest: route names as
	// web.Request.RouteIs takes them ("docs.*", say). A page visit to one
	// whose session has just ended is asked for again, signed out, with
	// the signed-out status flashed to it, rather than sent to log in, and
	// no intended URL is kept. An Inertia visit is told to load it in
	// full. A JSON request still gets the signed-out 401. Empty, as in the
	// PHP package: every page is sent to log in.
	ContinueAsGuest []string
}

// Levels are each assurance level's own limits. A zero limit is the
// session's: Sessions.Idle or Sessions.Absolute.
type Levels struct {
	AAL2 LevelLimits
	AAL3 LevelLimits
}

// LevelLimits are how long a level keeps counting.
type LevelLimits struct {
	// Idle is how long the level may go unused before it lapses, and the
	// user has to prove every factor for it again.
	Idle time.Duration
	// Absolute is how long a verification counts toward the level, however
	// much the session is used.
	Absolute time.Duration
}

// of is the level's own limits: none for AAL1, which goes by the
// session's.
func (l Levels) of(level int) LevelLimits {
	switch level {
	case 2:
		return l.AAL2
	case 3:
		return l.AAL3
	}

	return LevelLimits{}
}

// Devices are the settings for the browsers each account signs in from, as
// the PHP package's keyring.devices.
type Devices struct {
	// Cookie is the device cookie's name. Empty is known_device, with the
	// __Host- or __Secure- prefix wherever the application is served over
	// HTTPS.
	Cookie string
	// CookieLifetime is how long the browser keeps the device cookie, and,
	// with devices off, its proof of a sign in. Register refuses a negative
	// one.
	CookieLifetime time.Duration
	// Limit is how many devices an account keeps. A new one past it takes
	// the place of the one seen longest ago. Zero is no limit. Register
	// refuses a negative one with devices on.
	Limit int
	// TrustFor is how long a device stays trusted once a sign in that
	// proved two factors asked to trust it. Zero trusts none. Register
	// refuses a negative one with devices on.
	TrustFor time.Duration
	// ReportLinkFor is how long the "this wasn't me" link in a new device's
	// email works, seven days, as the PHP package's
	// devices.report_link_for. Register refuses less than a second with
	// devices on.
	ReportLinkFor time.Duration
	// Describe names a user agent for people, in place of Keyring's own
	// "Firefox on Windows": with a real user agent parser, say. Return ""
	// for one it can't name. Nil uses Keyring's.
	Describe func(userAgent string) string
	// KeepRevokedFor is how long keyring:prune keeps a device once it was
	// signed out, as the PHP package's devices.keep_revoked_for: 30 days.
	// Zero is 30 days, so a Devices set whole doesn't delete every device.
	// Register refuses a negative one.
	KeepRevokedFor time.Duration
	// KeepUnseenFor is how long keyring:prune keeps a device nobody has
	// signed in from since, as the PHP package's devices.keep_unseen_for:
	// 365 days. Zero is 365 days. Register refuses a negative one.
	KeepUnseenFor time.Duration
	// Locator says roughly where a request came from, as the PHP package's
	// devices.locator: a device keeps where it was last seen, the devices
	// list says "near" it, and the location risk signals go by it. Nil
	// knows nowhere, as the PHP package's NullLocator. [CloudflareLocator]
	// reads Cloudflare's headers.
	Locator LocatesIPs
}

// RiskSettings are how risk is judged, as the PHP package's keyring.risk.
// The signals and the answer to what they find are the application's,
// given with [Keyring.RiskSignals] and [Keyring.RespondToRisk]. Set them
// one at a time: assigning the whole struct leaves Levels at zero, which
// Register refuses.
type RiskSettings struct {
	// Levels are the scores at which risk reaches each level: 30, 60 and
	// 90. Register refuses a medium under 1, and a level under the one
	// below it.
	Levels RiskLevels
	// RecentChange is how long an address that changed counts as recent
	// for [RecentlyChangedRecovery]: seven days. Register refuses a
	// negative one.
	RecentChange time.Duration
	// Store is the cache store risk locks are kept in, by name, as the PHP
	// package's risk.store. Empty is the default store. One the
	// application hasn't configured fails the first request that looks
	// for a lock, as Register can't tell.
	Store string
}

// RiskLevels are the scores at which risk reaches each [RiskLevel], as
// the PHP package's risk.levels.
type RiskLevels struct {
	Medium, High, Critical int
}

// SecurityLog is the security log's settings, as the PHP package's
// keyring.security_log. Whether it's kept in keyring_events at all is
// [Features.SecurityLog].
type SecurityLog struct {
	// KeepFor is how long an entry is kept before keyring:prune deletes
	// it, as the PHP package's security_log.keep_for: 180 days. Zero is 180
	// days, so a SecurityLog set whole doesn't delete the whole log.
	// Register refuses a negative one.
	KeepFor time.Duration
	// ContextKey is the key under which the application names its requests
	// in its log context (log.With, or hidden with log.WithHidden), such as
	// trace_id, which the PHP package reads from Laravel's Context: entries
	// carry that ID, so they match the application's own log lines. A
	// request that has none gets an ID Keyring makes, a UUID, kept hidden
	// in the request's context under keyring_request_id. Empty writes no
	// request IDs, as the PHP package's null.
	ContextKey string
	// Refusals is how many entries of one type about something refused are
	// written about one account, or from one IP address when they name
	// nobody, every RefusalsPer: whoever was refused can ask again as often
	// as they like. The first one past it is a refusals_limited entry. Zero
	// is no limit, as the PHP package's null.
	Refusals int
	// RefusalsPer is how long Refusals counts over. Register refuses less
	// than a second while Refusals is on.
	RefusalsPer time.Duration
	// Alerts are the entry types a sign in answers as "was this you?"
	// alerts, once each, from the account's entries the browser could not
	// have caused (see [Keyring.PullAlerts]). Empty answers none. Set by default, as in
	// the PHP package's config: set the fields one at a time
	// (cfg.SecurityLog.Alerts = ...), since assigning the whole struct,
	// cfg.SecurityLog = keyring.SecurityLog{...}, leaves this nil and turns
	// the alerts off.
	Alerts []string
	// Unlisted are entry types of your application's or a package's own
	// that [Keyring.Activity] leaves out, as the PHP package's
	// security_log.unlisted: entries about a user that aren't something
	// they did. Keyring's own types are never left out, however they're
	// spelled. Turn [Impersonation.ShowInActivity] off to leave
	// impersonation entries out.
	Unlisted []string
}

// Features are the parts of Keyring an application turns on, as the PHP
// package's Features.
type Features struct {
	// SecurityLog keeps the security log in keyring_events: sign ins,
	// failures, lockouts, refusals and changes. Off, entries are written to
	// the application's log instead (slog's default logger, which
	// laravel.App.Run makes the application's), so they're recorded
	// somewhere. On, as in the PHP package's config: set the features one
	// at a time (cfg.Features.Devices = true), since assigning the whole
	// struct, cfg.Features = keyring.Features{Devices: true}, leaves this
	// false and turns the table off.
	SecurityLog bool
	// Devices records the browsers each account signs in from, known by a
	// long-lived cookie, and lists them. Off, as in the PHP package's
	// config.
	Devices bool
	// Registration is GET and POST /register, through the application's
	// [CreatesNewUsers], given with [Keyring.CreateUsersWith]. Unless
	// Registration.RevealTaken is on, it needs EmailVerification too. Off,
	// as the Rust crate starts it, where the PHP package's config turns it
	// on: the application has to write its action first.
	Registration bool
	// EmailVerification is /email/verify and its emailed link, for a user
	// type that's an auth.MustVerifyEmail, as Laravel for Go's auth asks
	// whether an address is verified, with an EmailVerifiedAt field (a
	// *time.Time, time.Time or sql.NullTime) or an EmailVerified bool Keyring
	// marks, whose users Keyring finds with an auth.Users that's an
	// auth.EmailVerifier, as auth.ModelUsers is. It's what the PHP
	// package's MustVerifyEmail is here: with it off, no user is held back
	// for an address they haven't verified. Off, as the Rust crate starts
	// it, where the PHP package's config turns it on.
	EmailVerification bool
	// ResetPasswords is /forgot-password and /reset-password, through the
	// application's [ResetsUserPasswords], given with
	// [Keyring.ResetPasswordsWith]. The links are kept in Laravel's
	// password_reset_tokens table, which a new Laravel application has,
	// so one either side sends works on the other. Keyring's migrations
	// create the table where it's missing (a Laravel for Go application), in
	// Laravel's schema. Off, as the Rust crate starts it, where the PHP
	// package's config turns it on.
	ResetPasswords bool
	// UpdatePasswords is PUT /user/password, through the application's
	// [UpdatesUserPasswords], given with [Keyring.UpdatePasswordsWith].
	// Off, as the Rust crate starts it, where the PHP package's config
	// turns it on.
	UpdatePasswords bool
	// EmailChanges is changing the address under /user/email, confirmed by
	// both addresses and undone from the old one, through the application's
	// [ValidatesEmailChanges], given with [Keyring.ValidateEmailChangesWith],
	// as the PHP package's Features::emailChanges(). Keyring saves the new
	// address itself (or the action does, as a [SavesEmails]). Off, as the
	// Rust crate starts it, where the PHP package's config turns it on.
	EmailChanges bool
	// Impersonation is signing in as another user (POST
	// /impersonate/{user}) and coming back (DELETE /impersonate), for whoever
	// [Keyring.AllowImpersonationWhen] lets, as the PHP package's
	// Features::impersonation(). Off, as in the PHP package's config.
	Impersonation bool
	// LastLoginMethod remembers in a cookie how each browser last signed
	// in, for a "Last used" hint on the login page, which gets it as the
	// lastLoginMethod prop, as the PHP package's
	// Features::lastLoginMethod(). [Keyring.RememberLastLoginMethodWhen]
	// can ask for consent first. Off, as in the PHP package's config.
	LastLoginMethod bool
	// ManageAuthenticators is adding, renaming, choosing the default of and
	// removing sign-in methods under /user/authenticators: authenticator
	// apps, passkeys (with Factors.Passkeys) and recovery codes, as the PHP
	// package's Features::manageAuthenticators(). Off, as in the PHP
	// package's config.
	ManageAuthenticators bool
	// BearerTokens lets a client that can't keep the session cookie, such
	// as a mobile app or a frontend on another site, carry its session in
	// a header instead: it asks with "Keyring-Session: bearer", gets a
	// token in the Keyring-Session-Token response header, and sends it
	// back as "Authorization: Bearer <token>", as the PHP package's
	// Features::bearerTokens(). It needs a session store that keeps
	// sessions on the server, not the cookie driver. Off, as in the PHP
	// package's config: the headers are ignored.
	BearerTokens bool
}

// configFromEnv returns Keyring's settings as the PHP package's config
// starts them, with KEYRING_HOME and KEYRING_SESSION_USER_TYPE read from
// the environment.
func configFromEnv(env *config.Env) Config {
	return Config{
		Routes:              true,
		Prefix:              "",
		Pages:               true,
		Home:                env.String("KEYRING_HOME", "/dashboard"),
		Username:            "email",
		Email:               "email",
		Guard:               "web",
		AuthenticatableType: `App\Models\User`,
		SessionUserType:     env.String("KEYRING_SESSION_USER_TYPE", connectionName(env)+":users"),
		Timebox:             500 * time.Millisecond,
		PendingLogins:       10 * time.Minute,
		EstablishedAfter:    7 * 24 * time.Hour,
		EnrollmentsFor:      15 * time.Minute,
		VerificationLinkFor: time.Hour,
		Passwords: Passwords{
			MinWithMFA:    8,
			MinWithoutMFA: 15,
			Max:           128,
			ResetLinkFor:  time.Hour,
			ResetThrottle: time.Minute,
		},
		Factors: Factors{
			TotpWindow:    1,
			TotpAlgorithm: totp.SHA1,
			RecoveryCodes: 8,
			Password:      true,
			Passkeys:      true,
		},
		WebAuthn: WebAuthn{
			RelyingPartyID:          env.String("KEYRING_WEBAUTHN_RP_ID", ""),
			Timeout:                 60 * time.Second,
			LoginOptionsFor:         5 * time.Minute,
			RequireUserVerification: true,
			Algorithms:              []string{"ES256", "EdDSA"},
			MinimumRSABits:          webauthn.ShortestRSAKey,
		},
		Limits: Limits{
			PerAccount:            5,
			PerIP:                 20,
			Consecutive:           100,
			ConsecutiveElsewhere:  80,
			RememberNamesFor:      30 * 24 * time.Hour,
			LongestLock:           24 * time.Hour,
			LongestIPLock:         15 * time.Minute,
			SessionChanges:        6,
			SessionChangesPerUser: 30,
			Forms:                 6,
			GuestForms:            6,
			LoginOptions:          60,
			ProviderNotifications: 600,
			Pages:                 60,
			Notices:               5,
			NoticesPer:            time.Hour,
			Codes:                 3,
			CodesPer:              10 * time.Minute,
		},
		Sessions: Sessions{
			Max:          100,
			Idle:         2 * time.Hour,
			RememberIdle: 14 * 24 * time.Hour,
			Absolute:     30 * 24 * time.Hour,
			Middleware:   true,
			// As the PHP package's sessions.overlapping_requests.
			OverlappingRequests: true,
			RememberGrace:       10 * time.Second,
			Levels: Levels{
				AAL2: LevelLimits{Idle: time.Hour, Absolute: 24 * time.Hour},
				AAL3: LevelLimits{Idle: 15 * time.Minute, Absolute: 12 * time.Hour},
			},
			SweepLimit: defaultSweepLimit,
		},
		Devices: Devices{
			CookieLifetime: 400 * 24 * time.Hour,
			Limit:          50,
			TrustFor:       30 * 24 * time.Hour,
			ReportLinkFor:  7 * 24 * time.Hour,
			KeepRevokedFor: defaultKeepRevokedFor,
			KeepUnseenFor:  defaultKeepUnseenFor,
		},
		Risk: RiskSettings{
			Levels:       RiskLevels{Medium: 30, High: 60, Critical: 90},
			RecentChange: 7 * 24 * time.Hour,
		},
		PruneAt: "03:00",
		SecurityLog: SecurityLog{
			KeepFor:     defaultKeepSecurityLogFor,
			ContextKey:  "trace_id",
			Refusals:    20,
			RefusalsPer: time.Hour,
			Alerts: []string{
				"second_factor_failed", "device_reported", "email_change_reverted", "clone_suspected",
				"remember_me_reused", "session_contested",
			},
		},
		Features: Features{
			SecurityLog: true,
		},
		SSO: SSO{
			RequestFor: 10 * time.Minute,
			CacheFor:   time.Hour,
		},
		Impersonation: Impersonation{
			Lifetime: time.Hour,
		},
		LastLoginMethod: LastLoginMethod{
			CookieLifetime: 30 * 24 * time.Hour,
		},
		EmailChanges: EmailChanges{
			ConfirmableFor:   24 * time.Hour,
			RevertableFor:    7 * 24 * time.Hour,
			EstablishedAfter: 7 * 24 * time.Hour,
			SignOutOthers:    true,
			KeepEndedFor:     defaultKeepEndedFor,
		},
	}
}

// connectionName is the name the PHP package's Laravel gives the default
// connection: DB_CONNECTION, or else the driver DATABASE_URL names, as
// Laravel's config/database.php names its connections.
func connectionName(env *config.Env) string {
	if name := env.String("DB_CONNECTION", ""); name != "" {
		return name
	}

	scheme := ""
	if parsed, err := url.Parse(env.String("DATABASE_URL", "")); err == nil {
		scheme = strings.ToLower(parsed.Scheme)
	}

	switch scheme {
	case "postgres", "postgresql", "pgsql":
		return "pgsql"
	case "mysql", "mariadb", "sqlite":
		return scheme
	}

	return "sqlite"
}

// hidesRegisteredAddresses reports whether registration answers the same
// for an address that has an account and one that doesn't, as the PHP
// package's hidesRegisteredAddresses(): it's on, and RevealTaken isn't. New
// users then sign in once they've verified their address.
func (c Config) hidesRegisteredAddresses() bool {
	return c.Features.Registration && !c.Registration.RevealTaken
}

// emailSignsIn reports whether emailed codes sign users in
// ([EmailCodesAsSignIn]), rather than being a step after the password.
func (c Config) emailSignsIn() bool {
	return c.Factors.EmailCodes != nil && c.Factors.EmailCodes.SignIn
}

// check refuses settings that can't work, so a mistake stops the
// application at startup rather than at the first sign in.
func (c Config) check() error {
	var problems []string
	refuse := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	if strings.TrimSpace(c.Username) == "" {
		refuse("Username is %q, which would refuse every sign in for a field with no name: set the field the login form sends the username in, such as \"email\"", c.Username)
	}
	for name, min := range map[string]int{"Passwords.MinWithMFA": c.Passwords.MinWithMFA, "Passwords.MinWithoutMFA": c.Passwords.MinWithoutMFA} {
		if min < ShortestPassword {
			refuse("%s is %d. A password needs at least %d characters, so set it to %d or more", name, min, ShortestPassword, ShortestPassword)
		}
	}
	if c.Passwords.Max < 0 {
		refuse("Passwords.Max is %d: set it to zero for no limit, or a count above it", c.Passwords.Max)
	}
	if longest := max(c.Passwords.MinWithMFA, c.Passwords.MinWithoutMFA); c.Passwords.Max > 0 && c.Passwords.Max < longest {
		refuse("Passwords.Max is %d, under the %d characters a new password needs at least, which would refuse every one: set it to %d or more, or zero for no limit", c.Passwords.Max, longest, longest)
	}
	if c.Features.Registration {
		if strings.TrimSpace(c.Email) == "" {
			refuse("Email is %q, but registration reads the address from it: set the field and column the address is in, such as \"email\"", c.Email)
		}
		if c.hidesRegisteredAddresses() {
			if !c.Features.EmailVerification {
				refuse("registration answers the same whether or not an address has an account, and new users sign in once they've verified theirs, which needs Features.EmailVerification: turn it on, or turn Registration.RevealTaken on to say when an address is taken and sign new users in straight away")
			}
			if slices.Contains(c.Notifications.Off, "already_registered") {
				refuse("registration answers the same whether or not an address has an account, and mails an address that has one that someone tried, but Notifications.Off has \"already_registered\": take it out, or turn Registration.RevealTaken on")
			}
		}
	}
	if c.Features.ResetPasswords {
		if c.Passwords.ResetLinkFor < time.Second {
			refuse("Passwords.ResetLinkFor is %s, which would send reset links that never work: set how long one works, such as an hour", c.Passwords.ResetLinkFor)
		}
		if c.Passwords.ResetThrottle < 0 {
			refuse("Passwords.ResetThrottle is %s: set it to zero or longer", c.Passwords.ResetThrottle)
		}
	}
	if c.Features.EmailChanges {
		if strings.TrimSpace(c.Email) == "" {
			refuse("Email is %q, but email changes change the address in it: set the field and column the address is in, such as \"email\"", c.Email)
		}
		if c.EmailChanges.ConfirmableFor < time.Second {
			refuse("EmailChanges.ConfirmableFor is %s, which would send links that never confirm a change: set how long one works, such as a day", c.EmailChanges.ConfirmableFor)
		}
		if c.EmailChanges.RevertableFor < 0 || c.EmailChanges.EstablishedAfter < 0 {
			refuse("EmailChanges.RevertableFor is %s and EmailChanges.EstablishedAfter %s: set them to zero or longer", c.EmailChanges.RevertableFor, c.EmailChanges.EstablishedAfter)
		}
		for _, needed := range []string{"confirm_email_change", "email_change_notice", "email_address_in_use"} {
			if slices.Contains(c.Notifications.Off, needed) {
				refuse("email changes are on, and mail the addresses they're confirmed from, but Notifications.Off has %q: take it out, or turn Features.EmailChanges off", needed)
			}
		}
	}
	if c.Features.Impersonation && c.Impersonation.Lifetime < time.Second {
		refuse("Impersonation.Lifetime is %s, which would end every impersonation as it began: set how long one lasts, such as an hour", c.Impersonation.Lifetime)
	}
	if c.Features.LastLoginMethod && c.LastLoginMethod.CookieLifetime < time.Minute {
		refuse("LastLoginMethod.CookieLifetime is %s, which would be gone before the next sign in: set it to a minute or more, such as 30 days", c.LastLoginMethod.CookieLifetime)
	}
	if c.Features.EmailVerification && c.VerificationLinkFor < time.Second {
		refuse("VerificationLinkFor is %s, which would send verification links that never work: set how long one works, such as an hour", c.VerificationLinkFor)
	}
	if c.Limits.PerAccount <= 0 {
		refuse("Limits.PerAccount is %d, which would refuse every sign in: set how many attempts an account gets a minute, such as 5", c.Limits.PerAccount)
	}
	for name, count := range map[string]int{
		"Limits.PerIP": c.Limits.PerIP, "Limits.Consecutive": c.Limits.Consecutive,
		"Limits.ConsecutiveElsewhere": c.Limits.ConsecutiveElsewhere, "Limits.LockAfter": c.Limits.LockAfter,
		"Limits.SessionChanges": c.Limits.SessionChanges, "Limits.SessionChangesPerUser": c.Limits.SessionChangesPerUser,
		"Limits.Forms": c.Limits.Forms, "Limits.GuestForms": c.Limits.GuestForms, "Limits.LoginOptions": c.Limits.LoginOptions, "Limits.ProviderNotifications": c.Limits.ProviderNotifications, "Limits.Pages": c.Limits.Pages, "Limits.Notices": c.Limits.Notices,
		"Sessions.Max": c.Sessions.Max, "SecurityLog.Refusals": c.SecurityLog.Refusals,
	} {
		if count < 0 {
			refuse("%s is %d: set it to zero for no limit, or a count above it", name, count)
		}
	}
	if c.Sessions.SweepLimit < 0 {
		refuse("Sessions.SweepLimit is %d: set how many sessions one sweep takes, such as 1000, or zero for 1000", c.Sessions.SweepLimit)
	}
	for name, idle := range map[string]time.Duration{"Sessions.Idle": c.Sessions.Idle, "Sessions.RememberIdle": c.Sessions.RememberIdle} {
		if idle < 0 || idle > 0 && idle < time.Second {
			refuse("%s is %s: set it to zero for no limit, or a second or more", name, idle)
		}
	}
	for name, limit := range map[string]time.Duration{
		"Sessions.Levels.AAL2.Idle": c.Sessions.Levels.AAL2.Idle, "Sessions.Levels.AAL2.Absolute": c.Sessions.Levels.AAL2.Absolute,
		"Sessions.Levels.AAL3.Idle": c.Sessions.Levels.AAL3.Idle, "Sessions.Levels.AAL3.Absolute": c.Sessions.Levels.AAL3.Absolute,
	} {
		if limit < 0 || limit > 0 && limit < time.Second {
			refuse("%s is %s: set it to zero for the session's own, or a second or more", name, limit)
		}
	}
	if c.Sessions.Absolute < time.Second {
		refuse("Sessions.Absolute is %s, which would end every session as it began: set how long one lasts, such as 30 days", c.Sessions.Absolute)
	}
	if c.Timebox < 0 {
		refuse("Timebox is %s: set it to zero for none, or longer", c.Timebox)
	}
	if c.Factors.TotpWindow < 0 || c.Factors.TotpWindow > totp.MaxWindow {
		refuse("Factors.TotpWindow is %d. Keyring accepts 0 (a code works for its own 30 seconds, as requirement 6.5.5 of OWASP ASVS 5.0.0 asks) or 1 (one step either side, for clocks that are a little off): a wider one keeps every code working for minutes", c.Factors.TotpWindow)
	}
	if _, ok := totp.ParseAlgorithm(string(c.Factors.TotpAlgorithm)); !ok {
		refuse("Factors.TotpAlgorithm is %q, but authenticator apps make their codes with sha1, sha256 or sha512", c.Factors.TotpAlgorithm)
	}
	if c.Features.ManageAuthenticators && c.EnrollmentsFor < time.Second {
		refuse("EnrollmentsFor is %s, which would end every sign-in method being added as it began: set how long one waits for its confirm, such as 15 minutes", c.EnrollmentsFor)
	}
	if c.Factors.RecoveryCodes < 1 {
		refuse("Factors.RecoveryCodes is %d, which would make sets with no codes: set how many a set has, such as 8", c.Factors.RecoveryCodes)
	}
	if c.PendingLogins < time.Second {
		refuse("PendingLogins is %s, which would end every sign in waiting for a second factor as it began: set how long one waits, such as 10 minutes", c.PendingLogins)
	}
	for name, longest := range map[string]time.Duration{"Limits.LongestLock": c.Limits.LongestLock, "Limits.LongestIPLock": c.Limits.LongestIPLock} {
		if longest < time.Second {
			refuse("%s is %s, which would let the locks lift as they began: set how long one grows to, such as 24 hours", name, longest)
		}
	}
	if c.SecurityLog.Refusals > 0 && c.SecurityLog.RefusalsPer < time.Second {
		refuse("SecurityLog.RefusalsPer is %s, which would count no refusals: set how long SecurityLog.Refusals counts over, such as an hour, or set SecurityLog.Refusals to zero for no limit", c.SecurityLog.RefusalsPer)
	}
	if c.Limits.Notices > 0 && c.Limits.NoticesPer < time.Second {
		refuse("Limits.NoticesPer is %s, which would count no notices: set how long Limits.Notices counts over, such as an hour, or set Limits.Notices to zero for no limit", c.Limits.NoticesPer)
	}
	// The settings only devices read are checked only with devices on.
	// Devices.CookieLifetime is read with them off too, for the browser's
	// proof of a sign in, so it's checked below either way.
	if c.Features.Devices {
		if c.Devices.Limit < 0 {
			refuse("Devices.Limit is %d: set it to zero for no limit, or a count above it", c.Devices.Limit)
		}
		if c.Devices.ReportLinkFor < time.Second {
			refuse("Devices.ReportLinkFor is %s, which would send \"this wasn't me\" links that never work: set how long one works, such as 7 days", c.Devices.ReportLinkFor)
		}
		if c.Devices.TrustFor < 0 {
			refuse("Devices.TrustFor is %s: set it to zero or longer", c.Devices.TrustFor)
		}
	}
	if c.hasWebAuthn() {
		if len(c.WebAuthn.Algorithms) == 0 {
			refuse("WebAuthn.Algorithms is empty, which would refuse every WebAuthn key: list the signatures keys may use, such as ES256 and EdDSA, or turn WebAuthn factors off")
		}
		known := true
		for _, name := range c.WebAuthn.Algorithms {
			if _, ok := webauthn.AlgorithmNamed(name); !ok {
				known = false
				refuse("WebAuthn.Algorithms has %q, but Keyring only knows the WebAuthn algorithms ES256, EdDSA, RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87", name)
			}
		}
		// As the PHP package throws when OpenSSL is older than 3.5 and
		// nothing but ML-DSA is listed.
		if known && len(c.WebAuthn.Algorithms) > 0 && len(passkeyAlgorithms(c.WebAuthn)) == 0 {
			refuse("WebAuthn.Algorithms lists only ML-DSA, which this build can't check: the FIPS 140-3 Go Cryptographic Module v1.0.0 doesn't have it. List ES256 or EdDSA too, or build with another GOFIPS140 setting")
		}
		if c.WebAuthn.Timeout < 0 || c.WebAuthn.LoginOptionsFor < 0 {
			refuse("WebAuthn.Timeout is %s and WebAuthn.LoginOptionsFor %s: set them to zero or longer", c.WebAuthn.Timeout, c.WebAuthn.LoginOptionsFor)
		}
	}
	problems = append(problems, checkWebAuthnProfiles(c)...)
	if c.Factors.SingleSignOn {
		if c.SSO.RequestFor < time.Second {
			refuse("SSO.RequestFor is %s, which would end every sign in with an identity provider before the user came back: set how long they have, such as 10 minutes", c.SSO.RequestFor)
		}
		if c.SSO.CacheFor < 0 {
			refuse("SSO.CacheFor is %s: set it to zero or longer", c.SSO.CacheFor)
		}
		seen := map[string]bool{}
		for _, provider := range c.SSO.Providers {
			if seen[provider.Name] {
				refuse("SSO.Providers has %q twice, but each provider's name is its own: its routes and its links go by it", provider.Name)
			}
			seen[provider.Name] = true
		}
	}
	for _, route := range c.Sessions.ContinueAsGuest {
		if strings.TrimSpace(route) == "" {
			refuse("Sessions.ContinueAsGuest is %q, but a route's name can't be empty: list the names of the pages that also serve guests, such as \"docs.*\"", c.Sessions.ContinueAsGuest)

			break
		}
	}
	for _, route := range c.Impersonation.SignOutRoutes {
		if strings.TrimSpace(route) == "" {
			refuse("Impersonation.SignOutRoutes is %q, but a route's name can't be empty: list the names of your own routes that sign out", c.Impersonation.SignOutRoutes)

			break
		}
	}
	for _, on := range c.Notifications.On {
		if !slices.Contains(notificationTypes, on) {
			refuse("Notifications.On is %q, but %q isn't a notification Keyring sends: it sends %s", c.Notifications.On, on, strings.Join(notificationTypes, ", "))
		}
	}
	for _, off := range c.Notifications.Off {
		if !slices.Contains(notificationTypes, off) {
			refuse("Notifications.Off is %q, but %q isn't a notification Keyring sends: it sends %s", c.Notifications.Off, off, strings.Join(notificationTypes, ", "))
		}
	}
	// Each level from the one below it, so a score reaches them in order:
	// one over the next would never be reached, as the PHP package's
	// Level::forScore() looks from the top. A medium of zero would make
	// every assessment at least medium, and levels left at zero (a Risk
	// set whole) every one critical, refusing every sign in.
	if levels := c.Risk.Levels; levels.Medium < 1 || levels.High < levels.Medium || levels.Critical < levels.High {
		refuse("Risk.Levels is medium %d, high %d and critical %d: each level must be at least the one below it, and medium at least 1, such as 30, 60 and 90", levels.Medium, levels.High, levels.Critical)
	}
	for name, d := range map[string]time.Duration{
		"Limits.RememberNamesFor": c.Limits.RememberNamesFor, "EstablishedAfter": c.EstablishedAfter,
		"Devices.CookieLifetime": c.Devices.CookieLifetime, "Sessions.RememberGrace": c.Sessions.RememberGrace,
		"Risk.RecentChange": c.Risk.RecentChange, "SecurityLog.KeepFor": c.SecurityLog.KeepFor,
		"Devices.KeepRevokedFor": c.Devices.KeepRevokedFor, "Devices.KeepUnseenFor": c.Devices.KeepUnseenFor,
		"EmailChanges.KeepEndedFor": c.EmailChanges.KeepEndedFor, "Sessions.SweepEvery": c.Sessions.SweepEvery,
	} {
		if d < 0 {
			refuse("%s is %s: set it to zero or longer", name, d)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(c.pages)) {
		switch override := c.pages[name]; {
		case !slices.Contains(pageNames, name):
			refuse("page %q isn't one of Keyring's pages, which are %s", name, strings.Join(pageNames, ", "))
		case override.own && override.render == nil:
			refuse("RenderPage(%q) is given no function: pass the one that answers the page, or use Page to render it as another component", name)
		case !override.own && strings.TrimSpace(override.component) == "":
			refuse("Page(%q) is given an empty component: name the Inertia component to render it as, such as \"Auth/Login\"", name)
		}
	}

	if c.PruneAt != "" && !isTimeOfDay(c.PruneAt) {
		refuse("PruneAt is %q, which isn't a time of day: set it to a 24-hour time such as \"03:00\", or leave it empty to schedule keyring:prune yourself", c.PruneAt)
	}

	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)

	return errors.New("keyring: " + strings.Join(problems, "; "))
}
