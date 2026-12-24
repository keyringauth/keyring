package keyring

import "time"

// Keyring's events, as the PHP package dispatches them, through Laravel's
// event package: listen with laravel.Listen. Keyring also integrates with
// Laravel for Go's auth events (go.laravel.com/auth): auth.Session dispatches
// auth.LoggedIn, auth.UserAuthenticated, auth.LoggedOut and
// auth.CurrentDeviceLoggedOut during Keyring's flows, and Keyring forwards
// FactorFailed, Lockout, PasswordReset, Registered and Verified to
// auth.LoginFailed, auth.LoginThrottled, auth.PasswordReset, auth.Registered
// and auth.EmailVerified (and dispatches auth.PasswordResetLinkSent when a
// reset link is sent). Keyring's security log listens to Keyring's own events
// as each is dispatched (security_log_listeners.go).

// Attempting is dispatched as a sign in starts checking a factor, before
// anything is looked up.
type Attempting struct {
	Factor  string
	Purpose string
}

// FactorChallenged is dispatched when the challenge or confirm page was
// shown for one of the user's sign-in methods, as the PHP package's.
// Purpose is login or confirm, and AuthenticatorID empty for the password.
// Nothing is logged for it.
type FactorChallenged[U any] struct {
	User            *U
	Purpose         string
	Factor          string
	AuthenticatorID string
}

// FactorVerified is dispatched when a factor's proof was right, before the
// steps after it, which may still refuse the sign in.
type FactorVerified[U any] struct {
	User   *U
	Factor string
}

// FactorFailed is dispatched for a wrong proof, once it has been counted.
// User is nil when the name typed found nobody who can sign in, and
// Username is the name as Keyring looked it up. Purpose is login or
// confirm. AuthenticatorID is the authenticator the proof was checked
// against, empty for the password, or when the request was aimed at none
// of the attempt's.
//
// FirstFactor is the first step of the sign in this failed in, when that
// step had passed already: the password, or another proof of the same kind
// (something the user knows). It's empty for a first step that failed, and
// outside a sign in, as the PHP package's firstFactor().
//
// Identifying is whether the proof named its own account, as a passkey
// alone does, so nothing was proved before it: whoever sent it needs only
// a credential's ID, not the account's name or password.
type FactorFailed[U any] struct {
	User            *U
	Factor          string
	Username        string
	Purpose         string
	AuthenticatorID string
	FirstFactor     string
	Identifying     bool

	// firstAuthenticator is the ID of the first step's authenticator when
	// FirstFactor isn't the password, so the second_factor_failed email
	// can name that sign-in method as the PHP package does.
	firstAuthenticator string
}

// AfterFirstFactor reports whether this was a later step of a sign in
// whose first step passed, which suggests someone else can get that far.
func (e FactorFailed[U]) AfterFirstFactor() bool {
	return e.FirstFactor != ""
}

// AfterPassword reports whether that first step was the password, which
// suggests the password is known to someone.
func (e FactorFailed[U]) AfterPassword() bool {
	return e.FirstFactor == "password"
}

// RecoveryCodeUsed is dispatched when a recovery code was used, with how
// many the set has left: worth telling the user, who may want a new set.
type RecoveryCodeUsed[U any] struct {
	User            *U
	AuthenticatorID string
	Remaining       int
}

// CloneSuspected is dispatched when a passkey signed an answer with a
// signature count that didn't go up, which can mean the key was copied: the
// answer is refused, as any wrong one is. Name is the passkey's, as the
// user named it.
type CloneSuspected[U any] struct {
	User            *U
	Factor          string
	AuthenticatorID string
	Name            string
}

// Lockout is dispatched when a rate limit refuses a sign in. RetryAfter is
// how many seconds until it lets one through, or nil when waiting won't:
// the failures in a row reached the cap.
type Lockout struct {
	Factor     string
	RetryAfter *int64
}

// AccountLocked is dispatched when a failure got a factor that starts a
// sign in refused for the account until its limits are cleared.
type AccountLocked[U any] struct {
	User   *U
	Factor string
}

// Authenticated is dispatched once a user is signed in, with the device
// they signed in from (empty with devices off).
type Authenticated[U any] struct {
	User     *U
	DeviceID string
	// Factors are the factors the sign in proved, in the order it proved
	// them.
	Factors []string
}

// NewDeviceSignedIn is dispatched after Authenticated when the account
// hadn't used the browser before.
type NewDeviceSignedIn[U any] struct {
	User       *U
	DeviceID   string
	DeviceName string
	// DeviceLocation is where the locator placed the sign in
	// ([Devices.Locator]), or nil.
	DeviceLocation map[string]any
}

// LoggedOut is dispatched once a user signed out with Keyring's POST
// /logout.
type LoggedOut[U any] struct {
	User *U
}

// SessionEnded is dispatched when Keyring signed a session out on its own:
// it was revoked, timed out, or isn't the user's any more. Reason is
// revoked, expired, idle, other_user or reused, as the PHP package's event
// has it.
// Signing out on purpose is LoggedOut.
type SessionEnded[U any] struct {
	User   *U
	Reason string
}

// Confirmed is dispatched once a signed-in user confirmed it's them on the
// confirm page (a step-up), as the PHP package's event. Factors are the
// factors the confirm counted, in the order they were proved: what it built
// on from before, then what it proved itself.
type Confirmed[U any] struct {
	User    *U
	Factors []string
}

// SessionContested is dispatched when a confirm, which moves the session to
// a new record, found another request holding the same session had moved
// the record on first, as the PHP package's event. Nothing says which of
// the two is the owner's, so the session was ended for both, with
// contested. It may be a stolen copy of the session cookie, or something
// harmless, like a form sent twice. Handle is what the sessions list
// called the session (Handles has one per application key, the current
// key's first), and DeviceID and UserAgent are the ended record's.
type SessionContested[U any] struct {
	User      *U
	Handle    string
	Handles   []string
	DeviceID  *string
	UserAgent *string
}

// SessionResumed is dispatched when "remember me" brought back a session
// whose browser had lost it, as the PHP package's event: the browser is
// signed in again with nothing proved, on a new record of the same session
// (the record it was on moved, as the cookie works once). Handle is what
// the sessions list calls the session, the same as before it was resumed
// (Handles has one per application key, the current key's first), and
// DeviceID, IP and UserAgent are the new record's, this request's.
type SessionResumed[U any] struct {
	User      *U
	Handle    string
	Handles   []string
	DeviceID  *string
	IP        *string
	UserAgent *string
}

// RememberMeReused is dispatched when the "remember me" cookies of a
// session were used again after they had brought it back, from another
// browser or too late to be one of the same browser's requests sent
// alongside, as the PHP package's event. Two browsers held the same
// cookies, and nothing says which is the owner's, so the session was
// ended for both, as reused. Handle is what the sessions list called the
// session (Handles has one per application key, the current key's first),
// and DeviceID and UserAgent are those of the record that ended: whoever
// used the cookies first.
type RememberMeReused[U any] struct {
	User      *U
	Handle    string
	Handles   []string
	DeviceID  *string
	UserAgent *string
}

// UnrecordedDeviceSignedIn is dispatched when "remember me" brought a
// session back on a browser the account hadn't used, while the account is
// at Devices.Limit, as the PHP package's event: the cookies proved
// nothing, so they never make room for a device, and the session is on
// none. Handle is the session's, and DeviceName the browser's name for
// people, or "".
type UnrecordedDeviceSignedIn[U any] struct {
	User       *U
	Handle     string
	DeviceName string
}

// SessionsRevoked is dispatched once the user ended sessions of their own
// from the sessions list, as the PHP package's event: one other session
// (Count is 1), or every other with "sign out everywhere else" (Count is
// how many ended). Ending the one asking is signing out, LoggedOut.
type SessionsRevoked[U any] struct {
	User  *U
	Count int
}

// RateLimited is dispatched when a rate limit on Keyring's routes refused a
// request, as the PHP package's event. Limiter names which:
// keyring-session-changes on signing out everywhere else, from the
// sessions or the devices list, and on changing the password; keyring on
// Keyring's form buttons (registering, asking for a reset link or another
// verification link, resetting the password, and the buttons of
// the pages emailed links open); and keyring-pages on those pages (the
// "this wasn't me" link's and the verification link's). The sign-in limits have their own event
// (Lockout). User is whoever is signed in, or nil, Route the name of the
// route that was asked for, and RetryAfter how many seconds until a
// request would be let through.
type RateLimited[U any] struct {
	User       *U
	Limiter    string
	Route      string
	RetryAfter int64
}

// AccessRefused is dispatched when a signed-in user asked for something of
// Keyring's that isn't theirs, or isn't there: ending a session whose
// handle isn't one of their open sessions, say, which is answered with the
// 404 a missing one gets, or a verification link that's someone else's,
// answered with a 403. Resource is what kind of thing it was, session,
// device or email_verification, and ID what the request named it by.
type AccessRefused[U any] struct {
	User     *U
	Resource string
	ID       string
}

// DeviceRevoked is dispatched once one of the user's devices was signed
// out, as the PHP package's event: its sessions ended, it stopped being
// trusted, and the user's remember token changed. Reported is whether the
// user said it wasn't them, from the "this wasn't me" link a new device's
// email carries, which is a good moment to ask them to change their
// password.
type DeviceRevoked[U any] struct {
	User     *U
	Device   Device
	Reported bool
}

// LinkRefused is dispatched when an emailed link was turned away, as the
// PHP package's event: Link is email_change_confirm, email_change_revert,
// password_reset or sign_in_link, or the name of a signed link's route,
// such as keyring.devices.report, and Reason is unknown (there's no such
// change), token (the token was wrong), ended (it was right, for a change
// that's over), signature (it didn't match) or expired (it did, and the
// link ran out).
// User is whose link it was, when the link got far enough to say: a
// signed link or a sign-in link never does.
type LinkRefused[U any] struct {
	User   *U
	Link   string
	Reason string
}

// Registered is dispatched once a user registered, alongside
// auth.Registered[U]. Where registration hides who has an account it's
// dispatched with the verification link, on a goroutine of its own
// (r.Background) that the answer never waits on, so how long a free address
// took doesn't show, in the answer or in the next request on the same
// connection. Its listeners get a context without the request's
// cancellation, and what they fail with is reported.
type Registered[U any] struct {
	User *U
}

// Verified is dispatched once a user verified their address, with the
// emailed link's button or by signing in from the browser that followed
// it, alongside auth.EmailVerified[U].
type Verified[U any] struct {
	User *U
}

// PasswordChanged is dispatched once the signed-in user chose a new
// password (PUT /user/password), as the PHP package's event, and only once
// everything that follows it has worked: its reset links forgotten, the
// hold on it lifted, devices distrusted, the sign-in limits cleared, the
// other sessions signed out and this one moved on. The security log has it
// as password_changed, and the user is told by email.
type PasswordChanged[U any] struct {
	User *U
}

// PasswordRemoved is dispatched once a user's password was removed, by
// the user (DELETE /user/password) or by the application
// ([Keyring.ForceRemovePassword]), as the PHP package's event, and only
// once everything that follows it has worked: email changes cancelled,
// reset links forgotten, the hold on it lifted and sessions signed out.
// The security log has it as password_removed, and the user is told by
// email.
type PasswordRemoved[U any] struct {
	User *U
}

// PasswordRemovalRefused is dispatched when a user's password was kept,
// as the PHP package's event: Reason is last_factor (what's left couldn't
// sign in, or meet the policy) or frozen (the account's sign-in methods
// changed too recently). The security log has it as
// password_removal_refused, under the password factor, capped as a
// refusal.
type PasswordRemovalRefused[U any] struct {
	User   *U
	Reason string
}

// PasswordOutcomeUnknown is dispatched when a password reset's or change's
// action was stopped early, at its deadline or by the client going away, so
// it may still save the new password: Keyring has taken away what a saved
// password would, and the reset or change failed. Via is "reset" or
// "change". If the password turns out to have changed, Keyring dispatches
// PasswordReset or PasswordChanged once it next loads the user and sees
// it. The security log has it as password_outcome_unknown, and the user is
// told by email. The PHP package has no deadline, and no such event.
type PasswordOutcomeUnknown[U any] struct {
	User *U
	Via  string
}

// PasswordReset is dispatched once a user set a new password with a reset
// link, as the PHP package's event: every session is signed out, the links
// to identity providers are gone and the account's sign-in limits are
// cleared. The security log has it as password_reset, and the user is
// told by email, at the address the link went to, verified or not. Where
// registration hides who has an account, it verifies the address, as the
// link went there, while the account still has it: an address that
// changed during the reset, the application's action or a listener ahead
// of Keyring's changing it, isn't verified. One dispatched by the
// application counts the user's address as the one the link went to.
type PasswordReset[U any] struct {
	User *U

	// proven is the address the link went to, as the account had it when
	// the reset was accepted.
	proven string
}

// PasswordChangeRequired is dispatched when a user is held until they
// choose a new password ([Keyring.RequirePasswordChange]), as the PHP
// package's event: a new hold, or a lifted one put back in force. Reason
// is what the hold was placed for, or "".
type PasswordChangeRequired[U any] struct {
	User   *U
	Reason string
}

// AuthenticatorRemoved is dispatched when one of the user's sign-in
// methods was removed, as the PHP package's event: by the user (DELETE
// /user/authenticators/{id}), or a link to an identity provider (Factor
// sso) that a password reset unlinks, as each stands in for the password.
// Recovery codes that went with the last second factor aren't announced
// apart. ID is the removed row's, and Name the name the user knew it by.
// The security log has it as authenticator_removed, and the user is told
// by email.
type AuthenticatorRemoved[U any] struct {
	User   *U
	ID     string
	Factor string
	Name   string
}

// AuthenticatorAdded is dispatched when the user added a sign-in method
// (an authenticator app or a passkey), as the PHP package's event, once
// it's saved. ID is the new row's, and Name what the user named it. The
// security log has it as authenticator_added, and the user is told by
// email.
type AuthenticatorAdded[U any] struct {
	User   *U
	ID     string
	Factor string
	Name   string
}

// RecoveryCodesGenerated is dispatched when the user has a new set of
// recovery codes, made on its own or with their first second factor, as
// the PHP package's event, once it's saved. ID is the set's row. The
// security log has it as recovery_codes_generated, and the user is told
// by email: any codes they saved before stop working.
type RecoveryCodesGenerated[U any] struct {
	User *U
	ID   string
}

// EnrollmentRefused is dispatched when a sign-in method wasn't added, as
// the PHP package's event: Reason is invalid (the factor turned the
// confirm down: a wrong code, a key it won't take), not_allowed (the
// account can't add one yet, its address unproven), frozen (it would have
// replaced something the account counts on while its sign-in methods
// can't change) or password (it needed the password, and didn't have the
// right one). The security log has it as enrollment_refused, capped as a
// refusal.
type EnrollmentRefused[U any] struct {
	User   *U
	Factor string
	Reason string
}

// AuthenticatorRemovalRefused is dispatched when one of the user's
// sign-in methods was kept, as the PHP package's event: Reason is
// last_factor (removing it would have left the user unable to sign in the
// way their policy asks) or frozen (the account's sign-in methods changed
// too recently). ID, Factor and Name are the method's. The security log
// has it as authenticator_removal_refused, capped as a refusal.
type AuthenticatorRemovalRefused[U any] struct {
	User   *U
	ID     string
	Factor string
	Name   string
	Reason string
}

// VerificationRefused is dispatched when a sign in or a confirm had
// everything it needed and was still refused, because checks that have to
// be made for every verification weren't: the pipeline was rearranged so a
// request got past them ([Keyring.Pipeline]), as the PHP package's event.
// Skipped names the steps whose checks weren't made. The security log has
// it as verification_refused, critical, capped as a refusal.
type VerificationRefused[U any] struct {
	User    *U
	Purpose string
	Factor  string
	Skipped []string
}

// RiskAssessed is dispatched when the risk signals found something worth
// acting on, at sign in or on a signed-in request, as the PHP package's
// event: what they found, what's done about it, and where. The security
// log has it as risk_ and the action's name ([Action.Name]), such as
// risk_step_up, with the checkpoint, the score and the reasons, and an
// action that notifies emails the owner (suspicious_activity).
type RiskAssessed[U any] struct {
	User       *U
	Risk       *Risk
	Action     Action
	Checkpoint Checkpoint
}

// ProviderIdentityAccepted is dispatched when an identity provider's
// account was accepted as the user's link, as the PHP package's event: for
// a sign in or a confirm once the account it vouched for matched the
// link, and for a link once it was added or brought up to date. Purpose
// is login, confirm or link. It carries everything the provider said, such
// as how the user signed in there (Identity.AMR and Identity.ACR), which
// Keyring counts toward nothing.
//
// It fires as the provider's proof is accepted, before the rest of the
// sign in: a second factor may still be asked for, or a risk lock or the
// account's limits refuse it. Authenticated or Confirmed says the whole
// attempt is done. An account nobody linked fires nothing. The identity's
// request has its state, nonce and code verifier left out, and its claims
// the ID token's nonce, at_hash and c_hash, as the PHP package's queued
// copy has them, since an event can outlive the request.
type ProviderIdentityAccepted[U any] struct {
	User            *U
	AuthenticatorID string
	Identity        Identity
	Purpose         string
}

// EmailChange is an email change as its events carry it, the PHP package's
// PendingChange: both addresses, and when each step happened. Times are
// nil until they do.
type EmailChange struct {
	ID string
	// Email is the address asked for, and Previous the one it replaces.
	Email    string
	Previous string
	// ConfirmedAt is when the new address confirmed, and
	// CurrentConfirmedAt when the old one did, for a change that asked it
	// to (NeedsCurrentConfirmation).
	ConfirmedAt              *time.Time
	CurrentConfirmedAt       *time.Time
	NeedsCurrentConfirmation bool
	AppliedAt                *time.Time
	RevertedAt               *time.Time
	CancelledAt              *time.Time
	ExpiresAt                time.Time
	// RevertableUntil is until when the old address can undo it.
	RevertableUntil *time.Time
	CreatedAt       *time.Time
}

// EmailChangeRequested is dispatched when the user asked to change their
// address (POST /user/email), as the PHP package's event, once the change
// is saved: whether or not the new address has an account, so it's no
// sign of either. The security log has it as email_change_requested.
type EmailChangeRequested[U any] struct {
	User   *U
	Change EmailChange
}

// EmailChanged is dispatched once a change applied, both addresses that
// had to having confirmed, as the PHP package's event, after the other
// sessions are signed out. The security log has it as email_changed, and
// both addresses are told by email.
type EmailChanged[U any] struct {
	User   *U
	Change EmailChange
}

// EmailChangeReverted is dispatched once the old address undid a change,
// as the PHP package's event: the address put back, later changes closed,
// sign-in methods too new to be the owner's removed, and every session
// signed out. The security log has it as email_change_reverted, a
// warning, and the user is told by email (and the new address too, when
// the change had applied).
type EmailChangeReverted[U any] struct {
	User   *U
	Change EmailChange
}

// ProtectionBypassed is dispatched as [Keyring.WithoutProtection] lets a
// change to protected attributes through, as the PHP package's event,
// before the change runs: Actor is whoever is signed in on the request
// making it, nil outside one, and Reason what the caller gave. The
// security log has it as protection_bypassed, and a bypass it can't write
// doesn't happen.
type ProtectionBypassed[U any] struct {
	Actor  *U
	Reason string
}

// ImpersonationStarted is dispatched once the browser was handed to the
// user, as the PHP package's event: Handle is the impersonated session's,
// as the user's sessions list knows it. The start is logged by Keyring
// itself (impersonation_started on both accounts) before the browser
// changes hands, not by a listener, so it's never unlogged.
type ImpersonationStarted[U any] struct {
	Impersonator *U
	User         *U
	Handle       string
}

// ImpersonationEnded is dispatched once an impersonation ended, as the PHP
// package's event: Reason is stopped, expired, revoked,
// impersonator_session_ended, lost or signed_out, and Returned whether the
// browser went back to the impersonator's own session. Either user is nil
// when they can't be loaded any more. The security log has it as
// impersonation_ended on both accounts.
type ImpersonationEnded[U any] struct {
	Impersonator *U
	User         *U
	Reason       ImpersonationEndReason
	Returned     bool
	Handle       string
}
