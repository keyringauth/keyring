package keyring

// Keyring's events, as the PHP package dispatches them, through Laravel's
// event package: listen with laravel.Listen. Laravel Go's auth dispatches
// none of its own (no Login, Logout, Failed or Lockout), so these are the
// only ones a sign in has. Keyring's security log listens to them too, as
// each is dispatched (security_log_listeners.go).

// Attempting is dispatched as a sign in starts checking a factor, before
// anything is looked up.
type Attempting struct {
	Factor  string
	Purpose string
}

// FactorVerified is dispatched when a factor's proof was right, before the
// steps after it, which may still refuse the sign in.
type FactorVerified[U any] struct {
	User   *U
	Factor string
}

// FactorFailed is dispatched for a wrong proof, once it has been counted.
// User is nil when the name typed found nobody who can sign in, and
// Username is the name as Keyring looked it up.
type FactorFailed[U any] struct {
	User     *U
	Factor   string
	Username string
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
}

// LoggedOut is dispatched once a user signed out with Keyring's POST
// /logout.
type LoggedOut[U any] struct {
	User *U
}

// SessionEnded is dispatched when Keyring signed a session out on its own:
// it was revoked, timed out, or isn't the user's any more. Reason is
// revoked, expired, idle or other_user, as the PHP package's event has it.
// Signing out on purpose is LoggedOut.
type SessionEnded[U any] struct {
	User   *U
	Reason string
}
