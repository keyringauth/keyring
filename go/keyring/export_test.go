package keyring

import (
	"context"

	"go.laravel.com/web"
)

// KeyedHashForTest is keyedHash, for the tests to check handles against.
func KeyedHashForTest(key []byte, purpose, value string) string {
	hashed, err := keyedHash(key, purpose, value)
	if err != nil {
		panic(err)
	}

	return hashed
}

// SignInForTest signs user in on r with the password proved, as a sign in
// Keyring completes does, for a route of a test's own.
func SignInForTest[U any](r *web.Request, user *U) error {
	_, err := From[U](r).completeSignIn(r, user, []verification{passwordProof(r)})

	return err
}

// ErrAuthenticatableTypeForTest is errAuthenticatableType, for the tests to
// find among the errors reported.
var ErrAuthenticatableTypeForTest = errAuthenticatableType

// ErrDescribePanickedForTest is errDescribePanicked, for the tests to find
// among the errors reported.
var ErrDescribePanickedForTest = errDescribePanicked

// ErrGuardOutsideForTest is errGuardOutside, for the tests to find among
// the errors reported.
var ErrGuardOutsideForTest = errGuardOutside

// ErrLogPanickedForTest is errLogPanicked, for the tests to find among the
// errors reported.
var ErrLogPanickedForTest = errLogPanicked

// ErrAlertsUnreadForTest is errAlertsUnread, for the tests to find among
// the errors reported.
var ErrAlertsUnreadForTest = errAlertsUnread

// OnAlertsReadForTest runs f between reading the alerts and marking them,
// until the test ends.
func OnAlertsReadForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := alertsRead
	alertsRead = f
	cleanup(func() { alertsRead = previous })
}
