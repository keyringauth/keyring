package keyring

import (
	"context"
	"errors"
	"strconv"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// OnSweepingRecordForTest runs f before the sweep ends each record it
// found timed out, and fails that record with what f returns, until the
// test ends.
func OnSweepingRecordForTest(cleanup func(func()), f func(ctx context.Context) error) {
	previous := sweepingRecord
	sweepingRecord = f
	cleanup(func() { sweepingRecord = previous })
}

// OnStartingTimeboxForTest runs f as each timebox starts, until the test
// ends.
func OnStartingTimeboxForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := startingTimebox
	startingTimebox = f
	cleanup(func() { startingTimebox = previous })
}

// WithoutMLDSAForTest has Keyring find ML-DSA unavailable, as in a build
// against the FIPS 140-3 Go Cryptographic Module v1.0.0, until the test
// ends.
func WithoutMLDSAForTest(cleanup func(func())) {
	previous := mlDSAAvailable
	mlDSAAvailable = func() bool { return false }
	cleanup(func() { mlDSAAvailable = previous })
}

// UnserializeStringForTest is unserializeString, for the tests to read
// strings PHP serialized.
func UnserializeStringForTest(serialized string) (string, bool) {
	return unserializeString(serialized)
}

// KeyedHashForTest is keyedHash, for the tests to check handles against.
func KeyedHashForTest(key []byte, purpose, value string) string {
	hashed, err := keyedHash(key, purpose, value)
	if err != nil {
		panic(err)
	}

	return hashed
}

// ReservedHashForTest is the address's keyed hash as an email change keeps
// the address it replaced (previous_value_hash), with the current key.
func ReservedHashForTest(ctx context.Context, address string) string {
	hashes, err := reservedHashes(ctx, address)
	if err != nil {
		panic(err)
	}

	return hashes[0]
}

// SignInForTest signs user in on r with the password proved, as a sign in
// Keyring completes does, for a route of a test's own.
func SignInForTest[U auth.Authenticatable](r *web.Request, user *U) error {
	_, err := From[U](r).completeSignIn(r, user, []verification{passwordProof(r)}, false, false)

	return err
}

// SignInProvingForTest signs user in on r with the password and the
// authenticator app totp proved, as a sign in Keyring completes after the
// challenge does, for a route of a test's own.
func SignInProvingForTest[U auth.Authenticatable](r *web.Request, user *U, totp string) error {
	app := verification{Factor: "totp", Authenticator: &totp, Categories: []string{possession}, At: unixNow(r)}
	_, err := From[U](r).completeSignIn(r, user, []verification{passwordProof(r), app}, false, false)

	return err
}

// SignInRememberedProvingForTest is SignInProvingForTest with "remember
// me" ticked.
func SignInRememberedProvingForTest[U auth.Authenticatable](r *web.Request, user *U, totp string) error {
	app := verification{Factor: "totp", Authenticator: &totp, Categories: []string{possession}, At: unixNow(r)}
	_, err := From[U](r).completeSignIn(r, user, []verification{passwordProof(r), app}, true, false)

	return err
}

// FindUserForTest is the user with this ID, as an impersonation's start
// finds them, or nil.
func (k *Keyring[U]) FindUserForTest(ctx context.Context, id string) (*U, error) {
	parsed, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, nil
	}

	return k.findUser(ctx, parsed)
}

// ErrImpersonationGatePanickedForTest is errImpersonationGatePanicked, for
// the tests to find among the errors reported.
var ErrImpersonationGatePanickedForTest = errImpersonationGatePanicked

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

// OnRevokingLatestForTest runs f each time ending one session has found
// where its record is now, before ending it, until the test ends.
func OnRevokingLatestForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := revokingLatest
	revokingLatest = f
	cleanup(func() { revokingLatest = previous })
}

// OnRevokingFoundForTest runs f each time signing out everywhere else has
// found the records to end, before ending them, until the test ends.
func OnRevokingFoundForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := revokingFound
	revokingFound = f
	cleanup(func() { revokingFound = previous })
}

// OnMovingRecordForTest runs f each time moving a record to a new one has
// marked the old one moved, before storing the new one, until the test
// ends.
func OnMovingRecordForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := movingRecord
	movingRecord = f
	cleanup(func() { movingRecord = previous })
}

// OnResumingRecordForTest runs f each time "remember me" moving a session
// to a new record has marked the old one moved, before storing the new
// one, until the test ends.
func OnResumingRecordForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := resumingRecord
	resumingRecord = f
	cleanup(func() { resumingRecord = previous })
}

// OnContestingForTest runs f each time moving a record finds it moved on
// without it, before ending where it went, until the test ends.
func OnContestingForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := contestingRecord
	contestingRecord = f
	cleanup(func() { contestingRecord = previous })
}

// WaitForUserRowForTest has Keyring wait this long for a user's row, until
// the test ends.
func WaitForUserRowForTest(cleanup func(func()), wait time.Duration) {
	previous := waitForUserRow
	waitForUserRow = wait
	cleanup(func() { waitForUserRow = previous })
}

// MoveRecordForTest moves record id to a new one for user, as a confirm on
// user's session does, and returns the new record's ID, or "" when it
// didn't move.
func MoveRecordForTest[U auth.Authenticatable](ctx context.Context, user *U, id string) (string, error) {
	moved, _, err := moveRecord(ctx, accountOf(From[U](ctx).config, user), id, unixNow(ctx))

	return moved, err
}

// WaitForOwnerForTest has Keyring wait this long for the lock on an
// owner's sessions, until the test ends.
func WaitForOwnerForTest(cleanup func(func()), wait time.Duration) {
	previous := waitForOwner
	waitForOwner = wait
	cleanup(func() { waitForOwner = previous })
}

// ActionDeadlineForTest gives the password actions run under the owner's
// lock this long, until the test ends.
func ActionDeadlineForTest(cleanup func(func()), deadline time.Duration) {
	previous := actionLeeway
	actionLeeway = holdOwnerFor - deadline
	cleanup(func() { actionLeeway = previous })
}

// HoldOwnerForTest takes the lock on user's sessions, as another request
// changing them holds it, and returns what lets it go.
func HoldOwnerForTest[U auth.Authenticatable](ctx context.Context, user *U) (func(), error) {
	lock := cache.Lock(ownerLockName(accountOf(From[U](ctx).config, user)), time.Minute)
	held, err := lock.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, errors.New("the lock on the user's sessions is held already")
	}

	return func() { _, _ = lock.Release(ctx) }, nil
}

// StillSignedInForTest runs the session check used when changing a sign-in method.
func (k *Keyring[U]) StillSignedInForTest(ctx context.Context, r *web.Request, user *U) error {
	return k.stillSignedIn(ctx, r, accountOf(k.config, user))
}

// RevokeSessionForTest ends record id for user, as ending one session from
// the sessions list does once it has found the record, and reports
// whether it ended one.
func RevokeSessionForTest[U auth.Authenticatable](ctx context.Context, user *U, id string) (bool, error) {
	return revokeSession(ctx, accountOf(From[U](ctx).config, user), id, reasonRevoked, unixNow(ctx))
}

// BeginConfirmCarryingForTest starts a confirm on r for AAL2 that carries
// the authenticator app totp, proved now, as a confirm half done with it
// does.
func BeginConfirmCarryingForTest[U auth.Authenticatable](r *web.Request, user *U, totp string) error {
	app := verification{Factor: "totp", Authenticator: &totp, Categories: []string{possession}, At: unixNow(r)}
	_, err := From[U](r).beginConfirm(r, user, aal2(), []verification{app}, confirmsLevel)

	return err
}

// ConfirmStandsForTest reports whether a confirm by user is in progress on
// r.
func ConfirmStandsForTest[U auth.Authenticatable](r *web.Request, user *U) (bool, error) {
	current, _, err := From[U](r).currentAttempt(r, purposeConfirm, idOf(user))

	return current != nil, err
}

// ErrNoSessionLockForTest is errNoSessionLock, for the tests to find among
// the errors reported.
var ErrNoSessionLockForTest = errNoSessionLock

// WaitForSessionForTest has a route that blocks the session wait this long
// for its lock, until the test ends.
func WaitForSessionForTest(cleanup func(func()), wait time.Duration) {
	previous := waitForSession
	waitForSession = wait
	cleanup(func() { waitForSession = previous })
}

// HoldingUserRowForTest runs change holding user's row, as a change to
// their sessions does.
func HoldingUserRowForTest[U auth.Authenticatable](ctx context.Context, user *U, change func(ctx context.Context) error) error {
	var ended []endedRecord

	return holdingUserRow(ctx, accountOf(From[U](ctx).config, user), &ended, change)
}

// EndOnDevicesForTest ends the user's sessions for the device limit, or
// for a revocation that follows sessions since moved off the device.
func EndOnDevicesForTest[U auth.Authenticatable](ctx context.Context, user *U, devices []string, signedInThere bool) error {
	reason := reasonDeviceLimit
	if signedInThere {
		reason = reasonDeviceRevoked
	}
	_, err := endOnDevices(ctx, accountOf(From[U](ctx).config, user), devices, reason, unixNow(ctx), signedInThere)

	return err
}

// ErrStoreUnwatchedForTest is errStoreUnwatched, for the tests to find
// among the errors reported.
var ErrStoreUnwatchedForTest = errStoreUnwatched

// OnConsumingForTest runs f each time a code is about to be spent on an
// authenticator's row, before the row is locked, until the test ends.
func OnConsumingForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := aboutToConsume
	aboutToConsume = f
	cleanup(func() { aboutToConsume = previous })
}

// OnSpendingForTest runs f each time a code is being spent on an
// authenticator's row, inside the transaction holding the row, until the
// test ends.
func OnSpendingForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := spending
	spending = f
	cleanup(func() { spending = previous })
}

// RevokeDeviceForTest signs the device out as signing it out from the
// devices list does, or as the "this wasn't me" link does when reported.
// user is its owner, or nil for an owner who can't be loaded any more,
// whose ID owner is.
func RevokeDeviceForTest[U auth.Authenticatable](ctx context.Context, user *U, owner int64, id string, reported bool) error {
	k := From[U](ctx)
	of := account{id: owner, kind: k.config.AuthenticatableType, sessionKind: k.config.SessionUserType}
	device, err := ownedDevice(ctx, of, id)
	if err != nil {
		return err
	}
	if device == nil {
		return errors.New("the owner has no such device")
	}

	return k.revokeDevice(ctx, user, of, *device, reported)
}

// OnSignInRecordedForTest runs f each time a sign in has been recorded,
// before it's looked at again for a change made meanwhile, until the test
// ends.
func OnSignInRecordedForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := signInRecorded
	signInRecorded = f
	cleanup(func() { signInRecorded = previous })
}

// ErrNoticeMailForTest is reported when Notifications.Mail gives no email.
var ErrNoticeMailForTest = errNoticeMail

// ErrNoticePanickedForTest is errNoticePanicked, for the tests to find
// among the errors reported.
var ErrNoticePanickedForTest = errNoticePanicked

// ErrUnknownTimezoneForTest is reported when TimezoneUsing gives a
// timezone that doesn't exist.
var ErrUnknownTimezoneForTest = errUnknownTimezone

// SpendChallengeForTest spends a challenge's options as an answer to them
// does, and reports whether this was the first.
func SpendChallengeForTest(ctx context.Context, options string, expiresAt int64) (bool, error) {
	spent, err := spendChallenge(ctx, options, expiresAt)

	return spent != "", err
}

// OnChangingPasswordForTest runs f in a password change once the user's
// sessions and row are held, before the stored user is looked at, until
// the test ends.
func OnChangingPasswordForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := changingPassword
	changingPassword = f
	cleanup(func() { changingPassword = previous })
}

// PasswordEstablishedForTest reports whether the password of the user with
// the ID counts as established, as a policy reads it.
func PasswordEstablishedForTest[U auth.Authenticatable](ctx context.Context, k *Keyring[U], id int64) bool {
	owner := account{id: id, kind: k.config.AuthenticatableType, sessionKind: k.config.SessionUserType}
	authenticators, err := loadAuthenticators(ctx, k.config, owner, true)
	if err != nil {
		panic(err)
	}
	for _, a := range authenticators {
		if a.Factor == "password" {
			return a.isEstablished(ctx, k.config.EstablishedAfter)
		}
	}

	return false
}

// ErrCreatePanickedForTest is what a panic in the application's Create is
// reported as.
var ErrCreatePanickedForTest = errCreatePanicked

// ErrHolderPanickedForTest is what a panic finding the account holding a
// taken address is reported as.
var ErrHolderPanickedForTest = errHolderPanicked

// OnAddingForTest runs f each time a sign-in method is about to be saved,
// once the owner's lock and the user's row are held, until the test ends.
func OnAddingForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := addingAuthenticator
	addingAuthenticator = f
	cleanup(func() { addingAuthenticator = previous })
}

// OnUpdatingForTest runs f each time a sign-in method is about to be
// renamed or made the default, once the owner's lock and the user's row
// are held, until the test ends.
func OnUpdatingForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := updatingAuthenticator
	updatingAuthenticator = f
	cleanup(func() { updatingAuthenticator = previous })
}

// OnRemovingForTest runs f in each removal of a sign-in method once the
// lock is held, until the test ends.
func OnRemovingForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := removingAuthenticator
	removingAuthenticator = f
	cleanup(func() { removingAuthenticator = previous })
}

// MoveRecordQuietlyForTest moves the user's record id as a risk step-up on
// a signed-in request does, to the address and browser given, and returns
// the record the session is on now ("" to stay).
func MoveRecordQuietlyForTest[U auth.Authenticatable](ctx context.Context, user *U, id, ip, agent string) (string, error) {
	k := From[U](ctx)
	record, err := findSession(ctx, id)
	if err != nil || record == nil {
		return "", err
	}

	return moveRecordQuietly(ctx, accountOf(k.config, user), *record, &ip, &agent, unixNow(ctx))
}

// RiskLockKeyForTest is the cache key of a risk lock on the account of
// that type and ID.
func RiskLockKeyForTest(kind string, id int64) string {
	return riskLockKey(account{id: id, kind: kind})
}

// ErrLocatorPanickedForTest is errLocatorPanicked, for the tests to find
// it reported.
var ErrLocatorPanickedForTest = errLocatorPanicked

// ErrIPRecorderPanickedForTest is errIPRecorderPanicked, for the tests to find
// it reported.
var ErrIPRecorderPanickedForTest = errIPRecorderPanicked

// ChangingProtectedForTest is ctx in a Keyring flow that may change the
// protected attributes listed, or all of them with none listed.
func ChangingProtectedForTest(ctx context.Context, only ...string) context.Context {
	return changingProtected(ctx, only...)
}

// OnHandingOverForTest runs f each time a start has handed the browser to
// the user, before parking the impersonation in it, failing the start with
// its error, until the test ends.
func OnHandingOverForTest(cleanup func(func()), f func(ctx context.Context) error) {
	previous := handingOver
	handingOver = f
	cleanup(func() { handingOver = previous })
}

// OnGoingBackForTest runs f each time going back has handed the browser to
// the impersonator, before putting back what their session proved,
// failing it with its error, until the test ends.
func OnGoingBackForTest(cleanup func(func()), f func(ctx context.Context) error) {
	previous := goingBack
	goingBack = f
	cleanup(func() { goingBack = previous })
}

// OnEndingParkedForTest runs f each time ending an impersonator's parked
// session has found its record, before ending it, until the test ends.
func OnEndingParkedForTest(cleanup func(func()), f func(ctx context.Context)) {
	previous := endingParked
	endingParked = f
	cleanup(func() { endingParked = previous })
}

// EndSessionForTest ends the record with this ID as revoked, and announces
// it, as a request that ends a session does once its transaction is done.
func EndSessionForTest(ctx context.Context, id string) (bool, error) {
	return endSession(ctx, id, reasonRevoked, unixNow(ctx))
}

// EndParkedByForTest ends the open impersonations parked by the record
// with this ID, under the user's lock, as a second start from that session
// does, announcing them, and returns how many ended.
func EndParkedByForTest[U auth.Authenticatable](ctx context.Context, user *U, id string) (int, error) {
	count := 0
	err := holding(ctx, accountOf(From[U](ctx).config, user), func(ctx context.Context, ended *[]endedRecord) error {
		var err error
		count, err = endParkedBy(ctx, id, unixNow(ctx), ended)

		return err
	})

	return count, err
}

// SaveDetourForTest saves url in the session as where the user was going
// when a password change was asked of them, as the PHP package's Detours
// would on a session the two share, whatever page it is.
func SaveDetourForTest[U auth.Authenticatable](r *web.Request, user *U, url string) {
	r.Session().Put(passwordChangeDetour, detour{URL: url, User: From[U](r).detourOwnerOf(user), At: unixNow(r)})
}

// RevokeOthersForTest ends every one of the user's open sessions but
// except, as revoked, as signing out everywhere else does, and returns how
// many ended.
func RevokeOthersForTest[U auth.Authenticatable](ctx context.Context, user *U, except string) (int, error) {
	return revokeOthers(ctx, accountOf(From[U](ctx).config, user), except, reasonRevoked, unixNow(ctx))
}

// GuessingSignInForTest counts a guess at a code to sign in with for the
// address, and the user when there's one, as POST /login/email-code counts
// it, and reports whether either has had too many.
func GuessingSignInForTest[U auth.Authenticatable](r *web.Request, address string, user *U) (bool, error) {
	k := From[U](r)
	settings, _ := k.config.codeSettingsOf("email-code")
	pending := emailSignIn{Address: address, User: emailSignInUser(nil), Credentials: randomCredentials()}
	if user != nil {
		id := idOf(user)
		pending.User, pending.Credentials = emailSignInUser(&id), credentialsOf(user)
	}

	return k.guessingAt(r, &pending, settings)
}

// IssueBearerForTest is the bearer token for a session ID.
func IssueBearerForTest(encrypter *crypt.Encrypter, id string) (string, error) {
	return issueBearer(encrypter, id)
}

// BearerSessionIDForTest is the session ID a bearer token names, or "".
func BearerSessionIDForTest(encrypter *crypt.Encrypter, token string) string {
	return sessionIDOfToken(encrypter, token)
}

// ClaimImpersonationEndForTest claims the end of the impersonation with
// this handle as another request would, holding claim, a Unix time or
// anything else.
func ClaimImpersonationEndForTest(ctx context.Context, handle string, claim any) {
	key, err := impersonationEndKey(ctx, handle)
	if err != nil {
		panic(err)
	}
	if _, err := cache.Add(ctx, key, claim, 24*time.Hour); err != nil {
		panic(err)
	}
}

// NowForTest is the time Keyring takes as now, in Unix seconds.
func NowForTest(ctx context.Context) int64 {
	return unixNow(ctx)
}
